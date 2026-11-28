//! Session bookkeeping with generation tracking (derived from b1gbr0/phantun).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::sync::{Notify, RwLock};
use tokio_util::sync::CancellationToken;

/// A single generation of a client session.
pub struct Session<T> {
    generation: u64,
    udp_remote_addr: SocketAddr,
    cancel: CancellationToken,
    end_reported: AtomicBool,
    activity: Notify,
    incoming: Notify,
    payload: T,
}

impl<T> Session<T> {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn udp_remote_addr(&self) -> SocketAddr {
        self.udp_remote_addr
    }

    pub fn payload(&self) -> &T {
        &self.payload
    }

    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub async fn cancelled(&self) {
        self.cancel.cancelled().await;
    }

    pub fn is_finished(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Returns `true` only for the first caller reporting this session's termination reason.
    pub fn claim_end_report(&self) -> bool {
        !self.end_reported.swap(true, Ordering::AcqRel)
    }

    pub fn notify_activity(&self) {
        self.activity.notify_one();
    }

    pub async fn activity(&self) {
        self.activity.notified().await;
    }

    pub fn notify_incoming(&self) {
        self.incoming.notify_one();
    }

    pub async fn incoming(&self) {
        self.incoming.notified().await;
    }
}

/// Table of live sessions keyed by local UDP peer address.
pub struct Connections<T> {
    next_generation: AtomicU64,
    table: RwLock<HashMap<SocketAddr, Arc<Session<T>>>>,
}

impl<T> Connections<T> {
    pub fn new() -> Self {
        Self {
            next_generation: AtomicU64::new(0),
            table: RwLock::new(HashMap::new()),
        }
    }

    pub async fn get(&self, udp_remote_addr: &SocketAddr) -> Option<Arc<Session<T>>> {
        let table = self.table.read().await;
        table
            .get(udp_remote_addr)
            .filter(|session| !session.is_finished())
            .cloned()
    }

    pub async fn len(&self) -> usize {
        self.table.read().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.table.read().await.is_empty()
    }

    pub async fn register(&self, udp_remote_addr: SocketAddr, payload: T) -> Arc<Session<T>> {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        let session = Arc::new(Session {
            generation,
            udp_remote_addr,
            cancel: CancellationToken::new(),
            end_reported: AtomicBool::new(false),
            activity: Notify::new(),
            incoming: Notify::new(),
            payload,
        });

        self.table
            .write()
            .await
            .insert(udp_remote_addr, session.clone());

        session
    }

    pub async fn finish(&self, session: &Session<T>) -> bool {
        session.cancel.cancel();

        let mut table = self.table.write().await;
        let is_current = table
            .get(&session.udp_remote_addr)
            .is_some_and(|current| current.generation == session.generation);
        if is_current {
            table.remove(&session.udp_remote_addr);
        }

        is_current
    }
}

impl<T> Default for Connections<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> SocketAddr {
        "192.0.2.10:1234".parse().unwrap()
    }

    #[tokio::test]
    async fn repeated_finish_is_idempotent() {
        let connections = Connections::<()>::new();
        let session = connections.register(peer(), ()).await;

        assert!(connections.get(&peer()).await.is_some());
        assert!(connections.finish(&session).await);
        assert!(session.is_finished());
        assert!(connections.get(&peer()).await.is_none());
        assert!(!connections.finish(&session).await);
    }

    #[tokio::test]
    async fn late_finish_does_not_touch_new_generation() {
        let connections = Connections::<()>::new();
        let old = connections.register(peer(), ()).await;
        assert!(connections.finish(&old).await);

        let new = connections.register(peer(), ()).await;
        assert_ne!(old.generation(), new.generation());
        assert!(!connections.finish(&old).await);

        let current = connections.get(&peer()).await.expect("new session is live");
        assert_eq!(current.generation(), new.generation());
        assert!(connections.finish(&current).await);
    }

    #[tokio::test]
    async fn end_report_is_claimed_only_once() {
        let connections = Connections::<()>::new();
        let session = connections.register(peer(), ()).await;
        assert!(session.claim_end_report());
        assert!(!session.claim_end_report());
        assert!(connections.finish(&session).await);
    }
}
