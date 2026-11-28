//! Lightweight local status/metrics endpoint over Unix domain socket or loopback TCP.
//!
//! Designed for read-only polling by control planes (e.g. `amnezia-bridge-agent`) with minimal
//! memory footprint (< 200 KiB RSS, zero external HTTP crate dependencies).

use crate::fec::FecConfig;
use log::{debug, info, warn};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio_util::sync::CancellationToken;

/// Shared atomic runtime metrics updated across direct or pool data paths.
pub struct Metrics {
    started_at: Instant,
    role: &'static str,
    mode: &'static str,
    ebpf_enabled: bool,
    fec_config: Option<(usize, usize)>,
    target_streams: AtomicUsize,
    healthy_streams: AtomicUsize,
    draining_streams: AtomicUsize,
    active_sessions: AtomicUsize,
    /// Exponentially smoothed RTT in microseconds (`0` = not yet measured).
    pool_rtt_us: AtomicU64,
    rx_packets: AtomicU64,
    tx_packets: AtomicU64,
    fec_recovered: AtomicU64,
    fec_lost_groups: AtomicU64,
    keepalive_resets: AtomicU64,
    failovers_total: AtomicU64,
    rotations_total: AtomicU64,
}

impl Metrics {
    pub fn new(
        role: &'static str,
        mode: &'static str,
        ebpf_enabled: bool,
        fec_config: Option<FecConfig>,
        target_streams: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            started_at: Instant::now(),
            role,
            mode,
            ebpf_enabled,
            fec_config: fec_config.map(|c| (c.data_shards, c.parity_shards)),
            target_streams: AtomicUsize::new(target_streams),
            healthy_streams: AtomicUsize::new(0),
            draining_streams: AtomicUsize::new(0),
            active_sessions: AtomicUsize::new(0),
            pool_rtt_us: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            fec_recovered: AtomicU64::new(0),
            fec_lost_groups: AtomicU64::new(0),
            keepalive_resets: AtomicU64::new(0),
            failovers_total: AtomicU64::new(0),
            rotations_total: AtomicU64::new(0),
        })
    }

    pub fn set_active_sessions(&self, count: usize) {
        self.active_sessions.store(count, Ordering::Relaxed);
    }

    pub fn inc_active_sessions(&self) {
        self.active_sessions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active_sessions(&self) {
        self.active_sessions.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn set_stream_counts(&self, healthy: usize, draining: usize) {
        self.healthy_streams.store(healthy, Ordering::Relaxed);
        self.draining_streams.store(draining, Ordering::Relaxed);
    }

    pub fn record_rtt_us(&self, sample_us: u64) {
        if sample_us == 0 {
            return;
        }
        let prev = self.pool_rtt_us.load(Ordering::Relaxed);
        let next = if prev == 0 {
            sample_us
        } else {
            // 25% EWMA smoothing
            (prev * 3 + sample_us) / 4
        };
        self.pool_rtt_us.store(next, Ordering::Relaxed);
    }

    pub fn add_rx_packets(&self, n: u64) {
        self.rx_packets.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_tx_packets(&self, n: u64) {
        self.tx_packets.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_fec_recovered(&self, n: u64) {
        self.fec_recovered.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_fec_lost_groups(&self, n: u64) {
        self.fec_lost_groups.fetch_add(n, Ordering::Relaxed);
    }

    pub fn inc_keepalive_resets(&self) {
        self.keepalive_resets.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_failovers(&self) {
        self.failovers_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_rotations(&self) {
        self.rotations_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Serializes current telemetry into a compact JSON string.
    pub fn to_json(&self) -> String {
        let uptime_sec = self.started_at.elapsed().as_secs();
        let ebpf_mode = if self.ebpf_enabled {
            "nic"
        } else {
            "userspace_fallback"
        };
        let fec_json = match self.fec_config {
            Some((k, m)) => format!("{{\"k\":{k},\"m\":{m}}}"),
            None => "null".to_string(),
        };
        let rtt_us = self.pool_rtt_us.load(Ordering::Relaxed);
        let rtt_json = if rtt_us == 0 {
            "null".to_string()
        } else {
            format!("{:.2}", rtt_us as f64 / 1000.0)
        };
        let target_streams = self.target_streams.load(Ordering::Relaxed);
        let healthy_streams = self.healthy_streams.load(Ordering::Relaxed);
        let draining_streams = self.draining_streams.load(Ordering::Relaxed);
        let active_sessions = self.active_sessions.load(Ordering::Relaxed);
        let rx_packets = self.rx_packets.load(Ordering::Relaxed);
        let tx_packets = self.tx_packets.load(Ordering::Relaxed);
        let fec_recovered = self.fec_recovered.load(Ordering::Relaxed);
        let fec_lost_groups = self.fec_lost_groups.load(Ordering::Relaxed);
        let keepalive_resets = self.keepalive_resets.load(Ordering::Relaxed);
        let failovers_total = self.failovers_total.load(Ordering::Relaxed);
        let rotations_total = self.rotations_total.load(Ordering::Relaxed);
        let version = env!("CARGO_PKG_VERSION");

        format!(
            concat!(
                "{{\"version\":\"{version}\",\"role\":\"{role}\",\"mode\":\"{mode}\",",
                "\"uptimeSec\":{uptime_sec},\"activeSessions\":{active_sessions},",
                "\"ebpfMode\":\"{ebpf_mode}\",\"fecConfig\":{fec_json},",
                "\"healthyStreams\":{healthy_streams},\"targetStreams\":{target_streams},",
                "\"drainingStreams\":{draining_streams},\"poolRttMs\":{rtt_json},",
                "\"rxPackets\":{rx_packets},\"txPackets\":{tx_packets},",
                "\"fecRecovered\":{fec_recovered},\"fecLostGroups\":{fec_lost_groups},",
                "\"keepaliveResets\":{keepalive_resets},\"failoversTotal\":{failovers_total},",
                "\"rotationsTotal\":{rotations_total}}}"
            ),
            version = version,
            role = self.role,
            mode = self.mode,
            uptime_sec = uptime_sec,
            active_sessions = active_sessions,
            ebpf_mode = ebpf_mode,
            fec_json = fec_json,
            healthy_streams = healthy_streams,
            target_streams = target_streams,
            draining_streams = draining_streams,
            rtt_json = rtt_json,
            rx_packets = rx_packets,
            tx_packets = tx_packets,
            fec_recovered = fec_recovered,
            fec_lost_groups = fec_lost_groups,
            keepalive_resets = keepalive_resets,
            failovers_total = failovers_total,
            rotations_total = rotations_total,
        )
    }
}

/// Guard that cleans up a bound Unix domain socket on drop.
pub struct MetricsServerGuard {
    cancel: CancellationToken,
    unix_path: Option<PathBuf>,
}

impl Drop for MetricsServerGuard {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(ref path) = self.unix_path {
            let _ = fs::remove_file(path);
        }
    }
}

/// Starts the local metrics endpoint on either a Unix socket path (if it starts with `/` or `.`)
/// or a TCP socket address (e.g. `127.0.0.1:9104`).
pub async fn start_server(listen: &str, metrics: Arc<Metrics>) -> io::Result<MetricsServerGuard> {
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();

    if listen.starts_with('/') || listen.starts_with('.') {
        let path = PathBuf::from(listen);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        let listener = UnixListener::bind(&path)?;
        // Allow read-only containers (e.g. amnezia-bridge-agent) to connect to the status socket.
        if let Err(e) = fs::set_permissions(&path, fs::Permissions::from_mode(0o666)) {
            warn!("Unable to chmod metrics socket {}: {}", path.display(), e);
        }
        info!("Metrics server listening on unix:{}", path.display());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _)) => {
                                let m = metrics.clone();
                                tokio::spawn(async move {
                                    let _ = handle_http_connection(stream, &m).await;
                                });
                            }
                            Err(e) => debug!("Metrics unix accept error: {e}"),
                        }
                    }
                    _ = task_cancel.cancelled() => break,
                }
            }
        });
        Ok(MetricsServerGuard {
            cancel,
            unix_path: Some(path),
        })
    } else {
        let addr: SocketAddr = listen.parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid --metrics-listen address '{listen}': {e}"),
            )
        })?;
        let listener = TcpListener::bind(addr).await?;
        info!("Metrics server listening on http://{addr}");
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _)) => {
                                let m = metrics.clone();
                                tokio::spawn(async move {
                                    let _ = handle_http_connection(stream, &m).await;
                                });
                            }
                            Err(e) => debug!("Metrics tcp accept error: {e}"),
                        }
                    }
                    _ = task_cancel.cancelled() => break,
                }
            }
        });
        Ok(MetricsServerGuard {
            cancel,
            unix_path: None,
        })
    }
}

async fn handle_http_connection<S>(mut stream: S, metrics: &Metrics) -> io::Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut req_buf = [0u8; 512];
    let _ =
        tokio::time::timeout(std::time::Duration::from_secs(1), stream.read(&mut req_buf)).await;
    let body = metrics.to_json();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

/// Helper to remove stale socket path if needed before binding.
pub fn cleanup_socket_path(path: &Path) {
    let _ = fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixStream;

    #[test]
    fn json_snapshot_formats_cleanly() {
        let m = Metrics::new("client", "pool", false, None, 10);
        m.set_stream_counts(10, 0);
        m.set_active_sessions(4);
        m.record_rtt_us(50_400);
        m.add_rx_packets(100);
        m.add_tx_packets(120);
        m.inc_rotations();
        let json = m.to_json();
        assert!(json.contains("\"role\":\"client\""));
        assert!(json.contains("\"mode\":\"pool\""));
        assert!(json.contains("\"healthyStreams\":10"));
        assert!(json.contains("\"targetStreams\":10"));
        assert!(json.contains("\"activeSessions\":4"));
        assert!(json.contains("\"poolRttMs\":50.40"));
        assert!(json.contains("\"rotationsTotal\":1"));
        assert!(json.contains("\"fecConfig\":null"));
    }

    #[tokio::test]
    async fn unix_socket_serves_http_json() {
        let sock_path =
            std::env::temp_dir().join(format!("wytunnel-metrics-test-{}.sock", std::process::id()));
        let sock_str = sock_path.to_string_lossy().to_string();
        let m = Metrics::new("client", "pool", false, None, 8);
        m.set_stream_counts(8, 0);
        let _guard = start_server(&sock_str, m).await.expect("start metrics");

        let mut client = UnixStream::connect(&sock_path).await.expect("connect uds");
        client
            .write_all(b"GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("\"healthyStreams\":8"));
    }
}
