//! Cross-process lock-free `mmap` shared egress budget pool.
//!
//! Multiple independent `wytunnel` worker processes sharing a host NIC can map the same
//! fixed 4096-byte backing file via `MAP_SHARED` to enforce a single aggregate packet/byte
//! egress budget atomically without IPC round-trips or hot-path locks.

use crate::l3::scheduler::PacerError;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

/// Fixed backing file size in bytes (one standard 4 KiB memory page).
pub const SHM_BUDGET_SIZE: usize = 4096;
/// Layout magic header identifying a WyTunnel shared egress budget file.
pub const SHM_BUDGET_MAGIC: [u8; 8] = *b"WTBGT001";
/// Binary layout version.
pub const SHM_BUDGET_VERSION: u32 = 1;
/// Number of lock-free worker heartbeat slots in the shared layout.
pub const SHM_MAX_WORKERS: usize = 16;

/// Fixed-point token scaling factor (milli-tokens: 1000 units = 1 packet or 1 byte).
const TOKEN_SCALE: u64 = 1000;
const NS_PER_SEC: u128 = 1_000_000_000;

const INIT_UNINIT: u32 = 0;
const INIT_READY: u32 = 2;

#[repr(C)]
struct WorkerSlot {
    pid: AtomicU64,
    last_seen_ns: AtomicU64,
}

#[repr(C, align(64))]
struct ShmBudgetLayout {
    // Cache line 0 (64 bytes): immutable header + configured limits
    magic: AtomicU64,
    version: AtomicU32,
    init_state: AtomicU32,
    rate_pps: AtomicU64,
    burst_pkts: AtomicU64,
    rate_bps: AtomicU64,
    burst_bytes: AtomicU64,
    _pad0: [u64; 2],

    // Cache line 1 (64 bytes): hot lock-free token bucket state
    pps_tokens_milli: AtomicU64,
    bps_tokens_milli: AtomicU64,
    last_refill_ns: AtomicU64,
    _pad1: [u64; 5],

    // Worker heartbeat table (16 * 16 = 256 bytes, offsets 128..384)
    workers: [WorkerSlot; SHM_MAX_WORKERS],

    // Reserved zeroed tail to pad layout to exactly 4096 bytes.
    _reserved: [u8; SHM_BUDGET_SIZE - 384],
}

const _: () = assert!(std::mem::size_of::<ShmBudgetLayout>() == SHM_BUDGET_SIZE);

/// Lock-free cross-process shared dual (PPS + BPS) token-bucket egress budget pool.
#[cfg(unix)]
pub struct ShmBudgetPool {
    ptr: *mut ShmBudgetLayout,
}

#[cfg(unix)]
unsafe impl Send for ShmBudgetPool {}
#[cfg(unix)]
unsafe impl Sync for ShmBudgetPool {}

#[cfg(unix)]
impl Drop for ShmBudgetPool {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                let _ = libc::munmap(self.ptr.cast(), SHM_BUDGET_SIZE);
            }
            self.ptr = std::ptr::null_mut();
        }
    }
}

#[cfg(unix)]
impl ShmBudgetPool {
    /// Opens an existing shared budget pool at `path` or creates and initializes a new
    /// 4096-byte `mmap` backing file atomically under an exclusive open-time file lock.
    ///
    /// Once mapped, all runtime operations (`try_consume`, `peek_wait`, `heartbeat`,
    /// `active_workers`) are completely lock-free.
    pub fn open_or_create(
        path: &Path,
        rate_pps: u64,
        burst_pkts: u64,
        rate_bps: u64,
        burst_bytes: u64,
    ) -> io::Result<Self> {
        use std::fs::{self, OpenOptions};
        use std::os::fd::AsRawFd;

        if path.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shared budget path must not be empty",
            ));
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;

        // Serialize one-time creation/header initialization across concurrent worker startups.
        let fd = file.as_raw_fd();
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        let res = (|| -> io::Result<Self> {
            let len = file.metadata()?.len();
            if len == 0 {
                file.set_len(SHM_BUDGET_SIZE as u64)?;
            } else if len != SHM_BUDGET_SIZE as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "shared budget file '{}' has unexpected size {len} (expected {SHM_BUDGET_SIZE})",
                        path.display()
                    ),
                ));
            }

            let mapped = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    SHM_BUDGET_SIZE,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd,
                    0,
                )
            };
            if mapped == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }

            let pool = Self {
                ptr: mapped.cast::<ShmBudgetLayout>(),
            };
            let layout = pool.layout();
            let state = layout.init_state.load(Ordering::Acquire);
            if state == INIT_UNINIT {
                let eff_burst_pkts = if rate_pps > 0 {
                    burst_pkts.max(1)
                } else {
                    burst_pkts
                };
                let eff_burst_bytes = if rate_bps > 0 && burst_bytes == 0 {
                    eff_burst_pkts.max(1).saturating_mul(1500)
                } else {
                    burst_bytes
                };
                let init_pps_milli = eff_burst_pkts.checked_mul(TOKEN_SCALE).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "shared budget burst_pkts overflows fixed-point scale",
                    )
                })?;
                let init_bps_milli = eff_burst_bytes.checked_mul(TOKEN_SCALE).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "shared budget burst_bytes overflows fixed-point scale",
                    )
                })?;

                layout
                    .magic
                    .store(u64::from_ne_bytes(SHM_BUDGET_MAGIC), Ordering::Relaxed);
                layout.rate_pps.store(rate_pps, Ordering::Relaxed);
                layout.burst_pkts.store(eff_burst_pkts, Ordering::Relaxed);
                layout.rate_bps.store(rate_bps, Ordering::Relaxed);
                layout.burst_bytes.store(eff_burst_bytes, Ordering::Relaxed);
                layout
                    .pps_tokens_milli
                    .store(init_pps_milli, Ordering::Relaxed);
                layout
                    .bps_tokens_milli
                    .store(init_bps_milli, Ordering::Relaxed);
                layout.last_refill_ns.store(0, Ordering::Relaxed);
                for slot in &layout.workers {
                    slot.pid.store(0, Ordering::Relaxed);
                    slot.last_seen_ns.store(0, Ordering::Relaxed);
                }
                layout.version.store(SHM_BUDGET_VERSION, Ordering::Release);
                layout.init_state.store(INIT_READY, Ordering::Release);
            } else if state == INIT_READY {
                if layout.magic.load(Ordering::Acquire).to_ne_bytes() != SHM_BUDGET_MAGIC {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "shared budget file has invalid magic header",
                    ));
                }
                let ver = layout.version.load(Ordering::Acquire);
                if ver != SHM_BUDGET_VERSION {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "shared budget file has unsupported version {ver} (expected {SHM_BUDGET_VERSION})"
                        ),
                    ));
                }
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("shared budget file is in corrupt init state {state}"),
                ));
            }
            Ok(pool)
        })();

        unsafe {
            let _ = libc::flock(fd, libc::LOCK_UN);
        }
        res
    }

    #[inline]
    fn layout(&self) -> &ShmBudgetLayout {
        unsafe { &*self.ptr }
    }

    pub fn rate_pps(&self) -> u64 {
        self.layout().rate_pps.load(Ordering::Relaxed)
    }

    pub fn burst_pkts(&self) -> u64 {
        self.layout().burst_pkts.load(Ordering::Relaxed)
    }

    pub fn rate_bps(&self) -> u64 {
        self.layout().rate_bps.load(Ordering::Relaxed)
    }

    pub fn burst_bytes(&self) -> u64 {
        self.layout().burst_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    fn add_clamped(atom: &AtomicU64, delta: u64, cap: u64) {
        if delta == 0 {
            return;
        }
        let mut cur = atom.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(delta).min(cap);
            if next == cur {
                return;
            }
            match atom.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    fn try_sub(atom: &AtomicU64, need: u64) -> bool {
        if need == 0 {
            return true;
        }
        let mut cur = atom.load(Ordering::Acquire);
        loop {
            if cur < need {
                return false;
            }
            let next = cur - need;
            match atom.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn refill(&self, now_ns: u64) {
        let layout = self.layout();
        let rate_pps = layout.rate_pps.load(Ordering::Relaxed);
        let rate_bps = layout.rate_bps.load(Ordering::Relaxed);
        if rate_pps == 0 && rate_bps == 0 {
            return;
        }
        let max_pps_milli = layout
            .burst_pkts
            .load(Ordering::Relaxed)
            .saturating_mul(TOKEN_SCALE);
        let max_bps_milli = layout
            .burst_bytes
            .load(Ordering::Relaxed)
            .saturating_mul(TOKEN_SCALE);

        loop {
            let prev_ns = layout.last_refill_ns.load(Ordering::Acquire);
            if prev_ns == 0 {
                if layout
                    .last_refill_ns
                    .compare_exchange_weak(0, now_ns, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return;
                }
                continue;
            }
            if now_ns <= prev_ns {
                // Guard against monotonic clock rewind if a persistent shm file survived reboot
                // (> 60s backwards cannot be normal cross-thread timestamp skew).
                const REWIND_RESET_THRESHOLD_NS: u64 = 60_000_000_000;
                if prev_ns.saturating_sub(now_ns) > REWIND_RESET_THRESHOLD_NS {
                    if layout
                        .last_refill_ns
                        .compare_exchange_weak(prev_ns, now_ns, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        return;
                    }
                    continue;
                }
                return;
            }
            let dt_ns = u128::from(now_ns - prev_ns);
            let raw_add_pps = if rate_pps > 0 {
                (u128::from(rate_pps) * u128::from(TOKEN_SCALE) * dt_ns) / NS_PER_SEC
            } else {
                0
            };
            let raw_add_bps = if rate_bps > 0 {
                (u128::from(rate_bps) * u128::from(TOKEN_SCALE) * dt_ns) / NS_PER_SEC
            } else {
                0
            };
            let add_pps = raw_add_pps.min(u128::from(max_pps_milli)) as u64;
            let add_bps = raw_add_bps.min(u128::from(max_bps_milli)) as u64;

            // Preserve fractional time in `last_refill_ns` until every active rate axis
            // accrues at least 1 milli-token so frequent polling never drops sub-unit time.
            if (rate_pps > 0 && add_pps == 0) || (rate_bps > 0 && add_bps == 0) {
                return;
            }

            // Advance `last_refill_ns` by the exact time consumed by accrued milli-tokens
            // (preserving sub-milli-token remainder across frequent refills).
            let used_ns_pps = if rate_pps > 0 {
                if raw_add_pps >= u128::from(max_pps_milli) {
                    dt_ns
                } else {
                    (u128::from(add_pps) * NS_PER_SEC)
                        / (u128::from(rate_pps) * u128::from(TOKEN_SCALE))
                }
            } else {
                0
            };
            let used_ns_bps = if rate_bps > 0 {
                if raw_add_bps >= u128::from(max_bps_milli) {
                    dt_ns
                } else {
                    (u128::from(add_bps) * NS_PER_SEC)
                        / (u128::from(rate_bps) * u128::from(TOKEN_SCALE))
                }
            } else {
                0
            };
            let used_ns = match (rate_pps > 0, rate_bps > 0) {
                (true, false) => used_ns_pps,
                (false, true) => used_ns_bps,
                (true, true) => used_ns_pps.max(used_ns_bps),
                (false, false) => 0,
            }
            .min(dt_ns)
            .max(1);
            let next_refill_ns = prev_ns.saturating_add(used_ns as u64).min(now_ns);

            if layout
                .last_refill_ns
                .compare_exchange_weak(prev_ns, next_refill_ns, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if rate_pps > 0 && add_pps > 0 {
                    Self::add_clamped(&layout.pps_tokens_milli, add_pps, max_pps_milli);
                }
                if rate_bps > 0 && add_bps > 0 {
                    Self::add_clamped(&layout.bps_tokens_milli, add_bps, max_bps_milli);
                }
                return;
            }
        }
    }

    /// Estimates how long a caller should wait before `try_consume(pkt_bytes, ...)` can
    /// succeed without busy-spinning. Returns `Err(PacerError::UnreachableByteBurst)` if
    /// `rate_bps > 0` and `pkt_bytes > burst_bytes`.
    pub fn peek_wait(&self, pkt_bytes: u64, now_ns: u64) -> Result<Option<Duration>, PacerError> {
        let layout = self.layout();
        let rate_pps = layout.rate_pps.load(Ordering::Relaxed);
        let rate_bps = layout.rate_bps.load(Ordering::Relaxed);
        let burst_bytes = layout.burst_bytes.load(Ordering::Relaxed);
        if rate_bps > 0 && pkt_bytes > burst_bytes {
            return Err(PacerError::UnreachableByteBurst {
                pkt_bytes: pkt_bytes as usize,
                burst_bytes,
            });
        }
        self.refill(now_ns);

        let mut wait_ns: u128 = 0;
        if rate_pps > 0 {
            let avail_p = layout.pps_tokens_milli.load(Ordering::Acquire);
            if avail_p < TOKEN_SCALE {
                let deficit_milli = u128::from(TOKEN_SCALE - avail_p);
                let denom = u128::from(rate_pps) * u128::from(TOKEN_SCALE);
                let need_ns = (deficit_milli * NS_PER_SEC).div_ceil(denom);
                wait_ns = wait_ns.max(need_ns);
            }
        }
        if rate_bps > 0 {
            let need_b = pkt_bytes.saturating_mul(TOKEN_SCALE);
            let avail_b = layout.bps_tokens_milli.load(Ordering::Acquire);
            if avail_b < need_b {
                let deficit_milli = u128::from(need_b - avail_b);
                let denom = u128::from(rate_bps) * u128::from(TOKEN_SCALE);
                let need_ns = (deficit_milli * NS_PER_SEC).div_ceil(denom);
                wait_ns = wait_ns.max(need_ns);
            }
        }
        if wait_ns == 0 {
            Ok(None)
        } else {
            let clamped = wait_ns.min(u128::from(u64::MAX)) as u64;
            Ok(Some(Duration::from_nanos(clamped.max(1))))
        }
    }

    /// Atomically refills and attempts to consume 1 packet + `pkt_bytes` from the shared
    /// pool at `now_ns`. If either axis lacks tokens, rolls back cleanly without leaking tokens.
    pub fn try_consume(&self, pkt_bytes: u64, now_ns: u64) -> bool {
        self.refill(now_ns);
        let layout = self.layout();
        let rate_pps = layout.rate_pps.load(Ordering::Relaxed);
        let rate_bps = layout.rate_bps.load(Ordering::Relaxed);

        if rate_pps > 0 && !Self::try_sub(&layout.pps_tokens_milli, TOKEN_SCALE) {
            return false;
        }
        if rate_bps > 0 {
            let Some(need_b) = pkt_bytes.checked_mul(TOKEN_SCALE) else {
                if rate_pps > 0 {
                    let max_p = layout
                        .burst_pkts
                        .load(Ordering::Relaxed)
                        .saturating_mul(TOKEN_SCALE);
                    Self::add_clamped(&layout.pps_tokens_milli, TOKEN_SCALE, max_p);
                }
                return false;
            };
            if !Self::try_sub(&layout.bps_tokens_milli, need_b) {
                if rate_pps > 0 {
                    let max_p = layout
                        .burst_pkts
                        .load(Ordering::Relaxed)
                        .saturating_mul(TOKEN_SCALE);
                    Self::add_clamped(&layout.pps_tokens_milli, TOKEN_SCALE, max_p);
                }
                return false;
            }
        }
        true
    }

    /// Records a lock-free liveness heartbeat for worker `pid` at `now_ns`.
    pub fn heartbeat(&self, pid: u64, now_ns: u64) {
        if pid == 0 {
            return;
        }
        let layout = self.layout();

        // Fast path: update existing slot for this PID.
        for slot in &layout.workers {
            if slot.pid.load(Ordering::Acquire) == pid {
                slot.last_seen_ns.store(now_ns, Ordering::Release);
                return;
            }
        }

        // Claim an empty slot (`pid == 0`).
        for slot in &layout.workers {
            if slot
                .pid
                .compare_exchange(0, pid, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                slot.last_seen_ns.store(now_ns, Ordering::Release);
                return;
            }
        }

        // Table full: evict the stalest slot.
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;
        for (i, slot) in layout.workers.iter().enumerate() {
            let ts = slot.last_seen_ns.load(Ordering::Acquire);
            if ts < oldest_ts {
                oldest_ts = ts;
                oldest_idx = i;
            }
        }
        let slot = &layout.workers[oldest_idx];
        let prev_pid = slot.pid.load(Ordering::Acquire);
        if slot
            .pid
            .compare_exchange(prev_pid, pid, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            slot.last_seen_ns.store(now_ns, Ordering::Release);
        }
    }

    /// Counts workers whose heartbeat timestamp is within `max_age_ns` of `now_ns`.
    pub fn active_workers(&self, now_ns: u64, max_age_ns: u64) -> usize {
        let layout = self.layout();
        let mut count = 0usize;
        for slot in &layout.workers {
            let pid = slot.pid.load(Ordering::Acquire);
            if pid == 0 {
                continue;
            }
            let seen = slot.last_seen_ns.load(Ordering::Acquire);
            if seen > 0 && now_ns.saturating_sub(seen) <= max_age_ns {
                count += 1;
            }
        }
        count
    }
}

/// Non-Unix stub returning `Unsupported` on `open_or_create`.
#[cfg(not(unix))]
pub struct ShmBudgetPool;

#[cfg(not(unix))]
impl ShmBudgetPool {
    pub fn open_or_create(
        _path: &Path,
        _rate_pps: u64,
        _burst_pkts: u64,
        _rate_bps: u64,
        _burst_bytes: u64,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "ShmBudgetPool mmap requires a Unix platform",
        ))
    }

    pub fn rate_pps(&self) -> u64 {
        0
    }

    pub fn burst_pkts(&self) -> u64 {
        0
    }

    pub fn rate_bps(&self) -> u64 {
        0
    }

    pub fn burst_bytes(&self) -> u64 {
        0
    }

    pub fn peek_wait(&self, _pkt_bytes: u64, _now_ns: u64) -> Result<Option<Duration>, PacerError> {
        Ok(None)
    }

    pub fn try_consume(&self, _pkt_bytes: u64, _now_ns: u64) -> bool {
        true
    }

    pub fn heartbeat(&self, _pid: u64, _now_ns: u64) {}

    pub fn active_workers(&self, _now_ns: u64, _max_age_ns: u64) -> usize {
        0
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn temp_shm_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!(
            "wt_shm_budget_{tag}_{}_{nanos}.shm",
            std::process::id()
        ))
    }

    #[test]
    fn two_handles_enforce_shared_token_cap_atomically_and_refill_accurately() {
        let path = temp_shm_path("shared_cap");
        let _ = std::fs::remove_file(&path);

        // 100 pps, burst 10 pkts, 120_000 B/s, burst 12_000 B
        let h1 = ShmBudgetPool::open_or_create(&path, 100, 10, 120_000, 12_000).unwrap();
        let h2 = ShmBudgetPool::open_or_create(&path, 100, 10, 120_000, 12_000).unwrap();

        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            SHM_BUDGET_SIZE as u64
        );
        assert_eq!(h2.rate_pps(), 100);
        assert_eq!(h2.burst_pkts(), 10);
        assert_eq!(h2.rate_bps(), 120_000);
        assert_eq!(h2.burst_bytes(), 12_000);

        let t0 = 1_000_000_000u64; // 1.0s
        // Alternate consumes across h1 and h2 at the exact same timestamp -> total allowed == 10!
        let mut consumed = 0usize;
        for i in 0..16 {
            let ok = if i % 2 == 0 {
                h1.try_consume(1000, t0)
            } else {
                h2.try_consume(1000, t0)
            };
            if ok {
                consumed += 1;
            }
        }
        assert_eq!(
            consumed, 10,
            "shared burst cap of 10 pkts must hold across two handles"
        );

        // Advance 50ms -> refills 5 pkts (100 pps * 0.05s) and 6000 B (120_000 B/s * 0.05s).
        let t1 = t0 + 50_000_000;
        let mut refilled_consumed = 0usize;
        for i in 0..10 {
            let ok = if i % 2 == 0 {
                h2.try_consume(1000, t1)
            } else {
                h1.try_consume(1000, t1)
            };
            if ok {
                refilled_consumed += 1;
            }
        }
        assert_eq!(
            refilled_consumed, 5,
            "50ms at 100pps should refill exactly 5 packets"
        );

        // Byte-limited rollback check: refill 10ms -> +1 pkt (100pps), +1200 B (120_000 B/s)
        // plus leftover 1000B from t1 (had 2000B left from t0 + 6000B - 5000B = 3000B).
        // Let's test explicit byte exhaustion with a separate tight-byte pool:
        let path_b = temp_shm_path("byte_rollback");
        let _ = std::fs::remove_file(&path_b);
        let hb = ShmBudgetPool::open_or_create(&path_b, 1000, 10, 1000, 1000).unwrap();
        // Attempting 1500B exceeds 1000B burst -> fails AND does NOT leak a PPS token!
        assert!(!hb.try_consume(1500, t0));
        assert_eq!(
            hb.peek_wait(1500, t0),
            Err(PacerError::UnreachableByteBurst {
                pkt_bytes: 1500,
                burst_bytes: 1000
            })
        );
        // 1000B succeeds once, then byte bucket is empty; another 100B fails without leaking PPS.
        assert!(hb.try_consume(1000, t0));
        assert!(!hb.try_consume(100, t0));
        assert!(hb.peek_wait(100, t0).unwrap().is_some());

        // Concurrent multi-thread atomic contention test across two independent handles.
        let path_c = temp_shm_path("concurrent");
        let _ = std::fs::remove_file(&path_c);
        let p_a = Arc::new(ShmBudgetPool::open_or_create(&path_c, 100, 50, 0, 0).unwrap());
        let p_b = Arc::new(ShmBudgetPool::open_or_create(&path_c, 100, 50, 0, 0).unwrap());
        let t_fixed = 5_000_000_000u64;
        let t1_h = {
            let p = p_a.clone();
            std::thread::spawn(move || (0..100).filter(|_| p.try_consume(500, t_fixed)).count())
        };
        let t2_h = {
            let p = p_b.clone();
            std::thread::spawn(move || (0..100).filter(|_| p.try_consume(500, t_fixed)).count())
        };
        let total = t1_h.join().unwrap() + t2_h.join().unwrap();
        assert_eq!(
            total, 50,
            "concurrent atomic consumption must never exceed burst=50"
        );

        drop(h1);
        drop(h2);
        drop(hb);
        drop(p_a);
        drop(p_b);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&path_b);
        let _ = std::fs::remove_file(&path_c);
    }

    #[test]
    fn heartbeats_track_active_workers_across_handles_and_expire_stale() {
        let path = temp_shm_path("heartbeats");
        let _ = std::fs::remove_file(&path);

        let h1 = ShmBudgetPool::open_or_create(&path, 1000, 16, 0, 0).unwrap();
        let h2 = ShmBudgetPool::open_or_create(&path, 1000, 16, 0, 0).unwrap();

        let t0 = 10_000_000_000u64;
        let max_age = 5_000_000_000u64; // 5s
        assert_eq!(h1.active_workers(t0, max_age), 0);

        h1.heartbeat(1001, t0);
        h2.heartbeat(1002, t0 + 1_000_000_000);
        assert_eq!(h1.active_workers(t0 + 2_000_000_000, max_age), 2);
        assert_eq!(h2.active_workers(t0 + 2_000_000_000, max_age), 2);

        // Updating existing PID does not create a duplicate slot.
        h1.heartbeat(1001, t0 + 4_000_000_000);
        assert_eq!(h2.active_workers(t0 + 4_000_000_000, max_age), 2);

        // At t0 + 7s: pid 1002 (last seen t0+1s, age 6s > 5s) expires; pid 1001 (last seen t0+4s, age 3s) stays active!
        assert_eq!(h1.active_workers(t0 + 7_000_000_000, max_age), 1);

        // Fill all 16 slots + 17th evicts the stalest slot cleanly.
        for i in 0..16u64 {
            h1.heartbeat(2000 + i, t0 + 10_000_000_000 + i * 1_000_000);
        }
        assert_eq!(
            h2.active_workers(t0 + 11_000_000_000, max_age),
            SHM_MAX_WORKERS
        );

        drop(h1);
        drop(h2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn refill_preserves_fractional_time_and_recovers_from_monotonic_rewind() {
        let path = temp_shm_path("rewind_frac");
        let _ = std::fs::remove_file(&path);

        // 100 pps, burst 1 -> 10 ms per packet (10_000 ns per milli-token).
        let pool = ShmBudgetPool::open_or_create(&path, 100, 1, 0, 0).unwrap();
        let t0 = 500_000_000_000u64; // 500 s
        assert!(pool.try_consume(100, t0));
        assert!(!pool.try_consume(100, t0));

        // Poll repeatedly in 15_000 ns steps (1.5 milli-tokens per step): 667 steps = 10.005 ms
        // must accrue >= 1 full packet without losing the 0.5 milli-token remainder each step!
        let mut t = t0;
        let mut refilled = false;
        for _ in 0..670 {
            t += 15_000;
            if pool.try_consume(100, t) {
                refilled = true;
                break;
            }
        }
        assert!(
            refilled,
            "frequent non-aligned polling must preserve fractional refill time"
        );

        // Simulate host reboot: CLOCK_MONOTONIC rewinds from ~500 s back to 2 s (> 60s rewind).
        let t_reboot = 2_000_000_000u64;
        assert!(!pool.try_consume(100, t_reboot)); // resets last_refill_ns to t_reboot
        assert!(
            pool.try_consume(100, t_reboot + 10_000_000),
            "pool must recover and refill 10 ms after monotonic clock rewind"
        );

        drop(pool);
        let _ = std::fs::remove_file(&path);
    }
}
