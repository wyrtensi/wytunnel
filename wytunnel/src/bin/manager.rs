//! Unified read-only control-plane health & preview daemon (`wytunnel_manager`).
//!
//! Pure-Rust, zero extra crate dependencies:
//! - Coprime `c192` phase-shifted probe scheduler (`192` probes/min across up to `8` paths,
//!   max per-path gap `<= 2505 ms`, `3000 ms` freshness TTL),
//! - Per-exit 4-axis [`wytunnel_proto::PathStatusSummary`] health indicators (never hiding a bad
//!   pinned exit behind a global median or substituting a neighbor exit),
//! - Native Rust `watch46` co-failure / repeated-delay detector (`REVIEW` vs `NO_REPEAT_SIGNAL`
//!   and shared-block pairs, strictly advisory with `authority: false`),
//! - Unix domain socket HTTP/JSON API serving `/status`, `/v1/paths`,
//!   `/v1/user-health?key_id=...`, and `/v1/preview`.

use clap::{Arg, ArgAction, Command, value_parser};
use log::{debug, info, warn};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time;
use wytunnel::l3::policy::{
    RouteDecision, RouteQuery, RouteQueryV6, RoutingPolicySnapshot, load_policy_checked,
};
use wytunnel_proto::{
    AvailabilityStatus, FreshnessStatus, PathStatusSummary, PolicyAuthStatus, QualityStatus,
};

const MAX_SCHEDULED_PATHS: usize = 8;
const DEFAULT_PROBES_PER_MIN: u32 = 192;
const DEFAULT_FRESHNESS_TTL_MS: u64 = 3000;
const DEFAULT_TARGET_RTT_MS: u32 = 120;
const WATCH46_WINDOW_MS: u64 = 30_000;
const WATCH46_COFAILURE_GAP_MS: u64 = 3_000;
const WATCH46_MAX_EVENTS_PER_PATH: usize = 128;

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn gcd_usize(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

/// Coprime phase-shifted probe scheduler (`c192` default: 192 probes/min across `1..=8` paths).
///
/// Uses an exact Bresenham millisecond accumulator (`60_000 ms / probes_per_min`) combined with a
/// coprime permutation stride (`gcd(stride, n) == 1`) so every path is probed with uniform
/// spacing `<= 2505 ms` for `n <= 8` at 192 probes/min (strictly within the `3000 ms` TTL).
#[derive(Clone, Debug)]
pub struct CoprimeC192Scheduler {
    paths: Vec<String>,
    probes_per_min: u32,
    stride: usize,
    tick_index: u64,
    phase_cursor: usize,
}

impl CoprimeC192Scheduler {
    pub fn new(paths: Vec<String>, probes_per_min: u32) -> Self {
        let mut trimmed = paths;
        if trimmed.len() > MAX_SCHEDULED_PATHS {
            trimmed.truncate(MAX_SCHEDULED_PATHS);
        }
        let n = trimmed.len();
        let stride = if n <= 2 {
            1
        } else {
            // Choose smallest coprime stride >= 3 (e.g. 3 for n=8 -> 0,3,6,1,4,7,2,5) to spread
            // consecutive probes away from adjacent path indices.
            (3..n)
                .find(|&s| gcd_usize(s, n) == 1)
                .or_else(|| (2..n).find(|&s| gcd_usize(s, n) == 1))
                .unwrap_or(1)
        };
        Self {
            paths: trimmed,
            probes_per_min: probes_per_min.max(1),
            stride,
            tick_index: 0,
            phase_cursor: 0,
        }
    }

    /// Exact scheduled timestamp (ms from epoch 0) for global tick `k`.
    pub fn tick_time_ms(&self, k: u64) -> u64 {
        (k.saturating_mul(60_000)) / u64::from(self.probes_per_min)
    }

    /// Interval in ms until the next scheduled probe tick.
    #[cfg(test)]
    pub fn next_interval_ms(&self) -> u64 {
        self.tick_time_ms(self.tick_index + 1)
            .saturating_sub(self.tick_time_ms(self.tick_index))
    }

    /// Worst-case inter-probe gap for any single path under this schedule.
    pub fn max_per_path_gap_ms(&self) -> u64 {
        let n = self.paths.len().max(1) as u64;
        // Exact ceiling of `n * 60_000 / probes_per_min` + 1 ms rounding margin.
        let num = n.saturating_mul(60_000);
        let den = u64::from(self.probes_per_min);
        num.div_ceil(den)
    }

    /// Advances one schedule slot, returning `(scheduled_offset_ms, exit_id)`.
    pub fn next_probe(&mut self) -> Option<(u64, String)> {
        if self.paths.is_empty() {
            return None;
        }
        let ts_ms = self.tick_time_ms(self.tick_index);
        let idx = self.phase_cursor;
        let exit_id = self.paths[idx].clone();
        self.tick_index = self.tick_index.saturating_add(1);
        self.phase_cursor = (self.phase_cursor + self.stride) % self.paths.len();
        Some((ts_ms, exit_id))
    }
}

/// Live probe sample recorded for a single exit path.
#[derive(Clone, Copy, Debug)]
pub struct ProbeSample {
    pub ts_ms: u64,
    pub replied: bool,
    pub rtt_ms: Option<u32>,
    pub healthy_streams: u32,
    pub rekeys_completed: u64,
    pub local_error: bool,
}

/// Per-exit 4-axis health indicator built on [`wytunnel_proto::PathStatusSummary`].
///
/// Strictly isolated per exit: NEVER merges or substitutes another exit's health.
#[derive(Clone, Debug)]
pub struct PathHealthIndicator {
    pub exit_id: String,
    pub target_rtt_ms: u32,
    pub freshness_ttl_ms: u64,
    pub last_sample: Option<ProbeSample>,
    pub samples_total: u64,
    pub failures_total: u64,
}

impl PathHealthIndicator {
    pub fn new(exit_id: String, target_rtt_ms: u32, freshness_ttl_ms: u64) -> Self {
        Self {
            exit_id,
            target_rtt_ms,
            freshness_ttl_ms,
            last_sample: None,
            samples_total: 0,
            failures_total: 0,
        }
    }

    pub fn record(&mut self, sample: ProbeSample) {
        self.samples_total = self.samples_total.saturating_add(1);
        if !sample.local_error && (!sample.replied || sample.healthy_streams == 0) {
            self.failures_total = self.failures_total.saturating_add(1);
        }
        self.last_sample = Some(sample);
    }

    /// Evaluates the 4-axis [`PathStatusSummary`] at `now_ms`, computing freshness live on read.
    pub fn summary_at(&self, now_ms: u64, policy_auth: PolicyAuthStatus) -> PathStatusSummary {
        let Some(s) = self.last_sample else {
            return PathStatusSummary {
                availability: AvailabilityStatus::Unknown,
                quality: QualityStatus::Unknown,
                freshness: FreshnessStatus::Unknown,
                policy_auth,
            };
        };
        let age_ms = now_ms.saturating_sub(s.ts_ms);
        let freshness = if age_ms <= self.freshness_ttl_ms {
            FreshnessStatus::Fresh
        } else {
            FreshnessStatus::Stale
        };
        if s.local_error {
            return PathStatusSummary {
                availability: AvailabilityStatus::Unknown,
                quality: QualityStatus::Incomplete,
                freshness,
                policy_auth,
            };
        }
        let (availability, quality) = if !s.replied || s.healthy_streams == 0 {
            (AvailabilityStatus::NoReply, QualityStatus::Incomplete)
        } else if let Some(rtt) = s.rtt_ms {
            if rtt <= self.target_rtt_ms {
                (AvailabilityStatus::Replied, QualityStatus::WithinTarget)
            } else {
                (AvailabilityStatus::Late, QualityStatus::OverTarget)
            }
        } else {
            (AvailabilityStatus::Replied, QualityStatus::Incomplete)
        };
        PathStatusSummary {
            availability,
            quality,
            freshness,
            policy_auth,
        }
    }

    pub fn age_ms_at(&self, now_ms: u64) -> Option<u64> {
        self.last_sample.map(|s| now_ms.saturating_sub(s.ts_ms))
    }
}

/// Classification produced by [`Watch46Detector`]. Strictly advisory (`authority = false`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watch46Report {
    pub classification: &'static str,
    pub authority: bool,
    pub repeated_delay_paths: Vec<String>,
    pub shared_block_pairs: Vec<(String, String)>,
}

#[derive(Clone, Copy, Debug)]
struct Watch46Event {
    ts_ms: u64,
    degraded: bool,
}

/// Native Rust `watch46` co-failure and repeated-delay detector.
///
/// Classifies `"REVIEW"` vs `"NO_REPEAT_SIGNAL"` and surfaces correlated shared-block pairs
/// across monitored paths without ever modifying user exit pinning (`authority: false`).
#[derive(Clone, Debug, Default)]
pub struct Watch46Detector {
    history: BTreeMap<String, VecDeque<Watch46Event>>,
}

impl Watch46Detector {
    pub fn record(&mut self, exit_id: &str, ts_ms: u64, degraded: bool) {
        let q = self.history.entry(exit_id.to_string()).or_default();
        if q.len() >= WATCH46_MAX_EVENTS_PER_PATH {
            q.pop_front();
        }
        q.push_back(Watch46Event { ts_ms, degraded });
    }

    pub fn evaluate_at(&self, now_ms: u64) -> Watch46Report {
        let cutoff = now_ms.saturating_sub(WATCH46_WINDOW_MS);
        let mut degraded_ts: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
        let mut repeated_delay_paths = Vec::new();

        for (eid, q) in &self.history {
            let times: Vec<u64> = q
                .iter()
                .filter(|e| e.degraded && e.ts_ms >= cutoff)
                .map(|e| e.ts_ms)
                .collect();
            if times.len() >= 2 {
                repeated_delay_paths.push(eid.clone());
            }
            if !times.is_empty() {
                degraded_ts.insert(eid.as_str(), times);
            }
        }

        // Detect correlated co-failure / shared-block pairs: two distinct exits whose degraded
        // events coincide within WATCH46_COFAILURE_GAP_MS at least twice in distinct buckets.
        let keys: Vec<&str> = degraded_ts.keys().copied().collect();
        let mut shared_block_pairs = Vec::new();
        for i in 0..keys.len() {
            for j in (i + 1)..keys.len() {
                let a = keys[i];
                let b = keys[j];
                let ta = &degraded_ts[a];
                let tb = &degraded_ts[b];
                let mut matched_buckets = BTreeSet::new();
                for &t1 in ta {
                    if tb
                        .iter()
                        .any(|&t2| t1.abs_diff(t2) <= WATCH46_COFAILURE_GAP_MS)
                    {
                        matched_buckets.insert(t1 / WATCH46_COFAILURE_GAP_MS);
                    }
                }
                if matched_buckets.len() >= 2 {
                    shared_block_pairs.push((a.to_string(), b.to_string()));
                }
            }
        }

        let classification = if !repeated_delay_paths.is_empty() || !shared_block_pairs.is_empty() {
            "REVIEW"
        } else {
            "NO_REPEAT_SIGNAL"
        };

        Watch46Report {
            classification,
            authority: false,
            repeated_delay_paths,
            shared_block_pairs,
        }
    }
}

#[derive(Clone, Debug)]
struct PathTarget {
    exit_id: String,
    status_sock: PathBuf,
}

struct ManagerState {
    started_at: Instant,
    probes_per_min: u32,
    max_gap_ms: u64,
    freshness_ttl_ms: u64,
    target_rtt_ms: u32,
    policy_path: Option<PathBuf>,
    cache_path: Option<PathBuf>,
    indicators: BTreeMap<String, PathHealthIndicator>,
    watch46: Watch46Detector,
}

impl ManagerState {
    fn new(
        exit_ids: &[String],
        probes_per_min: u32,
        max_gap_ms: u64,
        freshness_ttl_ms: u64,
        target_rtt_ms: u32,
        policy_path: Option<PathBuf>,
        cache_path: Option<PathBuf>,
    ) -> Self {
        let mut indicators = BTreeMap::new();
        for eid in exit_ids {
            indicators.insert(
                eid.clone(),
                PathHealthIndicator::new(eid.clone(), target_rtt_ms, freshness_ttl_ms),
            );
        }
        Self {
            started_at: Instant::now(),
            probes_per_min,
            max_gap_ms,
            freshness_ttl_ms,
            target_rtt_ms,
            policy_path,
            cache_path,
            indicators,
            watch46: Watch46Detector::default(),
        }
    }

    fn now_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    fn record_probe(&mut self, exit_id: &str, sample: ProbeSample) {
        let ind = self
            .indicators
            .entry(exit_id.to_string())
            .or_insert_with(|| {
                PathHealthIndicator::new(
                    exit_id.to_string(),
                    self.target_rtt_ms,
                    self.freshness_ttl_ms,
                )
            });
        let degraded = !sample.local_error
            && (!sample.replied
                || sample.healthy_streams == 0
                || sample.rtt_ms.is_some_and(|r| r > self.target_rtt_ms));
        ind.record(sample);
        if !sample.local_error {
            self.watch46.record(exit_id, sample.ts_ms, degraded);
        }
    }

    fn load_policy(&self) -> Result<(RoutingPolicySnapshot, &'static str), (String, String)> {
        if self.policy_path.is_none() && self.cache_path.is_none() {
            return Err((
                "policy_unconfigured".to_string(),
                "no --policy or --cache configured".to_string(),
            ));
        }
        let now = now_epoch_secs();
        load_policy_checked(self.policy_path.as_deref(), self.cache_path.as_deref(), now)
            .map(|r| (r.snapshot, r.source.as_str()))
            .map_err(|f| (f.reason.as_str().to_string(), f.detail))
    }

    fn render_summary_json(
        ind: &PathHealthIndicator,
        now_ms: u64,
        auth: PolicyAuthStatus,
    ) -> String {
        let sum = ind.summary_at(now_ms, auth);
        let wire = sum.encode();
        let wire_hex = format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}",
            wire[0], wire[1], wire[2], wire[3], wire[4]
        );
        let age_json = ind
            .age_ms_at(now_ms)
            .map_or_else(|| "null".to_string(), |a| a.to_string());
        let rtt_json = ind
            .last_sample
            .and_then(|s| s.rtt_ms)
            .map_or_else(|| "null".to_string(), |r| r.to_string());
        let healthy_streams = ind.last_sample.map_or(0, |s| s.healthy_streams);
        let rekeys = ind.last_sample.map_or(0, |s| s.rekeys_completed);
        format!(
            "{{\"exitId\":\"{}\",\"availability\":\"{}\",\"quality\":\"{}\",\"freshness\":\"{}\",\"policyAuth\":\"{}\",\"isHealthy\":{},\"wireHex\":\"{wire_hex}\",\"ageMs\":{age_json},\"rttMs\":{rtt_json},\"healthyStreams\":{healthy_streams},\"rekeysCompleted\":{rekeys},\"samplesTotal\":{},\"failuresTotal\":{}}}",
            json_escape(&ind.exit_id),
            sum.availability.as_str(),
            sum.quality.as_str(),
            sum.freshness.as_str(),
            sum.policy_auth.as_str(),
            sum.is_healthy(),
            ind.samples_total,
            ind.failures_total
        )
    }

    fn render_watch46_json(rep: &Watch46Report) -> String {
        let rep_paths: Vec<String> = rep
            .repeated_delay_paths
            .iter()
            .map(|p| format!("\"{}\"", json_escape(p)))
            .collect();
        let pairs: Vec<String> = rep
            .shared_block_pairs
            .iter()
            .map(|(a, b)| format!("[\"{}\",\"{}\"]", json_escape(a), json_escape(b)))
            .collect();
        format!(
            "{{\"classification\":\"{}\",\"authority\":{},\"repeatedDelayPaths\":[{}],\"sharedBlockPairs\":[{}]}}",
            rep.classification,
            rep.authority,
            rep_paths.join(","),
            pairs.join(",")
        )
    }

    fn handle_status(&self) -> String {
        let now_ms = self.now_ms();
        let w46 = self.watch46.evaluate_at(now_ms);
        let paths_json: Vec<String> = self
            .indicators
            .values()
            .map(|ind| Self::render_summary_json(ind, now_ms, PolicyAuthStatus::Unknown))
            .collect();
        format!(
            "{{\"version\":\"{}\",\"uptimeSec\":{},\"authority\":false,\"schedule\":{{\"probesPerMin\":{},\"maxGapMs\":{},\"freshnessTtlMs\":{},\"targetRttMs\":{},\"pathCount\":{}}},\"watch46\":{},\"paths\":[{}]}}",
            env!("CARGO_PKG_VERSION"),
            self.started_at.elapsed().as_secs(),
            self.probes_per_min,
            self.max_gap_ms,
            self.freshness_ttl_ms,
            self.target_rtt_ms,
            self.indicators.len(),
            Self::render_watch46_json(&w46),
            paths_json.join(",")
        )
    }

    fn handle_paths(&self) -> String {
        let now_ms = self.now_ms();
        let w46 = self.watch46.evaluate_at(now_ms);
        let paths_json: Vec<String> = self
            .indicators
            .values()
            .map(|ind| Self::render_summary_json(ind, now_ms, PolicyAuthStatus::Unknown))
            .collect();
        format!(
            "{{\"authority\":false,\"freshnessTtlMs\":{},\"watch46\":{},\"paths\":[{}]}}",
            self.freshness_ttl_ms,
            Self::render_watch46_json(&w46),
            paths_json.join(",")
        )
    }

    fn handle_user_query(&self, params: &HashMap<String, String>, include_watch46: bool) -> String {
        let Some(key_id) = params.get("key_id").filter(|s| !s.is_empty()) else {
            return "{\"error\":\"missing_key_id\",\"authority\":false}".to_string();
        };
        let (snap, source) = match self.load_policy() {
            Ok(v) => v,
            Err((reason, detail)) => {
                return format!(
                    "{{\"keyId\":\"{}\",\"decision\":\"DROP\",\"reason\":\"{}\",\"detail\":\"{}\",\"policyAuth\":\"DENIED\",\"substituted\":false,\"authority\":false}}",
                    json_escape(key_id),
                    json_escape(&reason),
                    json_escape(&detail)
                );
            }
        };

        let dst_ip = params.get("dst").and_then(|s| s.parse::<IpAddr>().ok());
        let dst_country = params.get("dst_country").map(String::as_str);
        let proto = match params.get("proto").map(String::as_str) {
            Some("udp") => 17u8,
            _ => 6u8,
        };
        let dport = params
            .get("dport")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(443);
        let ipv6_flag = params
            .get("ipv6")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let now_sec = now_epoch_secs();

        let dec = match dst_ip {
            Some(IpAddr::V6(v6)) => snap.resolve_v6(&RouteQueryV6 {
                key_id,
                dst_ip6: v6,
                dst_country,
                proto,
                dport,
                now_epoch_sec: now_sec,
            }),
            Some(IpAddr::V4(v4)) => snap.resolve(&RouteQuery {
                key_id,
                dst_ip: Some(v4),
                dst_country,
                proto,
                dport,
                is_ipv6: ipv6_flag,
                now_epoch_sec: now_sec,
            }),
            None if ipv6_flag => snap.resolve_v6(&RouteQueryV6 {
                key_id,
                dst_ip6: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
                dst_country,
                proto,
                dport,
                now_epoch_sec: now_sec,
            }),
            None => snap.resolve(&RouteQuery {
                key_id,
                dst_ip: None,
                dst_country: dst_country.or(Some("__DEFAULT__")),
                proto,
                dport,
                is_ipv6: false,
                now_epoch_sec: now_sec,
            }),
        };

        let now_ms = self.now_ms();
        let w46_suffix = if include_watch46 {
            let w46 = self.watch46.evaluate_at(now_ms);
            format!(",\"watch46\":{}", Self::render_watch46_json(&w46))
        } else {
            String::new()
        };

        match dec {
            RouteDecision::ForwardL3 {
                exit_id,
                node_id,
                tunnel_if,
                public_ip,
                country,
                policy_version,
                grant_generation,
                ..
            } => {
                let ip6_json = snap
                    .exits
                    .get(&exit_id)
                    .and_then(|e| e.public_ip6)
                    .map_or_else(|| "null".to_string(), |v6| format!("\"{v6}\""));
                // Strictly look up ONLY the user's pinned/resolved exit; NEVER substitute a neighbor!
                let path_json = match self.indicators.get(&exit_id) {
                    Some(ind) => Self::render_summary_json(ind, now_ms, PolicyAuthStatus::Allowed),
                    None => {
                        let empty = PathHealthIndicator::new(
                            exit_id.clone(),
                            self.target_rtt_ms,
                            self.freshness_ttl_ms,
                        );
                        Self::render_summary_json(&empty, now_ms, PolicyAuthStatus::Allowed)
                    }
                };
                format!(
                    "{{\"keyId\":\"{}\",\"source\":\"{source}\",\"decision\":\"FORWARD_L3\",\"exitId\":\"{}\",\"nodeId\":\"{}\",\"tunnelIf\":\"{}\",\"publicIp\":\"{public_ip}\",\"publicIp6\":{ip6_json},\"country\":\"{country}\",\"policyVersion\":{policy_version},\"grantGeneration\":{grant_generation},\"policyAuth\":\"ALLOWED\",\"substituted\":false,\"authority\":false,\"pathHealth\":{path_json}{w46_suffix}}}",
                    json_escape(key_id),
                    json_escape(&exit_id),
                    json_escape(&node_id),
                    json_escape(&tunnel_if),
                )
            }
            RouteDecision::LocalBridge {
                exit_id,
                tunnel_if,
                public_ip,
                country,
                policy_version,
                grant_generation,
                ..
            } => {
                let ip6_json = snap
                    .exits
                    .get(&exit_id)
                    .and_then(|e| e.public_ip6)
                    .map_or_else(|| "null".to_string(), |v6| format!("\"{v6}\""));
                let path_json = match self.indicators.get(&exit_id) {
                    Some(ind) => Self::render_summary_json(ind, now_ms, PolicyAuthStatus::Allowed),
                    None => {
                        let empty = PathHealthIndicator::new(
                            exit_id.clone(),
                            self.target_rtt_ms,
                            self.freshness_ttl_ms,
                        );
                        Self::render_summary_json(&empty, now_ms, PolicyAuthStatus::Allowed)
                    }
                };
                format!(
                    "{{\"keyId\":\"{}\",\"source\":\"{source}\",\"decision\":\"LOCAL_BRIDGE\",\"exitId\":\"{}\",\"tunnelIf\":\"{}\",\"publicIp\":\"{public_ip}\",\"publicIp6\":{ip6_json},\"country\":\"{country}\",\"policyVersion\":{policy_version},\"grantGeneration\":{grant_generation},\"policyAuth\":\"ALLOWED\",\"substituted\":false,\"authority\":false,\"pathHealth\":{path_json}{w46_suffix}}}",
                    json_escape(key_id),
                    json_escape(&exit_id),
                    json_escape(&tunnel_if),
                )
            }
            RouteDecision::Drop {
                reason,
                policy_version,
            } => {
                let auth = if reason.as_str() == "policy_expired" {
                    PolicyAuthStatus::Expired
                } else {
                    PolicyAuthStatus::Denied
                };
                format!(
                    "{{\"keyId\":\"{}\",\"source\":\"{source}\",\"decision\":\"DROP\",\"reason\":\"{}\",\"policyVersion\":{policy_version},\"policyAuth\":\"{}\",\"substituted\":false,\"authority\":false,\"pathHealth\":null{w46_suffix}}}",
                    json_escape(key_id),
                    reason.as_str(),
                    auth.as_str(),
                )
            }
        }
    }
}

/// Parses a minimal `key=value` configuration file (zero external crates).
fn parse_config_file(path: &Path) -> io::Result<Vec<(String, String)>> {
    let text = std::fs::read_to_string(path)?;
    let mut pairs = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid config line (expected key=value): '{trimmed}'"),
            ));
        };
        pairs.push((k.trim().to_string(), v.trim().to_string()));
    }
    Ok(pairs)
}

fn parse_path_spec(raw: &str) -> io::Result<PathTarget> {
    let Some((exit_id, sock)) = raw.split_once('=') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid --path '{raw}' (expected EXIT_ID=UNIX_SOCK_PATH)"),
        ));
    };
    let eid = exit_id.trim();
    let sp = sock.trim();
    if eid.is_empty() || sp.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("empty exit_id or socket path in '{raw}'"),
        ));
    }
    Ok(PathTarget {
        exit_id: eid.to_string(),
        status_sock: PathBuf::from(sp),
    })
}

/// Extracts a numeric JSON field (`"field":123` or `"field":12.34`) from a compact `/status` body.
fn extract_json_f64(body: &str, key: &str) -> Option<f64> {
    let needle = format!("\"{key}\":");
    let start = body.find(&needle)? + needle.len();
    let rest = body[start..].trim_start();
    if rest.starts_with("null") {
        return None;
    }
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '.' && c != '-')
        .unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok()
}

/// Probes a WyTunnel instance's local Unix-socket `/status` endpoint with a bounded timeout.
async fn probe_unix_status(sock_path: &Path, now_ms: u64) -> ProbeSample {
    let probe_fut = async {
        let mut stream = UnixStream::connect(sock_path).await?;
        stream
            .write_all(b"GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut buf = Vec::with_capacity(4096);
        stream.read_to_end(&mut buf).await?;
        let text = String::from_utf8_lossy(&buf);
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b)
            .unwrap_or(text.as_ref());
        let healthy_streams = extract_json_f64(body, "healthyStreams")
            .map(|v| v.max(0.0) as u32)
            .unwrap_or(0);
        let rtt_ms = extract_json_f64(body, "poolRttMs").map(|v| v.max(0.0).round() as u32);
        let rekeys_completed = extract_json_f64(body, "rekeysCompleted")
            .map(|v| v.max(0.0) as u64)
            .unwrap_or(0);
        Ok::<ProbeSample, io::Error>(ProbeSample {
            ts_ms: now_ms,
            replied: true,
            rtt_ms,
            healthy_streams,
            rekeys_completed,
            local_error: false,
        })
    };
    match time::timeout(Duration::from_millis(500), probe_fut).await {
        Ok(Ok(sample)) => sample,
        Ok(Err(e)) => {
            debug!("Manager probe to {} failed: {e}", sock_path.display());
            ProbeSample {
                ts_ms: now_ms,
                replied: false,
                rtt_ms: None,
                healthy_streams: 0,
                rekeys_completed: 0,
                local_error: false,
            }
        }
        Err(_) => ProbeSample {
            ts_ms: now_ms,
            replied: false,
            rtt_ms: None,
            healthy_streams: 0,
            rekeys_completed: 0,
            local_error: false,
        },
    }
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

fn route_http_request(state: &ManagerState, request_line: &str) -> (&'static str, String) {
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    if method != "GET" {
        return (
            "405 Method Not Allowed",
            "{\"error\":\"method_not_allowed\",\"authority\":false}".to_string(),
        );
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let params = parse_query_params(query);
    match path {
        "/status" => ("200 OK", state.handle_status()),
        "/v1/paths" => ("200 OK", state.handle_paths()),
        "/v1/user-health" => ("200 OK", state.handle_user_query(&params, false)),
        "/v1/preview" => ("200 OK", state.handle_user_query(&params, true)),
        _ => (
            "404 Not Found",
            "{\"error\":\"not_found\",\"authority\":false}".to_string(),
        ),
    }
}

async fn handle_client(mut stream: UnixStream, state: Arc<RwLock<ManagerState>>) {
    let mut buf = [0u8; 4096];
    let n = match time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let (status, body) = {
        let guard = state.read().unwrap_or_else(|e| e.into_inner());
        route_http_request(&guard, first_line)
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

fn spawn_c192_probe_loop(
    mut scheduler: CoprimeC192Scheduler,
    target_map: HashMap<String, PathBuf>,
    probe_state: Arc<RwLock<ManagerState>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let sched_start = tokio::time::Instant::now();
        let in_flight: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
        loop {
            let Some((ts_ms, exit_id)) = scheduler.next_probe() else {
                return;
            };
            let deadline = sched_start + Duration::from_millis(ts_ms);
            time::sleep_until(deadline).await;
            let Some(sock) = target_map.get(&exit_id).cloned() else {
                continue;
            };
            let acquired = in_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(exit_id.clone());
            if !acquired {
                // Prior probe to this slow/hung socket is still timing out; do not stack
                // duplicates or stall probes to healthy paths.
                continue;
            }
            let st = probe_state.clone();
            let inflight_ref = in_flight.clone();
            tokio::spawn(async move {
                let now_ms = st.read().unwrap_or_else(|e| e.into_inner()).now_ms();
                let sample = probe_unix_status(&sock, now_ms).await;
                let done_ms = st.read().unwrap_or_else(|e| e.into_inner()).now_ms();
                let mut stamped = sample;
                stamped.ts_ms = done_ms;
                st.write()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_probe(&exit_id, stamped);
                inflight_ref
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&exit_id);
            });
        }
    })
}

#[tokio::main]
async fn main() -> io::Result<()> {
    pretty_env_logger::init();
    let matches = Command::new("wytunnel_manager")
        .about("WyTunnel read-only c192 probe scheduler, 4-axis per-exit health API, and watch46 detector")
        .arg(
            Arg::new("config")
                .long("config")
                .required(false)
                .value_name("PATH")
                .help("Optional key=value config file (listen, policy, cache, path, target_rtt_ms, freshness_ttl_ms, probes_per_min)"),
        )
        .arg(
            Arg::new("listen")
                .long("listen")
                .required(false)
                .value_name("UNIX_SOCK")
                .help("Unix domain socket path for HTTP/JSON API (/status, /v1/paths, /v1/user-health, /v1/preview)"),
        )
        .arg(
            Arg::new("policy")
                .long("policy")
                .required(false)
                .value_name("PATH")
                .help("Optional policy snapshot file for /v1/user-health and /v1/preview"),
        )
        .arg(
            Arg::new("cache")
                .long("cache")
                .required(false)
                .value_name("PATH")
                .help("Optional anti-rollback policy cache file"),
        )
        .arg(
            Arg::new("path")
                .long("path")
                .required(false)
                .action(ArgAction::Append)
                .value_name("EXIT_ID=UNIX_SOCK")
                .help("Monitored exit path mapped to its WyTunnel /status Unix socket (repeatable, up to 8)"),
        )
        .arg(
            Arg::new("target_rtt_ms")
                .long("target-rtt-ms")
                .required(false)
                .value_parser(value_parser!(u32).range(1..=10_000))
                .help("RTT quality threshold in ms (default: 120)"),
        )
        .arg(
            Arg::new("freshness_ttl_ms")
                .long("freshness-ttl-ms")
                .required(false)
                .value_parser(value_parser!(u64).range(500..=60_000))
                .help("Probe freshness TTL in ms (default: 3000)"),
        )
        .arg(
            Arg::new("probes_per_min")
                .long("probes-per-min")
                .required(false)
                .value_parser(value_parser!(u32).range(1..=1200))
                .help("Aggregate coprime probe budget per minute (default: 192)"),
        )
        .get_matches();

    let mut listen_path: Option<PathBuf> = None;
    let mut policy_path: Option<PathBuf> = None;
    let mut cache_path: Option<PathBuf> = None;
    let mut targets: Vec<PathTarget> = Vec::new();
    let mut target_rtt_ms = DEFAULT_TARGET_RTT_MS;
    let mut freshness_ttl_ms = DEFAULT_FRESHNESS_TTL_MS;
    let mut probes_per_min = DEFAULT_PROBES_PER_MIN;

    if let Some(cfg_path) = matches.get_one::<String>("config") {
        for (k, v) in parse_config_file(Path::new(cfg_path))? {
            match k.as_str() {
                "listen" => listen_path = Some(PathBuf::from(v)),
                "policy" => policy_path = Some(PathBuf::from(v)),
                "cache" => cache_path = Some(PathBuf::from(v)),
                "path" => targets.push(parse_path_spec(&v)?),
                "target_rtt_ms" => {
                    target_rtt_ms = v.parse::<u32>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid target_rtt_ms")
                    })?;
                }
                "freshness_ttl_ms" => {
                    freshness_ttl_ms = v.parse::<u64>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid freshness_ttl_ms")
                    })?;
                }
                "probes_per_min" => {
                    probes_per_min = v.parse::<u32>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid probes_per_min")
                    })?;
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("unknown manager config key: '{other}'"),
                    ));
                }
            }
        }
    }

    if let Some(v) = matches.get_one::<String>("listen") {
        listen_path = Some(PathBuf::from(v));
    }
    if let Some(v) = matches.get_one::<String>("policy") {
        policy_path = Some(PathBuf::from(v));
    }
    if let Some(v) = matches.get_one::<String>("cache") {
        cache_path = Some(PathBuf::from(v));
    }
    if let Some(vals) = matches.get_many::<String>("path") {
        for raw in vals {
            targets.push(parse_path_spec(raw)?);
        }
    }
    if let Some(&v) = matches.get_one::<u32>("target_rtt_ms") {
        target_rtt_ms = v;
    }
    if let Some(&v) = matches.get_one::<u64>("freshness_ttl_ms") {
        freshness_ttl_ms = v;
    }
    if let Some(&v) = matches.get_one::<u32>("probes_per_min") {
        probes_per_min = v;
    }

    if targets.len() > MAX_SCHEDULED_PATHS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("at most {MAX_SCHEDULED_PATHS} paths are supported per manager"),
        ));
    }
    let listen_sock = listen_path.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "--listen <UNIX_SOCK> (or config listen=) is required",
        )
    })?;

    let exit_ids: Vec<String> = targets.iter().map(|t| t.exit_id.clone()).collect();
    let target_map: HashMap<String, PathBuf> = targets
        .into_iter()
        .map(|t| (t.exit_id, t.status_sock))
        .collect();
    let scheduler = CoprimeC192Scheduler::new(exit_ids.clone(), probes_per_min);
    let max_gap_ms = scheduler.max_per_path_gap_ms();
    let state = Arc::new(RwLock::new(ManagerState::new(
        &exit_ids,
        probes_per_min,
        max_gap_ms,
        freshness_ttl_ms,
        target_rtt_ms,
        policy_path,
        cache_path,
    )));

    // Spawn non-blocking monotonic-deadline coprime c192 probe loop when paths are configured.
    if !target_map.is_empty() {
        drop(spawn_c192_probe_loop(scheduler, target_map, state.clone()));
    }

    if listen_sock.exists() {
        let _ = std::fs::remove_file(&listen_sock);
    }
    if let Some(parent) = listen_sock.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(&listen_sock)?;
    info!(
        "WyTunnel manager listening on {} (paths={}, c{}, max_gap={}ms, ttl={}ms, authority=false)",
        listen_sock.display(),
        exit_ids.len(),
        probes_per_min,
        max_gap_ms,
        freshness_ttl_ms
    );

    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let st = state.clone();
                tokio::spawn(handle_client(stream, st));
            }
            Err(e) => {
                warn!("Manager unix socket accept error: {e}");
                time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coprime_c192_scheduler_respects_budget_and_max_gap_for_1_to_8_paths() {
        for n in 1..=8usize {
            let paths: Vec<String> = (0..n).map(|i| format!("exit-{i}")).collect();
            let mut sched = CoprimeC192Scheduler::new(paths.clone(), DEFAULT_PROBES_PER_MIN);
            assert!((312..=313).contains(&sched.next_interval_ms()));
            assert!(
                sched.max_per_path_gap_ms() <= 2505,
                "n={n}: max_gap_ms={} exceeds 2505ms",
                sched.max_per_path_gap_ms()
            );

            let mut last_seen: HashMap<String, u64> = HashMap::new();
            let mut prev_exit: Option<String> = None;
            let mut max_observed_gap = 0u64;
            for _ in 0..DEFAULT_PROBES_PER_MIN {
                let (ts_ms, eid) = sched.next_probe().unwrap();
                if n >= 2 {
                    assert_ne!(
                        prev_exit.as_deref(),
                        Some(eid.as_str()),
                        "n={n}: adjacent ticks must not probe the same path"
                    );
                }
                if let Some(prev_ts) = last_seen.insert(eid.clone(), ts_ms) {
                    max_observed_gap = max_observed_gap.max(ts_ms - prev_ts);
                }
                prev_exit = Some(eid);
            }
            assert_eq!(last_seen.len(), n, "every path must be visited");
            assert!(
                max_observed_gap <= 2505,
                "n={n}: observed max gap {max_observed_gap}ms > 2505ms"
            );
        }
    }

    #[test]
    fn per_exit_health_never_substitutes_neighbor_and_watch46_detects_cofailure() {
        let dir = std::env::temp_dir().join(format!("wt_mgr_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.txt");
        let now_sec = now_epoch_secs();
        std::fs::write(
            &pol,
            format!(
                "meta version=1 min_grant_gen=1 issued_at={} expires_at={}\n\
                 exit id=nl-1a node=nl-1 bridge=br-1 if=wl3_nl1a ip=203.0.113.11 country=NL geo=verified status=healthy\n\
                 exit id=de-1a node=de-1 bridge=br-1 if=wl3_de1a ip=198.51.100.21 country=DE geo=verified status=healthy\n\
                 scope level=global id=* allow_countries=NL,DE\n\
                 key id=alice-k user=alice client_ip=10.250.1.2 grant_gen=1\n\
                 rule key=alice-k match=default action=pin_ip:nl-1a\n",
                now_sec - 10,
                now_sec + 3600
            ),
        )
        .unwrap();

        let mut st = ManagerState::new(
            &["nl-1a".to_string(), "de-1a".to_string()],
            DEFAULT_PROBES_PER_MIN,
            2500,
            DEFAULT_FRESHNESS_TTL_MS,
            DEFAULT_TARGET_RTT_MS,
            Some(pol),
            None,
        );
        // Clean baseline: watch46 MUST report NO_REPEAT_SIGNAL with authority=false.
        let w0 = st.watch46.evaluate_at(1000);
        assert_eq!(w0.classification, "NO_REPEAT_SIGNAL");
        assert!(!w0.authority);

        // de-1a is super healthy, while alice's pinned nl-1a has NO_REPLY!
        st.record_probe(
            "de-1a",
            ProbeSample {
                ts_ms: 1000,
                replied: true,
                rtt_ms: Some(15),
                healthy_streams: 1,
                rekeys_completed: 2,
                local_error: false,
            },
        );
        st.record_probe(
            "nl-1a",
            ProbeSample {
                ts_ms: 1000,
                replied: false,
                rtt_ms: None,
                healthy_streams: 0,
                rekeys_completed: 0,
                local_error: false,
            },
        );

        let mut params = HashMap::new();
        params.insert("key_id".to_string(), "alice-k".to_string());
        let user_json = st.handle_user_query(&params, true);
        // Alice MUST see her pinned nl-1a as NO_REPLY / isHealthy=false — NEVER masked by de-1a!
        assert!(user_json.contains("\"exitId\":\"nl-1a\""), "{user_json}");
        assert!(
            user_json.contains("\"availability\":\"NO_REPLY\""),
            "{user_json}"
        );
        assert!(user_json.contains("\"isHealthy\":false"), "{user_json}");
        assert!(user_json.contains("\"substituted\":false"), "{user_json}");
        assert!(user_json.contains("\"authority\":false"), "{user_json}");

        // Co-failure on both nl-1a and de-1a across two separate 3s buckets -> REVIEW + sharedBlockPairs!
        st.watch46.record("nl-1a", 5000, true);
        st.watch46.record("de-1a", 5200, true);
        st.watch46.record("nl-1a", 12000, true);
        st.watch46.record("de-1a", 12400, true);
        let w1 = st.watch46.evaluate_at(15000);
        assert_eq!(w1.classification, "REVIEW");
        assert!(!w1.authority);
        assert_eq!(
            w1.shared_block_pairs,
            vec![("de-1a".to_string(), "nl-1a".to_string())]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unix_socket_http_api_serves_status_paths_user_health_and_preview() {
        let dir = std::env::temp_dir().join(format!("wt_mgr_uds_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("mgr.sock");

        let st = Arc::new(RwLock::new(ManagerState::new(
            &["nl-1a".to_string()],
            DEFAULT_PROBES_PER_MIN,
            2500,
            DEFAULT_FRESHNESS_TTL_MS,
            DEFAULT_TARGET_RTT_MS,
            None,
            None,
        )));
        let listener = UnixListener::bind(&sock_path).unwrap();
        let srv_state = st.clone();
        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                handle_client(stream, srv_state.clone()).await;
            }
        });

        for endpoint in ["/status", "/v1/paths", "/v1/preview?key_id=alice"] {
            let mut client = UnixStream::connect(&sock_path).await.unwrap();
            let req = format!("GET {endpoint} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "{endpoint}: {resp}");
            assert!(resp.contains("\"authority\":false"), "{endpoint}: {resp}");
        }

        srv.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn hung_path_sockets_do_not_stall_c192_probes_to_healthy_paths() {
        let dir = std::env::temp_dir().join(format!("wt_mgr_iso_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let good_sock = dir.join("good.sock");
        let hung_sock = dir.join("hung.sock");
        let good_listener = UnixListener::bind(&good_sock).unwrap();
        let hung_listener = UnixListener::bind(&hung_sock).unwrap();

        let good_srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = good_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let body = "{\"healthyStreams\":1,\"poolRttMs\":18.0,\"rekeysCompleted\":1}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        let hung_srv = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let Ok((s, _)) = hung_listener.accept().await else {
                    break;
                };
                // Accept and never reply (forces 500ms probe timeout).
                held.push(s);
            }
        });

        let exit_ids = vec!["good-1".to_string(), "hung-1".to_string()];
        let mut target_map = HashMap::new();
        target_map.insert("good-1".to_string(), good_sock);
        target_map.insert("hung-1".to_string(), hung_sock);

        // 1200 probes/min = 50ms tick (100ms per-path cadence) while hung socket blocks for 500ms!
        let sched = CoprimeC192Scheduler::new(exit_ids.clone(), 1200);
        let st = Arc::new(RwLock::new(ManagerState::new(
            &exit_ids,
            1200,
            100,
            DEFAULT_FRESHNESS_TTL_MS,
            DEFAULT_TARGET_RTT_MS,
            None,
            None,
        )));
        let loop_task = spawn_c192_probe_loop(sched, target_map, st.clone());
        time::sleep(Duration::from_millis(450)).await;
        loop_task.abort();
        good_srv.abort();
        hung_srv.abort();

        let guard = st.read().unwrap();
        let good = &guard.indicators["good-1"];
        // If probes were serial, hung-1's 500ms timeout would have restricted good-1 to <= 1 sample!
        assert!(
            good.samples_total >= 3,
            "hung socket stalled healthy path probes (only {} samples in 450ms)",
            good.samples_total
        );
        let sum = good.summary_at(guard.now_ms(), PolicyAuthStatus::Allowed);
        assert_eq!(sum.freshness, FreshnessStatus::Fresh);
        assert_eq!(sum.availability, AvailabilityStatus::Replied);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
