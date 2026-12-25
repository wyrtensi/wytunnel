//! Lab 42 hardened read-only Rust observer and independent consumer binary (`wytunnel_observer`).
//!
//! Strictly test/observation only — never modifies user routes, policies, or production state.
//! Lab 42 improvements over Lab 41:
//! - Wire probes carry actual per-path `generation` (`W41P` `[8..10]`); RX validates `(run_hash,
//!   generation, tunnel, seq)` and cancels stale pending probes of older generations on `update_boot`.
//! - `update_boot` resets BOTH probe state AND `quality` (never carries old quality across generations).
//! - `PathMonitor::record` result is checked before publishing any positive observation.
//! - Supports per-path `pause_path` / `resume_path`, `stall_http` (testing consumer timer independence
//!   during hung HTTP), and `rx_chan_drops` accounting.
//! - Consumer uses [`PathHealthIndicator`]: expected scope comes ONLY from a trusted
//!   local binding file (`--bind-file`) or explicit CLI bootstrap — snapshots NEVER overwrite expected
//!   scope. HTTP fetches run in a separate non-blocking task so a 500ms hung HTTP request NEVER delays
//!   exact-deadline timer wakeups (`min(policy_until, ttl_at, guard_at, quality_until)`).

use clap::{Arg, ArgAction, Command};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::broadcast;
use tokio::time::Instant;
use wytunnel::l3::confidence::{
    INDICATOR_DEADLINE_US, IndicatorKind, PathHealthComponents, PathHealthIndicator,
    PathHealthKind, PathHealthQuality, PathHealthScope, PathHealthSnapshot, PathHealthState,
    PathMonitor, PathScope, ProbeKind, monotonic_now_ns,
};

#[derive(Clone, Debug)]
struct PlanEntry {
    seq: u64,
    sched_ms: u64,
    tunnel: u16,
    is_tail: bool,
}

#[derive(Clone, Debug)]
struct QualityState {
    rev: u64,
    origin_scope: Option<PathHealthScope>,
    measurement_id: String,
    source: String,
    started_us: u64,
    finished_us: u64,
    until_us: u64,
    paired_complete: bool,
    delta_ms: Option<f64>,
}

struct PathRuntime {
    tunnel: u16,
    monitor: PathMonitor,
    observer_boot: String,
    peer_boot: String,
    generation: u64,
    binding_revision: u64,
    pub_id: u64,
    last_seq: Option<u64>,
    last_kind: IndicatorKind,
    last_tx_ns: Option<u64>,
    last_final_ns: Option<u64>,
    next_sched_ns: Option<u64>,
    paused: bool,
    quality: QualityState,
}

struct ObserverState {
    run_id: String,
    publish_paused: bool,
    stall_http_ms: u64,
    stall_at_us: u64,
    stall_window_ms: u64,
    paths: Vec<PathRuntime>,
    push_drop_gen: u64,
    snapshot_requests: u64,
    snapshot_bytes: u64,
    push_events_sent: u64,
    push_events_bytes: u64,
    push_lagged: u64,
    push_no_receivers: u64,
    monitor_record_rejected: u64,
}

fn load_plan_csv(path: &PathBuf) -> io::Result<Vec<PlanEntry>> {
    let txt = fs::read_to_string(path)?;
    let mut out = Vec::new();
    for (idx, line) in txt.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || (idx == 0 && l.starts_with("seq,")) {
            continue;
        }
        let parts: Vec<&str> = l.split(',').collect();
        if parts.len() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid plan row {idx}: {l}"),
            ));
        }
        out.push(PlanEntry {
            seq: parts[0].parse().map_err(|_| io::Error::other("bad seq"))?,
            sched_ms: parts[1]
                .parse()
                .map_err(|_| io::Error::other("bad sched_ms"))?,
            tunnel: parts[2]
                .parse()
                .map_err(|_| io::Error::other("bad tunnel"))?,
            is_tail: parts[3] == "1",
        });
    }
    Ok(out)
}

fn read_proc_cpu_ms() -> f64 {
    let Ok(stat) = fs::read_to_string("/proc/self/stat") else {
        return 0.0;
    };
    let Some((_, rest)) = stat.rsplit_once(')') else {
        return 0.0;
    };
    let fields: Vec<&str> = rest.split_whitespace().collect();
    if fields.len() < 13 {
        return 0.0;
    }
    let utime: u64 = fields[11].parse().unwrap_or(0);
    let stime: u64 = fields[12].parse().unwrap_or(0);
    let tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    ((utime + stime) as f64 / tck) * 1000.0
}

fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn build_snapshot_json(st: &ObserverState, req_id: u64, now_ns: u64) -> String {
    let mut items = Vec::with_capacity(st.paths.len());
    for p in &st.paths {
        let age_json = match p.last_tx_ns {
            Some(tx) => format!("{}", now_ns.saturating_sub(tx) / 1000),
            None => "null".to_string(),
        };
        let until_next_json = match p.next_sched_ns {
            Some(nxt) => {
                let diff_us = (nxt as i128 - now_ns as i128) / 1000;
                format!("{diff_us}")
            }
            None => "null".to_string(),
        };
        let seq_json = p
            .last_seq
            .map_or_else(|| "null".to_string(), |v| v.to_string());
        let delta_json = match p.quality.delta_ms {
            Some(d) if d.is_finite() => format!("{d:.3}"),
            _ => "null".to_string(),
        };
        let (q_run_j, q_obs_j, q_peer_j, q_gen_j, q_path_j, q_bind_j) =
            match &p.quality.origin_scope {
                Some(qs) => (
                    format!("\"{}\"", escape_json(&qs.run)),
                    format!("\"{}\"", escape_json(&qs.observer)),
                    format!("\"{}\"", escape_json(&qs.peer)),
                    qs.generation.to_string(),
                    qs.path.to_string(),
                    qs.binding.to_string(),
                ),
                None => (
                    "null".to_string(),
                    "null".to_string(),
                    "null".to_string(),
                    "null".to_string(),
                    "null".to_string(),
                    "null".to_string(),
                ),
            };
        items.push(format!(
            concat!(
                "{{\"run\":\"{}\",\"observer_boot\":\"{}\",\"peer_boot\":\"{}\",",
                "\"generation\":{},\"path\":{},\"binding_revision\":{},",
                "\"pub\":{},\"seq\":{},\"kind\":\"{}\",\"age_us\":{},",
                "\"until_next_tx_us\":{},\"q_rev\":{},\"q_id\":\"{}\",\"q_source\":\"{}\",",
                "\"q_run\":{},\"q_observer_boot\":{},\"q_peer_boot\":{},",
                "\"q_generation\":{},\"q_path\":{},\"q_binding_revision\":{},",
                "\"q_started_us\":{},\"q_finished_us\":{},\"q_until_us\":{},",
                "\"delta_ms\":{},\"paired_complete\":{}}}"
            ),
            escape_json(&st.run_id),
            escape_json(&p.observer_boot),
            escape_json(&p.peer_boot),
            p.generation,
            p.tunnel,
            p.binding_revision,
            p.pub_id,
            seq_json,
            p.last_kind.as_str(),
            age_json,
            until_next_json,
            p.quality.rev,
            escape_json(&p.quality.measurement_id),
            escape_json(&p.quality.source),
            q_run_j,
            q_obs_j,
            q_peer_j,
            q_gen_j,
            q_path_j,
            q_bind_j,
            p.quality.started_us,
            p.quality.finished_us,
            p.quality.until_us,
            delta_json,
            p.quality.paired_complete,
        ));
    }
    format!(
        "{{\"req_id\":{},\"created_mono_ns\":{},\"paths\":[{}]}}",
        req_id,
        now_ns,
        items.join(",")
    )
}

fn parse_query_u64(path: &str, key: &str) -> Option<u64> {
    let (_, q) = path.split_once('?')?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return v.parse::<u64>().ok();
        }
    }
    None
}

fn parse_query_str<'a>(path: &'a str, key: &str) -> Option<&'a str> {
    let (_, q) = path.split_once('?')?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

async fn run_serve(matches: &clap::ArgMatches) -> io::Result<()> {
    let listen: SocketAddr = matches
        .get_one::<String>("listen")
        .unwrap()
        .parse()
        .map_err(|_| io::Error::other("bad --listen"))?;
    let enable_control = matches.get_flag("enable_control");
    if enable_control && !listen.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--enable-control is restricted strictly to loopback --listen addresses",
        ));
    }
    let run_id = matches.get_one::<String>("run_id").unwrap().clone();
    let run_hash: u32 = u32::from_str_radix(matches.get_one::<String>("run_hash").unwrap(), 16)
        .map_err(|_| io::Error::other("bad --run-hash"))?;
    let n_dirs: usize = matches
        .get_one::<String>("n_dirs")
        .unwrap()
        .parse()
        .map_err(|_| io::Error::other("bad --n-dirs"))?;
    let plan_path = PathBuf::from(matches.get_one::<String>("plan_csv").unwrap());
    let out_dir = PathBuf::from(matches.get_one::<String>("out_dir").unwrap());
    let horizon_ms: u64 = matches
        .get_one::<String>("horizon_ms")
        .unwrap()
        .parse()
        .map_err(|_| io::Error::other("bad --horizon-ms"))?;
    let tail_ms: u64 = matches
        .get_one::<String>("tail_ms")
        .unwrap()
        .parse()
        .map_err(|_| io::Error::other("bad --tail-ms"))?;
    let subnet_prefix = matches.get_one::<String>("subnet_prefix").unwrap().clone();
    let echo_port: u16 = matches
        .get_one::<String>("echo_port")
        .unwrap()
        .parse()
        .map_err(|_| io::Error::other("bad --echo-port"))?;
    let obs_boots: Vec<String> = matches
        .get_one::<String>("observer_boots")
        .unwrap()
        .split(',')
        .map(String::from)
        .collect();
    let peer_boots: Vec<String> = matches
        .get_one::<String>("peer_boots")
        .unwrap()
        .split(',')
        .map(String::from)
        .collect();
    let start_delay_ms: u64 = matches
        .get_one::<String>("start_delay_ms")
        .unwrap()
        .parse()
        .unwrap_or(500);
    let half_export_seq: Option<usize> = matches
        .get_one::<String>("half_export_seq")
        .and_then(|s| s.parse().ok());
    let half_export_path: Option<PathBuf> = matches
        .get_one::<String>("half_export_path")
        .map(PathBuf::from);

    fs::create_dir_all(&out_dir)?;
    let plan = load_plan_csv(&plan_path)?;

    let mut sched_by_tun: Vec<Vec<(u64, u64)>> = vec![Vec::new(); n_dirs];
    for e in &plan {
        if (e.tunnel as usize) < n_dirs {
            sched_by_tun[e.tunnel as usize].push((e.seq, e.sched_ms));
        }
    }

    let mut paths = Vec::with_capacity(n_dirs);
    for d in 0..n_dirs {
        let ob = obs_boots
            .get(d)
            .cloned()
            .unwrap_or_else(|| format!("obs{d}"));
        let pb = peer_boots
            .get(d)
            .cloned()
            .unwrap_or_else(|| format!("peer{d}"));
        let ps = PathScope::new(&run_id, &ob, 1, d as u16);
        let mon = PathMonitor::new(ps, 3000.0, 250.0).expect("valid monitor budget");
        paths.push(PathRuntime {
            tunnel: d as u16,
            monitor: mon,
            observer_boot: ob,
            peer_boot: pb,
            generation: 1,
            binding_revision: 1,
            pub_id: 0,
            last_seq: None,
            last_kind: IndicatorKind::Invalid,
            last_tx_ns: None,
            last_final_ns: None,
            next_sched_ns: None,
            paused: false,
            quality: QualityState {
                rev: 0,
                origin_scope: None,
                measurement_id: String::new(),
                source: "unknown".to_string(),
                started_us: 0,
                finished_us: 0,
                until_us: 0,
                paired_complete: false,
                delta_ms: None,
            },
        });
    }

    let state = Arc::new(Mutex::new(ObserverState {
        run_id: run_id.clone(),
        publish_paused: false,
        stall_http_ms: 0,
        stall_at_us: 0,
        stall_window_ms: 0,
        paths,
        push_drop_gen: 0,
        snapshot_requests: 0,
        snapshot_bytes: 0,
        push_events_sent: 0,
        push_events_bytes: 0,
        push_lagged: 0,
        push_no_receivers: 0,
        monitor_record_rejected: 0,
    }));
    let (push_tx, _) = broadcast::channel::<String>(256);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let inject_skip_path = Arc::new(AtomicU64::new(u64::MAX));
    let cancel_gen_path = Arc::new(Mutex::new(Vec::<(u16, u64)>::new()));
    let control_log = Arc::new(Mutex::new(Vec::<(u64, String)>::new()));

    let listener = TcpListener::bind(listen).await?;
    let srv_state = state.clone();
    let srv_push = push_tx.clone();
    let srv_stop = stop_flag.clone();
    let srv_skip = inject_skip_path.clone();
    let srv_cancel = cancel_gen_path.clone();
    let srv_clog = control_log.clone();

    let http_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                acc = listener.accept() => {
                    let Ok((mut stream, _)) = acc else { break; };
                    let st = srv_state.clone();
                    let ptx = srv_push.clone();
                    let stop = srv_stop.clone();
                    let skip_atom = srv_skip.clone();
                    let cancel_q = srv_cancel.clone();
                    let clog = srv_clog.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let n = match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
                            Ok(Ok(n)) if n > 0 => n,
                            _ => return,
                        };
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        let mut parts = first.split_whitespace();
                        let _method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("/");

                        if path.starts_with("/snapshot") {
                            let req_id = parse_query_u64(path, "req_id").unwrap_or(0);
                            let req_now_us = monotonic_now_ns() / 1000;
                            let stall_ms = {
                                let g = st.lock().unwrap();
                                if g.stall_http_ms > 0 {
                                    g.stall_http_ms
                                } else if g.stall_at_us > 0
                                    && req_now_us >= g.stall_at_us
                                    && req_now_us
                                        < g.stall_at_us
                                            .saturating_add(g.stall_window_ms.saturating_mul(1000))
                                {
                                    g.stall_window_ms
                                } else {
                                    0
                                }
                            };
                            if stall_ms > 0 {
                                tokio::time::sleep(Duration::from_millis(stall_ms)).await;
                            }
                            let now_ns = monotonic_now_ns();
                            let body = {
                                let mut g = st.lock().unwrap();
                                if g.publish_paused {
                                    None
                                } else {
                                    let b = build_snapshot_json(&g, req_id, now_ns);
                                    g.snapshot_requests += 1;
                                    g.snapshot_bytes += b.len() as u64;
                                    Some(b)
                                }
                            };
                            let resp = match body {
                                Some(b) => format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    b.len(),
                                    b
                                ),
                                None => "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 6\r\nConnection: close\r\n\r\npaused".to_string(),
                            };
                            let _ = stream.write_all(resp.as_bytes()).await;
                        } else if path.starts_with("/events") {
                            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
                            if stream.write_all(hdr.as_bytes()).await.is_err() {
                                return;
                            }
                            let my_gen = st.lock().unwrap().push_drop_gen;
                            let mut rx = ptx.subscribe();
                            let mut tick = tokio::time::interval(Duration::from_millis(25));
                            loop {
                                tokio::select! {
                                    ev = rx.recv() => match ev {
                                        Ok(line) => {
                                            if st.lock().unwrap().publish_paused { continue; }
                                            if stream.write_all(line.as_bytes()).await.is_err() {
                                                break;
                                            }
                                            let mut g = st.lock().unwrap();
                                            g.push_events_sent += 1;
                                            g.push_events_bytes += line.len() as u64;
                                        }
                                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                            st.lock().unwrap().push_lagged += skipped;
                                        }
                                        Err(_) => break,
                                    },
                                    _ = tick.tick() => {
                                        if stop.load(Ordering::Relaxed) || st.lock().unwrap().push_drop_gen != my_gen {
                                            break;
                                        }
                                    }
                                }
                            }
                        } else if path.starts_with("/control") {
                            if !enable_control {
                                let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 16\r\nConnection: close\r\n\r\ncontrol_disabled").await;
                                return;
                            }
                            let op = parse_query_str(path, "op").unwrap_or("");
                            let p_idx = parse_query_u64(path, "path").unwrap_or(0) as usize;
                            let now_ns = monotonic_now_ns();
                            let mut msg = format!("{{\"ok\":true,\"applied_mono_us\":{}}}", now_ns / 1000);
                            {
                                let mut g = st.lock().unwrap();
                                match op {
                                    "pause_publish" => g.publish_paused = true,
                                    "resume_publish" => g.publish_paused = false,
                                    "pause_path" => {
                                        if let Some(pr) = g.paths.get_mut(p_idx) {
                                            pr.paused = true;
                                        }
                                    }
                                    "resume_path" => {
                                        if let Some(pr) = g.paths.get_mut(p_idx) {
                                            pr.paused = false;
                                        }
                                    }
                                    "stall_http" => {
                                        g.stall_http_ms = parse_query_u64(path, "ms").unwrap_or(0);
                                    }
                                    "schedule_stall" => {
                                        g.stall_at_us = parse_query_u64(path, "at_us").unwrap_or(0);
                                        g.stall_window_ms = parse_query_u64(path, "ms").unwrap_or(0);
                                    }
                                    "drop_push" => g.push_drop_gen += 1,
                                    "inject_local_skip" => {
                                        skip_atom.store(p_idx as u64, Ordering::Relaxed);
                                    }
                                    "set_quality" => {
                                        let delta: Option<f64> = parse_query_str(path, "delta_ms").and_then(|v| v.parse().ok());
                                        let complete = parse_query_str(path, "complete").is_some_and(|v| v == "1" || v == "true");
                                        let mid = parse_query_str(path, "measurement_id").unwrap_or("").to_string();
                                        let src = parse_query_str(path, "source").unwrap_or("unknown").to_string();
                                        let started_us = parse_query_u64(path, "started_us").unwrap_or(0);
                                        let finished_us = parse_query_u64(path, "finished_us").unwrap_or(0);
                                        let until_us = parse_query_u64(path, "until_us").unwrap_or(0);
                                        // Pass FULL explicit origin scope strictly from the measurer;
                                        // NEVER backfill missing scope fields from current PathRuntime!
                                        let origin_scope = match (
                                            parse_query_str(path, "q_run"),
                                            parse_query_str(path, "q_obs_boot"),
                                            parse_query_str(path, "q_peer_boot"),
                                            parse_query_u64(path, "q_gen"),
                                            parse_query_u64(path, "q_bind_rev"),
                                            parse_query_u64(path, "q_path").and_then(|v| u16::try_from(v).ok()),
                                        ) {
                                            (Some(r), Some(ob), Some(pb), Some(gn), Some(br), Some(qp))
                                                if !r.is_empty() && !ob.is_empty() && !pb.is_empty() =>
                                            {
                                                Some(PathHealthScope {
                                                    run: r.to_string(),
                                                    observer: ob.to_string(),
                                                    peer: pb.to_string(),
                                                    generation: gn,
                                                    binding: br,
                                                    path: qp,
                                                })
                                            }
                                            _ => None,
                                        };
                                        if let Some(pr) = g.paths.get_mut(p_idx) {
                                            pr.quality.rev += 1;
                                            pr.quality.origin_scope = origin_scope;
                                            pr.quality.measurement_id = mid;
                                            pr.quality.source = src;
                                            pr.quality.started_us = started_us;
                                            pr.quality.finished_us = finished_us;
                                            pr.quality.until_us = until_us;
                                            pr.quality.paired_complete = complete;
                                            pr.quality.delta_ms = delta;
                                            let _ = ptx.send(format!(
                                                "data: {{\"ctrl\":\"set_quality\",\"path\":{p_idx},\"q_rev\":{}}}\n\n",
                                                pr.quality.rev
                                            ));
                                        }
                                    }
                                    "update_boot" => {
                                        let run_id_c = g.run_id.clone();
                                        if let Some(gen_v) = parse_query_u64(path, "generation")
                                            && gen_v > u64::from(u16::MAX)
                                        {
                                            msg = "{\"ok\":false,\"error\":\"generation_overflow_u16\"}".to_string();
                                        } else if let Some(pr) = g.paths.get_mut(p_idx) {
                                            if let Some(ob) = parse_query_str(path, "observer_boot") {
                                                pr.observer_boot = ob.to_string();
                                            }
                                            if let Some(pb) = parse_query_str(path, "peer_boot") {
                                                pr.peer_boot = pb.to_string();
                                            }
                                            if let Some(gen_v) = parse_query_u64(path, "generation") {
                                                pr.generation = gen_v;
                                            }
                                            if let Some(rev) = parse_query_u64(path, "binding_revision") {
                                                pr.binding_revision = rev;
                                            }
                                            let ps = PathScope::new(&run_id_c, &pr.observer_boot, pr.generation, pr.tunnel);
                                            pr.monitor = PathMonitor::new(ps, 3000.0, 250.0).unwrap();
                                            pr.pub_id += 1;
                                            pr.last_seq = None;
                                            pr.last_kind = IndicatorKind::Invalid;
                                            pr.last_tx_ns = None;
                                            pr.last_final_ns = None;
                                            // Reset quality across generation/boot changes!
                                            pr.quality.rev += 1;
                                            pr.quality.origin_scope = None;
                                            pr.quality.measurement_id.clear();
                                            pr.quality.source = "unknown".to_string();
                                            pr.quality.started_us = 0;
                                            pr.quality.finished_us = 0;
                                            pr.quality.until_us = 0;
                                            pr.quality.paired_complete = false;
                                            pr.quality.delta_ms = None;
                                            cancel_q.lock().unwrap().push((pr.tunnel, pr.generation));
                                            let _ = ptx.send(format!(
                                                "data: {{\"ctrl\":\"update_boot\",\"path\":{p_idx},\"generation\":{}}}\n\n",
                                                pr.generation
                                            ));
                                        }
                                    }
                                    "shutdown" => stop.store(true, Ordering::Relaxed),
                                    _ => msg = "{\"ok\":false,\"error\":\"unknown_op\"}".to_string(),
                                }
                            }
                            clog.lock().unwrap().push((now_ns / 1000, path.to_string()));
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                msg.len(),
                                msg
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        } else {
                            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                        }
                    });
                }
                _ = tokio::time::sleep(Duration::from_millis(50)) => {
                    if srv_stop.load(Ordering::Relaxed) {
                        break;
                    }
                }
            }
        }
    });

    let mut socks = Vec::with_capacity(n_dirs);
    let mut local_ports = Vec::with_capacity(n_dirs);
    for d in 0..n_dirs {
        let local_addr = format!("{subnet_prefix}.{d}.1:0");
        let peer_addr: SocketAddr = format!("{subnet_prefix}.{d}.2:{echo_port}")
            .parse()
            .map_err(|_| io::Error::other("bad peer addr"))?;
        let sock = Arc::new(UdpSocket::bind(&local_addr).await?);
        local_ports.push(sock.local_addr()?.port());
        socks.push((sock, peer_addr));
    }
    let ports_json: Vec<String> = local_ports
        .iter()
        .enumerate()
        .map(|(i, p)| format!("\"{i}\":{p}"))
        .collect();
    fs::write(
        out_dir.join("local_ports.json"),
        format!("{{{}}}", ports_json.join(",")),
    )?;

    println!("READY listen={listen} n_dirs={n_dirs} plan={}", plan.len());

    let t0_inst = Instant::now() + Duration::from_millis(start_delay_ms);
    let t0_ns = monotonic_now_ns() + start_delay_ms * 1_000_000;
    fs::write(
        out_dir.join("observer.ready"),
        format!("{{\"t0_mono_ns\":{t0_ns},\"n_dirs\":{n_dirs}}}\n"),
    )?;

    {
        let mut g = state.lock().unwrap();
        for d in 0..n_dirs {
            if let Some(&(_, first_ms)) = sched_by_tun[d].first() {
                g.paths[d].next_sched_ns = Some(t0_ns + first_ms * 1_000_000);
            }
        }
    }

    #[derive(Clone, Debug)]
    struct ProbeRec {
        seq: u64,
        tunnel: u16,
        generation: u64,
        sched_ms: u64,
        is_tail: bool,
        tx_ns: Option<u64>,
        rx_ns: Option<u64>,
        final_ns: Option<u64>,
        status: &'static str,
        rtt_ms: Option<f64>,
        dup: u32,
        reordered: bool,
    }

    let mut recs: HashMap<u64, ProbeRec> = HashMap::with_capacity(plan.len());
    // Keyed by (generation, seq) so stale-generation replies can NEVER complete a new generation!
    let mut pending_rx: HashMap<(u64, u64), (u16, u64, u64)> = HashMap::new();
    let mut last_rx_by_tun: Vec<Option<u64>> = vec![None; n_dirs];
    // (mono_ns, t_before_ns, generation, tunnel, seq, stage)
    let mut event_rows: Vec<(u64, u64, u64, u16, u64, &'static str)> =
        Vec::with_capacity(plan.len() * 4);

    for e in &plan {
        recs.insert(
            e.seq,
            ProbeRec {
                seq: e.seq,
                tunnel: e.tunnel,
                generation: 1,
                sched_ms: e.sched_ms,
                is_tail: e.is_tail,
                tx_ns: None,
                rx_ns: None,
                final_ns: None,
                status: "planned",
                rtt_ms: None,
                dup: 0,
                reordered: false,
            },
        );
        event_rows.push((t0_ns, t0_ns, 1, e.tunnel, e.seq, "planned"));
    }

    let rx_chan_drops = Arc::new(AtomicU64::new(0));
    let stale_gen_rx_rejected = Arc::new(AtomicU64::new(0));
    let path_mismatch_rx_rejected = Arc::new(AtomicU64::new(0));
    let mut half_exported = false;
    let (rx_tx, mut rx_rx) = tokio::sync::mpsc::channel::<(u16, u64, u64, u64)>(4096);
    let mut rx_tasks = Vec::with_capacity(n_dirs);
    for (d, (sock, peer_addr)) in socks.iter().enumerate() {
        let s = sock.clone();
        let peer = *peer_addr;
        let out_tx = rx_tx.clone();
        let stop = stop_flag.clone();
        let drops = rx_chan_drops.clone();
        rx_tasks.push(tokio::spawn(async move {
            let mut b = [0u8; 512];
            loop {
                tokio::select! {
                    r = s.recv_from(&mut b) => match r {
                        Ok((n, addr)) => {
                            let now_ns = monotonic_now_ns();
                            if addr == peer && n >= 16 && &b[..4] == b"W41P" {
                                let rh = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
                                let p_gen = u16::from_be_bytes([b[8], b[9]]) as u64;
                                let tun = u16::from_be_bytes([b[10], b[11]]);
                                let seq = u32::from_be_bytes([b[12], b[13], b[14], b[15]]) as u64;
                                if rh == run_hash && tun == d as u16
                                    && out_tx.try_send((tun, p_gen, seq, now_ns)).is_err()
                                {
                                    drops.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        Err(_) => break,
                    },
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {
                        if stop.load(Ordering::Relaxed) { break; }
                    }
                }
            }
        }));
    }

    let mut next_idx_by_tun: Vec<usize> = vec![0; n_dirs];
    let pad = [b'P'; 112];
    let mut plan_idx = 0usize;
    let end_inst = t0_inst + Duration::from_millis(horizon_ms + tail_ms + 1500);

    let finalize_obs = |st_arc: &Arc<Mutex<ObserverState>>,
                        ptx: &broadcast::Sender<String>,
                        tun: u16,
                        probe_gen: u64,
                        seq: u64,
                        kind: IndicatorKind,
                        tx_ns: u64,
                        final_ns: u64,
                        next_sched: Option<u64>| {
        let mut g = st_arc.lock().unwrap();
        let run_id_s = g.run_id.clone();
        let pr = &mut g.paths[tun as usize];
        // Reject stale generation or paused single publisher!
        if pr.generation != probe_gen || pr.paused {
            return;
        }
        let ps = PathScope::new(&run_id_s, &pr.observer_boot, pr.generation, tun);
        let pk = match kind {
            IndicatorKind::Replied => ProbeKind::Ok,
            IndicatorKind::Late => ProbeKind::Late,
            IndicatorKind::NoReply => ProbeKind::Timeout,
            IndicatorKind::MissedDeadline => ProbeKind::MissedDeadline,
            IndicatorKind::SendErr => ProbeKind::SendErr,
            IndicatorKind::Invalid => ProbeKind::Invalid,
        };
        let start_ms = tx_ns.saturating_sub(t0_ns) as f64 / 1e6;
        let end_ms = final_ns.saturating_sub(t0_ns) as f64 / 1e6;
        // Lab 42 fix: verify PathMonitor::record succeeded BEFORE publishing!
        match pr.monitor.record(&ps, seq, pk, start_ms, end_ms) {
            Ok(true) => {}
            _ => {
                g.monitor_record_rejected += 1;
                return;
            }
        }
        pr.pub_id += 1;
        pr.last_seq = Some(seq);
        pr.last_kind = kind;
        pr.last_tx_ns = Some(tx_ns);
        pr.last_final_ns = Some(final_ns);
        pr.next_sched_ns = next_sched;
        let ev = format!(
            "data: {{\"pub\":{},\"path\":{},\"gen\":{},\"seq\":{},\"kind\":\"{}\"}}\n\n",
            pr.pub_id,
            tun,
            probe_gen,
            seq,
            kind.as_str()
        );
        if ptx.send(ev).is_err() {
            g.push_no_receivers += 1;
        }
    };

    while Instant::now() < end_inst && !stop_flag.load(Ordering::Relaxed) {
        // Drain any generation-change cancellations from /control?op=update_boot
        {
            let mut cq = cancel_gen_path.lock().unwrap();
            for (c_tun, new_gen) in cq.drain(..) {
                pending_rx.retain(|&(pg, _), &mut (t, _, _)| !(t == c_tun && pg < new_gen));
            }
        }

        let next_send_inst = plan
            .get(plan_idx)
            .map(|e| t0_inst + Duration::from_millis(e.sched_ms));
        let next_wake = match next_send_inst {
            Some(ns) => ns.min(Instant::now() + Duration::from_millis(5)),
            None => Instant::now() + Duration::from_millis(10),
        };
        let mut handle_rx = |tun: u16, p_gen: u64, seq: u64, rx_ns: u64| {
            let cur_gen = state.lock().unwrap().paths[tun as usize].generation;
            if p_gen != cur_gen {
                stale_gen_rx_rejected.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if let Some(rec) = recs.get_mut(&seq) {
                if rec.tunnel != tun {
                    path_mismatch_rx_rejected.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                if rec.tx_ns.is_none() || rec.generation != p_gen {
                    stale_gen_rx_rejected.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                event_rows.push((rx_ns, rx_ns, p_gen, tun, seq, "app_rx"));
                if rec.rx_ns.is_some() {
                    rec.dup += 1;
                } else if let Some(tx_ns) = rec.tx_ns {
                    let rtt_ns = rx_ns.saturating_sub(tx_ns);
                    let rtt_ms = rtt_ns as f64 / 1e6;
                    let rounded_ms = (rtt_ms * 1000.0).round() / 1000.0;
                    let is_late = rtt_ns > INDICATOR_DEADLINE_US * 1000 || rounded_ms > 250.0;
                    let final_rtt_ms = if is_late {
                        rounded_ms.max(250.001)
                    } else {
                        rounded_ms.min(250.0)
                    };
                    rec.rx_ns = Some(rx_ns);
                    rec.rtt_ms = Some(final_rtt_ms);
                    if let Some(prev_s) = last_rx_by_tun[tun as usize] {
                        rec.reordered = seq < prev_s;
                        if seq > prev_s {
                            last_rx_by_tun[tun as usize] = Some(seq);
                        }
                    } else {
                        last_rx_by_tun[tun as usize] = Some(seq);
                    }
                    let pend_matches = pending_rx
                        .get(&(p_gen, seq))
                        .is_some_and(|&(pt, _, _)| pt == tun);
                    if pend_matches && pending_rx.remove(&(p_gen, seq)).is_some() {
                        let kind = if is_late {
                            rec.status = "late";
                            IndicatorKind::Late
                        } else {
                            rec.status = "ok";
                            IndicatorKind::Replied
                        };
                        rec.final_ns = Some(rx_ns);
                        let nxt = sched_by_tun[tun as usize]
                            .get(next_idx_by_tun[tun as usize])
                            .map(|&(_, ms)| t0_ns + ms * 1_000_000);
                        finalize_obs(&state, &push_tx, tun, p_gen, seq, kind, tx_ns, rx_ns, nxt);
                    } else {
                        // Reply arrived AFTER the 250ms timeout expired: classify as `late`
                        // (distinct from unanswered `timeout`), without overwriting PathMonitor's NoReply.
                        rec.status = "late";
                        if final_rtt_ms <= 250.0 {
                            rec.rtt_ms = Some(250.001);
                        }
                    }
                }
            }
        };

        tokio::select! {
            _ = tokio::time::sleep_until(next_wake) => {},
            Some((tun, p_gen, seq, rx_ns)) = rx_rx.recv() => {
                handle_rx(tun, p_gen, seq, rx_ns);
            }
        }
        // Drain all already-queued RX replies BEFORE expiring pending_rx deadlines
        while let Ok((tun, p_gen, seq, rx_ns)) = rx_rx.try_recv() {
            handle_rx(tun, p_gen, seq, rx_ns);
        }

        let now_ns = monotonic_now_ns();
        let expired: Vec<(u64, u64, u16, u64)> = pending_rx
            .iter()
            .filter(|(_, (_, _, dl))| now_ns >= *dl)
            .map(|(&(pg, s), &(t, tx, _))| (pg, s, t, tx))
            .collect();
        for (pg, seq, tun, tx_ns) in expired {
            pending_rx.remove(&(pg, seq));
            if let Some(rec) = recs.get_mut(&seq) {
                rec.status = "timeout";
                rec.final_ns = Some(now_ns);
            }
            let nxt = sched_by_tun[tun as usize]
                .get(next_idx_by_tun[tun as usize])
                .map(|&(_, ms)| t0_ns + ms * 1_000_000);
            finalize_obs(
                &state,
                &push_tx,
                tun,
                pg,
                seq,
                IndicatorKind::NoReply,
                tx_ns,
                now_ns,
                nxt,
            );
        }

        while let Some(e) = plan.get(plan_idx) {
            let target = t0_inst + Duration::from_millis(e.sched_ms);
            if Instant::now() < target {
                break;
            }
            plan_idx += 1;
            let tun = e.tunnel;
            let cur_gen = state.lock().unwrap().paths[tun as usize].generation;
            next_idx_by_tun[tun as usize] += 1;
            let nxt = sched_by_tun[tun as usize]
                .get(next_idx_by_tun[tun as usize])
                .map(|&(_, ms)| t0_ns + ms * 1_000_000);
            let now_ns = monotonic_now_ns();
            let sched_ns = t0_ns + e.sched_ms * 1_000_000;
            let late_ms = now_ns.saturating_sub(sched_ns) as f64 / 1e6;

            let forced_skip = inject_skip_path.load(Ordering::Relaxed) == u64::from(tun);
            if forced_skip {
                inject_skip_path.store(u64::MAX, Ordering::Relaxed);
            }

            if let Some(rec) = recs.get_mut(&e.seq) {
                rec.generation = cur_gen;
            }

            if late_ms > 50.0 || forced_skip {
                if let Some(rec) = recs.get_mut(&e.seq) {
                    rec.tx_ns = Some(now_ns);
                    rec.final_ns = Some(now_ns);
                    rec.status = "missed_deadline";
                }
                event_rows.push((now_ns, now_ns, cur_gen, tun, e.seq, "missed_deadline"));
                finalize_obs(
                    &state,
                    &push_tx,
                    tun,
                    cur_gen,
                    e.seq,
                    IndicatorKind::MissedDeadline,
                    now_ns,
                    now_ns,
                    nxt,
                );
                continue;
            }

            let mut pkt = Vec::with_capacity(16 + pad.len());
            pkt.extend_from_slice(b"W41P");
            pkt.extend_from_slice(&run_hash.to_be_bytes());
            pkt.extend_from_slice(&(cur_gen as u16).to_be_bytes());
            pkt.extend_from_slice(&tun.to_be_bytes());
            pkt.extend_from_slice(&(e.seq as u32).to_be_bytes());
            pkt.extend_from_slice(&pad);

            let (ref sock, peer) = socks[tun as usize];
            let t_before_ns = monotonic_now_ns();
            match sock.send_to(&pkt, peer).await {
                Ok(_) => {
                    let tx_ns = monotonic_now_ns();
                    if let Some(rec) = recs.get_mut(&e.seq) {
                        rec.tx_ns = Some(tx_ns);
                        rec.status = "timeout";
                    }
                    event_rows.push((tx_ns, t_before_ns, cur_gen, tun, e.seq, "send_ok"));
                    pending_rx.insert(
                        (cur_gen, e.seq),
                        (tun, tx_ns, tx_ns + INDICATOR_DEADLINE_US * 1000),
                    );
                }
                Err(_) => {
                    let err_ns = monotonic_now_ns();
                    if let Some(rec) = recs.get_mut(&e.seq) {
                        rec.tx_ns = Some(err_ns);
                        rec.final_ns = Some(err_ns);
                        rec.status = "send_err";
                    }
                    event_rows.push((err_ns, t_before_ns, cur_gen, tun, e.seq, "send_err"));
                    finalize_obs(
                        &state,
                        &push_tx,
                        tun,
                        cur_gen,
                        e.seq,
                        IndicatorKind::SendErr,
                        err_ns,
                        err_ns,
                        nxt,
                    );
                }
            }
        }

        // Non-blocking live first-half export (e.g. seq 0..3264) without interrupting measurements!
        if !half_exported
            && let (Some(n_half), Some(hpath)) = (half_export_seq, half_export_path.as_ref())
            && plan_idx >= n_half
            && (0..n_half as u64).all(|s| recs.get(&s).is_some_and(|r| r.final_ns.is_some()))
        {
            half_exported = true;
            let snap_rows: Vec<ProbeRec> = (0..n_half as u64).map(|s| recs[&s].clone()).collect();
            let dst = hpath.clone();
            tokio::task::spawn_blocking(move || {
                let tmp = dst.with_extension("csv.tmp");
                if let Ok(f) = File::create(&tmp) {
                    let mut w = BufWriter::new(f);
                    let _ = writeln!(
                        w,
                        "seq,tunnel,sched_ms,is_tail,actual_tx_ms,rx_read_ms,final_ms,rtt_read_ms,status,dup,reordered"
                    );
                    for r in &snap_rows {
                        let fmt_ms = |opt: Option<u64>| match opt {
                            Some(ns) => format!("{:.3}", ns.saturating_sub(t0_ns) as f64 / 1e6),
                            None => String::new(),
                        };
                        let rtt_s = r.rtt_ms.map_or_else(String::new, |v| format!("{v:.3}"));
                        let _ = writeln!(
                            w,
                            "{},{},{},{},{},{},{},{},{},{},{}",
                            r.seq,
                            r.tunnel,
                            r.sched_ms,
                            u8::from(r.is_tail),
                            fmt_ms(r.tx_ns),
                            fmt_ms(r.rx_ns),
                            fmt_ms(r.final_ns),
                            rtt_s,
                            r.status,
                            r.dup,
                            r.reordered
                        );
                    }
                    if w.flush().is_ok() {
                        let _ = fs::rename(&tmp, &dst);
                    }
                }
            });
        }
    }

    stop_flag.store(true, Ordering::Relaxed);
    for t in rx_tasks {
        let _ = t.await;
    }
    let _ = http_task.await;

    let mut pw = BufWriter::new(File::create(out_dir.join("observer-probes.csv"))?);
    writeln!(
        pw,
        "seq,tunnel,sched_ms,is_tail,actual_tx_ms,rx_read_ms,final_ms,rtt_read_ms,status,dup,reordered"
    )?;
    for e in &plan {
        let r = &recs[&e.seq];
        let fmt_ms = |opt: Option<u64>| match opt {
            Some(ns) => format!("{:.3}", ns.saturating_sub(t0_ns) as f64 / 1e6),
            None => String::new(),
        };
        let rtt_s = r.rtt_ms.map_or_else(String::new, |v| format!("{v:.3}"));
        writeln!(
            pw,
            "{},{},{},{},{},{},{},{},{},{},{}",
            r.seq,
            r.tunnel,
            r.sched_ms,
            u8::from(r.is_tail),
            fmt_ms(r.tx_ns),
            fmt_ms(r.rx_ns),
            fmt_ms(r.final_ns),
            rtt_s,
            r.status,
            r.dup,
            r.reordered
        )?;
    }
    pw.flush()?;

    let mut ew = BufWriter::new(File::create(out_dir.join("observer-events.csv"))?);
    writeln!(ew, "mono_ns,t_before_ns,generation,tunnel,seq,stage")?;
    for (ns, tb, g, t, s, stg) in &event_rows {
        writeln!(ew, "{ns},{tb},{g},{t},{s},{stg}")?;
    }
    ew.flush()?;

    let clog_txt: Vec<String> = control_log
        .lock()
        .unwrap()
        .iter()
        .map(|(u, op)| format!("{{\"mono_us\":{u},\"cmd\":\"{}\"}}", escape_json(op)))
        .collect();
    fs::write(
        out_dir.join("observer-controls.json"),
        format!("[{}]", clog_txt.join(",")),
    )?;

    let st_g = state.lock().unwrap();
    let cpu_ms = read_proc_cpu_ms();
    let summary = format!(
        concat!(
            "{{\"run_id\":\"{}\",\"t0_mono_ns\":{},\"snapshot_requests\":{},\"snapshot_bytes\":{},",
            "\"push_events_sent\":{},\"push_events_bytes\":{},\"push_lagged\":{},",
            "\"push_no_receivers\":{},\"rx_chan_drops\":{},\"stale_gen_rx_rejected\":{},",
            "\"path_mismatch_rx_rejected\":{},\"monitor_record_rejected\":{},\"cpu_ms\":{:.3}}}"
        ),
        escape_json(&st_g.run_id),
        t0_ns,
        st_g.snapshot_requests,
        st_g.snapshot_bytes,
        st_g.push_events_sent,
        st_g.push_events_bytes,
        st_g.push_lagged,
        st_g.push_no_receivers,
        rx_chan_drops.load(Ordering::Relaxed),
        stale_gen_rx_rejected.load(Ordering::Relaxed),
        path_mismatch_rx_rejected.load(Ordering::Relaxed),
        st_g.monitor_record_rejected,
        cpu_ms,
    );
    fs::write(out_dir.join("observer-summary.json"), summary)?;
    Ok(())
}

fn extract_json_str<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":\"");
    let start = obj.find(&needle)? + needle.len();
    let end = obj[start..].find('"')? + start;
    Some(&obj[start..end])
}

fn extract_json_token<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":");
    let start = obj.find(&needle)? + needle.len();
    let rest = &obj[start..];
    let end = rest.find([',', '}', ']']).unwrap_or(rest.len());
    Some(rest[..end].trim())
}

struct ParsedPathSnap {
    path: u16,
    snap: Option<PathHealthSnapshot>,
    quality: Option<PathHealthQuality>,
    quality_scope_missing: bool,
}

fn parse_snapshot_response(
    body: &str,
    expected_req_id: u64,
    expected_n_dirs: usize,
) -> Option<Vec<ParsedPathSnap>> {
    let req_id: u64 = extract_json_token(body, "req_id")?.parse().ok()?;
    if req_id != expected_req_id {
        return None;
    }
    let arr_start = body.find("\"paths\":[")? + "\"paths\":[".len();
    let arr_end = body.rfind(']')?;
    let inner = &body[arr_start..arr_end];
    if inner.trim().is_empty() {
        return None;
    }
    let mut seen_paths = std::collections::HashSet::with_capacity(expected_n_dirs);
    let mut out = Vec::with_capacity(expected_n_dirs);
    for raw in inner.split("},{") {
        let obj = raw.trim().trim_start_matches('{').trim_end_matches('}');
        let run = extract_json_str(obj, "run")?.to_string();
        let observer = extract_json_str(obj, "observer_boot")?.to_string();
        let peer = extract_json_str(obj, "peer_boot")?.to_string();
        let generation: u64 = extract_json_token(obj, "generation")?.parse().ok()?;
        let path: u16 = extract_json_token(obj, "path")?.parse().ok()?;
        if usize::from(path) >= expected_n_dirs || !seen_paths.insert(path) {
            return None;
        }
        let binding: u64 = extract_json_token(obj, "binding_revision")?.parse().ok()?;
        let pub_id: u64 = extract_json_token(obj, "pub")?.parse().ok()?;
        let q_rev: u64 = extract_json_token(obj, "q_rev")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let q_id = extract_json_str(obj, "q_id").unwrap_or("").to_string();
        let q_source_is_measured = extract_json_str(obj, "q_source") == Some("measured");
        let q_started_us: u64 = extract_json_token(obj, "q_started_us")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let q_finished_us: u64 = extract_json_token(obj, "q_finished_us")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let q_until_us: u64 = extract_json_token(obj, "q_until_us")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let paired_complete = extract_json_token(obj, "paired_complete")? == "true";
        let delta_ms = match extract_json_token(obj, "delta_ms")? {
            "null" => None,
            v => Some(v.parse::<f64>().ok()?),
        };
        let scope = PathHealthScope {
            run,
            observer,
            peer,
            generation,
            binding,
            path,
        };
        // Build PathHealthQuality.scope STRICTLY from explicit q_* origin fields; NEVER copy `scope`!
        let (quality, quality_scope_missing) = if q_rev > 0 {
            let q_scope_opt = match (
                extract_json_str(obj, "q_run"),
                extract_json_str(obj, "q_observer_boot"),
                extract_json_str(obj, "q_peer_boot"),
                extract_json_token(obj, "q_generation").and_then(|v| v.parse::<u64>().ok()),
                extract_json_token(obj, "q_binding_revision").and_then(|v| v.parse::<u64>().ok()),
                extract_json_token(obj, "q_path").and_then(|v| v.parse::<u16>().ok()),
            ) {
                (Some(qr), Some(qob), Some(qpb), Some(qg), Some(qb), Some(qp))
                    if !qr.is_empty() && !qob.is_empty() && !qpb.is_empty() =>
                {
                    Some(PathHealthScope {
                        run: qr.to_string(),
                        observer: qob.to_string(),
                        peer: qpb.to_string(),
                        generation: qg,
                        binding: qb,
                        path: qp,
                    })
                }
                _ => None,
            };
            match q_scope_opt {
                Some(q_scope) => (
                    Some(PathHealthQuality {
                        scope: q_scope,
                        measurement_id: q_id,
                        is_measured: q_source_is_measured,
                        rev: q_rev,
                        started_us: q_started_us,
                        finished_us: q_finished_us,
                        until_us: q_until_us,
                        complete: paired_complete,
                        delta_ms,
                    }),
                    false,
                ),
                None => (None, true),
            }
        } else {
            (None, false)
        };
        let seq_tok = extract_json_token(obj, "seq")?;
        let age_tok = extract_json_token(obj, "age_us")?;
        let snap = if seq_tok == "null" || age_tok == "null" {
            None
        } else {
            let seq: u64 = seq_tok.parse().ok()?;
            let age_us: u64 = age_tok.parse().ok()?;
            let kind_s = extract_json_str(obj, "kind")?;
            let kind = match kind_s {
                "REPLIED" => PathHealthKind::Ok,
                "NO_REPLY" => PathHealthKind::Timeout,
                _ => PathHealthKind::Invalid,
            };
            let until_next_us = match extract_json_token(obj, "until_next_tx_us")? {
                "null" => None,
                v => Some(v.parse::<i64>().ok()?),
            };
            Some(PathHealthSnapshot {
                scope,
                req: req_id,
                pub_id,
                seq,
                age_us,
                until_next_us,
                kind,
            })
        };
        out.push(ParsedPathSnap {
            path,
            snap,
            quality,
            quality_scope_missing,
        });
    }
    if seen_paths.len() != expected_n_dirs {
        return None;
    }
    Some(out)
}

async fn fetch_snapshot(
    addr: SocketAddr,
    req_id: u64,
    timeout_ms: u64,
) -> io::Result<(u64, u64, usize, String)> {
    let req_us = monotonic_now_ns() / 1000;
    let res = tokio::time::timeout(Duration::from_millis(timeout_ms), async {
        let mut s = TcpStream::connect(addr).await?;
        let _ = s.set_nodelay(true);
        let req = format!(
            "GET /snapshot?req_id={req_id} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await?;
        let mut resp = Vec::with_capacity(2048);
        s.read_to_end(&mut resp).await?;
        Ok::<Vec<u8>, io::Error>(resp)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "snapshot timeout"))??;
    let recv_us = monotonic_now_ns() / 1000;
    let txt = String::from_utf8_lossy(&res);
    if !txt.starts_with("HTTP/1.1 200") {
        return Err(io::Error::other("non-200 snapshot"));
    }
    let (_, body) = txt
        .split_once("\r\n\r\n")
        .ok_or_else(|| io::Error::other("malformed http"))?;
    Ok((req_us, recv_us, res.len(), body.to_string()))
}

/// Parses trusted local binding from ONE single byte buffer (never reads file twice!).
/// Format (CSV): `epoch,path,run,observer_boot,peer_boot,generation,binding_rev,policy_until_us`
fn parse_trusted_bind_bytes(
    raw: &[u8],
    expected_n_dirs: usize,
) -> Option<Vec<(u64, PathHealthScope, u64)>> {
    let txt = std::str::from_utf8(raw).ok()?;
    let mut out = Vec::new();
    let mut seen_paths = std::collections::HashSet::new();
    for (idx, line) in txt.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || (idx == 0 && l.starts_with("epoch,")) {
            continue;
        }
        let p: Vec<&str> = l.split(',').collect();
        if p.len() < 8 {
            return None;
        }
        let epoch: u64 = p[0].parse().ok()?;
        let path_id: u16 = p[1].parse().ok()?;
        if usize::from(path_id) >= expected_n_dirs || !seen_paths.insert(path_id) {
            return None;
        }
        let generation: u64 = p[5].parse().ok()?;
        let binding: u64 = p[6].parse().ok()?;
        let policy_until_us: u64 = p[7].parse().ok()?;
        out.push((
            epoch,
            PathHealthScope {
                run: p[2].to_string(),
                observer: p[3].to_string(),
                peer: p[4].to_string(),
                generation,
                binding,
                path: path_id,
            },
            policy_until_us,
        ));
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

async fn run_consume(matches: &clap::ArgMatches) -> io::Result<()> {
    let target: SocketAddr = matches
        .get_one::<String>("target")
        .unwrap()
        .parse()
        .map_err(|_| io::Error::other("bad --target"))?;
    let mode = matches.get_one::<String>("mode").unwrap().clone();
    let duration_ms: u64 = matches
        .get_one::<String>("duration_ms")
        .unwrap()
        .parse()
        .map_err(|_| io::Error::other("bad --duration-ms"))?;
    let period_ms: u64 = matches
        .get_one::<String>("period_ms")
        .unwrap()
        .parse()
        .unwrap_or(100);
    let n_dirs: usize = matches
        .get_one::<String>("n_dirs")
        .unwrap()
        .parse()
        .unwrap_or(8);
    let error_us: u64 = matches
        .get_one::<String>("error_us")
        .unwrap()
        .parse()
        .unwrap_or(5_000);
    let bind_file = matches.get_one::<String>("bind_file").map(PathBuf::from);
    let run_id_arg = matches
        .get_one::<String>("run_id")
        .cloned()
        .unwrap_or_default();
    let obs_boots: Vec<String> = matches
        .get_one::<String>("observer_boots")
        .map(|s| s.split(',').map(String::from).collect())
        .unwrap_or_default();
    let peer_boots: Vec<String> = matches
        .get_one::<String>("peer_boots")
        .map(|s| s.split(',').map(String::from).collect())
        .unwrap_or_default();
    let policy_ttl_ms: u64 = matches
        .get_one::<String>("policy_ttl_ms")
        .unwrap()
        .parse()
        .unwrap_or(0);
    let policy_path_idx: usize = matches
        .get_one::<String>("policy_path_idx")
        .unwrap()
        .parse()
        .unwrap_or(0);
    let out_prefix = PathBuf::from(matches.get_one::<String>("out_prefix").unwrap());
    if let Some(parent) = out_prefix.parent() {
        fs::create_dir_all(parent)?;
    }

    let t_start = Instant::now();
    let t_start_us = monotonic_now_ns() / 1000;
    let end_inst = t_start + Duration::from_millis(duration_ms);
    let pinned_policy_until_us = if policy_ttl_ms > 0 {
        t_start_us.saturating_add(policy_ttl_ms * 1000)
    } else {
        u64::MAX / 2
    };

    // Initialize trusted local scopes (NEVER modified by incoming snapshots!)
    let mut ind_guard: Vec<PathHealthIndicator> =
        (0..n_dirs).map(|_| PathHealthIndicator::new()).collect();
    let mut ind_ttl: Vec<PathHealthIndicator> =
        (0..n_dirs).map(|_| PathHealthIndicator::new()).collect();
    let mut last_bind_bytes: Option<Vec<u8>> = None;

    if let Some(ref bf) = bind_file {
        if let Ok(raw) = fs::read(bf)
            && let Some(entries) = parse_trusted_bind_bytes(&raw, n_dirs)
        {
            for (ep, sc, p_until) in entries {
                let d = sc.path as usize;
                if d < n_dirs {
                    ind_guard[d].bind(t_start_us, ep, sc.clone(), p_until);
                    ind_ttl[d].bind(t_start_us, ep, sc, p_until);
                }
            }
            last_bind_bytes = Some(raw);
        }
    } else {
        for d in 0..n_dirs {
            let sc = PathHealthScope {
                run: run_id_arg.clone(),
                observer: obs_boots
                    .get(d)
                    .cloned()
                    .unwrap_or_else(|| format!("obs{d}")),
                peer: peer_boots
                    .get(d)
                    .cloned()
                    .unwrap_or_else(|| format!("peer{d}")),
                generation: 1,
                binding: 1,
                path: d as u16,
            };
            let p_until = if d == policy_path_idx {
                pinned_policy_until_us
            } else {
                u64::MAX / 2
            };
            ind_guard[d].bind(t_start_us, 1, sc.clone(), p_until);
            ind_ttl[d].bind(t_start_us, 1, sc, p_until);
        }
    }

    struct TransRow {
        decision_id: u64,
        mono_us: u64,
        path: usize,
        policy_mode: &'static str,
        from_state: &'static str,
        to_state: &'static str,
        policy_ok: bool,
        avail_ok: bool,
        quality_ok: bool,
        policy_until_us: u64,
        quality_until_us: u64,
        ttl_at_us: i128,
        guard_at_us: i128,
    }
    struct ReqRow {
        req_id: u64,
        req_us: u64,
        recv_us: u64,
        apply_us: u64,
        dur_us: u64,
        bytes: usize,
        ok: bool,
        trigger: &'static str,
        reject_reason: String,
    }
    let init_comp = PathHealthComponents {
        overall: PathHealthState::Unknown,
        policy_ok: false,
        avail_ok: false,
        quality_ok: false,
    };
    let mut last_comp_guard: Vec<PathHealthComponents> = vec![init_comp; n_dirs];
    let mut last_comp_ttl: Vec<PathHealthComponents> = vec![init_comp; n_dirs];
    let mut decision_seq = 0u64;
    let mut req_rows: Vec<ReqRow> = Vec::new();
    let mut trans_rows: Vec<TransRow> = Vec::new();
    let mut reject_counts: HashMap<&'static str, u64> = HashMap::new();

    let mut req_seq = 0u64;
    let mut bytes_rx = 0usize;
    let mut push_msgs = 0u64;
    let mut missed_polls = 0u64;
    let mut snapshot_errors = 0u64;
    let mut apply_accepted = 0u64;
    let mut apply_rejected = 0u64;

    // Decoupled background HTTP fetcher (bounded concurrency = 1):
    // Main loop NEVER blocks on HTTP I/O, so exact-deadline timers & policy expiry run with zero stall!
    let (fetch_req_tx, mut fetch_req_rx) = tokio::sync::mpsc::channel::<(u64, &'static str)>(4);
    let (fetch_res_tx, mut fetch_res_rx) =
        tokio::sync::mpsc::channel::<(u64, &'static str, io::Result<(u64, u64, usize, String)>)>(4);
    let stop_all = Arc::new(AtomicBool::new(false));
    let stop_fetch = stop_all.clone();
    let fetch_task = tokio::spawn(async move {
        while !stop_fetch.load(Ordering::Relaxed) {
            tokio::select! {
                Some((rid, trig)) = fetch_req_rx.recv() => {
                    let res = fetch_snapshot(target, rid, 1000).await;
                    let _ = fetch_res_tx.send((rid, trig, res)).await;
                }
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
    });

    // Optional event-stream subscriber task
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel::<&'static str>(64);
    let bg_push_bytes = Arc::new(AtomicU64::new(0));
    let bg_reconn = Arc::new(AtomicU64::new(0));
    let bg_ev_drops = Arc::new(AtomicU64::new(0));
    let ready_path = PathBuf::from(format!("{}.ready", out_prefix.display()));
    if mode != "event" {
        let _ = fs::write(
            &ready_path,
            format!("{{\"ready_mono_us\":{t_start_us},\"mode\":\"poll\"}}\n"),
        );
    }
    let sub_task = if mode == "event" {
        let stop_bg = stop_all.clone();
        let bg_pb = bg_push_bytes.clone();
        let bg_rc = bg_reconn.clone();
        let bg_ed = bg_ev_drops.clone();
        let rp = ready_path.clone();
        Some(tokio::spawn(async move {
            let mut first = true;
            let mut wrote_ready = false;
            while !stop_bg.load(Ordering::Relaxed) {
                if !first {
                    bg_rc.fetch_add(1, Ordering::Relaxed);
                }
                first = false;
                if let Ok(mut stream) = TcpStream::connect(target).await {
                    let _ = stream.set_nodelay(true);
                    let req =
                        "GET /events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
                    if stream.write_all(req.as_bytes()).await.is_err() {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                    if !wrote_ready {
                        wrote_ready = true;
                        let r_us = monotonic_now_ns() / 1000;
                        let _ = fs::write(
                            &rp,
                            format!("{{\"ready_mono_us\":{r_us},\"mode\":\"event\"}}\n"),
                        );
                    }
                    if ev_tx.try_send("resync").is_err() {
                        bg_ed.fetch_add(1, Ordering::Relaxed);
                    }
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        tokio::select! {
                            r = reader.read_line(&mut line) => match r {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    bg_pb.fetch_add(n as u64, Ordering::Relaxed);
                                    if line.starts_with("data:") && ev_tx.try_send("push").is_err() {
                                        bg_ed.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            },
                            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                                if stop_bg.load(Ordering::Relaxed) { break; }
                            }
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }))
    } else {
        None
    };

    let mut fetch_in_flight = false;
    let mut queued_trigger: Option<&'static str> = None;
    let mut last_ev_drops_seen = 0u64;
    let mut next_poll = t_start;

    let eval_all = |now_us: u64,
                    ig: &mut [PathHealthIndicator],
                    it: &mut [PathHealthIndicator],
                    lg: &mut [PathHealthComponents],
                    lt: &mut [PathHealthComponents],
                    dseq: &mut u64,
                    trows: &mut Vec<TransRow>| {
        for d in 0..n_dirs {
            let cg = ig[d].read_components(now_us, true);
            let ct = it[d].read_components(now_us, false);
            if cg != lg[d] {
                *dseq += 1;
                trows.push(TransRow {
                    decision_id: *dseq,
                    mono_us: now_us,
                    path: d,
                    policy_mode: "early_guard",
                    from_state: lg[d].overall.as_str(),
                    to_state: cg.overall.as_str(),
                    policy_ok: cg.policy_ok,
                    avail_ok: cg.avail_ok,
                    quality_ok: cg.quality_ok,
                    policy_until_us: ig[d].policy_until_us(),
                    quality_until_us: ig[d].quality_until_us(),
                    ttl_at_us: ig[d].ttl_at_us(),
                    guard_at_us: ig[d].guard_at_us(),
                });
                lg[d] = cg;
            }
            if ct != lt[d] {
                *dseq += 1;
                trows.push(TransRow {
                    decision_id: *dseq,
                    mono_us: now_us,
                    path: d,
                    policy_mode: "ttl_only",
                    from_state: lt[d].overall.as_str(),
                    to_state: ct.overall.as_str(),
                    policy_ok: ct.policy_ok,
                    avail_ok: ct.avail_ok,
                    quality_ok: ct.quality_ok,
                    policy_until_us: it[d].policy_until_us(),
                    quality_until_us: it[d].quality_until_us(),
                    ttl_at_us: it[d].ttl_at_us(),
                    guard_at_us: it[d].guard_at_us(),
                });
                lt[d] = ct;
            }
        }
    };

    while Instant::now() < end_inst {
        // Reload trusted local binding file from ONE single validated buffer (only advance
        // last_bind_bytes AFTER valid parse so transient corruption retries cleanly!).
        if let Some(ref bf) = bind_file
            && let Ok(raw) = fs::read(bf)
            && last_bind_bytes.as_deref() != Some(raw.as_slice())
            && let Some(entries) = parse_trusted_bind_bytes(&raw, n_dirs)
        {
            let now_us = monotonic_now_ns() / 1000;
            for (ep, sc, p_until) in entries {
                let d = sc.path as usize;
                if d < n_dirs {
                    ind_guard[d].bind(now_us, ep, sc.clone(), p_until);
                    ind_ttl[d].bind(now_us, ep, sc, p_until);
                }
            }
            last_bind_bytes = Some(raw);
        }

        let now_us = monotonic_now_ns() / 1000;
        eval_all(
            now_us,
            &mut ind_guard,
            &mut ind_ttl,
            &mut last_comp_guard,
            &mut last_comp_ttl,
            &mut decision_seq,
            &mut trans_rows,
        );

        // Bounded resync if local push channel overflowed while busy
        let cur_ev_drops = bg_ev_drops.load(Ordering::Relaxed);
        if cur_ev_drops > last_ev_drops_seen {
            last_ev_drops_seen = cur_ev_drops;
            if !fetch_in_flight {
                req_seq += 1;
                let r_us = monotonic_now_ns() / 1000;
                for d in 0..n_dirs {
                    ind_guard[d].request(r_us, req_seq);
                    ind_ttl[d].request(r_us, req_seq);
                }
                if fetch_req_tx.try_send((req_seq, "drop_resync")).is_ok() {
                    fetch_in_flight = true;
                }
            } else {
                queued_trigger = Some("drop_resync");
            }
        }

        // Compute EXACT next deadline across all indicators so expiry wakes immediately (not 10ms late!)
        let mut wake_in_us = 10_000u64;
        for ind in ind_guard.iter().take(n_dirs) {
            if let Some(dl_us) = ind.next_deadline_us(now_us) {
                wake_in_us = wake_in_us.min(dl_us.saturating_sub(now_us));
            }
        }
        let mut next_wake =
            (Instant::now() + Duration::from_micros(wake_in_us.max(200))).min(end_inst);
        if mode == "poll" {
            next_wake = next_wake.min(next_poll);
        }

        tokio::select! {
            _ = tokio::time::sleep_until(next_wake) => {
                if mode == "poll" && Instant::now() >= next_poll {
                    let overdue = Instant::now().saturating_duration_since(next_poll).as_millis() as u64;
                    if overdue >= period_ms {
                        missed_polls += overdue / period_ms;
                    }
                    next_poll += Duration::from_millis(period_ms * (1 + overdue / period_ms));
                    if !fetch_in_flight {
                        req_seq += 1;
                        let r_us = monotonic_now_ns() / 1000;
                        for d in 0..n_dirs {
                            ind_guard[d].request(r_us, req_seq);
                            ind_ttl[d].request(r_us, req_seq);
                        }
                        if fetch_req_tx.try_send((req_seq, "poll")).is_ok() {
                            fetch_in_flight = true;
                        }
                    } else {
                        missed_polls += 1;
                    }
                }
            }
            Some(trig) = ev_rx.recv(), if mode == "event" => {
                if trig == "push" { push_msgs += 1; }
                while ev_rx.try_recv().is_ok() {
                    push_msgs += 1;
                }
                if !fetch_in_flight {
                    req_seq += 1;
                    let r_us = monotonic_now_ns() / 1000;
                    for d in 0..n_dirs {
                        ind_guard[d].request(r_us, req_seq);
                        ind_ttl[d].request(r_us, req_seq);
                    }
                    if fetch_req_tx.try_send((req_seq, trig)).is_ok() {
                        fetch_in_flight = true;
                    }
                } else {
                    queued_trigger = Some(trig);
                }
            }
            Some((rid, trig, res)) = fetch_res_rx.recv() => {
                fetch_in_flight = false;
                // Sample monotonic time on the main consumer task so cross-task scheduling
                // jitter between fetch_task's recv_us and eval_all's now_us NEVER triggers a
                // false clock-rollback denial inside PathHealthIndicator::clock().
                let apply_us = monotonic_now_ns() / 1000;
                match res {
                    Ok((req_us, recv_us, nbytes, body)) => {
                        bytes_rx += nbytes;
                        let parsed = parse_snapshot_response(&body, rid, n_dirs);
                        let ok = parsed.is_some();
                        let mut first_rej = String::new();
                        if let Some(items) = parsed {
                            for item in items {
                                let d = usize::from(item.path);
                                if d >= n_dirs { continue; }
                                // Validate request binding BEFORE applying independent quality update!
                                if item.quality_scope_missing {
                                    *reject_counts.entry("missing_quality_scope").or_insert(0) += 1;
                                } else if let Some(q) = item.quality
                                    && ind_guard[d].has_pending_request(rid)
                                {
                                    if let Err(qr) = ind_guard[d].quality_checked(apply_us, q.clone()) {
                                        *reject_counts.entry(qr).or_insert(0) += 1;
                                    }
                                    let _ = ind_ttl[d].quality_checked(apply_us, q);
                                }
                                if let Some(sn) = item.snap {
                                    match ind_guard[d].apply_checked(apply_us, rid, sn.clone(), error_us) {
                                        Ok(()) => apply_accepted += 1,
                                        Err(reason) => {
                                            apply_rejected += 1;
                                            *reject_counts.entry(reason).or_insert(0) += 1;
                                            if first_rej.is_empty() {
                                                first_rej = reason.to_string();
                                            }
                                        }
                                    }
                                    let _ = ind_ttl[d].apply_checked(apply_us, rid, sn, error_us);
                                }
                            }
                        } else {
                            apply_rejected += 1;
                            *reject_counts.entry("malformed_or_req_mismatch").or_insert(0) += 1;
                            first_rej = "malformed_or_req_mismatch".to_string();
                        }
                        req_rows.push(ReqRow {
                            req_id: rid,
                            req_us,
                            recv_us,
                            apply_us,
                            dur_us: recv_us.saturating_sub(req_us),
                            bytes: nbytes,
                            ok,
                            trigger: trig,
                            reject_reason: first_rej,
                        });
                    }
                    Err(_) => {
                        snapshot_errors += 1;
                        *reject_counts.entry("fetch_err").or_insert(0) += 1;
                        req_rows.push(ReqRow {
                            req_id: rid,
                            req_us: apply_us,
                            recv_us: apply_us,
                            apply_us,
                            dur_us: 0,
                            bytes: 0,
                            ok: false,
                            trigger: "fetch_err",
                            reject_reason: "fetch_err".to_string(),
                        });
                    }
                }
                if let Some(qt) = queued_trigger.take() {
                    req_seq += 1;
                    let r_us = monotonic_now_ns() / 1000;
                    for d in 0..n_dirs {
                        ind_guard[d].request(r_us, req_seq);
                        ind_ttl[d].request(r_us, req_seq);
                    }
                    if fetch_req_tx.try_send((req_seq, qt)).is_ok() {
                        fetch_in_flight = true;
                    }
                }
            }
        }
    }

    stop_all.store(true, Ordering::Relaxed);
    let _ = fetch_task.await;
    if let Some(st) = sub_task {
        let _ = st.await;
    }
    bytes_rx += bg_push_bytes.load(Ordering::Relaxed) as usize;
    let push_reconnects = bg_reconn.load(Ordering::Relaxed);

    let req_csv = format!("{}-requests.csv", out_prefix.display());
    let mut rw = BufWriter::new(File::create(&req_csv)?);
    writeln!(
        rw,
        "req_id,req_us,recv_us,apply_us,dur_us,bytes,ok,trigger,reject_reason"
    )?;
    for r in &req_rows {
        writeln!(
            rw,
            "{},{},{},{},{},{},{},{},{}",
            r.req_id,
            r.req_us,
            r.recv_us,
            r.apply_us,
            r.dur_us,
            r.bytes,
            r.ok,
            r.trigger,
            r.reject_reason
        )?;
    }
    rw.flush()?;

    let tr_csv = format!("{}-transitions.csv", out_prefix.display());
    let mut tw = BufWriter::new(File::create(&tr_csv)?);
    writeln!(
        tw,
        "decision_id,mono_us,path,policy_mode,from_state,to_state,policy_ok,avail_ok,quality_ok,policy_until_us,quality_until_us,ttl_at_us,guard_at_us"
    )?;
    for r in &trans_rows {
        writeln!(
            tw,
            "{},{},{},{},{},{},{},{},{},{},{},{},{}",
            r.decision_id,
            r.mono_us,
            r.path,
            r.policy_mode,
            r.from_state,
            r.to_state,
            u8::from(r.policy_ok),
            u8::from(r.avail_ok),
            u8::from(r.quality_ok),
            r.policy_until_us,
            r.quality_until_us,
            r.ttl_at_us,
            r.guard_at_us
        )?;
    }
    tw.flush()?;

    let rej_json: Vec<String> = reject_counts
        .iter()
        .map(|(k, v)| format!("\"{k}\":{v}"))
        .collect();
    let cpu_ms = read_proc_cpu_ms();
    let sum_json = format!(
        concat!(
            "{{\"mode\":\"{}\",\"requests\":{},\"snapshot_errors\":{},\"apply_accepted\":{},",
            "\"apply_rejected\":{},\"reject_counts\":{{{}}},\"bytes_rx\":{},\"push_msgs\":{},",
            "\"push_reconnects\":{},\"ev_chan_drops\":{},\"missed_polls\":{},\"transitions\":{},\"cpu_ms\":{:.3}}}"
        ),
        escape_json(&mode),
        req_rows.len(),
        snapshot_errors,
        apply_accepted,
        apply_rejected,
        rej_json.join(","),
        bytes_rx,
        push_msgs,
        push_reconnects,
        bg_ev_drops.load(Ordering::Relaxed),
        missed_polls,
        trans_rows.len(),
        cpu_ms,
    );
    fs::write(format!("{}-summary.json", out_prefix.display()), sum_json)?;
    Ok(())
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let matches = Command::new("wytunnel_observer")
        .subcommand_required(true)
        .subcommand(
            Command::new("serve")
                .arg(Arg::new("listen").long("listen").required(true))
                .arg(Arg::new("run_id").long("run-id").required(true))
                .arg(Arg::new("run_hash").long("run-hash").required(true))
                .arg(Arg::new("n_dirs").long("n-dirs").default_value("8"))
                .arg(Arg::new("plan_csv").long("plan-csv").required(true))
                .arg(Arg::new("out_dir").long("out-dir").required(true))
                .arg(Arg::new("horizon_ms").long("horizon-ms").required(true))
                .arg(Arg::new("tail_ms").long("tail-ms").default_value("15000"))
                .arg(
                    Arg::new("subnet_prefix")
                        .long("subnet-prefix")
                        .default_value("10.246"),
                )
                .arg(
                    Arg::new("echo_port")
                        .long("echo-port")
                        .default_value("49960"),
                )
                .arg(
                    Arg::new("observer_boots")
                        .long("observer-boots")
                        .default_value(""),
                )
                .arg(Arg::new("peer_boots").long("peer-boots").default_value(""))
                .arg(
                    Arg::new("start_delay_ms")
                        .long("start-delay-ms")
                        .default_value("1000"),
                )
                .arg(Arg::new("half_export_seq").long("half-export-seq"))
                .arg(Arg::new("half_export_path").long("half-export-path"))
                .arg(
                    Arg::new("enable_control")
                        .long("enable-control")
                        .action(ArgAction::SetTrue)
                        .help(
                            "Enable local-only diagnostic /control endpoint (disabled by default)",
                        ),
                ),
        )
        .subcommand(
            Command::new("consume")
                .arg(Arg::new("target").long("target").required(true))
                .arg(Arg::new("mode").long("mode").required(true))
                .arg(Arg::new("duration_ms").long("duration-ms").required(true))
                .arg(Arg::new("period_ms").long("period-ms").default_value("100"))
                .arg(Arg::new("n_dirs").long("n-dirs").default_value("8"))
                .arg(Arg::new("error_us").long("error-us").default_value("5000"))
                .arg(Arg::new("bind_file").long("bind-file"))
                .arg(Arg::new("run_id").long("run-id").default_value(""))
                .arg(
                    Arg::new("observer_boots")
                        .long("observer-boots")
                        .default_value(""),
                )
                .arg(Arg::new("peer_boots").long("peer-boots").default_value(""))
                .arg(
                    Arg::new("policy_ttl_ms")
                        .long("policy-ttl-ms")
                        .default_value("0"),
                )
                .arg(
                    Arg::new("policy_path_idx")
                        .long("policy-path-idx")
                        .default_value("0"),
                )
                .arg(Arg::new("out_prefix").long("out-prefix").required(true)),
        )
        .get_matches();

    match matches.subcommand() {
        Some(("serve", m)) => run_serve(m).await,
        Some(("consume", m)) => run_consume(m).await,
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lab43_single_buffer_bind_parse_and_snapshot_provenance() {
        // Valid 2-path bind buffer
        let ok_csv =
            b"epoch,path,run,observer_boot,peer_boot,generation,binding_rev,policy_until_us\n\
                       1,0,r1,ob0,pb0,1,1,999999\n\
                       1,1,r1,ob1,pb1,1,1,999999\n";
        let parsed = parse_trusted_bind_bytes(ok_csv, 2).unwrap();
        assert_eq!(parsed.len(), 2);
        // Corrupt truncated line -> None (never advances last_bind_bytes!)
        assert!(parse_trusted_bind_bytes(b"epoch,path\n1,0,r1\n", 2).is_none());
        // Duplicate path -> None
        let dup_csv =
            b"epoch,path,run,observer_boot,peer_boot,generation,binding_rev,policy_until_us\n\
                        1,0,r1,ob0,pb0,1,1,999999\n\
                        1,0,r1,ob0,pb0,1,1,999999\n";
        assert!(parse_trusted_bind_bytes(dup_csv, 2).is_none());
        // Out-of-range path -> None
        let oor_csv = b"1,2,r1,ob2,pb2,1,1,999999\n";
        assert!(parse_trusted_bind_bytes(oor_csv, 2).is_none());

        // Snapshot provenance preserves EXPLICIT q_* origin scope independently of path scope!
        let body = r#"{"req_id":7,"created_mono_ns":5000000,"paths":[{"run":"r1","observer_boot":"ob0","peer_boot":"pb0","generation":1,"path":0,"binding_revision":1,"pub":1,"seq":0,"kind":"REPLIED","age_us":40000,"until_next_tx_us":2400000,"q_rev":1,"q_id":"m43","q_source":"measured","q_run":"r1","q_observer_boot":"ob0","q_peer_boot":"pb0","q_generation":1,"q_path":0,"q_binding_revision":1,"q_started_us":1000,"q_finished_us":2000,"q_until_us":888888,"delta_ms":0.450,"paired_complete":true}]}"#;
        let items = parse_snapshot_response(body, 7, 1).unwrap();
        let q = items[0].quality.as_ref().unwrap();
        assert!(!items[0].quality_scope_missing);
        assert_eq!(q.measurement_id, "m43");
        assert!(q.is_measured);
        assert_eq!(q.scope.generation, 1);
        assert_eq!(q.scope.path, 0);
        assert_eq!(q.started_us, 1000);
        assert_eq!(q.finished_us, 2000);
        assert_eq!(q.until_us, 888_888);
        assert!(parse_snapshot_response(body, 8, 1).is_none()); // req_id mismatch!

        // Missing q_* origin scope fields -> quality_scope_missing=true (NEVER backfilled from path!)
        let body_no_qscope = r#"{"req_id":7,"created_mono_ns":5000000,"paths":[{"run":"r1","observer_boot":"ob0","peer_boot":"pb0","generation":1,"path":0,"binding_revision":1,"pub":1,"seq":0,"kind":"REPLIED","age_us":40000,"until_next_tx_us":2400000,"q_rev":1,"q_id":"m44","q_source":"measured","q_run":null,"q_observer_boot":null,"q_peer_boot":null,"q_generation":null,"q_path":null,"q_binding_revision":null,"q_started_us":1000,"q_finished_us":2000,"q_until_us":888888,"delta_ms":0.450,"paired_complete":true}]}"#;
        let items_missing = parse_snapshot_response(body_no_qscope, 7, 1).unwrap();
        assert!(items_missing[0].quality.is_none());
        assert!(items_missing[0].quality_scope_missing);

        // Mismatched q_generation (2 vs path generation 1) preserved verbatim so indicator rejects it!
        let body_mismatch = body.replace("\"q_generation\":1", "\"q_generation\":2");
        let items_mis = parse_snapshot_response(&body_mismatch, 7, 1).unwrap();
        assert_eq!(items_mis[0].quality.as_ref().unwrap().scope.generation, 2);

        // Unknown q_source -> is_measured = false!
        let body_unk = body.replace("\"q_source\":\"measured\"", "\"q_source\":\"unknown_src\"");
        let items_unk = parse_snapshot_response(&body_unk, 7, 1).unwrap();
        assert!(!items_unk[0].quality.as_ref().unwrap().is_measured);
    }
}
