//! Lab 41 read-only Rust observer and independent consumer binary (`wytunnel_observer`).
//!
//! Strictly test/observation only — never modifies user routes, policies, or production state.
//! - `serve`: executes a verified probe plan over N logical L3 tunnels on one local monotonic clock,
//!   maintains real Rust [`PathMonitor`] instances, and serves an uncached request-bound read-only
//!   HTTP `/snapshot?req_id=<u64>` plus a bounded push `/events` stream and local lab `/control`.
//! - `consume`: runs an independent Rust consumer using [`DualHorizonIndicator`] (`reference41.py`
//!   semantics) in either `--mode poll` (fixed start-to-start period, concurrency=1) or `--mode event`
//!   (subscribes to `/events`, fetches a fresh request-bound `/snapshot?req_id=<u64>` on every push
//!   and on reconnect, and enforces local 10ms timers even with zero updates).

use clap::{Arg, Command};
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
    DualHorizonIndicator, INDICATOR_DEADLINE_US, IndicatorKind, IndicatorScope, IndicatorSnapshot,
    IndicatorState, PathMonitor, PathScope, ProbeKind, monotonic_now_ns,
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
    paired_complete: bool,
    delta_ms: Option<f64>,
    valid_until_ns: u64,
}

struct PathRuntime {
    tunnel: u16,
    monitor: PathMonitor,
    observer_boot: String,
    peer_boot: String,
    generation: u64,
    binding_revision: u64,
    pub_id: u64,
    last_seq: u64,
    last_kind: IndicatorKind,
    last_tx_ns: Option<u64>,
    last_final_ns: Option<u64>,
    next_sched_ns: Option<u64>,
    quality: QualityState,
}

struct ObserverState {
    run_id: String,
    publish_paused: bool,
    paths: Vec<PathRuntime>,
    push_drop_gen: u64,
    snapshot_requests: u64,
    snapshot_bytes: u64,
    push_events_sent: u64,
    push_events_bytes: u64,
    push_lagged: u64,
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
        let delta_json = match p.quality.delta_ms {
            Some(d) if d.is_finite() => format!("{d:.3}"),
            _ => "null".to_string(),
        };
        let q_left_json = if p.quality.valid_until_ns > now_ns {
            format!("{}", (p.quality.valid_until_ns - now_ns) / 1000)
        } else {
            "0".to_string()
        };
        items.push(format!(
            concat!(
                "{{\"run\":\"{}\",\"observer_boot\":\"{}\",\"peer_boot\":\"{}\",",
                "\"generation\":{},\"path\":{},\"binding_revision\":{},",
                "\"pub\":{},\"seq\":{},\"kind\":\"{}\",\"age_us\":{},",
                "\"until_next_tx_us\":{},\"delta_ms\":{},\"paired_complete\":{},\"quality_left_us\":{}}}"
            ),
            escape_json(&st.run_id),
            escape_json(&p.observer_boot),
            escape_json(&p.peer_boot),
            p.generation,
            p.tunnel,
            p.binding_revision,
            p.pub_id,
            p.last_seq,
            p.last_kind.as_str(),
            age_json,
            until_next_json,
            delta_json,
            p.quality.paired_complete,
            q_left_json,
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

    fs::create_dir_all(&out_dir)?;
    let plan = load_plan_csv(&plan_path)?;

    // Build per-tunnel scheduled timestamps so `until_next_tx_us` comes strictly from the verified plan!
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
            last_seq: 0,
            last_kind: IndicatorKind::Invalid,
            last_tx_ns: None,
            last_final_ns: None,
            next_sched_ns: None,
            quality: QualityState {
                paired_complete: false,
                delta_ms: None,
                valid_until_ns: 0,
            },
        });
    }

    let state = Arc::new(Mutex::new(ObserverState {
        run_id: run_id.clone(),
        publish_paused: false,
        paths,
        push_drop_gen: 0,
        snapshot_requests: 0,
        snapshot_bytes: 0,
        push_events_sent: 0,
        push_events_bytes: 0,
        push_lagged: 0,
    }));
    let (push_tx, _) = broadcast::channel::<String>(256);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let inject_skip_path = Arc::new(AtomicU64::new(u64::MAX));

    // HTTP /snapshot, /events, /control server
    let listener = TcpListener::bind(listen).await?;
    let srv_state = state.clone();
    let srv_push = push_tx.clone();
    let srv_stop = stop_flag.clone();
    let srv_skip = inject_skip_path.clone();

    let http_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                acc = listener.accept() => {
                    let Ok((mut stream, _)) = acc else { break; };
                    let st = srv_state.clone();
                    let ptx = srv_push.clone();
                    let stop = srv_stop.clone();
                    let skip_atom = srv_skip.clone();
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
                            let now_ns = monotonic_now_ns();
                            let body = {
                                let mut g = st.lock().unwrap();
                                if g.publish_paused {
                                    // Publish pause: source stalls / returns 503 so consumer cannot refresh!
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
                                            let paused = st.lock().unwrap().publish_paused;
                                            if paused { continue; }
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
                            let op = parse_query_str(path, "op").unwrap_or("");
                            let p_idx = parse_query_u64(path, "path").unwrap_or(0) as usize;
                            let mut msg = "ok".to_string();
                            {
                                let mut g = st.lock().unwrap();
                                match op {
                                    "pause_publish" => g.publish_paused = true,
                                    "resume_publish" => g.publish_paused = false,
                                    "drop_push" => g.push_drop_gen += 1,
                                    "inject_local_skip" => {
                                        skip_atom.store(p_idx as u64, Ordering::Relaxed);
                                    }
                                    "set_quality" => {
                                        let delta: Option<f64> = parse_query_str(path, "delta_ms").and_then(|v| v.parse().ok());
                                        let complete = parse_query_str(path, "complete").is_some_and(|v| v == "1" || v == "true");
                                        let ttl_ms = parse_query_u64(path, "ttl_ms").unwrap_or(60_000);
                                        let now_ns = monotonic_now_ns();
                                        if let Some(pr) = g.paths.get_mut(p_idx) {
                                            pr.quality = QualityState {
                                                paired_complete: complete,
                                                delta_ms: delta,
                                                valid_until_ns: now_ns.saturating_add(ttl_ms * 1_000_000),
                                            };
                                        }
                                    }
                                    "update_boot" => {
                                        let run_id_c = g.run_id.clone();
                                        if let Some(pr) = g.paths.get_mut(p_idx) {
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
                                            pr.last_kind = IndicatorKind::Invalid;
                                            pr.last_tx_ns = None;
                                            pr.last_final_ns = None;
                                        }
                                    }
                                    "shutdown" => stop.store(true, Ordering::Relaxed),
                                    _ => msg = "unknown_op".to_string(),
                                }
                            }
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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

    // Bind N UDP probe sockets (one per logical L3 tunnel)
    let mut socks = Vec::with_capacity(n_dirs);
    for d in 0..n_dirs {
        let local_addr = format!("{subnet_prefix}.{d}.1:0");
        let peer_addr: SocketAddr = format!("{subnet_prefix}.{d}.2:{echo_port}")
            .parse()
            .map_err(|_| io::Error::other("bad peer addr"))?;
        let sock = Arc::new(UdpSocket::bind(&local_addr).await?);
        socks.push((sock, peer_addr));
    }

    // Signal readiness to harness
    println!("READY listen={listen} n_dirs={n_dirs} plan={}", plan.len());

    let t0_inst = Instant::now() + Duration::from_millis(start_delay_ms);
    let t0_ns = monotonic_now_ns() + start_delay_ms * 1_000_000;

    // Pre-populate first scheduled TX for each tunnel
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
    let mut pending_rx: HashMap<u64, (u16, u64, u64)> = HashMap::new(); // seq -> (tun, tx_ns, deadline_ns)
    let mut last_rx_by_tun: Vec<Option<u64>> = vec![None; n_dirs];
    let mut event_rows: Vec<(u64, u64, u16, u64, &'static str)> =
        Vec::with_capacity(plan.len() * 4);

    for e in &plan {
        recs.insert(
            e.seq,
            ProbeRec {
                seq: e.seq,
                tunnel: e.tunnel,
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
        event_rows.push((t0_ns, 1, e.tunnel, e.seq, "planned"));
    }

    // Spawn per-tunnel UDP receiver forwarding replies to central mpsc
    let (rx_tx, mut rx_rx) = tokio::sync::mpsc::channel::<(u16, u64, u64, u32)>(4096);
    let mut rx_tasks = Vec::with_capacity(n_dirs);
    for (d, (sock, peer_addr)) in socks.iter().enumerate() {
        let s = sock.clone();
        let peer = *peer_addr;
        let out_tx = rx_tx.clone();
        let stop = stop_flag.clone();
        rx_tasks.push(tokio::spawn(async move {
            let mut b = [0u8; 512];
            loop {
                tokio::select! {
                    r = s.recv_from(&mut b) => match r {
                        Ok((n, addr)) => {
                            let now_ns = monotonic_now_ns();
                            if addr == peer && n >= 16 && &b[..4] == b"W41P" {
                                let rh = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
                                let tun = u16::from_be_bytes([b[10], b[11]]);
                                let seq = u32::from_be_bytes([b[12], b[13], b[14], b[15]]) as u64;
                                if rh == run_hash && tun == d as u16 {
                                    let _ = out_tx.try_send((tun, seq, now_ns, rh));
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
                        seq: u64,
                        kind: IndicatorKind,
                        tx_ns: u64,
                        final_ns: u64,
                        next_sched: Option<u64>| {
        let mut g = st_arc.lock().unwrap();
        let run_id_s = g.run_id.clone();
        let pr = &mut g.paths[tun as usize];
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
        let _ = pr.monitor.record(&ps, seq, pk, start_ms, end_ms);
        pr.pub_id += 1;
        pr.last_seq = seq;
        pr.last_kind = kind;
        pr.last_tx_ns = Some(tx_ns);
        pr.last_final_ns = Some(final_ns);
        pr.next_sched_ns = next_sched;
        let ev = format!(
            "data: {{\"pub\":{},\"path\":{},\"seq\":{},\"kind\":\"{}\"}}\n\n",
            pr.pub_id,
            tun,
            seq,
            kind.as_str()
        );
        let _ = ptx.send(ev);
    };

    while Instant::now() < end_inst && !stop_flag.load(Ordering::Relaxed) {
        let next_send_inst = plan
            .get(plan_idx)
            .map(|e| t0_inst + Duration::from_millis(e.sched_ms));
        let next_wake = match next_send_inst {
            Some(ns) => ns.min(Instant::now() + Duration::from_millis(5)),
            None => Instant::now() + Duration::from_millis(10),
        };
        tokio::select! {
            _ = tokio::time::sleep_until(next_wake) => {},
            Some((tun, seq, rx_ns, _rh)) = rx_rx.recv() => {
                if let Some(rec) = recs.get_mut(&seq) {
                    if rec.tx_ns.is_none() {
                        continue;
                    }
                    event_rows.push((rx_ns, 1, tun, seq, "app_rx"));
                    if rec.rx_ns.is_some() {
                        rec.dup += 1;
                    } else if let Some(tx_ns) = rec.tx_ns {
                        let rtt_ns = rx_ns.saturating_sub(tx_ns);
                        let rtt_ms = rtt_ns as f64 / 1e6;
                        rec.rx_ns = Some(rx_ns);
                        rec.rtt_ms = Some((rtt_ms * 1000.0).round() / 1000.0);
                        if let Some(prev_s) = last_rx_by_tun[tun as usize] {
                            rec.reordered = seq < prev_s;
                            if seq > prev_s { last_rx_by_tun[tun as usize] = Some(seq); }
                        } else {
                            last_rx_by_tun[tun as usize] = Some(seq);
                        }
                        if pending_rx.remove(&seq).is_some() {
                            let kind = if rtt_ns > INDICATOR_DEADLINE_US * 1000 {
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
                            finalize_obs(&state, &push_tx, tun, seq, kind, tx_ns, rx_ns, nxt);
                        }
                    }
                }
            }
        }

        // Expire any in-flight probes past 250ms deadline -> finalized NO_REPLY immediately!
        let now_ns = monotonic_now_ns();
        let expired: Vec<(u64, u16, u64)> = pending_rx
            .iter()
            .filter(|(_, (_, _, dl))| now_ns >= *dl)
            .map(|(&s, &(t, tx, _))| (s, t, tx))
            .collect();
        for (seq, tun, tx_ns) in expired {
            pending_rx.remove(&seq);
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
                seq,
                IndicatorKind::NoReply,
                tx_ns,
                now_ns,
                nxt,
            );
        }

        // Dispatch due scheduled probes
        while let Some(e) = plan.get(plan_idx) {
            let target = t0_inst + Duration::from_millis(e.sched_ms);
            if Instant::now() < target {
                break;
            }
            plan_idx += 1;
            let tun = e.tunnel;
            next_idx_by_tun[tun as usize] += 1;
            let nxt = sched_by_tun[tun as usize]
                .get(next_idx_by_tun[tun as usize])
                .map(|&(_, ms)| t0_ns + ms * 1_000_000);
            let now_ns = monotonic_now_ns();
            let sched_ns = t0_ns + e.sched_ms * 1_000_000;
            let late_ms = now_ns.saturating_sub(sched_ns) as f64 / 1e6;

            // Check injected real local skip for Section D
            let forced_skip = inject_skip_path.load(Ordering::Relaxed) == u64::from(tun);
            if forced_skip {
                inject_skip_path.store(u64::MAX, Ordering::Relaxed);
            }

            if late_ms > 50.0 || forced_skip {
                if let Some(rec) = recs.get_mut(&e.seq) {
                    rec.tx_ns = Some(now_ns);
                    rec.final_ns = Some(now_ns);
                    rec.status = "missed_deadline";
                }
                event_rows.push((now_ns, 1, tun, e.seq, "missed_deadline"));
                finalize_obs(
                    &state,
                    &push_tx,
                    tun,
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
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&tun.to_be_bytes());
            pkt.extend_from_slice(&(e.seq as u32).to_be_bytes());
            pkt.extend_from_slice(&pad);

            let (ref sock, peer) = socks[tun as usize];
            match sock.send_to(&pkt, peer).await {
                Ok(_) => {
                    let tx_ns = monotonic_now_ns();
                    if let Some(rec) = recs.get_mut(&e.seq) {
                        rec.tx_ns = Some(tx_ns);
                        rec.status = "timeout";
                    }
                    event_rows.push((tx_ns, 1, tun, e.seq, "send_ok"));
                    pending_rx.insert(e.seq, (tun, tx_ns, tx_ns + INDICATOR_DEADLINE_US * 1000));
                }
                Err(_) => {
                    let err_ns = monotonic_now_ns();
                    if let Some(rec) = recs.get_mut(&e.seq) {
                        rec.tx_ns = Some(err_ns);
                        rec.final_ns = Some(err_ns);
                        rec.status = "send_err";
                    }
                    event_rows.push((err_ns, 1, tun, e.seq, "send_err"));
                    finalize_obs(
                        &state,
                        &push_tx,
                        tun,
                        e.seq,
                        IndicatorKind::SendErr,
                        err_ns,
                        err_ns,
                        nxt,
                    );
                }
            }
        }
    }

    stop_flag.store(true, Ordering::Relaxed);
    for t in rx_tasks {
        let _ = t.await;
    }
    let _ = http_task.await;

    // Write observer raw probe CSV, echo event CSV, and server stats JSON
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
    writeln!(ew, "mono_ns,generation,tunnel,seq,stage")?;
    for (ns, g, t, s, stg) in &event_rows {
        writeln!(ew, "{ns},{g},{t},{s},{stg}")?;
    }
    ew.flush()?;

    let st_g = state.lock().unwrap();
    let cpu_ms = read_proc_cpu_ms();
    let summary = format!(
        "{{\"run_id\":\"{}\",\"t0_mono_ns\":{},\"snapshot_requests\":{},\"snapshot_bytes\":{},\"push_events_sent\":{},\"push_events_bytes\":{},\"push_lagged\":{},\"cpu_ms\":{:.3}}}",
        escape_json(&st_g.run_id),
        t0_ns,
        st_g.snapshot_requests,
        st_g.snapshot_bytes,
        st_g.push_events_sent,
        st_g.push_events_bytes,
        st_g.push_lagged,
        cpu_ms,
    );
    fs::write(out_dir.join("observer-summary.json"), summary)?;
    Ok(())
}

// Minimal JSON field extractors for consumer snapshot parsing (zero external crates).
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

fn parse_snapshot_response(body: &str, expected_req_id: u64) -> Option<Vec<IndicatorSnapshot>> {
    let req_id: u64 = extract_json_token(body, "req_id")?.parse().ok()?;
    let bound = req_id == expected_req_id;
    let arr_start = body.find("\"paths\":[")? + "\"paths\":[".len();
    let arr_end = body.rfind(']')?;
    let inner = &body[arr_start..arr_end];
    if inner.trim().is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for raw in inner.split("},{") {
        let obj = raw.trim().trim_start_matches('{').trim_end_matches('}');
        let run = extract_json_str(obj, "run")?.to_string();
        let observer_boot = extract_json_str(obj, "observer_boot")?.to_string();
        let peer_boot = extract_json_str(obj, "peer_boot")?.to_string();
        let generation: u64 = extract_json_token(obj, "generation")?.parse().ok()?;
        let path: u16 = extract_json_token(obj, "path")?.parse().ok()?;
        let binding_revision: u64 = extract_json_token(obj, "binding_revision")?.parse().ok()?;
        let pub_id: u64 = extract_json_token(obj, "pub")?.parse().ok()?;
        let seq: u64 = extract_json_token(obj, "seq")?.parse().ok()?;
        let kind = IndicatorKind::parse_str(extract_json_str(obj, "kind")?)?;
        let age_us = match extract_json_token(obj, "age_us")? {
            "null" => None,
            v => Some(v.parse::<u64>().ok()?),
        };
        let until_next_tx_us = match extract_json_token(obj, "until_next_tx_us")? {
            "null" => None,
            v => Some(v.parse::<i64>().ok()?),
        };
        let delta_ms = match extract_json_token(obj, "delta_ms")? {
            "null" => None,
            v => Some(v.parse::<f64>().ok()?),
        };
        let paired_complete = extract_json_token(obj, "paired_complete")? == "true";
        let quality_left_us = match extract_json_token(obj, "quality_left_us")? {
            "null" => None,
            v => Some(v.parse::<u64>().ok()?),
        };
        out.push(IndicatorSnapshot {
            scope: IndicatorScope {
                run,
                observer_boot,
                peer_boot,
                generation,
                path,
                binding_revision,
            },
            pub_id,
            seq,
            kind,
            age_us,
            until_next_tx_us,
            delta_ms,
            paired_complete,
            quality_left_us,
            bound_to_request: bound,
        });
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

    let mut indicators_guard: Vec<Option<DualHorizonIndicator>> = vec![None; n_dirs];
    let mut indicators_ttl: Vec<Option<DualHorizonIndicator>> = vec![None; n_dirs];
    let mut active_scopes: Vec<Option<IndicatorScope>> = vec![None; n_dirs];
    let mut last_state_guard: Vec<IndicatorState> = vec![IndicatorState::Unknown; n_dirs];
    let mut last_state_ttl: Vec<IndicatorState> = vec![IndicatorState::Unknown; n_dirs];

    let mut req_rows: Vec<(u64, u64, u64, u64, usize, bool, &'static str)> = Vec::new();
    let mut trans_rows: Vec<(u64, usize, &'static str, &'static str, &'static str)> = Vec::new();

    let mut req_seq = 0u64;
    let mut bytes_rx = 0usize;
    let mut push_msgs = 0u64;
    let mut push_reconnects = 0u64;
    let mut missed_polls = 0u64;
    let mut snapshot_errors = 0u64;

    let t_start = Instant::now();
    let t_start_us = monotonic_now_ns() / 1000;
    let end_inst = t_start + Duration::from_millis(duration_ms);
    let pinned_policy_until_us = if policy_ttl_ms > 0 {
        t_start_us.saturating_add(policy_ttl_ms * 1000)
    } else {
        u64::MAX / 2
    };

    let eval_all =
        |now_us: u64,
         ig: &mut [Option<DualHorizonIndicator>],
         it: &mut [Option<DualHorizonIndicator>],
         scopes: &[Option<IndicatorScope>],
         lg: &mut [IndicatorState],
         lt: &mut [IndicatorState],
         trows: &mut Vec<(u64, usize, &'static str, &'static str, &'static str)>| {
            for d in 0..n_dirs {
                let p_until = if d == policy_path_idx {
                    pinned_policy_until_us
                } else {
                    u64::MAX / 2
                };
                let (sg, st) = match (ig[d].as_mut(), it[d].as_mut(), scopes[d].as_ref()) {
                    (Some(g), Some(t), Some(sc)) => (
                        g.read_with_mode(now_us, sc, true, p_until, true),
                        t.read_with_mode(now_us, sc, true, p_until, false),
                    ),
                    _ => (IndicatorState::Unknown, IndicatorState::Unknown),
                };
                if sg != lg[d] {
                    trows.push((now_us, d, "early_guard", lg[d].as_str(), sg.as_str()));
                    lg[d] = sg;
                }
                if st != lt[d] {
                    trows.push((now_us, d, "ttl_only", lt[d].as_str(), st.as_str()));
                    lt[d] = st;
                }
            }
        };

    let apply_snaps = |snaps: Vec<IndicatorSnapshot>,
                       req_us: u64,
                       recv_us: u64,
                       ig: &mut [Option<DualHorizonIndicator>],
                       it: &mut [Option<DualHorizonIndicator>],
                       scopes: &mut [Option<IndicatorScope>]| {
        for s in snaps {
            let d = s.scope.path as usize;
            if d >= n_dirs {
                continue;
            }
            let scope_changed = scopes[d].as_ref() != Some(&s.scope);
            if scope_changed {
                scopes[d] = Some(s.scope.clone());
                ig[d] = Some(DualHorizonIndicator::new(s.scope.clone()));
                it[d] = Some(DualHorizonIndicator::new(s.scope.clone()));
            }
            if let Some(g) = ig[d].as_mut() {
                g.observe(s.clone(), req_us, recv_us, error_us);
            }
            if let Some(t) = it[d].as_mut() {
                t.observe(s, req_us, recv_us, error_us);
            }
        }
    };

    if mode == "poll" {
        let mut next_poll = t_start;
        let mut timer_tick = tokio::time::interval(Duration::from_millis(10));
        while Instant::now() < end_inst {
            let now = Instant::now();
            if now >= next_poll {
                // Start-to-start fixed cadence; count any skipped slots if previous request ran long
                let overdue = now.saturating_duration_since(next_poll).as_millis() as u64;
                if overdue >= period_ms {
                    missed_polls += overdue / period_ms;
                }
                next_poll += Duration::from_millis(period_ms * (1 + overdue / period_ms));
                req_seq += 1;
                match fetch_snapshot(target, req_seq, 500).await {
                    Ok((req_us, recv_us, nbytes, body)) => {
                        bytes_rx += nbytes;
                        let ok = if let Some(snaps) = parse_snapshot_response(&body, req_seq) {
                            apply_snaps(
                                snaps,
                                req_us,
                                recv_us,
                                &mut indicators_guard,
                                &mut indicators_ttl,
                                &mut active_scopes,
                            );
                            true
                        } else {
                            false
                        };
                        req_rows.push((
                            req_seq,
                            req_us,
                            recv_us,
                            recv_us.saturating_sub(req_us),
                            nbytes,
                            ok,
                            "poll",
                        ));
                    }
                    Err(_) => {
                        snapshot_errors += 1;
                        let now_us = monotonic_now_ns() / 1000;
                        req_rows.push((req_seq, now_us, now_us, 0, 0, false, "poll_err"));
                    }
                }
                let now_us = monotonic_now_ns() / 1000;
                eval_all(
                    now_us,
                    &mut indicators_guard,
                    &mut indicators_ttl,
                    &active_scopes,
                    &mut last_state_guard,
                    &mut last_state_ttl,
                    &mut trans_rows,
                );
            } else {
                tokio::select! {
                    _ = tokio::time::sleep_until(next_poll.min(end_inst)) => {}
                    _ = timer_tick.tick() => {
                        let now_us = monotonic_now_ns() / 1000;
                        eval_all(
                            now_us,
                            &mut indicators_guard,
                            &mut indicators_ttl,
                            &active_scopes,
                            &mut last_state_guard,
                            &mut last_state_ttl,
                            &mut trans_rows,
                        );
                    }
                }
            }
        }
    } else {
        // Event-driven consumer: subscribe to /events, fetch fresh request-bound /snapshot on every push
        // and on every reconnect; local 10ms timer evaluates transitions even with zero updates!
        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel::<&'static str>(64);
        let stop_ev = Arc::new(AtomicBool::new(false));
        let stop_bg = stop_ev.clone();
        let bg_push_bytes = Arc::new(AtomicU64::new(0));
        let bg_pb = bg_push_bytes.clone();
        let bg_reconn = Arc::new(AtomicU64::new(0));
        let bg_rc = bg_reconn.clone();

        let sub_task = tokio::spawn(async move {
            let mut first = true;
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
                    // Full fresh snapshot on connect/reconnect!
                    let _ = ev_tx.try_send("resync");
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        tokio::select! {
                            r = reader.read_line(&mut line) => match r {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    bg_pb.fetch_add(n as u64, Ordering::Relaxed);
                                    if line.starts_with("data:") {
                                        let _ = ev_tx.try_send("push");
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
        });

        let mut timer_tick = tokio::time::interval(Duration::from_millis(10));
        while Instant::now() < end_inst {
            tokio::select! {
                Some(reason) = ev_rx.recv() => {
                    if reason == "push" { push_msgs += 1; }
                    // Coalesce burst of already-queued pushes into one fresh snapshot fetch (bounded concurrency=1!)
                    while ev_rx.try_recv().is_ok() {
                        push_msgs += 1;
                    }
                    req_seq += 1;
                    match fetch_snapshot(target, req_seq, 500).await {
                        Ok((req_us, recv_us, nbytes, body)) => {
                            bytes_rx += nbytes;
                            let ok = if let Some(snaps) = parse_snapshot_response(&body, req_seq) {
                                apply_snaps(
                                    snaps,
                                    req_us,
                                    recv_us,
                                    &mut indicators_guard,
                                    &mut indicators_ttl,
                                    &mut active_scopes,
                                );
                                true
                            } else {
                                false
                            };
                            req_rows.push((
                                req_seq,
                                req_us,
                                recv_us,
                                recv_us.saturating_sub(req_us),
                                nbytes,
                                ok,
                                reason,
                            ));
                        }
                        Err(_) => {
                            snapshot_errors += 1;
                            let now_us = monotonic_now_ns() / 1000;
                            req_rows.push((req_seq, now_us, now_us, 0, 0, false, "event_err"));
                        }
                    }
                    let now_us = monotonic_now_ns() / 1000;
                    eval_all(
                        now_us,
                        &mut indicators_guard,
                        &mut indicators_ttl,
                        &active_scopes,
                        &mut last_state_guard,
                        &mut last_state_ttl,
                        &mut trans_rows,
                    );
                }
                _ = timer_tick.tick() => {
                    let now_us = monotonic_now_ns() / 1000;
                    eval_all(
                        now_us,
                        &mut indicators_guard,
                        &mut indicators_ttl,
                        &active_scopes,
                        &mut last_state_guard,
                        &mut last_state_ttl,
                        &mut trans_rows,
                    );
                }
            }
        }
        stop_ev.store(true, Ordering::Relaxed);
        let _ = sub_task.await;
        bytes_rx += bg_push_bytes.load(Ordering::Relaxed) as usize;
        push_reconnects = bg_reconn.load(Ordering::Relaxed);
    }

    let req_csv = format!("{}-requests.csv", out_prefix.display());
    let mut rw = BufWriter::new(File::create(&req_csv)?);
    writeln!(rw, "req_id,req_us,recv_us,dur_us,bytes,ok,trigger")?;
    for (id, ru, rcu, du, b, ok, tr) in &req_rows {
        writeln!(rw, "{id},{ru},{rcu},{du},{b},{ok},{tr}")?;
    }
    rw.flush()?;

    let tr_csv = format!("{}-transitions.csv", out_prefix.display());
    let mut tw = BufWriter::new(File::create(&tr_csv)?);
    writeln!(tw, "mono_us,path,policy_mode,from_state,to_state")?;
    for (u, d, pm, f, t) in &trans_rows {
        writeln!(tw, "{u},{d},{pm},{f},{t}")?;
    }
    tw.flush()?;

    let cpu_ms = read_proc_cpu_ms();
    let sum_json = format!(
        "{{\"mode\":\"{}\",\"requests\":{},\"snapshot_errors\":{},\"bytes_rx\":{},\"push_msgs\":{},\"push_reconnects\":{},\"missed_polls\":{},\"transitions\":{},\"cpu_ms\":{:.3}}}",
        escape_json(&mode),
        req_rows.len(),
        snapshot_errors,
        bytes_rx,
        push_msgs,
        push_reconnects,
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
