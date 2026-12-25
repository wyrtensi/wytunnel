use clap::{Arg, ArgAction, Command, crate_version, value_parser};
use log::{debug, error, info};
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use wytunnel::fec::{self, Fec, FecConfig};
use wytunnel::forward::{self, ForwardOptions, InitialHandshakeStatus, forward};
use wytunnel::handshake::{self, HandshakeConfig, PeerRole};
use wytunnel::keepalive::KeepaliveConfig;
use wytunnel::l3::{
    self, L3Config,
    tun::{L3Role, L3TunIo},
};
use wytunnel::metrics::{self, ConnectMode, Metrics};
use wytunnel::offload;
use wytunnel::pool::{self, ServerPoolConfig};
use wytunnel::transport::coordinator::{self, CoordinatorConfig, make_symmetric_faketcp_bridge};
use wytunnel::transport::{self, Direction, TransportConfig, TransportKind};
use wytunnel::utils::{assign_address, connect_udp_ephemeral, raise_fd_limit, shutdown_signal};
use wytunnel_faketcp::tun::Tun;
use wytunnel_faketcp::{Merge, Stack};

fn validate_distinct_tun_names(tun_name: &str, l3_tun: Option<&str>) -> io::Result<()> {
    if let Some(l3_name) = l3_tun {
        let t = tun_name.trim();
        let l = l3_name.trim();
        if !t.is_empty() && t == l {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--tun and --l3-tun must not resolve to the same interface name ('{l}')"),
            ));
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> io::Result<()> {
    pretty_env_logger::init();
    raise_fd_limit();

    let matches = Command::new("WyTunnel Server")
        .version(crate_version!())
        .author("wyrtensi (based on phantun by Datong Sun & community contributors)")
        .arg(
            Arg::new("local")
                .short('l')
                .long("local")
                .required(false)
                .value_name("PORT")
                .help("Port where WyTunnel Server listens for incoming FakeTCP connections (required for forward/auto)"),
        )
        .arg(
            Arg::new("reverse_remote")
                .long("reverse-remote")
                .required(false)
                .value_name("IP:PORT")
                .help("Bridge IP:PORT dialed by WyTunnel Server in reverse/auto connect modes"),
        )
        .arg(
            Arg::new("allow_peer")
                .long("allow-peer")
                .required(false)
                .action(ArgAction::Append)
                .value_name("IP")
                .help("Restrict incoming FakeTCP SYN packets on --local to this peer IP (repeatable)"),
        )
        .arg(
            Arg::new("remote")
                .short('r')
                .long("remote")
                .required_unless_present("l3_tun")
                .value_name("IP or HOST NAME:PORT")
                .help("Address and port where WyTunnel Server forwards UDP packets"),
        )
        .arg(
            Arg::new("tun")
                .long("tun")
                .required(false)
                .value_name("tunX")
                .help("TUN interface name (if omitted, kernel picks the next available)")
                .default_value(""),
        )
        .arg(
            Arg::new("tun_local")
                .long("tun-local")
                .required(false)
                .value_name("IP")
                .help("TUN interface IPv4 local address (OS side)")
                .default_value("192.168.201.1"),
        )
        .arg(
            Arg::new("tun_peer")
                .long("tun-peer")
                .required(false)
                .value_name("IP")
                .help("TUN interface IPv4 peer address (WyTunnel Server side; DNAT target)")
                .default_value("192.168.201.2"),
        )
        .arg(
            Arg::new("ipv4_only")
                .long("ipv4-only")
                .short('4')
                .required(false)
                .help("Do not assign IPv6 addresses to TUN interface")
                .action(ArgAction::SetTrue)
                .conflicts_with_all(["tun_local6", "tun_peer6"]),
        )
        .arg(
            Arg::new("tun_local6")
                .long("tun-local6")
                .required(false)
                .value_name("IP")
                .help("TUN interface IPv6 local address (OS side)")
                .default_value("fcc9::1"),
        )
        .arg(
            Arg::new("tun_peer6")
                .long("tun-peer6")
                .required(false)
                .value_name("IP")
                .help("TUN interface IPv6 peer address (WyTunnel Server side)")
                .default_value("fcc9::2"),
        )
        .args(handshake::args())
        .arg(
            Arg::new("legacy_seq")
                .long("legacy-seq")
                .required(false)
                .action(ArgAction::SetTrue)
                .help("Use legacy ISN=0 instead of randomized TCP initial sequence numbers"),
        )
        .arg(
            Arg::new("fwmark")
                .long("fwmark")
                .required(false)
                .value_name("MARK")
                .value_parser(value_parser!(u32))
                .help("Optional Linux SO_MARK applied to UDP sockets for policy routing"),
        )
        .arg(
            Arg::new("metrics_listen")
                .long("metrics-listen")
                .required(false)
                .value_name("UNIX_PATH_OR_IP:PORT")
                .help("Expose lightweight JSON status on a Unix socket path or loopback IP:PORT"),
        )
        .args(fec::args())
        .args(offload::args())
        .args(forward::args())
        .args(KeepaliveConfig::args())
        .args(pool::server_args())
        .args(transport::args())
        .arg(transport::uni_tcp_port_arg())
        .args(l3::args())
        .get_matches();

    let connect_mode = matches
        .get_one::<String>("connect_mode")
        .and_then(|s| ConnectMode::parse_str(s))
        .unwrap_or(ConnectMode::Forward);
    let local_port: Option<u16> = matches
        .get_one::<String>("local")
        .map(|s| s.parse().expect("bad local port"));
    let ipv4_only = matches.get_flag("ipv4_only");
    let reverse_remote: Option<SocketAddr> = match matches.get_one::<String>("reverse_remote") {
        Some(raw) => {
            let resolved = tokio::net::lookup_host(raw)
                .await
                .expect("bad --reverse-remote address or host")
                .find(|addr| !ipv4_only || addr.is_ipv4())
                .expect("unable to resolve --reverse-remote host name");
            info!("Reverse remote bridge address is: {}", resolved);
            Some(resolved)
        }
        None => None,
    };
    let allowed_peers: Option<HashSet<IpAddr>> =
        matches.get_many::<String>("allow_peer").map(|vals| {
            vals.map(|v| v.parse::<IpAddr>().expect("bad --allow-peer IP address"))
                .collect()
        });
    let l3_enabled = matches.contains_id("l3_tun");
    let tun_name = matches.get_one::<String>("tun").unwrap();
    validate_distinct_tun_names(
        tun_name,
        matches.get_one::<String>("l3_tun").map(String::as_str),
    )?;
    let pool_mode = matches.get_flag("pool_mode") || l3_enabled;
    let pool_size_arg = usize::from(*matches.get_one::<u16>("pool_size").unwrap_or(&0));
    let effective_pool = if pool_mode {
        pool_size_arg.max(1)
    } else {
        pool_size_arg
    };
    let transport_cfg = TransportConfig::from_matches(&matches, effective_pool)?;
    if l3_enabled && transport_cfg.psk.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "L3 mode requires --psk or --psk-file",
        ));
    }

    if transport_cfg.needs_tun() && matches!(connect_mode, ConnectMode::Reverse | ConnectMode::Auto)
    {
        if !pool_mode || effective_pool == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--connect-mode reverse/auto requires --pool-mode and --pool-size >= 1",
            ));
        }
        if reverse_remote.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--connect-mode reverse/auto requires --reverse-remote <IP:PORT>",
            ));
        }
    }
    if transport_cfg.needs_tun() && connect_mode != ConnectMode::Reverse && local_port.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--local <PORT> is required unless --connect-mode reverse is set",
        ));
    }

    let remote_addr = match matches.get_one::<String>("remote") {
        Some(raw) => {
            let resolved = tokio::net::lookup_host(raw)
                .await
                .expect("bad remote address or host")
                .next()
                .expect("unable to resolve remote host name");
            info!("Remote address is: {}", resolved);
            Some(resolved)
        }
        None => None,
    };

    let tun_local: Ipv4Addr = matches
        .get_one::<String>("tun_local")
        .unwrap()
        .parse()
        .expect("bad tun-local address");
    let tun_peer: Ipv4Addr = matches
        .get_one::<String>("tun_peer")
        .unwrap()
        .parse()
        .expect("bad tun-peer address");

    let (tun_local6, tun_peer6): (Option<Ipv6Addr>, Option<Ipv6Addr>) =
        if matches.get_flag("ipv4_only") {
            (None, None)
        } else {
            (
                matches
                    .get_one::<String>("tun_local6")
                    .map(|v| v.parse().expect("bad tun-local6 address")),
                matches
                    .get_one::<String>("tun_peer6")
                    .map(|v| v.parse().expect("bad tun-peer6 address")),
            )
        };

    let handshake_cfg = HandshakeConfig::from_matches(&matches)?;
    if handshake_cfg.spec.mode_name() != "none" || handshake_cfg.filter_handshake {
        info!(
            "Handshake framing: mode={}, filter_incoming={}",
            handshake_cfg.spec.mode_name(),
            handshake_cfg.filter_handshake
        );
    }
    let legacy_seq = matches.get_flag("legacy_seq");
    let fwmark = matches.get_one::<u32>("fwmark").copied();

    let fec_config = FecConfig::from_matches(&matches);
    if let Some(c) = fec_config {
        info!("FEC enabled: {c}");
    }
    let l3_cfg = L3Config::from_matches(&matches, &transport_cfg, fec_config.is_some())?;
    let keepalive = KeepaliveConfig::from_matches(&matches);

    let num_cpus = num_cpus::get();
    info!("{} cores available", num_cpus);

    // Dedicated L3 IP-packet TUN mode: always routes through the authenticated coordinator
    // (never the legacy unencrypted v0.3 pure-FakeTCP path).
    if let Some(l3_cfg) = l3_cfg {
        let peer_ip = match transport_cfg
            .peer_ip
            .or_else(|| reverse_remote.map(|a| a.ip()))
            .or_else(|| {
                allowed_peers
                    .as_ref()
                    .and_then(|set| set.iter().next().copied())
            }) {
            Some(ip) => ip,
            None if !transport_cfg.uses_raw_sockets() => match transport_cfg.bind_ip {
                Some(IpAddr::V6(_)) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            },
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "L3 mode with raw transports requires --peer-ip <IP>",
                ));
            }
        };
        let symmetric_faketcp = transport_cfg.symmetric_faketcp();
        let target_streams = if symmetric_faketcp {
            effective_pool.max(1)
        } else {
            1
        };
        let metrics = Metrics::new("server", "l3", false, None, target_streams);
        let diag_events = match l3_cfg.diag_events_path {
            Some(ref diag_path) => {
                let logger = Arc::new(wytunnel::l3::confidence::DiagEventLogger::open(diag_path)?);
                metrics.set_diag_logger(logger.clone());
                Some(logger)
            }
            None => None,
        };
        if let Some(obs_cfg) = l3_cfg.budget_observe {
            metrics.set_budget_observer(Arc::new(wytunnel::l3::budget::BudgetObserver::new(
                obs_cfg.dir_count,
                obs_cfg.budget_pps,
                obs_cfg.budget_bps,
                l3_cfg.live_policy.is_some(),
            )));
        }
        let _metrics_guard = match matches.get_one::<String>("metrics_listen") {
            Some(listen) => Some(metrics::start_server(listen, metrics.clone()).await?),
            None => None,
        };
        let l3_io =
            L3TunIo::open_from_config(&l3_cfg, L3Role::Server, diag_events, metrics.clone())?;
        let coord_cfg = CoordinatorConfig {
            tx_candidates: transport_cfg.tx_candidates(),
            rx_candidates: transport_cfg.rx_candidates(),
            symmetric_faketcp,
            cipher: transport_cfg.cipher,
            psk: transport_cfg.psk.clone().expect("validated PSK"),
            peer_ip,
            bind_ip: transport_cfg.bind_ip,
            raw_fwmark: transport_cfg.raw_fwmark,
            uni_tcp_dst_port: transport_cfg
                .uni_tcp_port
                .or_else(|| reverse_remote.map(|a| a.port()))
                .unwrap_or(4567),
            uni_tcp_listen_port: transport_cfg.uni_tcp_port.or(local_port).unwrap_or(4567),
            udp_port: transport_cfg.udp_port,
            udp_pool_ports: transport_cfg.udp_pool_ports,
            fallback_delay: transport_cfg.fallback_delay,
            fallback_failback: transport_cfg.fallback_failback,
            fallback_probe_interval: transport_cfg.fallback_probe_interval,
            rekey_interval: transport_cfg.rekey_interval,
            fec: None,
            client_ttl: Duration::from_secs(300),
            udp_fwmark: fwmark,
        };
        let shutdown = CancellationToken::new();

        if symmetric_faketcp {
            let gso = forward::gso(&matches);
            let tun = Tun::create(tun_name, num_cpus, gso)?;
            if tun[0].name() == l3_io.name() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "--tun and --l3-tun resolved to the same interface name ('{}')",
                        l3_io.name()
                    ),
                ));
            }
            assign_address(tun[0].name(), tun_local.into(), tun_peer.into());
            if let (Some(l6), Some(p6)) = (tun_local6, tun_peer6) {
                assign_address(tun[0].name(), l6.into(), p6.into());
            }
            info!("Created FakeTCP TUN device {}", tun[0].name());

            let gro = tun[0].gro();
            let merge = if gro { Merge::Always } else { Merge::Never };
            let mut stack = Stack::new_with_options(tun, tun_peer, tun_peer6, merge, legacy_seq);
            if let Some(ref peers) = allowed_peers {
                stack.set_allowed_peers(Some(peers.clone()));
            }
            metrics.set_stack_stats(stack.stats());
            if let Some(port) = local_port {
                stack.listen(port);
                info!("Listening on {}", port);
            }
            let mut server_pool_cfg = ServerPoolConfig::from_matches(
                &matches,
                reverse_remote,
                None,
                keepalive,
                handshake_cfg.spec.clone(),
                handshake_cfg.filter_handshake,
                fwmark,
                gro,
            );
            if matches!(connect_mode, ConnectMode::Reverse | ConnectMode::Auto) {
                server_pool_cfg.pool_size = server_pool_cfg.pool_size.max(1);
            }
            let initially_paused = transport_cfg.tx_primary != TransportKind::Faketcp;
            let (bridge, faketcp_handle) = make_symmetric_faketcp_bridge(initially_paused);
            let unused_udp_remote = SocketAddr::from(([0, 0, 0, 0], 0));
            let mut pool_task = tokio::spawn(pool::run_server_pool_coordinated(
                stack,
                unused_udp_remote,
                server_pool_cfg,
                metrics.clone(),
                bridge,
                shutdown.clone(),
            ));
            let mut coord_task = tokio::spawn(coordinator::run_coordinator(
                "server-l3",
                l3_io,
                Direction::ServerToClient,
                Direction::ClientToServer,
                coord_cfg,
                Some(faketcp_handle),
                metrics,
                shutdown.clone(),
            ));
            return tokio::select! {
                res = &mut coord_task => {
                    shutdown.cancel();
                    let _ = tokio::time::timeout(Duration::from_secs(2), pool_task).await;
                    res.unwrap()
                }
                res = &mut pool_task => {
                    shutdown.cancel();
                    let _ = tokio::time::timeout(Duration::from_secs(2), coord_task).await;
                    res.unwrap()
                }
                _ = shutdown_signal() => {
                    info!("Exiting");
                    shutdown.cancel();
                    let _ = tokio::time::timeout(Duration::from_secs(2), coord_task).await;
                    let _ = tokio::time::timeout(Duration::from_secs(2), pool_task).await;
                    Ok(())
                }
            };
        }

        let coord_shutdown = shutdown.clone();
        let mut coord_task = tokio::spawn(coordinator::run_coordinator(
            "server-l3",
            l3_io,
            Direction::ServerToClient,
            Direction::ClientToServer,
            coord_cfg,
            None,
            metrics,
            coord_shutdown,
        ));
        return tokio::select! {
            res = &mut coord_task => res.unwrap(),
            _ = shutdown_signal() => {
                info!("Exiting");
                shutdown.cancel();
                let _ = tokio::time::timeout(Duration::from_secs(2), coord_task).await;
                Ok(())
            }
        };
    }

    let remote_addr = remote_addr.expect("--remote is required outside --l3-tun mode");

    // Pure raw, UDP, or asymmetric transport path: skip TUN creation and eBPF offload completely.
    if !transport_cfg.needs_tun() {
        let peer_ip = match transport_cfg
            .peer_ip
            .or_else(|| reverse_remote.map(|a| a.ip()))
            .or_else(|| {
                allowed_peers
                    .as_ref()
                    .and_then(|set| set.iter().next().copied())
            }) {
            Some(ip) => ip,
            None if !transport_cfg.uses_raw_sockets() => match transport_cfg.bind_ip {
                Some(IpAddr::V6(_)) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            },
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "raw/asymmetric server transport requires --peer-ip <IP>, --reverse-remote, or --allow-peer <IP>",
                ));
            }
        };
        let metrics = Metrics::new("server", "pool", false, fec_config, 1);
        let _metrics_guard = match matches.get_one::<String>("metrics_listen") {
            Some(listen) => Some(metrics::start_server(listen, metrics.clone()).await?),
            None => None,
        };
        let client_ttl =
            Duration::from_secs(*matches.get_one::<u64>("pool_client_ttl").unwrap_or(&300));
        let coord_cfg = CoordinatorConfig {
            tx_candidates: transport_cfg.tx_candidates(),
            rx_candidates: transport_cfg.rx_candidates(),
            symmetric_faketcp: false,
            cipher: transport_cfg.cipher,
            psk: transport_cfg.psk.clone().expect("validated PSK"),
            peer_ip,
            bind_ip: transport_cfg.bind_ip,
            raw_fwmark: transport_cfg.raw_fwmark,
            uni_tcp_dst_port: transport_cfg
                .uni_tcp_port
                .or_else(|| reverse_remote.map(|a| a.port()))
                .unwrap_or(4567),
            uni_tcp_listen_port: transport_cfg.uni_tcp_port.or(local_port).unwrap_or(4567),
            udp_port: transport_cfg.udp_port,
            udp_pool_ports: transport_cfg.udp_pool_ports,
            fallback_delay: transport_cfg.fallback_delay,
            fallback_failback: transport_cfg.fallback_failback,
            fallback_probe_interval: transport_cfg.fallback_probe_interval,
            rekey_interval: transport_cfg.rekey_interval,
            fec: fec_config,
            client_ttl,
            udp_fwmark: fwmark,
        };
        let shutdown = CancellationToken::new();
        let coord_shutdown = shutdown.clone();
        let mut coord_task = tokio::spawn(coordinator::run_server_coordinator(
            remote_addr,
            coord_cfg,
            None,
            metrics,
            coord_shutdown,
        ));
        return tokio::select! {
            res = &mut coord_task => res.unwrap(),
            _ = shutdown_signal() => {
                info!("Exiting");
                shutdown.cancel();
                let _ = tokio::time::timeout(Duration::from_secs(2), coord_task).await;
                Ok(())
            }
        };
    }

    let gso = forward::gso(&matches);
    let tun = Tun::create(tun_name, num_cpus, gso)?;
    assign_address(tun[0].name(), tun_local.into(), tun_peer.into());
    if let (Some(tun_local6), Some(tun_peer6)) = (tun_local6, tun_peer6) {
        assign_address(tun[0].name(), tun_local6.into(), tun_peer6.into());
    }
    info!("Created TUN device {}", tun[0].name());

    let pool_enabled = pool_mode || transport_cfg.uses_coordinator();
    let offload = if pool_enabled {
        info!("Pool mode enabled: using userspace client-mux + TUN GRO");
        None
    } else {
        offload::start(&matches, tun[0].name(), fec_config.is_some(), None)
    };

    let metrics = Metrics::new(
        "server",
        if pool_enabled { "pool" } else { "direct" },
        offload.is_some(),
        fec_config,
        pool_size_arg,
    );
    let _metrics_guard = match matches.get_one::<String>("metrics_listen") {
        Some(listen) => Some(metrics::start_server(listen, metrics.clone()).await?),
        None => None,
    };

    let gro = tun[0].gro();
    let merge = match (gro, &offload) {
        (false, _) => Merge::Never,
        (true, None) => Merge::Always,
        (true, Some(_)) => Merge::WithPeer,
    };
    let mut stack = Stack::new_with_options(tun, tun_peer, tun_peer6, merge, legacy_seq);
    if let Some(ref peers) = allowed_peers {
        stack.set_allowed_peers(Some(peers.clone()));
    }
    metrics.set_stack_stats(stack.stats());
    if let Some(port) = local_port {
        stack.listen(port);
        info!("Listening on {}", port);
    }

    let shutdown = CancellationToken::new();

    if transport_cfg.uses_coordinator() {
        let peer_ip = transport_cfg
            .peer_ip
            .or_else(|| reverse_remote.map(|a| a.ip()))
            .or_else(|| allowed_peers.as_ref().and_then(|set| set.iter().next().copied()))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "symmetric FakeTCP with raw fallbacks requires --peer-ip <IP>, --reverse-remote, or --allow-peer <IP>",
                )
            })?;
        let server_pool_cfg = ServerPoolConfig::from_matches(
            &matches,
            reverse_remote,
            fec_config,
            keepalive,
            handshake_cfg.spec.clone(),
            handshake_cfg.filter_handshake,
            fwmark,
            gro,
        );
        let initially_paused = transport_cfg.tx_primary != TransportKind::Faketcp;
        let (bridge, faketcp_handle) = make_symmetric_faketcp_bridge(initially_paused);
        let coord_cfg = CoordinatorConfig {
            tx_candidates: transport_cfg.tx_candidates(),
            rx_candidates: transport_cfg.rx_candidates(),
            symmetric_faketcp: true,
            cipher: transport_cfg.cipher,
            psk: transport_cfg.psk.clone().expect("validated PSK"),
            peer_ip,
            bind_ip: transport_cfg.bind_ip,
            raw_fwmark: transport_cfg.raw_fwmark,
            uni_tcp_dst_port: reverse_remote.map_or(4567, |a| a.port()),
            uni_tcp_listen_port: local_port.unwrap_or(4567),
            udp_port: transport_cfg.udp_port,
            udp_pool_ports: transport_cfg.udp_pool_ports,
            fallback_delay: transport_cfg.fallback_delay,
            fallback_failback: transport_cfg.fallback_failback,
            fallback_probe_interval: transport_cfg.fallback_probe_interval,
            rekey_interval: transport_cfg.rekey_interval,
            fec: fec_config,
            client_ttl: server_pool_cfg.client_ttl,
            udp_fwmark: fwmark,
        };
        let mut pool_task = tokio::spawn(pool::run_server_pool_coordinated(
            stack,
            remote_addr,
            server_pool_cfg,
            metrics.clone(),
            bridge,
            shutdown.clone(),
        ));
        let mut coord_task = tokio::spawn(coordinator::run_server_coordinator(
            remote_addr,
            coord_cfg,
            Some(faketcp_handle),
            metrics,
            shutdown.clone(),
        ));
        return tokio::select! {
            res = &mut coord_task => {
                shutdown.cancel();
                let _ = tokio::time::timeout(Duration::from_secs(2), pool_task).await;
                res.unwrap()
            }
            res = &mut pool_task => {
                shutdown.cancel();
                let _ = tokio::time::timeout(Duration::from_secs(2), coord_task).await;
                res.unwrap()
            }
            _ = shutdown_signal() => {
                info!("Exiting");
                shutdown.cancel();
                let _ = tokio::time::timeout(Duration::from_secs(2), coord_task).await;
                let _ = tokio::time::timeout(Duration::from_secs(2), pool_task).await;
                Ok(())
            }
        };
    }

    if pool_mode {
        let server_pool_cfg = ServerPoolConfig::from_matches(
            &matches,
            reverse_remote,
            fec_config,
            keepalive,
            handshake_cfg.spec.clone(),
            handshake_cfg.filter_handshake,
            fwmark,
            gro,
        );
        let pool_shutdown = shutdown.clone();
        let mut pool_task = tokio::spawn(pool::run_server_pool_with_config(
            stack,
            remote_addr,
            server_pool_cfg,
            metrics,
            pool_shutdown,
        ));
        return tokio::select! {
            res = &mut pool_task => res.unwrap(),
            _ = shutdown_signal() => {
                info!("Exiting");
                shutdown.cancel();
                let _ = tokio::time::timeout(Duration::from_secs(2), pool_task).await;
                Ok(())
            }
        };
    }

    // Classic direct mode: plain ephemeral UDP bind (no SO_REUSEPORT, mYmNeo fix 2000986).
    let main_offload = offload.clone();
    let main_loop = tokio::spawn(async move {
        let offload = main_offload;
        loop {
            let mut sock = stack.accept().await;
            info!("New connection: {}", sock);

            let offload = offload.clone();
            let handshake_cfg = handshake_cfg.clone();
            let metrics = metrics.clone();
            tokio::spawn(async move {
                let (udp_sock, udp_local) = match connect_udp_ephemeral(remote_addr, fwmark).await {
                    Ok((sock, udp_local)) => (Arc::new(sock), udp_local),
                    Err(e) => {
                        error!(
                            "Unable to connect UDP socket to {}: {}, closing connection",
                            remote_addr, e
                        );
                        return;
                    }
                };

                // Send optional handshake packet BEFORE eBPF offload and FEC registration.
                if let Some(ref p) = handshake_cfg.spec.build_outgoing(PeerRole::Server) {
                    if sock.send(p).await.is_none() {
                        error!("Failed to send handshake packet to remote, closing connection");
                        return;
                    }
                    debug!(
                        "Sent {} handshake packet ({} bytes) to: {}",
                        handshake_cfg.spec.mode_name(),
                        p.len(),
                        sock
                    );
                }

                let fec = fec_config.map(|c| Arc::new(Fec::new(c, sock.to_string())));

                // Consume peer handshake packet BEFORE eBPF offload attaches so SEQ/ACK include it.
                let handshake_matcher = handshake_cfg.matcher(PeerRole::Server);
                let mut eff_filter_handshake = handshake_cfg.filter_handshake;
                let mut allow_offload = offload.is_some();
                if offload.is_some() && eff_filter_handshake {
                    match forward::consume_initial_handshake(
                        &sock,
                        &udp_sock,
                        fec.as_deref(),
                        handshake_matcher.as_ref(),
                        Duration::from_secs(2),
                    )
                    .await
                    {
                        InitialHandshakeStatus::Consumed | InitialHandshakeStatus::PassThrough => {
                            eff_filter_handshake = false;
                        }
                        InitialHandshakeStatus::TimedOut => {
                            debug!(
                                "Timed out waiting for peer handshake on {sock}; keeping userspace path so filter_handshake stays active"
                            );
                            allow_offload = false;
                        }
                        InitialHandshakeStatus::Closed => {
                            debug!("Client closed before handshake completion: {sock}");
                            return;
                        }
                    }
                }

                let offloaded = if allow_offload {
                    offload::register(offload.as_ref(), &mut sock, udp_local, remote_addr)
                } else {
                    None
                };
                let sock = Arc::new(sock);
                offload::start_connection(offloaded.as_ref(), &sock, fec.as_ref(), &udp_sock);

                let opts = ForwardOptions {
                    gso,
                    keepalive,
                    filter_handshake: eff_filter_handshake,
                    handshake_matcher,
                    metrics: Some(metrics),
                };
                forward(sock, udp_sock, remote_addr, fec, offloaded, opts).await;
            });
        }
    });

    let result = tokio::select! {
        result = main_loop => result.unwrap(),
        _ = shutdown_signal() => {
            info!("Exiting");
            Ok(())
        }
    };
    if let Some(offload) = offload {
        offload.detach();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_identical_tun_and_l3_tun_names() {
        assert!(validate_distinct_tun_names("tun0", Some("tun0")).is_err());
        assert!(validate_distinct_tun_names(" tun0 ", Some("tun0")).is_err());
        assert!(validate_distinct_tun_names("tun0", Some("wl3t")).is_ok());
        assert!(validate_distinct_tun_names("", Some("wl3t")).is_ok());
        assert!(validate_distinct_tun_names("tun0", None).is_ok());
    }
}
