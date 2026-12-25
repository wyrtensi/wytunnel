use clap::{Arg, ArgAction, Command, crate_version, value_parser};
use log::info;
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use wytunnel::direct::DirectClient;
use wytunnel::fec::{self, FecConfig};
use wytunnel::forward;
use wytunnel::handshake::{self, HandshakeConfig};
use wytunnel::keepalive::KeepaliveConfig;
use wytunnel::l3::{
    self, L3Config,
    tun::{L3Role, L3TunIo},
};
use wytunnel::metrics::{self, ConnectMode, Metrics};
use wytunnel::offload;
use wytunnel::pool::{self, ClientPoolConfig};
use wytunnel::transport::coordinator::{self, CoordinatorConfig, make_symmetric_faketcp_bridge};
use wytunnel::transport::{self, Direction, TransportConfig, TransportKind};
use wytunnel::utils::{assign_address, new_udp_listener, raise_fd_limit, shutdown_signal};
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

    let matches = Command::new("WyTunnel Client")
        .version(crate_version!())
        .author("wyrtensi (based on phantun by Datong Sun & community contributors)")
        .arg(
            Arg::new("local")
                .short('l')
                .long("local")
                .required_unless_present("l3_tun")
                .value_name("IP:PORT")
                .help("IP and port where WyTunnel Client listens for incoming UDP datagrams"),
        )
        .arg(
            Arg::new("remote")
                .short('r')
                .long("remote")
                .required(false)
                .value_name("IP or HOST NAME:PORT")
                .help("Address or host name and port of WyTunnel Server (required for forward/auto)"),
        )
        .arg(
            Arg::new("listen_port")
                .long("listen-port")
                .required(false)
                .value_name("PORT")
                .value_parser(value_parser!(u16).range(1..=65535))
                .help("FakeTCP port where WyTunnel Client listens for reverse/auto server connections"),
        )
        .arg(
            Arg::new("allow_peer")
                .long("allow-peer")
                .required(false)
                .action(ArgAction::Append)
                .value_name("IP")
                .help("Restrict incoming FakeTCP SYN packets on --listen-port to this peer IP (repeatable)"),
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
                .default_value("192.168.200.1"),
        )
        .arg(
            Arg::new("tun_peer")
                .long("tun-peer")
                .required(false)
                .value_name("IP")
                .help("TUN interface IPv4 peer address (WyTunnel Client side)")
                .default_value("192.168.200.2"),
        )
        .arg(
            Arg::new("ipv4_only")
                .long("ipv4-only")
                .short('4')
                .required(false)
                .help("Only use IPv4 address when connecting to remote")
                .action(ArgAction::SetTrue)
                .conflicts_with_all(["tun_local6", "tun_peer6"]),
        )
        .arg(
            Arg::new("tun_local6")
                .long("tun-local6")
                .required(false)
                .value_name("IP")
                .help("TUN interface IPv6 local address (OS side)")
                .default_value("fcc8::1"),
        )
        .arg(
            Arg::new("tun_peer6")
                .long("tun-peer6")
                .required(false)
                .value_name("IP")
                .help("TUN interface IPv6 peer address (WyTunnel Client side)")
                .default_value("fcc8::2"),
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
        .args(ClientPoolConfig::args())
        .args(transport::args())
        .arg(transport::uni_tcp_port_arg())
        .args(l3::args())
        .get_matches();

    let local_addr: Option<SocketAddr> = matches
        .get_one::<String>("local")
        .map(|s| s.parse().expect("bad local address"));

    let ipv4_only = matches.get_flag("ipv4_only");
    let connect_mode = matches
        .get_one::<String>("connect_mode")
        .and_then(|s| ConnectMode::parse_str(s))
        .unwrap_or(ConnectMode::Forward);
    let listen_port = matches.get_one::<u16>("listen_port").copied();
    let allowed_peers: Option<HashSet<IpAddr>> =
        matches.get_many::<String>("allow_peer").map(|vals| {
            vals.map(|v| v.parse::<IpAddr>().expect("bad --allow-peer IP address"))
                .collect()
        });
    let pool_size_arg = usize::from(*matches.get_one::<u16>("pool_size").unwrap_or(&0));
    let l3_enabled = matches.contains_id("l3_tun");
    let tun_name = matches.get_one::<String>("tun").unwrap();
    validate_distinct_tun_names(
        tun_name,
        matches.get_one::<String>("l3_tun").map(String::as_str),
    )?;
    let effective_pool_size = if l3_enabled && pool_size_arg == 0 {
        1
    } else {
        pool_size_arg
    };
    let transport_cfg = TransportConfig::from_matches(&matches, effective_pool_size)?;
    if l3_enabled && transport_cfg.psk.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "L3 mode requires --psk or --psk-file",
        ));
    }

    if transport_cfg.needs_tun() && matches!(connect_mode, ConnectMode::Reverse | ConnectMode::Auto)
    {
        if effective_pool_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--connect-mode reverse/auto requires --pool-size >= 1",
            ));
        }
        if listen_port.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--connect-mode reverse/auto requires --listen-port <PORT>",
            ));
        }
    }

    let remote_addr: Option<SocketAddr> = match matches.get_one::<String>("remote") {
        Some(raw) => {
            let resolved = tokio::net::lookup_host(raw)
                .await
                .expect("bad remote address or host")
                .find(|addr| !ipv4_only || addr.is_ipv4())
                .expect("unable to resolve remote host name");
            info!("Remote address is: {}", resolved);
            Some(resolved)
        }
        None => {
            if transport_cfg.needs_tun() && connect_mode != ConnectMode::Reverse {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--remote is required unless --connect-mode reverse is set",
                ));
            }
            None
        }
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

    let (tun_local6, tun_peer6): (Option<Ipv6Addr>, Option<Ipv6Addr>) = if ipv4_only {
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
        let peer_ip = transport_cfg
            .peer_ip
            .or_else(|| remote_addr.map(|a| a.ip()))
            .or_else(|| {
                allowed_peers
                    .as_ref()
                    .and_then(|set| set.iter().next().copied())
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "L3 mode requires --peer-ip <IP> or --remote",
                )
            })?;
        let target_streams = if transport_cfg.symmetric_faketcp() {
            effective_pool_size.max(1)
        } else {
            1
        };
        let metrics = Metrics::new("client", "l3", false, None, target_streams);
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
            L3TunIo::open_from_config(&l3_cfg, L3Role::Client, diag_events, metrics.clone())?;
        let symmetric_faketcp = transport_cfg.symmetric_faketcp();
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
                .or_else(|| remote_addr.map(|a| a.port()))
                .unwrap_or(4567),
            uni_tcp_listen_port: transport_cfg.uni_tcp_port.or(listen_port).unwrap_or(4567),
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
            let mut pool_cfg = ClientPoolConfig::from_matches(
                &matches,
                None,
                keepalive,
                handshake_cfg.spec.clone(),
                handshake_cfg.filter_handshake,
                gro,
            );
            pool_cfg.pool_size = pool_cfg.pool_size.max(1);
            let merge = if gro { Merge::Always } else { Merge::Never };
            let mut stack = Stack::new_with_options(tun, tun_peer, tun_peer6, merge, legacy_seq);
            if let Some(ref peers) = allowed_peers {
                stack.set_allowed_peers(Some(peers.clone()));
            }
            if let Some(port) = listen_port {
                stack.listen(port);
                info!(
                    "Client listening for reverse FakeTCP connections on port {}",
                    port
                );
            }
            metrics.set_stack_stats(stack.stats());
            let initially_paused = transport_cfg.tx_primary != TransportKind::Faketcp;
            let (bridge, faketcp_handle) = make_symmetric_faketcp_bridge(initially_paused);
            let mut pool_task = tokio::spawn(pool::run_client_pool_coordinated(
                stack,
                remote_addr,
                pool_cfg,
                metrics.clone(),
                bridge,
                shutdown.clone(),
            ));
            let mut coord_task = tokio::spawn(coordinator::run_coordinator(
                "client-l3",
                l3_io,
                Direction::ClientToServer,
                Direction::ServerToClient,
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
            "client-l3",
            l3_io,
            Direction::ClientToServer,
            Direction::ServerToClient,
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

    let local_addr = local_addr.expect("--local is required outside --l3-tun mode");

    // Pure raw or asymmetric transport path: skip TUN creation and eBPF offload completely.
    if !transport_cfg.needs_tun() {
        let peer_ip = transport_cfg
            .peer_ip
            .or_else(|| remote_addr.map(|a| a.ip()))
            .or_else(|| {
                allowed_peers
                    .as_ref()
                    .and_then(|set| set.iter().next().copied())
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "raw/asymmetric transport requires --peer-ip <IP> or --remote",
                )
            })?;
        let metrics = Metrics::new("client", "pool", false, fec_config, 1);
        let _metrics_guard = match matches.get_one::<String>("metrics_listen") {
            Some(listen) => Some(metrics::start_server(listen, metrics.clone()).await?),
            None => None,
        };
        let udp_sock = Arc::new(new_udp_listener(local_addr, false, fwmark)?);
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
                .or_else(|| remote_addr.map(|a| a.port()))
                .unwrap_or(4567),
            uni_tcp_listen_port: transport_cfg.uni_tcp_port.or(listen_port).unwrap_or(4567),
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
        let mut coord_task = tokio::spawn(coordinator::run_client_coordinator(
            udp_sock,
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
    if let (Some(l6), Some(p6)) = (tun_local6, tun_peer6) {
        assign_address(tun[0].name(), l6.into(), p6.into());
    }
    info!("Created TUN device {}", tun[0].name());

    let tun_peer_ip = match remote_addr {
        Some(SocketAddr::V6(_)) => IpAddr::V6(tun_peer6.unwrap()),
        _ => IpAddr::V4(tun_peer),
    };

    let gro = tun[0].gro();
    let pool_cfg = ClientPoolConfig::from_matches(
        &matches,
        fec_config,
        keepalive,
        handshake_cfg.spec.clone(),
        handshake_cfg.filter_handshake,
        gro,
    );
    let pool_enabled = pool_cfg.pool_size > 0;

    // In pool mode, the 6-byte client mux layer runs in userspace (keeping TUN GRO + SIMD FEC);
    // in direct mode, eBPF clsact offload converts established flows directly on the NIC.
    let offload = if pool_enabled {
        info!(
            "Pool mode enabled ({} streams, connect_mode={}): using userspace mux + TUN GRO",
            pool_cfg.pool_size,
            pool_cfg.connect_mode.as_str()
        );
        None
    } else {
        offload::start(
            &matches,
            tun[0].name(),
            fec_config.is_some(),
            Some((
                tun_peer_ip,
                remote_addr.expect("direct mode requires --remote").ip(),
            )),
        )
    };

    let metrics = Metrics::new(
        "client",
        if pool_enabled { "pool" } else { "direct" },
        offload.is_some(),
        fec_config,
        pool_cfg.pool_size,
    );
    let _metrics_guard = match matches.get_one::<String>("metrics_listen") {
        Some(listen) => Some(metrics::start_server(listen, metrics.clone()).await?),
        None => None,
    };

    let udp_sock = new_udp_listener(local_addr, !pool_enabled, fwmark)?;
    let merge = if gro { Merge::Always } else { Merge::Never };
    let mut stack = Stack::new_with_options(tun, tun_peer, tun_peer6, merge, legacy_seq);
    if let Some(ref peers) = allowed_peers {
        stack.set_allowed_peers(Some(peers.clone()));
    }
    if let Some(port) = listen_port {
        stack.listen(port);
        info!(
            "Client listening for reverse FakeTCP connections on port {}",
            port
        );
    }
    metrics.set_stack_stats(stack.stats());

    let shutdown = CancellationToken::new();

    if transport_cfg.uses_coordinator() {
        let peer_ip = transport_cfg
            .peer_ip
            .or_else(|| remote_addr.map(|a| a.ip()))
            .or_else(|| {
                allowed_peers
                    .as_ref()
                    .and_then(|set| set.iter().next().copied())
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "symmetric FakeTCP with raw fallbacks requires --peer-ip <IP> or --remote",
                )
            })?;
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
            uni_tcp_dst_port: remote_addr.map_or(4567, |a| a.port()),
            uni_tcp_listen_port: listen_port.unwrap_or(4567),
            udp_port: transport_cfg.udp_port,
            udp_pool_ports: transport_cfg.udp_pool_ports,
            fallback_delay: transport_cfg.fallback_delay,
            fallback_failback: transport_cfg.fallback_failback,
            fallback_probe_interval: transport_cfg.fallback_probe_interval,
            rekey_interval: transport_cfg.rekey_interval,
            fec: fec_config,
            client_ttl: pool_cfg.client_ttl,
            udp_fwmark: fwmark,
        };
        let mut pool_task = tokio::spawn(pool::run_client_pool_coordinated(
            stack,
            remote_addr,
            pool_cfg,
            metrics.clone(),
            bridge,
            shutdown.clone(),
        ));
        let mut coord_task = tokio::spawn(coordinator::run_client_coordinator(
            Arc::new(udp_sock),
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

    if pool_enabled {
        let pool_shutdown = shutdown.clone();
        let mut pool_task = tokio::spawn(pool::run_client_pool(
            stack,
            Arc::new(udp_sock),
            remote_addr,
            pool_cfg,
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

    // Classic per-client direct mode (with generation-tracked Sessions, random ISN,
    // handshake packet, eBPF-aware keepalive, SIMD FEC, and eBPF clsact offload).
    let client = DirectClient {
        stack,
        udp_sock,
        local_port: local_addr.port(),
        remote_addr: remote_addr.expect("direct mode requires --remote"),
        tun_peer_ip,
        offload: offload.clone(),
        handshake: handshake_cfg,
        fec: fec_config,
        gro,
        gso,
        keepalive,
        fwmark,
        metrics,
    };
    let main_loop = tokio::spawn(async move {
        client.run().await;
        Ok(())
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
