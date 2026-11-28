use clap::{Arg, ArgAction, Command, crate_version, value_parser};
use log::{debug, error, info, warn};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use wytunnel::fec::{self, Fec, FecConfig, HEADROOM};
use wytunnel::forward::{self, ForwardOptions, InitialHandshakeStatus, forward};
use wytunnel::keepalive::KeepaliveConfig;
use wytunnel::metrics::{self, Metrics};
use wytunnel::offload;
use wytunnel::pool::{self, ClientPoolConfig};
use wytunnel::session::Connections;
use wytunnel::utils::{
    assign_address, connect_udp_marked, decode_base64_lenient, new_udp_listener, raise_fd_limit,
    shutdown_signal, udp_recv_pktinfo,
};
use wytunnel_faketcp::packet::MAX_PACKET_LEN;
use wytunnel_faketcp::tun::Tun;
use wytunnel_faketcp::{Merge, Socket, Stack};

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
                .required(true)
                .value_name("IP:PORT")
                .help("IP and port where WyTunnel Client listens for incoming UDP datagrams"),
        )
        .arg(
            Arg::new("remote")
                .short('r')
                .long("remote")
                .required(true)
                .value_name("IP or HOST NAME:PORT")
                .help("Address or host name and port of WyTunnel Server"),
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
        .arg(
            Arg::new("handshake_packet")
                .long("handshake-packet")
                .required(false)
                .value_name("PATH")
                .conflicts_with("handshake_packet_data")
                .help("File whose bytes are sent as the first data packet after FakeTCP handshake"),
        )
        .arg(
            Arg::new("handshake_packet_data")
                .long("handshake-packet-data")
                .required(false)
                .value_name("BASE64")
                .conflicts_with("handshake_packet")
                .allow_hyphen_values(true)
                .help("Base64-encoded bytes sent as the first data packet after FakeTCP handshake"),
        )
        .arg(
            Arg::new("filter_handshake")
                .long("filter-handshake")
                .required(false)
                .action(ArgAction::SetTrue)
                .help("Drop the first incoming data packet from the server after handshake"),
        )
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
        .get_matches();

    let local_addr: SocketAddr = matches
        .get_one::<String>("local")
        .unwrap()
        .parse()
        .expect("bad local address");

    let ipv4_only = matches.get_flag("ipv4_only");
    let remote_addr = tokio::net::lookup_host(matches.get_one::<String>("remote").unwrap())
        .await
        .expect("bad remote address or host")
        .find(|addr| !ipv4_only || addr.is_ipv4())
        .expect("unable to resolve remote host name");
    info!("Remote address is: {}", remote_addr);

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

    let tun_name = matches.get_one::<String>("tun").unwrap();
    let handshake_packet: Option<Vec<u8>> = if let Some(path) =
        matches.get_one::<String>("handshake_packet")
    {
        Some(fs::read(path)?)
    } else {
        matches
            .get_one::<String>("handshake_packet_data")
            .map(|b64| {
                decode_base64_lenient(b64).expect("failed to decode base64 --handshake-packet-data")
            })
    };
    let filter_handshake = matches.get_flag("filter_handshake") || handshake_packet.is_some();
    let legacy_seq = matches.get_flag("legacy_seq");
    let fwmark = matches.get_one::<u32>("fwmark").copied();

    let fec_config = FecConfig::from_matches(&matches);
    if let Some(c) = fec_config {
        info!("FEC enabled: {c}");
    }
    let keepalive = KeepaliveConfig::from_matches(&matches);
    let num_cpus = num_cpus::get();
    info!("{} cores available", num_cpus);

    let gso = forward::gso(&matches);
    let tun = Tun::create(tun_name, num_cpus, gso)?;
    assign_address(tun[0].name(), tun_local.into(), tun_peer.into());
    if remote_addr.is_ipv6() {
        assign_address(
            tun[0].name(),
            tun_local6.unwrap().into(),
            tun_peer6.unwrap().into(),
        );
    }
    info!("Created TUN device {}", tun[0].name());

    let tun_peer_ip = match remote_addr {
        SocketAddr::V4(_) => IpAddr::V4(tun_peer),
        SocketAddr::V6(_) => IpAddr::V6(tun_peer6.unwrap()),
    };

    let gro = tun[0].gro();
    let pool_cfg = ClientPoolConfig::from_matches(
        &matches,
        fec_config,
        keepalive,
        handshake_packet.clone(),
        filter_handshake,
        gro,
    );
    let pool_enabled = pool_cfg.pool_size > 0;

    // In pool mode, the 6-byte client mux layer runs in userspace (keeping TUN GRO + SIMD FEC);
    // in direct mode, eBPF clsact offload converts established flows directly on the NIC.
    let offload = if pool_enabled {
        info!(
            "Pool mode enabled ({} streams): using userspace mux + TUN GRO",
            pool_cfg.pool_size
        );
        None
    } else {
        offload::start(
            &matches,
            tun[0].name(),
            fec_config.is_some(),
            Some((tun_peer_ip, remote_addr.ip())),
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

    let udp_sock = Arc::new(new_udp_listener(local_addr, !pool_enabled, fwmark)?);
    let merge = if gro { Merge::Always } else { Merge::Never };
    let mut stack = Stack::new_with_options(tun, tun_peer, tun_peer6, merge, legacy_seq);

    let shutdown = CancellationToken::new();

    if pool_enabled {
        let pool_shutdown = shutdown.clone();
        let mut pool_task = tokio::spawn(pool::run_client_pool(
            stack,
            udp_sock,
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
    type ClientSessionPayload = (Arc<Socket>, Option<Arc<Fec>>);
    let connections: Arc<Connections<ClientSessionPayload>> = Arc::new(Connections::new());
    let main_offload = offload.clone();
    let main_loop = tokio::spawn(async move {
        let offload = main_offload;
        let mut buf_r = [0u8; HEADROOM + MAX_PACKET_LEN];

        loop {
            let (size, udp_remote_addr, udp_local_addr) =
                match udp_recv_pktinfo(&udp_sock, &mut buf_r[HEADROOM..]).await {
                    Ok(pkt) => pkt,
                    Err(e) => {
                        warn!("UDP listener recv error: {e}");
                        continue;
                    }
                };

            if let Some(session) = connections.get(&udp_remote_addr).await {
                let (ref sock, ref fec) = *session.payload();
                if fec::send_datagram(sock, fec.as_deref(), &mut buf_r[..HEADROOM + size])
                    .await
                    .is_none()
                {
                    connections.finish(&session).await;
                } else {
                    metrics.add_tx_packets(1);
                }
                continue;
            }

            info!("New UDP client from {}", udp_remote_addr);
            let merges = gro
                && !offload::may_convert(
                    offload.as_ref(),
                    udp_remote_addr,
                    tun_peer_ip,
                    remote_addr.ip(),
                );
            let Some(mut sock) = stack.connect_merging(remote_addr, merges).await else {
                error!("Unable to connect to remote {}", remote_addr);
                continue;
            };

            // Strict handshake ordering (sagan × oexi):
            // 1) 3-way random-ISN FakeTCP handshake (completed above)
            // 2) Optional handshake packet in userspace BEFORE eBPF offload and FEC
            if let Some(ref p) = handshake_packet {
                if sock.send(p).await.is_none() {
                    error!("Failed to send handshake packet to remote, closing connection");
                    continue;
                }
                debug!("Sent handshake packet to: {}", sock);
            }

            let fec = fec_config.map(|c| Arc::new(Fec::new(c, sock.to_string())));

            if fec::send_datagram(&sock, fec.as_deref(), &mut buf_r[..HEADROOM + size])
                .await
                .is_none()
            {
                continue;
            }
            metrics.add_tx_packets(1);

            let bind_addr = match (udp_remote_addr, udp_local_addr) {
                (SocketAddr::V4(_), IpAddr::V4(udp_local_ipv4)) => {
                    SocketAddr::V4(SocketAddrV4::new(udp_local_ipv4, local_addr.port()))
                }
                (SocketAddr::V6(udp_remote_addr), IpAddr::V6(udp_local_ipv6)) => {
                    SocketAddr::V6(SocketAddrV6::new(
                        udp_local_ipv6,
                        local_addr.port(),
                        udp_remote_addr.flowinfo(),
                        udp_remote_addr.scope_id(),
                    ))
                }
                (_, _) => {
                    warn!(
                        "Unexpected family combination for udp_remote_addr={udp_remote_addr} and udp_local_addr={udp_local_addr}; skipping packet"
                    );
                    continue;
                }
            };

            let udp_sock = match connect_udp_marked(bind_addr, udp_remote_addr, true, fwmark).await
            {
                Ok(sock) => Arc::new(sock),
                Err(e) => {
                    error!(
                        "Unable to connect UDP socket to {}: {}, closing connection",
                        udp_remote_addr, e
                    );
                    continue;
                }
            };

            let mut eff_filter_handshake = filter_handshake;
            let mut allow_offload = offload.is_some();
            if offload.is_some() && eff_filter_handshake {
                match forward::consume_initial_handshake(
                    &sock,
                    &udp_sock,
                    fec.as_deref(),
                    handshake_packet.as_deref(),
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
                        debug!("Peer closed before handshake completion: {sock}");
                        continue;
                    }
                }
            }

            // 3) Register flow in eBPF offload map (inherits post-handshake seq/ack)
            let offloaded = if allow_offload {
                offload::register(offload.as_ref(), &mut sock, bind_addr, udp_remote_addr)
            } else {
                None
            };
            let sock = Arc::new(sock);
            offload::start_connection(offloaded.as_ref(), &sock, fec.as_ref(), &udp_sock);

            let session = connections
                .register(udp_remote_addr, (sock.clone(), fec.clone()))
                .await;

            let connections = connections.clone();
            let opts = ForwardOptions {
                gso,
                keepalive,
                filter_handshake: eff_filter_handshake,
                expected_handshake: handshake_packet.clone(),
                metrics: Some(metrics.clone()),
            };
            tokio::spawn(async move {
                forward(sock, udp_sock, udp_remote_addr, fec, offloaded, opts).await;
                connections.finish(&session).await;
                debug!("Removed fake TCP session from connections table");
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
