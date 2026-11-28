use clap::{Arg, ArgAction, Command, crate_version, value_parser};
use log::{debug, error, info};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use wytunnel::fec::{self, Fec, FecConfig};
use wytunnel::forward::{self, ForwardOptions, InitialHandshakeStatus, forward};
use wytunnel::keepalive::KeepaliveConfig;
use wytunnel::metrics::{self, Metrics};
use wytunnel::offload;
use wytunnel::pool;
use wytunnel::utils::{
    assign_address, connect_udp_ephemeral, decode_base64_lenient, raise_fd_limit, shutdown_signal,
};
use wytunnel_faketcp::tun::Tun;
use wytunnel_faketcp::{Merge, Stack};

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
                .required(true)
                .value_name("PORT")
                .help("Port where WyTunnel Server listens for incoming FakeTCP connections"),
        )
        .arg(
            Arg::new("remote")
                .short('r')
                .long("remote")
                .required(true)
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
                .help("Drop the first incoming data packet from the client after handshake"),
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
        .args(pool::server_args())
        .get_matches();

    let local_port: u16 = matches
        .get_one::<String>("local")
        .unwrap()
        .parse()
        .expect("bad local port");

    let remote_addr = tokio::net::lookup_host(matches.get_one::<String>("remote").unwrap())
        .await
        .expect("bad remote address or host")
        .next()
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
    let pool_mode = matches.get_flag("pool_mode");
    let pool_client_ttl =
        Duration::from_secs(*matches.get_one::<u64>("pool_client_ttl").unwrap_or(&180));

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
    if let (Some(tun_local6), Some(tun_peer6)) = (tun_local6, tun_peer6) {
        assign_address(tun[0].name(), tun_local6.into(), tun_peer6.into());
    }
    info!("Created TUN device {}", tun[0].name());

    let offload = if pool_mode {
        info!("Pool mode enabled: using userspace client-mux + TUN GRO");
        None
    } else {
        offload::start(&matches, tun[0].name(), fec_config.is_some(), None)
    };

    let metrics = Metrics::new(
        "server",
        if pool_mode { "pool" } else { "direct" },
        offload.is_some(),
        fec_config,
        0,
    );
    let _metrics_guard = match matches.get_one::<String>("metrics_listen") {
        Some(listen) => Some(metrics::start_server(listen, metrics.clone()).await?),
        None => None,
    };

    let merge = match (tun[0].gro(), &offload) {
        (false, _) => Merge::Never,
        (true, None) => Merge::Always,
        (true, Some(_)) => Merge::WithPeer,
    };
    let mut stack = Stack::new_with_options(tun, tun_local, tun_local6, merge, legacy_seq);
    stack.listen(local_port);
    info!("Listening on {}", local_port);

    let shutdown = CancellationToken::new();

    if pool_mode {
        let pool_shutdown = shutdown.clone();
        let mut pool_task = tokio::spawn(pool::run_server_pool(
            stack,
            remote_addr,
            fec_config,
            keepalive,
            handshake_packet,
            filter_handshake,
            fwmark,
            pool_client_ttl,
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
            let handshake_packet = handshake_packet.clone();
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
                if let Some(ref p) = handshake_packet {
                    if sock.send(p).await.is_none() {
                        error!("Failed to send handshake packet to remote, closing connection");
                        return;
                    }
                    debug!("Sent handshake packet to: {}", sock);
                }

                let fec = fec_config.map(|c| Arc::new(Fec::new(c, sock.to_string())));

                // Consume peer handshake packet BEFORE eBPF offload attaches so SEQ/ACK include it.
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
                    expected_handshake: handshake_packet,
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
