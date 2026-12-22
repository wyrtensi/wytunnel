//! Experimental L3 IP-packet tunnel mode (PR 3 pilot).
//!
//! Enforces strict pilot invariants before opening the dedicated L3 TUN interface:
//! - Authenticated encryption (`cipher=chacha20poly1305`) is mandatory (`cipher=none` forbidden).
//! - FEC and fallback transports must be disabled until every path is independently verified.
//! - FakeTCP is disallowed in L3 pilot mode so L3 never shares the FakeTCP TUN interface.

pub mod policy;
pub mod tun;
pub mod validate;

use crate::l3::validate::{DEFAULT_L3_MTU, Ipv4Cidr, L3CidrPolicy, MAX_L3_MTU, MIN_L3_MTU};
use crate::transport::{CipherMode, TransportConfig, TransportKind};
use clap::{Arg, ArgAction, ArgMatches, value_parser};
use log::warn;
use std::io;
use std::net::Ipv4Addr;

/// Validated L3 pilot configuration.
#[derive(Clone, Debug)]
pub struct L3Config {
    pub tun_name: String,
    pub local_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
    pub mtu: usize,
    pub cidr_policy: L3CidrPolicy,
}

/// CLI arguments for L3 TUN mode (shared by `wytunnel_client` and `wytunnel_server`).
pub fn args() -> [Arg; 6] {
    [
        Arg::new("l3_tun")
            .long("l3-tun")
            .required(false)
            .value_name("NAME")
            .help("Enable dedicated L3 IP-packet TUN mode with this interface name (disables UDP relay)"),
        Arg::new("l3_local")
            .long("l3-local")
            .required(false)
            .value_name("IPV4")
            .help("Local IPv4 address assigned to the dedicated L3 TUN interface"),
        Arg::new("l3_peer")
            .long("l3-peer")
            .required(false)
            .value_name("IPV4")
            .help("Peer point-to-point IPv4 address assigned to the dedicated L3 TUN interface"),
        Arg::new("l3_mtu")
            .long("l3-mtu")
            .required(false)
            .value_name("BYTES")
            .default_value("1280")
            .value_parser(value_parser!(u16).range(MIN_L3_MTU as i64..=MAX_L3_MTU as i64))
            .help("MTU for the dedicated L3 TUN interface (576..=1442, default 1280)"),
        Arg::new("l3_allow_cidr")
            .long("l3-allow-cidr")
            .required(false)
            .action(ArgAction::Append)
            .value_name("CIDR")
            .help("Restrict L3 tunnel traffic to allowed IPv4 CIDR(s) (repeatable; e.g. 10.240.0.0/24)"),
        Arg::new("l3_allow_all")
            .long("l3-allow-all")
            .required(false)
            .action(ArgAction::SetTrue)
            .help("Explicitly allow all valid IPv4 packets on the L3 TUN (without --l3-allow-cidr or --l3-allow-all, L3 fails closed and drops all traffic)"),
    ]
}

impl L3Config {
    /// Validates CLI flags and enforces all PR 3 L3 pilot safety guards.
    pub fn from_matches(
        matches: &ArgMatches,
        transport_cfg: &TransportConfig,
        fec_enabled: bool,
    ) -> io::Result<Option<Self>> {
        let Some(tun_name) = matches.get_one::<String>("l3_tun") else {
            return Ok(None);
        };
        if tun_name.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--l3-tun requires a non-empty interface name",
            ));
        }
        validate_l3_transport_guards(transport_cfg, fec_enabled)?;

        let local_ip: Ipv4Addr = matches
            .get_one::<String>("l3_local")
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--l3-tun requires --l3-local <IPV4>",
                )
            })?
            .parse()
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid --l3-local IPv4 address",
                )
            })?;

        let peer_ip: Ipv4Addr = matches
            .get_one::<String>("l3_peer")
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--l3-tun requires --l3-peer <IPV4>",
                )
            })?
            .parse()
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid --l3-peer IPv4 address",
                )
            })?;

        let mtu = matches
            .get_one::<u16>("l3_mtu")
            .map(|&v| usize::from(v))
            .unwrap_or(DEFAULT_L3_MTU);
        if !(MIN_L3_MTU..=MAX_L3_MTU).contains(&mtu) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--l3-mtu must be between {MIN_L3_MTU} and {MAX_L3_MTU}"),
            ));
        }

        let allow_all = matches.get_flag("l3_allow_all");
        let mut allow_cidrs = Vec::new();
        if let Some(vals) = matches.get_many::<String>("l3_allow_cidr") {
            for raw in vals {
                for item in raw.split(',').filter(|s| !s.trim().is_empty()) {
                    allow_cidrs.push(Ipv4Cidr::parse(item)?);
                }
            }
        }
        if allow_all && !allow_cidrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--l3-allow-all cannot be combined with --l3-allow-cidr",
            ));
        }
        let cidr_policy = if allow_all {
            L3CidrPolicy::AllowAll
        } else if !allow_cidrs.is_empty() {
            L3CidrPolicy::AllowList(allow_cidrs)
        } else {
            warn!(
                "L3 TUN '{}' started with no --l3-allow-cidr and no --l3-allow-all; failing closed (DenyAll)",
                tun_name
            );
            L3CidrPolicy::DenyAll
        };

        Ok(Some(Self {
            tun_name: tun_name.clone(),
            local_ip,
            peer_ip,
            mtu,
            cidr_policy,
        }))
    }
}

/// Enforces mandatory PR 3 L3 safety guards:
/// - `cipher=chacha20poly1305` required (`cipher=none` forbidden).
/// - `fec` must be disabled.
/// - `fallback_tx` and `fallback_rx` must be empty.
/// - Only raw transports (`esp` / `l2tpv3`) are permitted; FakeTCP is rejected.
pub fn validate_l3_transport_guards(
    transport_cfg: &TransportConfig,
    fec_enabled: bool,
) -> io::Result<()> {
    if transport_cfg.cipher != CipherMode::ChaCha20Poly1305 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "L3 mode forbids --cipher none; authenticated encryption (chacha20poly1305) is required",
        ));
    }
    if fec_enabled {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "L3 pilot mode requires FEC (--fec) to be disabled",
        ));
    }
    if !transport_cfg.fallback_tx.is_empty() || !transport_cfg.fallback_rx.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "L3 pilot mode requires fallback transports (--fallback-*) to be disabled",
        ));
    }
    if transport_cfg.tx_primary == TransportKind::Faketcp
        || transport_cfg.rx_primary == TransportKind::Faketcp
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "L3 pilot mode supports raw encrypted transports (esp/l2tpv3) only; FakeTCP is disallowed",
        ));
    }
    if transport_cfg.psk.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "L3 mode requires --psk or --psk-file",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::crypto::PskMaterial;
    use std::time::Duration;

    fn valid_esp_cfg() -> TransportConfig {
        TransportConfig {
            tx_primary: TransportKind::Esp,
            rx_primary: TransportKind::Esp,
            fallback_tx: vec![],
            fallback_rx: vec![],
            fallback_delay: Duration::from_secs(10),
            fallback_failback: true,
            fallback_probe_interval: Duration::from_secs(60),
            cipher: CipherMode::ChaCha20Poly1305,
            psk: Some(PskMaterial::from_bytes([0x55; 32])),
            peer_ip: Some(Ipv4Addr::LOCALHOST),
            bind_ip: None,
            raw_fwmark: None,
            uni_tcp_port: None,
        }
    }

    #[test]
    fn guards_accept_encrypted_raw_without_fec_or_fallback() {
        assert!(validate_l3_transport_guards(&valid_esp_cfg(), false).is_ok());
    }

    #[test]
    fn guards_reject_cipher_none_fec_fallback_and_faketcp() {
        let mut no_cipher = valid_esp_cfg();
        no_cipher.cipher = CipherMode::None;
        assert!(validate_l3_transport_guards(&no_cipher, false).is_err());

        assert!(validate_l3_transport_guards(&valid_esp_cfg(), true).is_err());

        let mut with_fb = valid_esp_cfg();
        with_fb.fallback_tx = vec![TransportKind::L2tpv3];
        assert!(validate_l3_transport_guards(&with_fb, false).is_err());

        let mut faketcp = valid_esp_cfg();
        faketcp.tx_primary = TransportKind::Faketcp;
        assert!(validate_l3_transport_guards(&faketcp, false).is_err());
    }

    #[test]
    fn cli_cidr_policy_parses_three_states_and_rejects_ambiguous() {
        let make_cmd = || clap::Command::new("test").args(args());
        let esp = valid_esp_cfg();

        // Missing policy -> DenyAll (fail-closed)
        let m_none = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
            ])
            .unwrap();
        let cfg_none = L3Config::from_matches(&m_none, &esp, false)
            .unwrap()
            .unwrap();
        assert_eq!(cfg_none.cidr_policy, L3CidrPolicy::DenyAll);

        // Explicit --l3-allow-all -> AllowAll
        let m_all = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-all",
            ])
            .unwrap();
        let cfg_all = L3Config::from_matches(&m_all, &esp, false)
            .unwrap()
            .unwrap();
        assert_eq!(cfg_all.cidr_policy, L3CidrPolicy::AllowAll);

        // Explicit --l3-allow-cidr -> AllowList
        let m_list = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-cidr",
                "10.240.0.0/24",
            ])
            .unwrap();
        let cfg_list = L3Config::from_matches(&m_list, &esp, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            cfg_list.cidr_policy,
            L3CidrPolicy::AllowList(vec![Ipv4Cidr::parse("10.240.0.0/24").unwrap()])
        );

        // Ambiguous (--l3-allow-all + --l3-allow-cidr) -> rejected
        let m_both = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-all",
                "--l3-allow-cidr",
                "10.240.0.0/24",
            ])
            .unwrap();
        assert!(L3Config::from_matches(&m_both, &esp, false).is_err());
    }
}
