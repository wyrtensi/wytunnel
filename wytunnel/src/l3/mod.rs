//! Experimental L3 IP-packet tunnel mode (PR 3 pilot).
//!
//! Enforces strict pilot invariants before opening the dedicated L3 TUN interface:
//! - Authenticated encryption (`cipher=chacha20poly1305`) is mandatory (`cipher=none` forbidden).
//! - FEC and fallback transports must be disabled until every path is independently verified.
//! - FakeTCP is disallowed in L3 pilot mode so L3 never shares the FakeTCP TUN interface.

pub mod tun;
pub mod validate;

use crate::l3::validate::{DEFAULT_L3_MTU, Ipv4Cidr, MAX_L3_MTU, MIN_L3_MTU};
use crate::transport::{CipherMode, TransportConfig, TransportKind};
use clap::{Arg, ArgAction, ArgMatches, value_parser};
use std::io;
use std::net::Ipv4Addr;

/// Validated L3 pilot configuration.
#[derive(Clone, Debug)]
pub struct L3Config {
    pub tun_name: String,
    pub local_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
    pub mtu: usize,
    pub allow_cidrs: Vec<Ipv4Cidr>,
}

/// CLI arguments for L3 TUN mode (shared by `wytunnel_client` and `wytunnel_server`).
pub fn args() -> [Arg; 5] {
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

        let mut allow_cidrs = Vec::new();
        if let Some(vals) = matches.get_many::<String>("l3_allow_cidr") {
            for raw in vals {
                for item in raw.split(',').filter(|s| !s.trim().is_empty()) {
                    allow_cidrs.push(Ipv4Cidr::parse(item)?);
                }
            }
        }

        Ok(Some(Self {
            tun_name: tun_name.clone(),
            local_ip,
            peer_ip,
            mtu,
            allow_cidrs,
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
}
