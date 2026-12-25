pub mod codec;
pub mod coordinator;
pub mod crypto;
pub mod packet_io;
pub mod raw;
pub mod udp_obfs;

use crate::transport::crypto::PskMaterial;
use clap::{Arg, ArgAction, ArgMatches, value_parser};
use std::io;
use std::net::IpAddr;
use std::time::Duration;

/// Wire transport protocol identifier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TransportKind {
    #[default]
    Faketcp = 0,
    Esp = 1,
    L2tpv3 = 2,
    Udp = 3,
}

impl TransportKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Faketcp => "faketcp",
            Self::Esp => "esp",
            Self::L2tpv3 => "l2tpv3",
            Self::Udp => "udp",
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Faketcp),
            1 => Some(Self::Esp),
            2 => Some(Self::L2tpv3),
            3 => Some(Self::Udp),
            _ => None,
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "faketcp" => Some(Self::Faketcp),
            "esp" => Some(Self::Esp),
            "l2tpv3" => Some(Self::L2tpv3),
            "udp" | "udp-obfs" => Some(Self::Udp),
            _ => None,
        }
    }

    pub const fn is_raw(self) -> bool {
        matches!(self, Self::Esp | Self::L2tpv3)
    }
}

/// Wire cipher mode for raw and unidirectional transports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum CipherMode {
    #[default]
    ChaCha20Poly1305 = 0,
    None = 1,
}

impl CipherMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChaCha20Poly1305 => "chacha20poly1305",
            Self::None => "none",
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::None,
            _ => Self::ChaCha20Poly1305,
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "chacha20poly1305" => Some(Self::ChaCha20Poly1305),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// Logical packet direction between client and server (prevents reflection).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

impl Direction {
    pub const fn opposite(self) -> Self {
        match self {
            Self::ClientToServer => Self::ServerToClient,
            Self::ServerToClient => Self::ClientToServer,
        }
    }
}

/// CLI arguments configuring wire transport selection, fallbacks, PSK, and raw socket options.
pub fn args() -> [Arg; 19] {
    [
        Arg::new("transport")
            .long("transport")
            .required(false)
            .value_name("MODE")
            .value_parser(["faketcp", "esp", "l2tpv3", "udp", "udp-obfs"])
            .help("Shorthand setting both TX and RX primary wire transport (faketcp|esp|l2tpv3|udp)"),
        Arg::new("tx_transport")
            .long("tx-transport")
            .required(false)
            .value_name("MODE")
            .value_parser(["faketcp", "esp", "l2tpv3", "udp", "udp-obfs"])
            .help("Primary outbound (TX) wire transport (faketcp|esp|l2tpv3|udp)"),
        Arg::new("rx_transport")
            .long("rx-transport")
            .required(false)
            .value_name("MODE")
            .value_parser(["faketcp", "esp", "l2tpv3", "udp", "udp-obfs"])
            .help("Primary inbound (RX) wire transport (faketcp|esp|l2tpv3|udp)"),
        Arg::new("fallback_transport")
            .long("fallback-transport")
            .required(false)
            .value_name("LIST")
            .help("Comma-separated fallback wire transports for both TX and RX"),
        Arg::new("fallback_tx")
            .long("fallback-tx")
            .required(false)
            .value_name("LIST")
            .help("Comma-separated fallback outbound (TX) wire transports"),
        Arg::new("fallback_rx")
            .long("fallback-rx")
            .required(false)
            .value_name("LIST")
            .help("Comma-separated fallback inbound (RX) wire transports"),
        Arg::new("fallback_delay")
            .long("fallback-delay")
            .required(false)
            .value_name("SECS")
            .value_parser(value_parser!(u64).range(3..=300))
            .default_value("10")
            .help("Seconds without confirmation before probing fallback wire transports"),
        Arg::new("fallback_failback")
            .long("fallback-failback")
            .required(false)
            .action(ArgAction::SetTrue)
            .conflicts_with("no_fallback_failback")
            .help("Probe higher-priority wire transports for automatic failback (default: enabled)"),
        Arg::new("no_fallback_failback")
            .long("no-fallback-failback")
            .required(false)
            .action(ArgAction::SetTrue)
            .conflicts_with("fallback_failback")
            .help("Disable automatic failback to higher-priority wire transports"),
        Arg::new("fallback_probe_interval")
            .long("fallback-probe-interval")
            .required(false)
            .value_name("SECS")
            .value_parser(value_parser!(u64).range(5..=3600))
            .default_value("60")
            .help("Interval in seconds between failback probes"),
        Arg::new("psk")
            .long("psk")
            .required(false)
            .value_name("HEX_OR_BASE64")
            .conflicts_with("psk_file")
            .help("32-byte pre-shared key (64 hex chars or base64) for raw/asymmetric transports"),
        Arg::new("psk_file")
            .long("psk-file")
            .required(false)
            .value_name("PATH")
            .conflicts_with("psk")
            .help("Path to 0600 file containing the 32-byte pre-shared key"),
        Arg::new("cipher")
            .long("cipher")
            .required(false)
            .value_name("MODE")
            .value_parser(["chacha20poly1305", "none"])
            .default_value("chacha20poly1305")
            .help("Wire protection cipher for raw/asymmetric transports (chacha20poly1305|none)"),
        Arg::new("peer_ip")
            .long("peer-ip")
            .required(false)
            .value_name("IPV4")
            .help("Explicit peer IPv4 address for raw transports (defaults to --remote/--reverse-remote/--allow-peer)"),
        Arg::new("bind_ip")
            .long("bind-ip")
            .required(false)
            .value_name("IPV4")
            .help("Explicit local source IPv4 address for outbound raw sockets"),
        Arg::new("raw_fwmark")
            .long("raw-fwmark")
            .required(false)
            .value_name("MARK")
            .value_parser(parse_u32_mark)
            .help("Optional Linux SO_MARK (decimal or 0x hex) applied to outer raw sockets for policy routing"),
        Arg::new("udp_port")
            .long("udp-port")
            .required(false)
            .value_name("PORT")
            .value_parser(value_parser!(u16).range(1..=65535))
            .default_value("4500")
            .help("UDP port for unprivileged udp/udp-obfs transport (default: 4500)"),
        Arg::new("udp_pool_ports")
            .long("udp-pool-ports")
            .required(false)
            .value_name("N")
            .value_parser(value_parser!(u8).range(1..=16))
            .default_value("1")
            .help("Number of client ephemeral UDP sockets for flow-striped udp/udp-obfs (1..=16, default: 1)"),
        Arg::new("rekey_interval_secs")
            .long("rekey-interval-secs")
            .required(false)
            .value_name("SECS")
            .value_parser(parse_rekey_interval_secs)
            .default_value("3600")
            .help("Hitless make-before-break SA epoch rekey interval in seconds (0 = disabled, >= 5)"),
    ]
}

fn parse_rekey_interval_secs(raw: &str) -> Result<u64, String> {
    let val = raw
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid --rekey-interval-secs value: {raw}"))?;
    if val != 0 && val < 5 {
        return Err(format!(
            "--rekey-interval-secs must be 0 (disabled) or >= 5 (got {val})"
        ));
    }
    Ok(val)
}

/// Optional CLI arg for explicit unidirectional stateless FakeTCP port.
pub fn uni_tcp_port_arg() -> Arg {
    Arg::new("uni_tcp_port")
        .long("uni-tcp-port")
        .required(false)
        .value_name("PORT")
        .value_parser(value_parser!(u16).range(1..=65535))
        .help("Explicit TCP port for unidirectional stateless FakeTCP (when FakeTCP is only in TX or RX)")
}

fn parse_u32_mark(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).map_err(|_| format!("invalid hex fwmark: {raw}"))
    } else {
        trimmed
            .parse::<u32>()
            .map_err(|_| format!("invalid decimal fwmark: {raw}"))
    }
}

/// Validated wire transport configuration parsed from CLI arguments.
#[derive(Clone, Debug)]
pub struct TransportConfig {
    pub tx_primary: TransportKind,
    pub rx_primary: TransportKind,
    pub fallback_tx: Vec<TransportKind>,
    pub fallback_rx: Vec<TransportKind>,
    pub fallback_delay: Duration,
    pub fallback_failback: bool,
    pub fallback_probe_interval: Duration,
    pub cipher: CipherMode,
    pub psk: Option<PskMaterial>,
    pub peer_ip: Option<IpAddr>,
    pub bind_ip: Option<IpAddr>,
    pub raw_fwmark: Option<u32>,
    pub uni_tcp_port: Option<u16>,
    pub udp_port: u16,
    pub udp_pool_ports: u8,
    pub rekey_interval: Option<Duration>,
}

impl TransportConfig {
    pub fn tx_candidates(&self) -> Vec<TransportKind> {
        let mut out = Vec::with_capacity(1 + self.fallback_tx.len());
        out.push(self.tx_primary);
        out.extend_from_slice(&self.fallback_tx);
        out
    }

    pub fn rx_candidates(&self) -> Vec<TransportKind> {
        let mut out = Vec::with_capacity(1 + self.fallback_rx.len());
        out.push(self.rx_primary);
        out.extend_from_slice(&self.fallback_rx);
        out
    }

    /// True iff `faketcp` is present in BOTH TX and RX candidate sets (requires bidirectional TUN pool).
    pub fn symmetric_faketcp(&self) -> bool {
        self.tx_candidates().contains(&TransportKind::Faketcp)
            && self.rx_candidates().contains(&TransportKind::Faketcp)
    }

    /// True iff any configured TX or RX transport requires raw sockets (`esp`, `l2tpv3`, or unidirectional `faketcp`).
    pub fn uses_raw_sockets(&self) -> bool {
        let sym = self.symmetric_faketcp();
        self.tx_candidates()
            .into_iter()
            .chain(self.rx_candidates())
            .any(|k| k.is_raw() || (k == TransportKind::Faketcp && !sym))
    }

    /// True iff a TUN device is required (either legacy pure FakeTCP or symmetric FakeTCP + fallbacks).
    pub fn needs_tun(&self) -> bool {
        self.symmetric_faketcp()
    }

    /// True iff pure symmetric `faketcp/faketcp` with zero fallbacks (selects legacy v0.3.0 path).
    pub fn is_legacy_pure_faketcp(&self) -> bool {
        self.tx_primary == TransportKind::Faketcp
            && self.rx_primary == TransportKind::Faketcp
            && self.fallback_tx.is_empty()
            && self.fallback_rx.is_empty()
    }

    /// True iff the multi-transport coordinator should run.
    pub fn uses_coordinator(&self) -> bool {
        !self.is_legacy_pure_faketcp()
    }

    pub fn from_matches(matches: &ArgMatches, pool_size: usize) -> io::Result<Self> {
        let base_primary = matches
            .get_one::<String>("transport")
            .map(|s| {
                TransportKind::parse_str(s).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid --transport value: {s}"),
                    )
                })
            })
            .transpose()?
            .unwrap_or(TransportKind::Faketcp);

        let tx_primary = matches
            .get_one::<String>("tx_transport")
            .map(|s| {
                TransportKind::parse_str(s).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid --tx-transport value: {s}"),
                    )
                })
            })
            .transpose()?
            .unwrap_or(base_primary);

        let rx_primary = matches
            .get_one::<String>("rx_transport")
            .map(|s| {
                TransportKind::parse_str(s).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid --rx-transport value: {s}"),
                    )
                })
            })
            .transpose()?
            .unwrap_or(base_primary);

        let parse_fallback_list =
            |raw: &str, primary: TransportKind, flag: &str| -> io::Result<Vec<TransportKind>> {
                let mut out = Vec::new();
                for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let kind = TransportKind::parse_str(item).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("invalid transport '{item}' in {flag}"),
                        )
                    })?;
                    if kind == primary {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "{flag} must not repeat primary transport '{}'",
                                primary.as_str()
                            ),
                        ));
                    }
                    if out.contains(&kind) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("{flag} contains duplicate transport '{}'", kind.as_str()),
                        ));
                    }
                    out.push(kind);
                }
                Ok(out)
            };

        let shared_fb_raw = matches.get_one::<String>("fallback_transport");
        let fallback_tx = match matches.get_one::<String>("fallback_tx").or(shared_fb_raw) {
            Some(raw) => parse_fallback_list(raw, tx_primary, "--fallback-tx")?,
            None => Vec::new(),
        };
        let fallback_rx = match matches.get_one::<String>("fallback_rx").or(shared_fb_raw) {
            Some(raw) => parse_fallback_list(raw, rx_primary, "--fallback-rx")?,
            None => Vec::new(),
        };

        let fallback_delay =
            Duration::from_secs(*matches.get_one::<u64>("fallback_delay").unwrap_or(&10));
        let fallback_failback = !matches.get_flag("no_fallback_failback");
        let fallback_probe_interval = Duration::from_secs(
            *matches
                .get_one::<u64>("fallback_probe_interval")
                .unwrap_or(&60),
        );

        let cipher = matches
            .get_one::<String>("cipher")
            .and_then(|s| CipherMode::parse_str(s))
            .unwrap_or(CipherMode::ChaCha20Poly1305);

        let psk = if let Some(inline) = matches.get_one::<String>("psk") {
            Some(PskMaterial::parse_str(inline)?)
        } else if let Some(path) = matches.get_one::<String>("psk_file") {
            Some(PskMaterial::from_file(std::path::Path::new(path))?)
        } else {
            None
        };

        let peer_ip = matches
            .get_one::<String>("peer_ip")
            .map(|s| {
                s.parse::<IpAddr>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid --peer-ip IP address: {s}"),
                    )
                })
            })
            .transpose()?;

        let bind_ip = matches
            .get_one::<String>("bind_ip")
            .map(|s| {
                s.parse::<IpAddr>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid --bind-ip IP address: {s}"),
                    )
                })
            })
            .transpose()?;

        if let (Some(p), Some(b)) = (peer_ip, bind_ip)
            && p.is_ipv4() != b.is_ipv4()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--peer-ip ({p}) and --bind-ip ({b}) must use the same IP family"),
            ));
        }

        let raw_fwmark = matches.get_one::<u32>("raw_fwmark").copied();
        let uni_tcp_port = matches.get_one::<u16>("uni_tcp_port").copied();
        let udp_port = *matches.get_one::<u16>("udp_port").unwrap_or(&4500);
        let udp_pool_ports = *matches.get_one::<u8>("udp_pool_ports").unwrap_or(&1);
        let rekey_secs = *matches
            .get_one::<u64>("rekey_interval_secs")
            .unwrap_or(&3600);
        let rekey_interval = if rekey_secs == 0 {
            None
        } else {
            Some(Duration::from_secs(rekey_secs))
        };

        let cfg = Self {
            tx_primary,
            rx_primary,
            fallback_tx,
            fallback_rx,
            fallback_delay,
            fallback_failback,
            fallback_probe_interval,
            cipher,
            psk,
            peer_ip,
            bind_ip,
            raw_fwmark,
            uni_tcp_port,
            udp_port,
            udp_pool_ports,
            rekey_interval,
        };

        if cfg.uses_coordinator() {
            if cfg.psk.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--psk or --psk-file is required when using esp, l2tpv3, udp, asymmetric FakeTCP, or fallbacks",
                ));
            }
            if cfg.symmetric_faketcp() && pool_size == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "symmetric FakeTCP with fallbacks requires pool mode (--pool-size >= 1 or --pool-mode)",
                ));
            }
        }

        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Command;

    fn test_cmd() -> Command {
        Command::new("test")
            .args(args())
            .arg(uni_tcp_port_arg())
            .arg(
                Arg::new("pool_size")
                    .long("pool-size")
                    .value_parser(value_parser!(u16))
                    .default_value("0"),
            )
    }

    const HEX_PSK: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    #[test]
    fn rejects_pool_size_zero_when_faketcp_has_fallbacks() {
        let m = test_cmd()
            .try_get_matches_from([
                "test",
                "--transport",
                "faketcp",
                "--fallback-transport",
                "esp",
                "--psk",
                HEX_PSK,
            ])
            .unwrap();
        let err = TransportConfig::from_matches(&m, 0).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn accepts_pure_raw_with_pool_size_zero_without_tun() {
        let m = test_cmd()
            .try_get_matches_from(["test", "--transport", "esp", "--psk", HEX_PSK])
            .unwrap();
        let cfg = TransportConfig::from_matches(&m, 0).unwrap();
        assert!(!cfg.needs_tun());
        assert!(cfg.uses_coordinator());
        assert_eq!(cfg.tx_primary, TransportKind::Esp);
        assert_eq!(cfg.rx_primary, TransportKind::Esp);
    }

    #[test]
    fn rejects_duplicate_or_self_referencing_fallback() {
        let m1 = test_cmd()
            .try_get_matches_from([
                "test",
                "--tx-transport",
                "esp",
                "--rx-transport",
                "esp",
                "--fallback-tx",
                "esp",
                "--psk",
                HEX_PSK,
            ])
            .unwrap();
        assert!(TransportConfig::from_matches(&m1, 0).is_err());

        let m2 = test_cmd()
            .try_get_matches_from([
                "test",
                "--tx-transport",
                "esp",
                "--rx-transport",
                "esp",
                "--fallback-tx",
                "l2tpv3,l2tpv3",
                "--psk",
                HEX_PSK,
            ])
            .unwrap();
        assert!(TransportConfig::from_matches(&m2, 0).is_err());
    }

    #[test]
    fn requires_psk_for_raw_or_asymmetric_and_forbids_both_psk_flags() {
        let m_raw = test_cmd()
            .try_get_matches_from(["test", "--transport", "esp"])
            .unwrap();
        assert!(TransportConfig::from_matches(&m_raw, 0).is_err());

        let m_asym = test_cmd()
            .try_get_matches_from(["test", "--tx-transport", "faketcp", "--rx-transport", "esp"])
            .unwrap();
        assert!(TransportConfig::from_matches(&m_asym, 0).is_err());

        let both = test_cmd().try_get_matches_from([
            "test",
            "--transport",
            "esp",
            "--psk",
            HEX_PSK,
            "--psk-file",
            "/tmp/nope.psk",
        ]);
        assert!(both.is_err());
    }

    #[test]
    fn pure_faketcp_without_fallbacks_needs_no_psk_and_selects_legacy_path() {
        let m = test_cmd().try_get_matches_from(["test"]).unwrap();
        let cfg = TransportConfig::from_matches(&m, 0).unwrap();
        assert!(cfg.is_legacy_pure_faketcp());
        assert!(!cfg.uses_coordinator());
        assert!(cfg.needs_tun());
        assert!(cfg.psk.is_none());
    }

    #[test]
    fn asymmetric_tx_faketcp_rx_esp_needs_no_tun_and_uses_coordinator() {
        let m = test_cmd()
            .try_get_matches_from([
                "test",
                "--tx-transport",
                "faketcp",
                "--rx-transport",
                "esp",
                "--psk",
                HEX_PSK,
            ])
            .unwrap();
        let cfg = TransportConfig::from_matches(&m, 0).unwrap();
        assert!(!cfg.symmetric_faketcp());
        assert!(!cfg.needs_tun());
        assert!(cfg.uses_coordinator());
    }

    #[test]
    fn accepts_fallback_delay_up_to_300_and_hex_raw_fwmark() {
        let m = test_cmd()
            .try_get_matches_from([
                "test",
                "--transport",
                "esp",
                "--fallback-delay",
                "300",
                "--raw-fwmark",
                "0xc9",
                "--psk",
                HEX_PSK,
            ])
            .unwrap();
        let cfg = TransportConfig::from_matches(&m, 0).unwrap();
        assert_eq!(cfg.fallback_delay, Duration::from_secs(300));
        assert_eq!(cfg.raw_fwmark, Some(201));
    }

    #[test]
    fn parses_unprivileged_udp_and_udp_obfs_alias_with_port() {
        assert_eq!(TransportKind::Udp.as_u8(), 3);
        assert_eq!(TransportKind::from_u8(3), Some(TransportKind::Udp));
        assert_eq!(TransportKind::Udp.as_str(), "udp");
        assert!(!TransportKind::Udp.is_raw());
        assert_eq!(TransportKind::parse_str("udp"), Some(TransportKind::Udp));
        assert_eq!(
            TransportKind::parse_str("udp-obfs"),
            Some(TransportKind::Udp)
        );

        let m_default = test_cmd()
            .try_get_matches_from(["test", "--transport", "udp", "--psk", HEX_PSK])
            .unwrap();
        let cfg = TransportConfig::from_matches(&m_default, 0).unwrap();
        assert_eq!(cfg.tx_primary, TransportKind::Udp);
        assert_eq!(cfg.rx_primary, TransportKind::Udp);
        assert_eq!(cfg.udp_port, 4500);
        assert!(!cfg.needs_tun());
        assert!(!cfg.uses_raw_sockets());
        assert!(cfg.uses_coordinator());

        let m_alias = test_cmd()
            .try_get_matches_from([
                "test",
                "--transport",
                "udp-obfs",
                "--udp-port",
                "5500",
                "--psk",
                HEX_PSK,
            ])
            .unwrap();
        let cfg_alias = TransportConfig::from_matches(&m_alias, 0).unwrap();
        assert_eq!(cfg_alias.tx_primary, TransportKind::Udp);
        assert_eq!(cfg_alias.rx_primary, TransportKind::Udp);
        assert_eq!(cfg_alias.udp_port, 5500);

        let m_no_psk = test_cmd()
            .try_get_matches_from(["test", "--transport", "udp"])
            .unwrap();
        assert!(TransportConfig::from_matches(&m_no_psk, 0).is_err());
    }
}
