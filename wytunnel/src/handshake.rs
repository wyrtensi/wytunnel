//! Customizable post-FakeTCP first-packet protocol framing (`--handshake-mode`).
//!
//! Supported modes:
//! - `none`: no extra packet after the 3-way FakeTCP handshake.
//! - `tls13`: dynamic per-connection RFC 8446 TLS 1.3 `ClientHello` (client) and `ServerHello`
//!   (server) with fresh randomness, GREASE values, X25519 key share, random padding, and optional
//!   customizable SNI (omitted cleanly when unset).
//! - `http-ws`: dynamic per-connection HTTP/1.1 WebSocket Upgrade (`GET ... Upgrade: websocket` /
//!   `HTTP/1.1 101 Switching Protocols`) with customizable `Host` and path.
//! - `custom`: user-supplied static binary/Base64 payload (`--handshake-packet` /
//!   `--handshake-packet-data`).

use crate::utils::decode_base64_lenient;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use clap::{Arg, ArgAction, ArgMatches};
use rand::Rng;
use std::fs;
use std::io;

/// Maximum outgoing/expected handshake packet size so it always fits inside a single FakeTCP
/// segment without MTU fragmentation.
pub const MAX_HANDSHAKE_LEN: usize = 600;
pub const DEFAULT_WS_HOST: &str = "ws.local";
pub const DEFAULT_WS_PATH: &str = "/ws";

const GREASE_TABLE: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerRole {
    Client,
    Server,
}

impl PeerRole {
    /// Selects the protocol framing handshake role from TCP SYN initiation: the active dialer always speaks
    /// `Client` (ClientHello / HTTP GET), while the passive listener always speaks `Server`
    /// (ServerHello / HTTP 101), regardless of whether the process is `wytunnel_client` or
    /// `wytunnel_server`.
    pub const fn for_tcp_initiator(initiated_syn: bool) -> Self {
        if initiated_syn {
            Self::Client
        } else {
            Self::Server
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum HandshakeSpec {
    #[default]
    None,
    Tls13 {
        sni: Option<String>,
    },
    HttpWsUpgrade {
        host: Option<String>,
        path: String,
    },
    Custom(Vec<u8>),
}

impl HandshakeSpec {
    /// Human-readable mode label for startup logs (never logs sensitive payloads).
    pub fn mode_name(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Tls13 { .. } => "tls13",
            Self::HttpWsUpgrade { .. } => "http-ws",
            Self::Custom(_) => "custom",
        }
    }

    /// Generates an outgoing handshake packet tailored for `role`, or `None` when disabled.
    pub fn build_outgoing(&self, role: PeerRole) -> Option<Vec<u8>> {
        match self {
            Self::None => None,
            Self::Tls13 { sni } => match role {
                PeerRole::Client => Some(build_tls13_client_hello(sni.as_deref())),
                PeerRole::Server => Some(build_tls13_server_hello()),
            },
            Self::HttpWsUpgrade { host, path } => match role {
                PeerRole::Client => Some(build_http_ws_request(
                    host.as_deref().unwrap_or(DEFAULT_WS_HOST),
                    path,
                )),
                PeerRole::Server => Some(build_http_ws_response()),
            },
            Self::Custom(bytes) => Some(bytes.clone()),
        }
    }

    /// Returns `true` if `packet` matches the expected incoming handshake message from the peer.
    /// Note that `receiver_role` is *our* role (so `Server` expects a client packet).
    pub fn matches_incoming(&self, receiver_role: PeerRole, packet: &[u8]) -> bool {
        match self {
            Self::None => false,
            Self::Tls13 { .. } => matches_tls_record(receiver_role, packet),
            Self::HttpWsUpgrade { .. } => matches_http_ws_upgrade(receiver_role, packet),
            Self::Custom(expected) => packet == expected.as_slice(),
        }
    }
}

/// Validates and strips the initial incoming handshake datagram when `filter_handshake` is active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeMatcher {
    pub spec: HandshakeSpec,
    pub role: PeerRole,
}

impl HandshakeMatcher {
    pub fn new(spec: HandshakeSpec, role: PeerRole) -> Self {
        Self { spec, role }
    }

    /// When `spec` is `HandshakeSpec::None` (standalone `--filter-handshake`), drops the first
    /// non-empty datagram unconditionally for backward compatibility.
    pub fn matches(&self, packet: &[u8]) -> bool {
        match self.spec {
            HandshakeSpec::None => true,
            _ => self.spec.matches_incoming(self.role, packet),
        }
    }
}

/// Parsed handshake CLI configuration for both direct and pool modes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeConfig {
    pub spec: HandshakeSpec,
    pub filter_handshake: bool,
}

impl HandshakeConfig {
    pub fn matcher(&self, role: PeerRole) -> Option<HandshakeMatcher> {
        if self.filter_handshake {
            Some(HandshakeMatcher::new(self.spec.clone(), role))
        } else {
            None
        }
    }

    pub fn from_matches(matches: &ArgMatches) -> io::Result<Self> {
        let mode = matches
            .get_one::<String>("handshake_mode")
            .map(String::as_str)
            .unwrap_or("none");

        let raw_sni = matches
            .get_one::<String>("handshake_sni")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let sni = match raw_sni {
            Some(host) => Some(validate_hostname(host)?.to_owned()),
            None => None,
        };

        let raw_path = matches
            .get_one::<String>("handshake_path")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let path = match raw_path {
            Some(p) => validate_ws_path(p)?.to_owned(),
            None => DEFAULT_WS_PATH.to_owned(),
        };

        let custom_bytes: Option<Vec<u8>> =
            if let Some(path) = matches.get_one::<String>("handshake_packet") {
                Some(fs::read(path)?)
            } else if let Some(b64) = matches.get_one::<String>("handshake_packet_data") {
                let decoded = decode_base64_lenient(b64).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid --handshake-packet-data base64: {e}"),
                    )
                })?;
                Some(decoded)
            } else {
                None
            };

        if let Some(ref bytes) = custom_bytes
            && (bytes.is_empty() || bytes.len() > MAX_HANDSHAKE_LEN)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "handshake payload length must be 1..={MAX_HANDSHAKE_LEN} bytes (got {})",
                    bytes.len()
                ),
            ));
        }

        let explicit_filter = matches.get_flag("filter_handshake");

        match mode {
            "none" => {
                if let Some(bytes) = custom_bytes {
                    Ok(Self {
                        spec: HandshakeSpec::Custom(bytes),
                        filter_handshake: true,
                    })
                } else {
                    Ok(Self {
                        spec: HandshakeSpec::None,
                        filter_handshake: explicit_filter,
                    })
                }
            }
            "custom" => {
                let Some(bytes) = custom_bytes else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--handshake-mode custom requires --handshake-packet or --handshake-packet-data",
                    ));
                };
                Ok(Self {
                    spec: HandshakeSpec::Custom(bytes),
                    filter_handshake: true,
                })
            }
            "tls13" => {
                if custom_bytes.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--handshake-mode tls13 cannot be combined with --handshake-packet or --handshake-packet-data",
                    ));
                }
                Ok(Self {
                    spec: HandshakeSpec::Tls13 { sni },
                    filter_handshake: true,
                })
            }
            "http-ws" => {
                if custom_bytes.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--handshake-mode http-ws cannot be combined with --handshake-packet or --handshake-packet-data",
                    ));
                }
                Ok(Self {
                    spec: HandshakeSpec::HttpWsUpgrade { host: sni, path },
                    filter_handshake: true,
                })
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported --handshake-mode '{other}'"),
            )),
        }
    }
}

pub fn args() -> [Arg; 6] {
    [
        Arg::new("handshake_mode")
            .long("handshake-mode")
            .required(false)
            .value_name("MODE")
            .value_parser(["none", "tls13", "http-ws", "custom"])
            .default_value("none")
            .help("Post-FakeTCP first-packet framing mode (none | tls13 | http-ws | custom)"),
        Arg::new("handshake_sni")
            .long("handshake-sni")
            .required(false)
            .value_name("HOST")
            .help("Optional hostname for tls13 SNI or http-ws Host header (omitted cleanly in tls13 if unset)"),
        Arg::new("handshake_path")
            .long("handshake-path")
            .required(false)
            .value_name("PATH")
            .help("Optional request path for http-ws handshake mode (default: /ws)"),
        Arg::new("handshake_packet")
            .long("handshake-packet")
            .required(false)
            .value_name("PATH")
            .conflicts_with("handshake_packet_data")
            .help("File whose bytes are sent as the first data packet after FakeTCP handshake"),
        Arg::new("handshake_packet_data")
            .long("handshake-packet-data")
            .required(false)
            .value_name("BASE64")
            .conflicts_with("handshake_packet")
            .allow_hyphen_values(true)
            .help("Base64-encoded bytes sent as the first data packet after FakeTCP handshake"),
        Arg::new("filter_handshake")
            .long("filter-handshake")
            .required(false)
            .action(ArgAction::SetTrue)
            .help("Drop the first incoming handshake packet from the peer after FakeTCP connect/accept"),
    ]
}

fn validate_hostname(host: &str) -> io::Result<&str> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid --handshake-sni hostname length or encoding",
        ));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid --handshake-sni label",
            ));
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid --handshake-sni label boundary",
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid characters in --handshake-sni hostname",
            ));
        }
    }
    Ok(host)
}

fn validate_ws_path(path: &str) -> io::Result<&str> {
    if path.is_empty() || path.len() > 128 || !path.starts_with('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--handshake-path must start with '/' and be at most 128 bytes",
        ));
    }
    if !path.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'/' | b'.' | b'_' | b'~' | b':' | b'@' | b'+' | b'%' | b',' | b'-'
            )
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid characters in --handshake-path",
        ));
    }
    Ok(path)
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn push_ext(exts: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    push_u16(exts, ext_type);
    push_u16(exts, body.len() as u16);
    exts.extend_from_slice(body);
}

fn pick_grease<R: Rng + ?Sized>(rng: &mut R) -> u16 {
    GREASE_TABLE[rng.random_range(0..GREASE_TABLE.len())]
}

fn build_tls13_client_hello(sni: Option<&str>) -> Vec<u8> {
    let mut rng = rand::rng();

    let grease_cipher = pick_grease(&mut rng);
    let grease_ext1 = pick_grease(&mut rng);
    let mut grease_ext2 = pick_grease(&mut rng);
    if grease_ext2 == grease_ext1 {
        grease_ext2 = GREASE_TABLE[(GREASE_TABLE
            .iter()
            .position(|&g| g == grease_ext1)
            .unwrap_or(0)
            + 1)
            % GREASE_TABLE.len()];
    }
    let grease_group = pick_grease(&mut rng);
    let grease_key_share = pick_grease(&mut rng);
    let grease_version = pick_grease(&mut rng);

    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    let mut x25519_pub = [0u8; 32];
    rng.fill(&mut random);
    rng.fill(&mut session_id);
    rng.fill(&mut x25519_pub);

    let mut body = Vec::with_capacity(420);
    // legacy_version = TLS 1.2 (0x0303)
    push_u16(&mut body, 0x0303);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&session_id);

    // cipher_suites (GREASE + TLS 1.3 + modern ECDHE TLS 1.2)
    let suites: [u16; 10] = [
        grease_cipher,
        0x1301, // TLS_AES_128_GCM_SHA256
        0x1302, // TLS_AES_256_GCM_SHA384
        0x1303, // TLS_CHACHA20_POLY1305_SHA256
        0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    ];
    push_u16(&mut body, (suites.len() * 2) as u16);
    for suite in suites {
        push_u16(&mut body, suite);
    }

    // legacy_compression_methods: [null]
    body.push(0x01);
    body.push(0x00);

    // Extensions
    let mut exts = Vec::with_capacity(320);

    // 1. GREASE extension
    push_ext(&mut exts, grease_ext1, &[]);

    // 2. Optional SNI (0x0000); cleanly omitted per RFC 6066 §3 when unset
    if let Some(host) = sni {
        let host_bytes = host.as_bytes();
        let entry_len = 1 + 2 + host_bytes.len();
        let mut sni_ext = Vec::with_capacity(2 + entry_len);
        push_u16(&mut sni_ext, entry_len as u16);
        sni_ext.push(0x00); // host_name
        push_u16(&mut sni_ext, host_bytes.len() as u16);
        sni_ext.extend_from_slice(host_bytes);
        push_ext(&mut exts, 0x0000, &sni_ext);
    }

    // 3. extended_master_secret (0x0017) & renegotiation_info (0xff01)
    push_ext(&mut exts, 0x0017, &[]);
    push_ext(&mut exts, 0xff01, &[0x00]);

    // 4. supported_groups (0x000a)
    let groups = [grease_group, 0x001d, 0x0017, 0x0018];
    let mut grp_ext = Vec::with_capacity(2 + groups.len() * 2);
    push_u16(&mut grp_ext, (groups.len() * 2) as u16);
    for g in groups {
        push_u16(&mut grp_ext, g);
    }
    push_ext(&mut exts, 0x000a, &grp_ext);

    // 5. ec_point_formats (0x000b) & session_ticket (0x0023)
    push_ext(&mut exts, 0x000b, &[0x01, 0x00]);
    push_ext(&mut exts, 0x0023, &[]);

    // 6. ALPN (0x0010): h2, http/1.1
    let mut alpn_ext = Vec::with_capacity(14);
    let alpn_list_len = (1 + 2) + (1 + 8);
    push_u16(&mut alpn_ext, alpn_list_len as u16);
    alpn_ext.push(2);
    alpn_ext.extend_from_slice(b"h2");
    alpn_ext.push(8);
    alpn_ext.extend_from_slice(b"http/1.1");
    push_ext(&mut exts, 0x0010, &alpn_ext);

    // 7. status_request (0x0005)
    push_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);

    // 8. signature_algorithms (0x000d)
    let sig_algs: [u16; 8] = [
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0401, // rsa_pkcs1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0805, // rsa_pss_rsae_sha384
        0x0501, // rsa_pkcs1_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0601, // rsa_pkcs1_sha512
    ];
    let mut sig_ext = Vec::with_capacity(2 + sig_algs.len() * 2);
    push_u16(&mut sig_ext, (sig_algs.len() * 2) as u16);
    for sa in sig_algs {
        push_u16(&mut sig_ext, sa);
    }
    push_ext(&mut exts, 0x000d, &sig_ext);

    // 9. key_share (0x0033): GREASE 1-byte + X25519 32-byte ephemeral share
    let ks_entries_len = (2 + 2 + 1) + (2 + 2 + 32);
    let mut ks_ext = Vec::with_capacity(2 + ks_entries_len);
    push_u16(&mut ks_ext, ks_entries_len as u16);
    push_u16(&mut ks_ext, grease_key_share);
    push_u16(&mut ks_ext, 1);
    ks_ext.push(0x00);
    push_u16(&mut ks_ext, 0x001d);
    push_u16(&mut ks_ext, 32);
    ks_ext.extend_from_slice(&x25519_pub);
    push_ext(&mut exts, 0x0033, &ks_ext);

    // 10. psk_key_exchange_modes (0x002d): psk_dhe_ke (1)
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);

    // 11. supported_versions (0x002b): GREASE, TLS 1.3, TLS 1.2
    let mut ver_ext = Vec::with_capacity(7);
    ver_ext.push(6);
    push_u16(&mut ver_ext, grease_version);
    push_u16(&mut ver_ext, 0x0304);
    push_u16(&mut ver_ext, 0x0303);
    push_ext(&mut exts, 0x002b, &ver_ext);

    // 12. Random TLS padding (0x0015) so ClientHello length varies naturally across connections
    // while strictly fitting inside MAX_HANDSHAKE_LEN alongside trailing 5-byte GREASE extension.
    let fixed_overhead = 5 + 4 + body.len() + 2 + exts.len() + 5;
    let headroom = MAX_HANDSHAKE_LEN.saturating_sub(fixed_overhead + 4);
    if headroom > 0 {
        let max_pad = headroom.min(128);
        let min_pad = max_pad.min(16);
        let pad_len = rng.random_range(min_pad..=max_pad);
        let pad = vec![0u8; pad_len];
        push_ext(&mut exts, 0x0015, &pad);
    }

    // 13. Trailing GREASE extension
    push_ext(&mut exts, grease_ext2, &[0x00]);

    push_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);

    frame_tls_handshake(0x0301, 0x01, &body)
}

fn build_tls13_server_hello() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    let mut x25519_pub = [0u8; 32];
    rng.fill(&mut random);
    rng.fill(&mut session_id);
    rng.fill(&mut x25519_pub);

    let mut body = Vec::with_capacity(120);
    // legacy_version = TLS 1.2 (0x0303)
    push_u16(&mut body, 0x0303);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&session_id);
    // cipher_suite: TLS_AES_128_GCM_SHA256 (0x1301), compression_method: null (0x00)
    push_u16(&mut body, 0x1301);
    body.push(0x00);

    let mut exts = Vec::with_capacity(48);
    // supported_versions (0x002b) = TLS 1.3 (0x0304)
    push_ext(&mut exts, 0x002b, &[0x03, 0x04]);
    // key_share (0x0033) = X25519 (0x001d) + 32-byte key share
    let mut ks_ext = Vec::with_capacity(36);
    push_u16(&mut ks_ext, 0x001d);
    push_u16(&mut ks_ext, 32);
    ks_ext.extend_from_slice(&x25519_pub);
    push_ext(&mut exts, 0x0033, &ks_ext);

    push_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);

    frame_tls_handshake(0x0303, 0x02, &body)
}

fn frame_tls_handshake(record_ver: u16, msg_type: u8, body: &[u8]) -> Vec<u8> {
    let hs_len = body.len();
    let rec_len = hs_len + 4;
    let mut out = Vec::with_capacity(5 + rec_len);
    out.push(0x16); // ContentType: handshake
    push_u16(&mut out, record_ver);
    push_u16(&mut out, rec_len as u16);
    out.push(msg_type);
    out.push(((hs_len >> 16) & 0xff) as u8);
    out.push(((hs_len >> 8) & 0xff) as u8);
    out.push((hs_len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn build_http_ws_request(host: &str, path: &str) -> Vec<u8> {
    let mut nonce = [0u8; 16];
    rand::rng().fill(&mut nonce);
    let key = BASE64_STANDARD.encode(nonce);
    format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n"
    )
    .into_bytes()
}

fn build_http_ws_response() -> Vec<u8> {
    let mut accept = [0u8; 20];
    rand::rng().fill(&mut accept);
    let accept_b64 = BASE64_STANDARD.encode(accept);
    format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept_b64}\r\n\
         \r\n"
    )
    .into_bytes()
}

fn matches_tls_record(receiver_role: PeerRole, packet: &[u8]) -> bool {
    if packet.len() < 9 || packet.len() > MAX_HANDSHAKE_LEN {
        return false;
    }
    if packet[0] != 0x16 || packet[1] != 0x03 || packet[2] > 0x04 {
        return false;
    }
    let rec_len = u16::from_be_bytes([packet[3], packet[4]]) as usize;
    if rec_len + 5 != packet.len() {
        return false;
    }
    let hs_len = ((packet[6] as usize) << 16) | ((packet[7] as usize) << 8) | (packet[8] as usize);
    if hs_len + 9 != packet.len() {
        return false;
    }
    let expected_msg_type = match receiver_role {
        PeerRole::Server => 0x01, // ClientHello
        PeerRole::Client => 0x02, // ServerHello
    };
    packet[5] == expected_msg_type
}

fn matches_http_ws_upgrade(receiver_role: PeerRole, packet: &[u8]) -> bool {
    if packet.len() < 32 || packet.len() > MAX_HANDSHAKE_LEN || !packet.ends_with(b"\r\n\r\n") {
        return false;
    }
    let Ok(text) = std::str::from_utf8(packet) else {
        return false;
    };
    let mut lines = text.split("\r\n");
    let Some(first_line) = lines.next() else {
        return false;
    };
    let first_ok = match receiver_role {
        PeerRole::Server => first_line.starts_with("GET ") && first_line.ends_with(" HTTP/1.1"),
        PeerRole::Client => first_line.starts_with("HTTP/1.1 101 "),
    };
    if !first_ok {
        return false;
    }
    let mut has_upgrade = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("upgrade")
            && val.trim().eq_ignore_ascii_case("websocket")
        {
            has_upgrade = true;
            break;
        }
    }
    has_upgrade
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Command;

    fn parse_extensions(packet: &[u8], expected_msg_type: u8) -> Vec<(u16, Vec<u8>)> {
        assert!(packet.len() <= MAX_HANDSHAKE_LEN);
        assert_eq!(packet[0], 0x16);
        assert_eq!(packet[1], 0x03);
        let rec_len = u16::from_be_bytes([packet[3], packet[4]]) as usize;
        assert_eq!(rec_len + 5, packet.len());
        assert_eq!(packet[5], expected_msg_type);
        let hs_len =
            ((packet[6] as usize) << 16) | ((packet[7] as usize) << 8) | (packet[8] as usize);
        assert_eq!(hs_len + 9, packet.len());

        let body = &packet[9..];
        let mut idx = 2 + 32; // legacy_version + random
        let sid_len = body[idx] as usize;
        idx += 1 + sid_len;
        if expected_msg_type == 0x01 {
            let cs_len = u16::from_be_bytes([body[idx], body[idx + 1]]) as usize;
            idx += 2 + cs_len;
            let comp_len = body[idx] as usize;
            idx += 1 + comp_len;
        } else {
            idx += 2 + 1; // cipher_suite + compression_method
        }
        let exts_total = u16::from_be_bytes([body[idx], body[idx + 1]]) as usize;
        idx += 2;
        assert_eq!(idx + exts_total, body.len());

        let mut out = Vec::new();
        let mut cursor = &body[idx..];
        while !cursor.is_empty() {
            let ext_type = u16::from_be_bytes([cursor[0], cursor[1]]);
            let ext_len = u16::from_be_bytes([cursor[2], cursor[3]]) as usize;
            out.push((ext_type, cursor[4..4 + ext_len].to_vec()));
            cursor = &cursor[4 + ext_len..];
        }
        out
    }

    #[test]
    fn tls13_client_hello_builds_valid_rfc8446_with_and_without_sni() {
        let with_sni = HandshakeSpec::Tls13 {
            sni: Some("edge.example.com".to_owned()),
        };
        let pkt1 = with_sni.build_outgoing(PeerRole::Client).unwrap();
        let pkt2 = with_sni.build_outgoing(PeerRole::Client).unwrap();
        assert_ne!(pkt1, pkt2);

        let exts1 = parse_extensions(&pkt1, 0x01);
        let sni_ext = exts1
            .iter()
            .find(|(t, _)| *t == 0x0000)
            .expect("SNI extension must be present when sni is configured");
        assert!(sni_ext.1.ends_with(b"edge.example.com"));

        let without_sni = HandshakeSpec::Tls13 { sni: None };
        let pkt_no_sni = without_sni.build_outgoing(PeerRole::Client).unwrap();
        let exts_no_sni = parse_extensions(&pkt_no_sni, 0x01);
        assert!(
            !exts_no_sni.iter().any(|(t, _)| *t == 0x0000),
            "SNI extension must be omitted cleanly when unset"
        );

        let max_sni = HandshakeSpec::Tls13 {
            sni: Some(format!(
                "{}.{}.{}.example",
                "a".repeat(60),
                "b".repeat(60),
                "c".repeat(60)
            )),
        };
        let pkt_max = max_sni.build_outgoing(PeerRole::Client).unwrap();
        assert!(pkt_max.len() <= MAX_HANDSHAKE_LEN);
        parse_extensions(&pkt_max, 0x01);
    }

    #[test]
    fn tls13_server_hello_and_cross_role_matching() {
        let client_spec = HandshakeSpec::Tls13 {
            sni: Some("tunnel.example.net".to_owned()),
        };
        let server_spec = HandshakeSpec::Tls13 { sni: None };

        let ch = client_spec.build_outgoing(PeerRole::Client).unwrap();
        let sh = server_spec.build_outgoing(PeerRole::Server).unwrap();
        parse_extensions(&sh, 0x02);

        assert!(server_spec.matches_incoming(PeerRole::Server, &ch));
        assert!(client_spec.matches_incoming(PeerRole::Client, &sh));

        // Same-direction messages and non-TLS payloads must be rejected
        assert!(!server_spec.matches_incoming(PeerRole::Server, &sh));
        assert!(!client_spec.matches_incoming(PeerRole::Client, &ch));
        assert!(!server_spec.matches_incoming(PeerRole::Server, b"random-inner-udp-payload"));
        assert!(!server_spec.matches_incoming(PeerRole::Server, &ch[..ch.len() - 1]));
    }

    #[test]
    fn http_ws_upgrade_generates_and_matches_across_roles() {
        let client_spec = HandshakeSpec::HttpWsUpgrade {
            host: Some("cdn.example.net".to_owned()),
            path: "/stream/v1".to_owned(),
        };
        let server_spec = HandshakeSpec::HttpWsUpgrade {
            host: None,
            path: DEFAULT_WS_PATH.to_owned(),
        };

        let req1 = client_spec.build_outgoing(PeerRole::Client).unwrap();
        let req2 = client_spec.build_outgoing(PeerRole::Client).unwrap();
        let resp = server_spec.build_outgoing(PeerRole::Server).unwrap();

        assert_ne!(req1, req2);
        let req_str = std::str::from_utf8(&req1).unwrap();
        assert!(req_str.starts_with("GET /stream/v1 HTTP/1.1\r\n"));
        assert!(req_str.contains("Host: cdn.example.net\r\n"));
        assert!(req_str.contains("Upgrade: websocket\r\n"));

        let resp_str = std::str::from_utf8(&resp).unwrap();
        assert!(resp_str.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));

        assert!(server_spec.matches_incoming(PeerRole::Server, &req1));
        assert!(client_spec.matches_incoming(PeerRole::Client, &resp));
        assert!(!server_spec.matches_incoming(PeerRole::Server, &resp));
        assert!(!client_spec.matches_incoming(PeerRole::Client, &req1));
        assert!(!server_spec.matches_incoming(PeerRole::Server, b"GET / HTTP/1.1\r\n\r\n"));
    }

    #[test]
    fn cli_parsing_supports_all_modes_and_rejects_bad_inputs() {
        let cmd = || Command::new("test").args(args());

        // Legacy --handshake-packet-data stays custom + filter enabled
        let m = cmd()
            .try_get_matches_from(["test", "--handshake-packet-data", "FgMBAAUAAAAAAQ=="])
            .unwrap();
        let cfg = HandshakeConfig::from_matches(&m).unwrap();
        assert!(matches!(cfg.spec, HandshakeSpec::Custom(_)));
        assert!(cfg.filter_handshake);

        // New tls13 with optional SNI
        let m = cmd()
            .try_get_matches_from([
                "test",
                "--handshake-mode",
                "tls13",
                "--handshake-sni",
                "cdn.example.org",
            ])
            .unwrap();
        let cfg = HandshakeConfig::from_matches(&m).unwrap();
        assert_eq!(
            cfg.spec,
            HandshakeSpec::Tls13 {
                sni: Some("cdn.example.org".to_owned())
            }
        );
        assert!(cfg.filter_handshake);

        // New http-ws with custom path
        let m = cmd()
            .try_get_matches_from([
                "test",
                "--handshake-mode",
                "http-ws",
                "--handshake-path",
                "/ws/stream",
            ])
            .unwrap();
        let cfg = HandshakeConfig::from_matches(&m).unwrap();
        assert_eq!(
            cfg.spec,
            HandshakeSpec::HttpWsUpgrade {
                host: None,
                path: "/ws/stream".to_owned()
            }
        );

        // Rejects header injection in SNI / path
        let bad_sni = cmd()
            .try_get_matches_from([
                "test",
                "--handshake-mode",
                "tls13",
                "--handshake-sni",
                "evil\r\nHost: x",
            ])
            .unwrap();
        assert!(HandshakeConfig::from_matches(&bad_sni).is_err());

        let bad_path = cmd()
            .try_get_matches_from([
                "test",
                "--handshake-mode",
                "http-ws",
                "--handshake-path",
                "no-slash",
            ])
            .unwrap();
        assert!(HandshakeConfig::from_matches(&bad_path).is_err());

        // Rejects custom mode without packet
        let missing_custom = cmd()
            .try_get_matches_from(["test", "--handshake-mode", "custom"])
            .unwrap();
        assert!(HandshakeConfig::from_matches(&missing_custom).is_err());
    }

    #[test]
    fn dialer_always_sends_client_hello_and_listener_sends_server_hello() {
        let spec = HandshakeSpec::Tls13 {
            sni: Some("cdn.example.net".to_owned()),
        };
        let dialer_role = PeerRole::for_tcp_initiator(true);
        let listener_role = PeerRole::for_tcp_initiator(false);
        assert_eq!(dialer_role, PeerRole::Client);
        assert_eq!(listener_role, PeerRole::Server);

        let from_dialer = spec.build_outgoing(dialer_role).unwrap();
        let from_listener = spec.build_outgoing(listener_role).unwrap();
        assert!(spec.matches_incoming(listener_role, &from_dialer));
        assert!(spec.matches_incoming(dialer_role, &from_listener));
        assert!(!spec.matches_incoming(listener_role, &from_listener));
        assert!(!spec.matches_incoming(dialer_role, &from_dialer));
    }
}
