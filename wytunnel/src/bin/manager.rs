//! Unified read-only control-plane health & preview daemon (`wytunnel_manager`).
//!
//! Pure-Rust, zero extra crate dependencies:
//! - Coprime `c192` phase-shifted probe scheduler (`192` probes/min across up to `8` paths,
//!   max per-path gap `<= 2505 ms`, `3000 ms` freshness TTL),
//! - Per-exit 4-axis [`wytunnel_proto::PathStatusSummary`] health indicators (never hiding a bad
//!   pinned exit behind a global median or substituting a neighbor exit),
//! - Native Rust `watch46` co-failure / repeated-delay detector (`REVIEW` vs `NO_REPEAT_SIGNAL`
//!   and shared-block pairs, strictly advisory with `authority: false`),
//! - Unix domain socket HTTP/JSON API serving `/status`, `/v1/paths`,
//!   `/v1/user-health?key_id=...`, and `/v1/preview`.

use blake2::{Blake2s256, Digest};
use clap::{Arg, ArgAction, Command, value_parser};
use log::{debug, info, warn};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time;
use wytunnel::l3::policy::{
    RouteDecision, RouteQuery, RouteQueryV6, RoutingPolicySnapshot, load_policy_checked,
};
use wytunnel_proto::{
    AvailabilityStatus, FreshnessStatus, PathStatusSummary, PolicyAuthStatus, QualityStatus,
};

const MAX_SCHEDULED_PATHS: usize = 8;
const DEFAULT_PROBES_PER_MIN: u32 = 192;
const DEFAULT_FRESHNESS_TTL_MS: u64 = 3000;
const DEFAULT_TARGET_RTT_MS: u32 = 120;
const DEFAULT_POLICY_BUNDLE_MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const WATCH46_WINDOW_MS: u64 = 30_000;
const WATCH46_COFAILURE_GAP_MS: u64 = 3_000;
const WATCH46_MAX_EVENTS_PER_PATH: usize = 128;

// ---------------------------------------------------------------------------
// Zero-dependency FIPS 180-4 SHA-256 + RFC 2104 HMAC-BLAKE2s-256 (byte-for-byte
// compatible with Node.js `crypto.createHash("sha256")` and `createHmac("blake2s256", key)`).
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        let mut w = [0u32; 64];
        let (words, _) = block.as_chunks::<4>();
        for (i, &c) in words.iter().enumerate() {
            w[i] = u32::from_be_bytes(c);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for (&k_i, &w_i) in SHA256_K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_i)
                .wrapping_add(w_i);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn sha256_hex(data: &[u8]) -> String {
    to_hex_lower(&sha256_bytes(data))
}

/// Standard RFC 2104 `HMAC-BLAKE2s-256` (block size = 64 bytes, output = 32 bytes).
fn hmac_blake2s256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Blake2s256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for ((ip, op), &kb) in ipad.iter_mut().zip(opad.iter_mut()).zip(k_block.iter()) {
        *ip ^= kb;
        *op ^= kb;
    }
    let mut inner = Blake2s256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Blake2s256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    out
}

fn hmac_blake2s256_hex(key: &[u8], msg: &[u8]) -> String {
    to_hex_lower(&hmac_blake2s256(key, msg))
}

fn ct_eq_ascii_hex_ci(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x.to_ascii_lowercase() ^ y.to_ascii_lowercase();
    }
    diff == 0
}

fn build_policy_bundle_mac_input(
    version: u64,
    expires_at_unix: u64,
    policy_sha256_hex: &str,
    nft_script: Option<&str>,
) -> String {
    let nft_hash = nft_script
        .map(|s| sha256_hex(s.as_bytes()))
        .unwrap_or_default();
    format!(
        "wytunnel-policy-bundle-v1\n{version}\n{expires_at_unix}\n{policy_sha256_hex}\n{nft_hash}\n"
    )
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON parser for `POST /v1/policy-bundle`.
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum JsonVal {
    Str(String),
    U64(u64),
    Bool,
    Null,
}

struct JsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonScanner<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        self.skip_ws();
        if self.peek() != Some(b'"') {
            return Err("expected string");
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated escape");
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("truncated unicode escape");
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "invalid unicode escape")?;
                            let cp =
                                u32::from_str_radix(hex, 16).map_err(|_| "invalid unicode hex")?;
                            self.pos += 4;
                            let ch = char::from_u32(cp).ok_or("invalid unicode scalar")?;
                            out.push(ch);
                        }
                        _ => return Err("unknown escape"),
                    }
                }
                0x00..=0x1f => return Err("unescaped control char in string"),
                _ => {
                    // Advance full UTF-8 character safely.
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| "invalid utf-8 in string")?;
                    let ch = rest.chars().next().ok_or("invalid utf-8")?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err("unterminated string")
    }

    fn parse_val(&mut self) -> Result<JsonVal, &'static str> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => Ok(JsonVal::Str(self.parse_string()?)),
            Some(b'0'..=b'9') => {
                let start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid number")?;
                let v = s.parse::<u64>().map_err(|_| "integer overflow")?;
                Ok(JsonVal::U64(v))
            }
            Some(b't') if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(JsonVal::Bool)
            }
            Some(b'f') if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(JsonVal::Bool)
            }
            Some(b'n') if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(JsonVal::Null)
            }
            _ => Err("unsupported or malformed JSON value"),
        }
    }

    fn parse_flat_object(&mut self) -> Result<HashMap<String, JsonVal>, &'static str> {
        self.skip_ws();
        if self.peek() != Some(b'{') {
            return Err("expected JSON object");
        }
        self.pos += 1;
        let mut map = HashMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.skip_ws();
            if self.pos != self.bytes.len() {
                return Err("trailing characters after JSON object");
            }
            return Ok(map);
        }
        loop {
            let k = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':'");
            }
            self.pos += 1;
            let v = self.parse_val()?;
            map.insert(k, v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err("expected ',' or '}'"),
            }
        }
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing characters after JSON object");
        }
        Ok(map)
    }
}

#[derive(Clone, Debug)]
struct PolicyBundleRequest {
    version: u64,
    expires_at_unix: u64,
    sha256: String,
    hmac_blake2s: Option<String>,
    policy_text: String,
    nft_script: Option<String>,
}

fn parse_policy_bundle_json(body: &str) -> Result<PolicyBundleRequest, &'static str> {
    let mut map = JsonScanner::new(body).parse_flat_object()?;
    let version = match map.remove("version") {
        Some(JsonVal::U64(v)) if v > 0 => v,
        _ => return Err("missing or invalid version"),
    };
    let expires_at_unix = match map.remove("expiresAtUnix") {
        Some(JsonVal::U64(v)) => v,
        _ => return Err("missing or invalid expiresAtUnix"),
    };
    let sha256 = match map.remove("sha256") {
        Some(JsonVal::Str(s)) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => s,
        _ => return Err("missing or invalid sha256"),
    };
    let hmac_blake2s = match map.remove("hmacBlake2s") {
        None | Some(JsonVal::Null) => None,
        Some(JsonVal::Str(s)) if s.is_empty() => None,
        Some(JsonVal::Str(s)) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Some(s)
        }
        _ => return Err("invalid hmacBlake2s"),
    };
    let policy_text = match map.remove("policyText") {
        Some(JsonVal::Str(s)) if !s.is_empty() => s,
        _ => return Err("missing or empty policyText"),
    };
    let nft_script = match map.remove("nftScript") {
        None | Some(JsonVal::Null) => None,
        Some(JsonVal::Str(s)) if s.is_empty() => None,
        Some(JsonVal::Str(s)) => Some(s),
        _ => return Err("invalid nftScript"),
    };
    Ok(PolicyBundleRequest {
        version,
        expires_at_unix,
        sha256,
        hmac_blake2s,
        policy_text,
        nft_script,
    })
}

fn parse_non_empty_bundle_key(raw: &str, source: &str) -> io::Result<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{source} must not be empty"),
        ));
    }
    Ok(trimmed.as_bytes().to_vec())
}

/// Configuration for Stage 50B atomic monotonic HWM policy bundle delivery.
#[derive(Clone, Debug)]
struct PolicyBundleConfig {
    policy_file: Option<PathBuf>,
    hwm_file: Option<PathBuf>,
    bundle_key: Option<Vec<u8>>,
    apply_nft_cmd: Option<String>,
    max_bytes: usize,
}

impl Default for PolicyBundleConfig {
    fn default() -> Self {
        Self {
            policy_file: None,
            hwm_file: None,
            bundle_key: None,
            apply_nft_cmd: None,
            max_bytes: DEFAULT_POLICY_BUNDLE_MAX_BYTES,
        }
    }
}

fn lock_file_exclusive(file: &File) -> io::Result<()> {
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_hwm_from_locked(file: &mut File) -> io::Result<u64> {
    file.seek(SeekFrom::Start(0))?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    trimmed.parse::<u64>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("corrupt policy HWM file content: '{trimmed}'"),
        )
    })
}

fn write_hwm_to_locked(file: &mut File, version: u64) -> io::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    file.set_len(0)?;
    writeln!(file, "{version}")?;
    file.sync_all()?;
    Ok(())
}

fn atomic_write_file(target: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("policy"),
        std::process::id(),
        now_epoch_secs()
    );
    let tmp_path = target.with_file_name(tmp_name);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp_path, target)?;
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir_f) = File::open(parent)
    {
        let _ = dir_f.sync_all();
    }
    Ok(())
}

fn run_nft_dry_run_and_apply(
    cmd: &str,
    nft_script: &str,
    work_dir: &Path,
) -> Result<(), (&'static str, String)> {
    let tmp_nft = work_dir.join(format!(
        ".wt_bundle_{}_{}.nft",
        std::process::id(),
        now_epoch_secs()
    ));
    if let Err(e) = std::fs::write(&tmp_nft, nft_script.as_bytes()) {
        return Err((
            "500 Internal Server Error",
            format!("failed to stage nft script: {e}"),
        ));
    }
    let dry_res = ProcessCommand::new(cmd)
        .arg("-c")
        .arg("-f")
        .arg(&tmp_nft)
        .output();
    match dry_res {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let _ = std::fs::remove_file(&tmp_nft);
            let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err((
                "422 Unprocessable Entity",
                format!("nft dry-run validation failed: {detail}"),
            ));
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_nft);
            return Err((
                "422 Unprocessable Entity",
                format!("failed to execute nft dry-run '{cmd}': {e}"),
            ));
        }
    }
    let apply_res = ProcessCommand::new(cmd).arg("-f").arg(&tmp_nft).output();
    let _ = std::fs::remove_file(&tmp_nft);
    match apply_res {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => {
            let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err((
                "500 Internal Server Error",
                format!("nft apply failed: {detail}"),
            ))
        }
        Err(e) => Err((
            "500 Internal Server Error",
            format!("failed to execute nft apply '{cmd}': {e}"),
        )),
    }
}

struct AppliedBundleMeta {
    version: u64,
    hwm: u64,
    expires_at_unix: u64,
    sha256: String,
    nft_applied: bool,
}

/// Strict fail-closed Stage 50B bundle processor:
/// (a) SHA-256 + keyed HMAC-BLAKE2s-256 check -> 403 Forbidden
/// (b) expiry check (`expiresAtUnix > now_unix`) -> 422 Unprocessable Entity
/// (c) policy syntax/publish validation + version/expiry match -> 422 Unprocessable Entity
/// (d) `flock(LOCK_EX)` monotonic HWM check (`version > hwm`) -> 409 Conflict
/// (e) optional `nft -c -f` dry-run BEFORE atomic swap + `nft -f` apply
/// (f) atomic `tmp` + `fsync` + `rename` of `policy.txt` + durable `.hwm` commit.
fn validate_and_apply_policy_bundle(
    cfg: &PolicyBundleConfig,
    body: &str,
    now_unix: u64,
) -> Result<AppliedBundleMeta, (&'static str, String)> {
    let Some(ref policy_file) = cfg.policy_file else {
        return Err((
            "503 Service Unavailable",
            "{\"error\":\"policy_bundle_unconfigured\",\"authority\":false}".to_string(),
        ));
    };
    let hwm_file = cfg.hwm_file.clone().unwrap_or_else(|| {
        let mut p = policy_file.as_os_str().to_os_string();
        p.push(".hwm");
        PathBuf::from(p)
    });

    let req = parse_policy_bundle_json(body).map_err(|msg| {
        (
            "400 Bad Request",
            format!(
                "{{\"error\":\"invalid_json\",\"detail\":\"{}\",\"authority\":false}}",
                json_escape(msg)
            ),
        )
    })?;

    // (a) Checksum + keyed HMAC-BLAKE2s-256 verification (constant-time).
    let computed_sha = sha256_hex(req.policy_text.as_bytes());
    if !ct_eq_ascii_hex_ci(&computed_sha, &req.sha256) {
        return Err((
            "403 Forbidden",
            "{\"error\":\"sha256_mismatch\",\"authority\":false}".to_string(),
        ));
    }
    if let Some(ref key) = cfg.bundle_key {
        let Some(ref provided_mac) = req.hmac_blake2s else {
            return Err((
                "403 Forbidden",
                "{\"error\":\"missing_hmac_blake2s\",\"authority\":false}".to_string(),
            ));
        };
        let mac_input = build_policy_bundle_mac_input(
            req.version,
            req.expires_at_unix,
            &computed_sha,
            req.nft_script.as_deref(),
        );
        let expected_mac = hmac_blake2s256_hex(key, mac_input.as_bytes());
        if !ct_eq_ascii_hex_ci(&expected_mac, provided_mac) {
            return Err((
                "403 Forbidden",
                "{\"error\":\"invalid_hmac_blake2s\",\"authority\":false}".to_string(),
            ));
        }
    }

    // (b) Non-expired TTL check.
    if req.expires_at_unix <= now_unix {
        return Err((
            "422 Unprocessable Entity",
            format!(
                "{{\"error\":\"bundle_expired\",\"expiresAtUnix\":{},\"nowUnix\":{now_unix},\"authority\":false}}",
                req.expires_at_unix
            ),
        ));
    }

    // (c) Validate policy snapshot structure and consistency with bundle envelope.
    let snap = RoutingPolicySnapshot::parse_str(&req.policy_text).map_err(|e| {
        (
            "422 Unprocessable Entity",
            format!(
                "{{\"error\":\"policy_corrupt\",\"detail\":\"{}\",\"authority\":false}}",
                json_escape(&e.to_string())
            ),
        )
    })?;
    if let Err((reason, detail)) = snap.validate_for_publish() {
        return Err((
            "422 Unprocessable Entity",
            format!(
                "{{\"error\":\"{}\",\"detail\":\"{}\",\"authority\":false}}",
                reason.as_str(),
                json_escape(&detail)
            ),
        ));
    }
    if snap.version != req.version || snap.expires_at != req.expires_at_unix {
        return Err((
            "422 Unprocessable Entity",
            format!(
                "{{\"error\":\"envelope_mismatch\",\"envelopeVersion\":{},\"policyVersion\":{},\"envelopeExpiresAt\":{},\"policyExpiresAt\":{},\"authority\":false}}",
                req.version, snap.version, req.expires_at_unix, snap.expires_at
            ),
        ));
    }

    // (d) Acquire exclusive flock on durable .hwm file and enforce strict monotonicity.
    if let Some(parent) = hwm_file.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            (
                "500 Internal Server Error",
                format!(
                    "{{\"error\":\"hwm_dir_error\",\"detail\":\"{}\",\"authority\":false}}",
                    json_escape(&e.to_string())
                ),
            )
        })?;
    }
    let mut hwm_handle = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&hwm_file)
        .map_err(|e| {
            (
                "500 Internal Server Error",
                format!(
                    "{{\"error\":\"hwm_open_error\",\"detail\":\"{}\",\"authority\":false}}",
                    json_escape(&e.to_string())
                ),
            )
        })?;
    lock_file_exclusive(&hwm_handle).map_err(|e| {
        (
            "500 Internal Server Error",
            format!(
                "{{\"error\":\"hwm_lock_error\",\"detail\":\"{}\",\"authority\":false}}",
                json_escape(&e.to_string())
            ),
        )
    })?;
    let current_hwm = read_hwm_from_locked(&mut hwm_handle).map_err(|e| {
        (
            "500 Internal Server Error",
            format!(
                "{{\"error\":\"hwm_read_error\",\"detail\":\"{}\",\"authority\":false}}",
                json_escape(&e.to_string())
            ),
        )
    })?;
    if req.version <= current_hwm {
        return Err((
            "409 Conflict",
            format!(
                "{{\"error\":\"rollback_rejected\",\"version\":{},\"hwm\":{current_hwm},\"authority\":false}}",
                req.version
            ),
        ));
    }

    // (e) Optional nft dry-run (`-c -f`) BEFORE atomic apply (`-f`).
    let mut nft_applied = false;
    if let (Some(nft_cmd), Some(nft_script)) =
        (cfg.apply_nft_cmd.as_deref(), req.nft_script.as_deref())
    {
        let work_dir = policy_file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("/tmp"));
        if let Err((status, detail)) = run_nft_dry_run_and_apply(nft_cmd, nft_script, work_dir) {
            return Err((
                status,
                format!(
                    "{{\"error\":\"nft_validation_or_apply_failed\",\"detail\":\"{}\",\"authority\":false}}",
                    json_escape(&detail)
                ),
            ));
        }
        nft_applied = true;
    }

    // (f) Atomic write of policy.txt + durable .hwm update while still holding flock!
    atomic_write_file(policy_file, req.policy_text.as_bytes()).map_err(|e| {
        (
            "500 Internal Server Error",
            format!(
                "{{\"error\":\"policy_write_error\",\"detail\":\"{}\",\"authority\":false}}",
                json_escape(&e.to_string())
            ),
        )
    })?;
    write_hwm_to_locked(&mut hwm_handle, req.version).map_err(|e| {
        (
            "500 Internal Server Error",
            format!(
                "{{\"error\":\"hwm_write_error\",\"detail\":\"{}\",\"authority\":false}}",
                json_escape(&e.to_string())
            ),
        )
    })?;

    Ok(AppliedBundleMeta {
        version: req.version,
        hwm: req.version,
        expires_at_unix: req.expires_at_unix,
        sha256: computed_sha,
        nft_applied,
    })
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn gcd_usize(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

/// Coprime phase-shifted probe scheduler (`c192` default: 192 probes/min across `1..=8` paths).
///
/// Uses an exact Bresenham millisecond accumulator (`60_000 ms / probes_per_min`) combined with a
/// coprime permutation stride (`gcd(stride, n) == 1`) so every path is probed with uniform
/// spacing `<= 2505 ms` for `n <= 8` at 192 probes/min (strictly within the `3000 ms` TTL).
#[derive(Clone, Debug)]
pub struct CoprimeC192Scheduler {
    paths: Vec<String>,
    probes_per_min: u32,
    stride: usize,
    tick_index: u64,
    phase_cursor: usize,
}

impl CoprimeC192Scheduler {
    pub fn new(paths: Vec<String>, probes_per_min: u32) -> Self {
        let mut trimmed = paths;
        if trimmed.len() > MAX_SCHEDULED_PATHS {
            trimmed.truncate(MAX_SCHEDULED_PATHS);
        }
        let n = trimmed.len();
        let stride = if n <= 2 {
            1
        } else {
            // Choose smallest coprime stride >= 3 (e.g. 3 for n=8 -> 0,3,6,1,4,7,2,5) to spread
            // consecutive probes away from adjacent path indices.
            (3..n)
                .find(|&s| gcd_usize(s, n) == 1)
                .or_else(|| (2..n).find(|&s| gcd_usize(s, n) == 1))
                .unwrap_or(1)
        };
        Self {
            paths: trimmed,
            probes_per_min: probes_per_min.max(1),
            stride,
            tick_index: 0,
            phase_cursor: 0,
        }
    }

    /// Exact scheduled timestamp (ms from epoch 0) for global tick `k`.
    pub fn tick_time_ms(&self, k: u64) -> u64 {
        (k.saturating_mul(60_000)) / u64::from(self.probes_per_min)
    }

    /// Interval in ms until the next scheduled probe tick.
    #[cfg(test)]
    pub fn next_interval_ms(&self) -> u64 {
        self.tick_time_ms(self.tick_index + 1)
            .saturating_sub(self.tick_time_ms(self.tick_index))
    }

    /// Worst-case inter-probe gap for any single path under this schedule.
    pub fn max_per_path_gap_ms(&self) -> u64 {
        let n = self.paths.len().max(1) as u64;
        // Exact ceiling of `n * 60_000 / probes_per_min` + 1 ms rounding margin.
        let num = n.saturating_mul(60_000);
        let den = u64::from(self.probes_per_min);
        num.div_ceil(den)
    }

    /// Advances one schedule slot, returning `(scheduled_offset_ms, exit_id)`.
    pub fn next_probe(&mut self) -> Option<(u64, String)> {
        if self.paths.is_empty() {
            return None;
        }
        let ts_ms = self.tick_time_ms(self.tick_index);
        let idx = self.phase_cursor;
        let exit_id = self.paths[idx].clone();
        self.tick_index = self.tick_index.saturating_add(1);
        self.phase_cursor = (self.phase_cursor + self.stride) % self.paths.len();
        Some((ts_ms, exit_id))
    }
}

/// Live probe sample recorded for a single exit path.
#[derive(Clone, Copy, Debug)]
pub struct ProbeSample {
    pub ts_ms: u64,
    pub replied: bool,
    pub rtt_ms: Option<u32>,
    pub healthy_streams: u32,
    pub rekeys_completed: u64,
    pub local_error: bool,
}

/// Per-exit 4-axis health indicator built on [`wytunnel_proto::PathStatusSummary`].
///
/// Strictly isolated per exit: NEVER merges or substitutes another exit's health.
#[derive(Clone, Debug)]
pub struct PathHealthIndicator {
    pub exit_id: String,
    pub target_rtt_ms: u32,
    pub freshness_ttl_ms: u64,
    pub last_sample: Option<ProbeSample>,
    pub samples_total: u64,
    pub failures_total: u64,
}

impl PathHealthIndicator {
    pub fn new(exit_id: String, target_rtt_ms: u32, freshness_ttl_ms: u64) -> Self {
        Self {
            exit_id,
            target_rtt_ms,
            freshness_ttl_ms,
            last_sample: None,
            samples_total: 0,
            failures_total: 0,
        }
    }

    pub fn record(&mut self, sample: ProbeSample) {
        self.samples_total = self.samples_total.saturating_add(1);
        if !sample.local_error && (!sample.replied || sample.healthy_streams == 0) {
            self.failures_total = self.failures_total.saturating_add(1);
        }
        self.last_sample = Some(sample);
    }

    /// Evaluates the 4-axis [`PathStatusSummary`] at `now_ms`, computing freshness live on read.
    pub fn summary_at(&self, now_ms: u64, policy_auth: PolicyAuthStatus) -> PathStatusSummary {
        let Some(s) = self.last_sample else {
            return PathStatusSummary {
                availability: AvailabilityStatus::Unknown,
                quality: QualityStatus::Unknown,
                freshness: FreshnessStatus::Unknown,
                policy_auth,
            };
        };
        let age_ms = now_ms.saturating_sub(s.ts_ms);
        let freshness = if age_ms <= self.freshness_ttl_ms {
            FreshnessStatus::Fresh
        } else {
            FreshnessStatus::Stale
        };
        if s.local_error {
            return PathStatusSummary {
                availability: AvailabilityStatus::Unknown,
                quality: QualityStatus::Incomplete,
                freshness,
                policy_auth,
            };
        }
        let (availability, quality) = if !s.replied || s.healthy_streams == 0 {
            (AvailabilityStatus::NoReply, QualityStatus::Incomplete)
        } else if let Some(rtt) = s.rtt_ms {
            if rtt <= self.target_rtt_ms {
                (AvailabilityStatus::Replied, QualityStatus::WithinTarget)
            } else {
                (AvailabilityStatus::Late, QualityStatus::OverTarget)
            }
        } else {
            (AvailabilityStatus::Replied, QualityStatus::Incomplete)
        };
        PathStatusSummary {
            availability,
            quality,
            freshness,
            policy_auth,
        }
    }

    pub fn age_ms_at(&self, now_ms: u64) -> Option<u64> {
        self.last_sample.map(|s| now_ms.saturating_sub(s.ts_ms))
    }
}

/// Classification produced by [`Watch46Detector`]. Strictly advisory (`authority = false`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watch46Report {
    pub classification: &'static str,
    pub authority: bool,
    pub repeated_delay_paths: Vec<String>,
    pub shared_block_pairs: Vec<(String, String)>,
}

#[derive(Clone, Copy, Debug)]
struct Watch46Event {
    ts_ms: u64,
    degraded: bool,
}

/// Native Rust `watch46` co-failure and repeated-delay detector.
///
/// Classifies `"REVIEW"` vs `"NO_REPEAT_SIGNAL"` and surfaces correlated shared-block pairs
/// across monitored paths without ever modifying user exit pinning (`authority: false`).
#[derive(Clone, Debug, Default)]
pub struct Watch46Detector {
    history: BTreeMap<String, VecDeque<Watch46Event>>,
}

impl Watch46Detector {
    pub fn record(&mut self, exit_id: &str, ts_ms: u64, degraded: bool) {
        let q = self.history.entry(exit_id.to_string()).or_default();
        if q.len() >= WATCH46_MAX_EVENTS_PER_PATH {
            q.pop_front();
        }
        q.push_back(Watch46Event { ts_ms, degraded });
    }

    pub fn evaluate_at(&self, now_ms: u64) -> Watch46Report {
        let cutoff = now_ms.saturating_sub(WATCH46_WINDOW_MS);
        let mut degraded_ts: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
        let mut repeated_delay_paths = Vec::new();

        for (eid, q) in &self.history {
            let times: Vec<u64> = q
                .iter()
                .filter(|e| e.degraded && e.ts_ms >= cutoff)
                .map(|e| e.ts_ms)
                .collect();
            if times.len() >= 2 {
                repeated_delay_paths.push(eid.clone());
            }
            if !times.is_empty() {
                degraded_ts.insert(eid.as_str(), times);
            }
        }

        // Detect correlated co-failure / shared-block pairs: two distinct exits whose degraded
        // events coincide within WATCH46_COFAILURE_GAP_MS at least twice in distinct buckets.
        let keys: Vec<&str> = degraded_ts.keys().copied().collect();
        let mut shared_block_pairs = Vec::new();
        for i in 0..keys.len() {
            for j in (i + 1)..keys.len() {
                let a = keys[i];
                let b = keys[j];
                let ta = &degraded_ts[a];
                let tb = &degraded_ts[b];
                let mut matched_buckets = BTreeSet::new();
                for &t1 in ta {
                    if tb
                        .iter()
                        .any(|&t2| t1.abs_diff(t2) <= WATCH46_COFAILURE_GAP_MS)
                    {
                        matched_buckets.insert(t1 / WATCH46_COFAILURE_GAP_MS);
                    }
                }
                if matched_buckets.len() >= 2 {
                    shared_block_pairs.push((a.to_string(), b.to_string()));
                }
            }
        }

        let classification = if !repeated_delay_paths.is_empty() || !shared_block_pairs.is_empty() {
            "REVIEW"
        } else {
            "NO_REPEAT_SIGNAL"
        };

        Watch46Report {
            classification,
            authority: false,
            repeated_delay_paths,
            shared_block_pairs,
        }
    }
}

#[derive(Clone, Debug)]
struct PathTarget {
    exit_id: String,
    status_sock: PathBuf,
}

struct ManagerState {
    started_at: Instant,
    probes_per_min: u32,
    max_gap_ms: u64,
    freshness_ttl_ms: u64,
    target_rtt_ms: u32,
    policy_path: Option<PathBuf>,
    cache_path: Option<PathBuf>,
    policy_bundle: PolicyBundleConfig,
    active_policy_version: Option<u64>,
    active_policy_hwm: u64,
    indicators: BTreeMap<String, PathHealthIndicator>,
    watch46: Watch46Detector,
}

impl ManagerState {
    #[cfg(test)]
    fn new(
        exit_ids: &[String],
        probes_per_min: u32,
        max_gap_ms: u64,
        freshness_ttl_ms: u64,
        target_rtt_ms: u32,
        policy_path: Option<PathBuf>,
        cache_path: Option<PathBuf>,
    ) -> Self {
        Self::new_with_bundle(
            exit_ids,
            probes_per_min,
            max_gap_ms,
            freshness_ttl_ms,
            target_rtt_ms,
            policy_path,
            cache_path,
            PolicyBundleConfig::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_bundle(
        exit_ids: &[String],
        probes_per_min: u32,
        max_gap_ms: u64,
        freshness_ttl_ms: u64,
        target_rtt_ms: u32,
        policy_path: Option<PathBuf>,
        cache_path: Option<PathBuf>,
        policy_bundle: PolicyBundleConfig,
    ) -> Self {
        let mut indicators = BTreeMap::new();
        for eid in exit_ids {
            indicators.insert(
                eid.clone(),
                PathHealthIndicator::new(eid.clone(), target_rtt_ms, freshness_ttl_ms),
            );
        }
        let initial_hwm = policy_bundle
            .hwm_file
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        Self {
            started_at: Instant::now(),
            probes_per_min,
            max_gap_ms,
            freshness_ttl_ms,
            target_rtt_ms,
            policy_path: policy_path.or_else(|| policy_bundle.policy_file.clone()),
            cache_path,
            policy_bundle,
            active_policy_version: None,
            active_policy_hwm: initial_hwm,
            indicators,
            watch46: Watch46Detector::default(),
        }
    }

    fn now_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    fn record_probe(&mut self, exit_id: &str, sample: ProbeSample) {
        let ind = self
            .indicators
            .entry(exit_id.to_string())
            .or_insert_with(|| {
                PathHealthIndicator::new(
                    exit_id.to_string(),
                    self.target_rtt_ms,
                    self.freshness_ttl_ms,
                )
            });
        let degraded = !sample.local_error
            && (!sample.replied
                || sample.healthy_streams == 0
                || sample.rtt_ms.is_some_and(|r| r > self.target_rtt_ms));
        ind.record(sample);
        if !sample.local_error {
            self.watch46.record(exit_id, sample.ts_ms, degraded);
        }
    }

    fn load_policy(&self) -> Result<(RoutingPolicySnapshot, &'static str), (String, String)> {
        if self.policy_path.is_none() && self.cache_path.is_none() {
            return Err((
                "policy_unconfigured".to_string(),
                "no --policy or --cache configured".to_string(),
            ));
        }
        let now = now_epoch_secs();
        load_policy_checked(self.policy_path.as_deref(), self.cache_path.as_deref(), now)
            .map(|r| (r.snapshot, r.source.as_str()))
            .map_err(|f| (f.reason.as_str().to_string(), f.detail))
    }

    fn render_summary_json(
        ind: &PathHealthIndicator,
        now_ms: u64,
        auth: PolicyAuthStatus,
    ) -> String {
        let sum = ind.summary_at(now_ms, auth);
        let wire = sum.encode();
        let wire_hex = format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}",
            wire[0], wire[1], wire[2], wire[3], wire[4]
        );
        let age_json = ind
            .age_ms_at(now_ms)
            .map_or_else(|| "null".to_string(), |a| a.to_string());
        let rtt_json = ind
            .last_sample
            .and_then(|s| s.rtt_ms)
            .map_or_else(|| "null".to_string(), |r| r.to_string());
        let healthy_streams = ind.last_sample.map_or(0, |s| s.healthy_streams);
        let rekeys = ind.last_sample.map_or(0, |s| s.rekeys_completed);
        format!(
            "{{\"exitId\":\"{}\",\"availability\":\"{}\",\"quality\":\"{}\",\"freshness\":\"{}\",\"policyAuth\":\"{}\",\"isHealthy\":{},\"wireHex\":\"{wire_hex}\",\"ageMs\":{age_json},\"rttMs\":{rtt_json},\"healthyStreams\":{healthy_streams},\"rekeysCompleted\":{rekeys},\"samplesTotal\":{},\"failuresTotal\":{}}}",
            json_escape(&ind.exit_id),
            sum.availability.as_str(),
            sum.quality.as_str(),
            sum.freshness.as_str(),
            sum.policy_auth.as_str(),
            sum.is_healthy(),
            ind.samples_total,
            ind.failures_total
        )
    }

    fn render_watch46_json(rep: &Watch46Report) -> String {
        let rep_paths: Vec<String> = rep
            .repeated_delay_paths
            .iter()
            .map(|p| format!("\"{}\"", json_escape(p)))
            .collect();
        let pairs: Vec<String> = rep
            .shared_block_pairs
            .iter()
            .map(|(a, b)| format!("[\"{}\",\"{}\"]", json_escape(a), json_escape(b)))
            .collect();
        format!(
            "{{\"classification\":\"{}\",\"authority\":{},\"repeatedDelayPaths\":[{}],\"sharedBlockPairs\":[{}]}}",
            rep.classification,
            rep.authority,
            rep_paths.join(","),
            pairs.join(",")
        )
    }

    fn handle_status(&self) -> String {
        let now_ms = self.now_ms();
        let w46 = self.watch46.evaluate_at(now_ms);
        let paths_json: Vec<String> = self
            .indicators
            .values()
            .map(|ind| Self::render_summary_json(ind, now_ms, PolicyAuthStatus::Unknown))
            .collect();
        let pol_ver_json = self
            .active_policy_version
            .map_or_else(|| "null".to_string(), |v| v.to_string());
        format!(
            "{{\"version\":\"{}\",\"uptimeSec\":{},\"authority\":false,\"policyVersion\":{pol_ver_json},\"policyHwm\":{},\"schedule\":{{\"probesPerMin\":{},\"maxGapMs\":{},\"freshnessTtlMs\":{},\"targetRttMs\":{},\"pathCount\":{}}},\"watch46\":{},\"paths\":[{}]}}",
            env!("CARGO_PKG_VERSION"),
            self.started_at.elapsed().as_secs(),
            self.active_policy_hwm,
            self.probes_per_min,
            self.max_gap_ms,
            self.freshness_ttl_ms,
            self.target_rtt_ms,
            self.indicators.len(),
            Self::render_watch46_json(&w46),
            paths_json.join(",")
        )
    }

    fn handle_paths(&self) -> String {
        let now_ms = self.now_ms();
        let w46 = self.watch46.evaluate_at(now_ms);
        let paths_json: Vec<String> = self
            .indicators
            .values()
            .map(|ind| Self::render_summary_json(ind, now_ms, PolicyAuthStatus::Unknown))
            .collect();
        format!(
            "{{\"authority\":false,\"freshnessTtlMs\":{},\"watch46\":{},\"paths\":[{}]}}",
            self.freshness_ttl_ms,
            Self::render_watch46_json(&w46),
            paths_json.join(",")
        )
    }

    fn handle_user_query(&self, params: &HashMap<String, String>, include_watch46: bool) -> String {
        let Some(key_id) = params.get("key_id").filter(|s| !s.is_empty()) else {
            return "{\"error\":\"missing_key_id\",\"authority\":false}".to_string();
        };
        let (snap, source) = match self.load_policy() {
            Ok(v) => v,
            Err((reason, detail)) => {
                return format!(
                    "{{\"keyId\":\"{}\",\"decision\":\"DROP\",\"reason\":\"{}\",\"detail\":\"{}\",\"policyAuth\":\"DENIED\",\"substituted\":false,\"authority\":false}}",
                    json_escape(key_id),
                    json_escape(&reason),
                    json_escape(&detail)
                );
            }
        };

        let dst_ip = params.get("dst").and_then(|s| s.parse::<IpAddr>().ok());
        let dst_country = params.get("dst_country").map(String::as_str);
        let proto = match params.get("proto").map(String::as_str) {
            Some("udp") => 17u8,
            _ => 6u8,
        };
        let dport = params
            .get("dport")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(443);
        let ipv6_flag = params
            .get("ipv6")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let now_sec = now_epoch_secs();

        let dec = match dst_ip {
            Some(IpAddr::V6(v6)) => snap.resolve_v6(&RouteQueryV6 {
                key_id,
                dst_ip6: v6,
                dst_country,
                proto,
                dport,
                now_epoch_sec: now_sec,
            }),
            Some(IpAddr::V4(v4)) => snap.resolve(&RouteQuery {
                key_id,
                dst_ip: Some(v4),
                dst_country,
                proto,
                dport,
                is_ipv6: ipv6_flag,
                now_epoch_sec: now_sec,
            }),
            None if ipv6_flag => snap.resolve_v6(&RouteQueryV6 {
                key_id,
                dst_ip6: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
                dst_country,
                proto,
                dport,
                now_epoch_sec: now_sec,
            }),
            None => snap.resolve(&RouteQuery {
                key_id,
                dst_ip: None,
                dst_country: dst_country.or(Some("__DEFAULT__")),
                proto,
                dport,
                is_ipv6: false,
                now_epoch_sec: now_sec,
            }),
        };

        let now_ms = self.now_ms();
        let w46_suffix = if include_watch46 {
            let w46 = self.watch46.evaluate_at(now_ms);
            format!(",\"watch46\":{}", Self::render_watch46_json(&w46))
        } else {
            String::new()
        };

        match dec {
            RouteDecision::ForwardL3 {
                exit_id,
                node_id,
                tunnel_if,
                public_ip,
                country,
                policy_version,
                grant_generation,
                ..
            } => {
                let ip6_json = snap
                    .exits
                    .get(&exit_id)
                    .and_then(|e| e.public_ip6)
                    .map_or_else(|| "null".to_string(), |v6| format!("\"{v6}\""));
                // Strictly look up ONLY the user's pinned/resolved exit; NEVER substitute a neighbor!
                let path_json = match self.indicators.get(&exit_id) {
                    Some(ind) => Self::render_summary_json(ind, now_ms, PolicyAuthStatus::Allowed),
                    None => {
                        let empty = PathHealthIndicator::new(
                            exit_id.clone(),
                            self.target_rtt_ms,
                            self.freshness_ttl_ms,
                        );
                        Self::render_summary_json(&empty, now_ms, PolicyAuthStatus::Allowed)
                    }
                };
                format!(
                    "{{\"keyId\":\"{}\",\"source\":\"{source}\",\"decision\":\"FORWARD_L3\",\"exitId\":\"{}\",\"nodeId\":\"{}\",\"tunnelIf\":\"{}\",\"publicIp\":\"{public_ip}\",\"publicIp6\":{ip6_json},\"country\":\"{country}\",\"policyVersion\":{policy_version},\"grantGeneration\":{grant_generation},\"policyAuth\":\"ALLOWED\",\"substituted\":false,\"authority\":false,\"pathHealth\":{path_json}{w46_suffix}}}",
                    json_escape(key_id),
                    json_escape(&exit_id),
                    json_escape(&node_id),
                    json_escape(&tunnel_if),
                )
            }
            RouteDecision::LocalBridge {
                exit_id,
                tunnel_if,
                public_ip,
                country,
                policy_version,
                grant_generation,
                ..
            } => {
                let ip6_json = snap
                    .exits
                    .get(&exit_id)
                    .and_then(|e| e.public_ip6)
                    .map_or_else(|| "null".to_string(), |v6| format!("\"{v6}\""));
                let path_json = match self.indicators.get(&exit_id) {
                    Some(ind) => Self::render_summary_json(ind, now_ms, PolicyAuthStatus::Allowed),
                    None => {
                        let empty = PathHealthIndicator::new(
                            exit_id.clone(),
                            self.target_rtt_ms,
                            self.freshness_ttl_ms,
                        );
                        Self::render_summary_json(&empty, now_ms, PolicyAuthStatus::Allowed)
                    }
                };
                format!(
                    "{{\"keyId\":\"{}\",\"source\":\"{source}\",\"decision\":\"LOCAL_BRIDGE\",\"exitId\":\"{}\",\"tunnelIf\":\"{}\",\"publicIp\":\"{public_ip}\",\"publicIp6\":{ip6_json},\"country\":\"{country}\",\"policyVersion\":{policy_version},\"grantGeneration\":{grant_generation},\"policyAuth\":\"ALLOWED\",\"substituted\":false,\"authority\":false,\"pathHealth\":{path_json}{w46_suffix}}}",
                    json_escape(key_id),
                    json_escape(&exit_id),
                    json_escape(&tunnel_if),
                )
            }
            RouteDecision::Drop {
                reason,
                policy_version,
            } => {
                let auth = if reason.as_str() == "policy_expired" {
                    PolicyAuthStatus::Expired
                } else {
                    PolicyAuthStatus::Denied
                };
                format!(
                    "{{\"keyId\":\"{}\",\"source\":\"{source}\",\"decision\":\"DROP\",\"reason\":\"{}\",\"policyVersion\":{policy_version},\"policyAuth\":\"{}\",\"substituted\":false,\"authority\":false,\"pathHealth\":null{w46_suffix}}}",
                    json_escape(key_id),
                    reason.as_str(),
                    auth.as_str(),
                )
            }
        }
    }
}

/// Parses a minimal `key=value` configuration file (zero external crates).
fn parse_config_file(path: &Path) -> io::Result<Vec<(String, String)>> {
    let text = std::fs::read_to_string(path)?;
    let mut pairs = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid config line (expected key=value): '{trimmed}'"),
            ));
        };
        pairs.push((k.trim().to_string(), v.trim().to_string()));
    }
    Ok(pairs)
}

fn parse_path_spec(raw: &str) -> io::Result<PathTarget> {
    let Some((exit_id, sock)) = raw.split_once('=') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid --path '{raw}' (expected EXIT_ID=UNIX_SOCK_PATH)"),
        ));
    };
    let eid = exit_id.trim();
    let sp = sock.trim();
    if eid.is_empty() || sp.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("empty exit_id or socket path in '{raw}'"),
        ));
    }
    Ok(PathTarget {
        exit_id: eid.to_string(),
        status_sock: PathBuf::from(sp),
    })
}

/// Extracts a numeric JSON field (`"field":123` or `"field":12.34`) from a compact `/status` body.
fn extract_json_f64(body: &str, key: &str) -> Option<f64> {
    let needle = format!("\"{key}\":");
    let start = body.find(&needle)? + needle.len();
    let rest = body[start..].trim_start();
    if rest.starts_with("null") {
        return None;
    }
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '.' && c != '-')
        .unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok()
}

/// Probes a WyTunnel instance's local Unix-socket `/status` endpoint with a bounded timeout.
async fn probe_unix_status(sock_path: &Path, now_ms: u64) -> ProbeSample {
    let probe_fut = async {
        let mut stream = UnixStream::connect(sock_path).await?;
        stream
            .write_all(b"GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut buf = Vec::with_capacity(4096);
        stream.read_to_end(&mut buf).await?;
        let text = String::from_utf8_lossy(&buf);
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b)
            .unwrap_or(text.as_ref());
        let healthy_streams = extract_json_f64(body, "healthyStreams")
            .map(|v| v.max(0.0) as u32)
            .unwrap_or(0);
        let rtt_ms = extract_json_f64(body, "poolRttMs").map(|v| v.max(0.0).round() as u32);
        let rekeys_completed = extract_json_f64(body, "rekeysCompleted")
            .map(|v| v.max(0.0) as u64)
            .unwrap_or(0);
        Ok::<ProbeSample, io::Error>(ProbeSample {
            ts_ms: now_ms,
            replied: true,
            rtt_ms,
            healthy_streams,
            rekeys_completed,
            local_error: false,
        })
    };
    match time::timeout(Duration::from_millis(500), probe_fut).await {
        Ok(Ok(sample)) => sample,
        Ok(Err(e)) => {
            debug!("Manager probe to {} failed: {e}", sock_path.display());
            ProbeSample {
                ts_ms: now_ms,
                replied: false,
                rtt_ms: None,
                healthy_streams: 0,
                rekeys_completed: 0,
                local_error: false,
            }
        }
        Err(_) => ProbeSample {
            ts_ms: now_ms,
            replied: false,
            rtt_ms: None,
            healthy_streams: 0,
            rekeys_completed: 0,
            local_error: false,
        },
    }
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

fn route_http_request(state: &ManagerState, request_line: &str) -> (&'static str, String) {
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    if method != "GET" {
        return (
            "405 Method Not Allowed",
            "{\"error\":\"method_not_allowed\",\"authority\":false}".to_string(),
        );
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let params = parse_query_params(query);
    match path {
        "/status" => ("200 OK", state.handle_status()),
        "/v1/paths" => ("200 OK", state.handle_paths()),
        "/v1/user-health" => ("200 OK", state.handle_user_query(&params, false)),
        "/v1/preview" => ("200 OK", state.handle_user_query(&params, true)),
        _ => (
            "404 Not Found",
            "{\"error\":\"not_found\",\"authority\":false}".to_string(),
        ),
    }
}

async fn write_http_json(stream: &mut UnixStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    // RFC 9112 clean half-close: signal EOF on our write side and briefly drain
    // any already-buffered unread request bytes (e.g. after early 413 rejection)
    // so the kernel does not emit ECONNRESET before the peer reads the response.
    let _ = stream.shutdown().await;
    let mut drain = [0u8; 4096];
    let mut drained = 0usize;
    while drained < 65_536 {
        match time::timeout(Duration::from_millis(25), stream.read(&mut drain)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => drained += n,
        }
    }
}

async fn handle_client(mut stream: UnixStream, state: Arc<RwLock<ManagerState>>) {
    let max_body_bytes = state
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .policy_bundle
        .max_bytes;

    // 1. Read HTTP header block up to `\r\n\r\n`, bounded to MAX_HTTP_HEADER_BYTES.
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() >= MAX_HTTP_HEADER_BYTES {
            write_http_json(
                &mut stream,
                "431 Request Header Fields Too Large",
                "{\"error\":\"headers_too_large\",\"authority\":false}",
            )
            .await;
            return;
        }
        match time::timeout(Duration::from_secs(2), stream.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => raw.extend_from_slice(&tmp[..n]),
            _ => return,
        }
    };

    let header_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = header_str.lines();
    let first_line = lines.next().unwrap_or("").to_string();
    let mut content_length: Option<usize> = None;
    let mut has_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                match v.trim().parse::<usize>() {
                    Ok(n) => content_length = Some(n),
                    Err(_) => {
                        write_http_json(
                            &mut stream,
                            "400 Bad Request",
                            "{\"error\":\"invalid_content_length\",\"authority\":false}",
                        )
                        .await;
                        return;
                    }
                }
            } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                has_chunked = true;
            }
        }
    }

    let mut req_parts = first_line.split_whitespace();
    let method = req_parts.next().unwrap_or("");
    let target = req_parts.next().unwrap_or("/");
    let (path, _) = target.split_once('?').unwrap_or((target, ""));

    if method == "POST" && path == "/v1/policy-bundle" {
        if has_chunked {
            write_http_json(
                &mut stream,
                "411 Length Required",
                "{\"error\":\"chunked_encoding_unsupported\",\"authority\":false}",
            )
            .await;
            return;
        }
        let body_start = header_end + 4;
        let expected_len = match content_length {
            Some(n) => n,
            None => {
                write_http_json(
                    &mut stream,
                    "411 Length Required",
                    "{\"error\":\"missing_content_length\",\"authority\":false}",
                )
                .await;
                return;
            }
        };
        if expected_len > max_body_bytes {
            write_http_json(
                &mut stream,
                "413 Payload Too Large",
                &format!(
                    "{{\"error\":\"payload_too_large\",\"maxBytes\":{max_body_bytes},\"contentLength\":{expected_len},\"authority\":false}}"
                ),
            )
            .await;
            return;
        }
        let mut body_bytes = Vec::with_capacity(expected_len);
        let already = &raw[body_start..];
        if already.len() > max_body_bytes {
            write_http_json(
                &mut stream,
                "413 Payload Too Large",
                &format!(
                    "{{\"error\":\"payload_too_large\",\"maxBytes\":{max_body_bytes},\"authority\":false}}"
                ),
            )
            .await;
            return;
        }
        body_bytes.extend_from_slice(&already[..already.len().min(expected_len)]);
        while body_bytes.len() < expected_len {
            let need = (expected_len - body_bytes.len()).min(tmp.len());
            match time::timeout(Duration::from_secs(5), stream.read(&mut tmp[..need])).await {
                Ok(Ok(n)) if n > 0 => body_bytes.extend_from_slice(&tmp[..n]),
                _ => {
                    write_http_json(
                        &mut stream,
                        "400 Bad Request",
                        "{\"error\":\"truncated_body\",\"authority\":false}",
                    )
                    .await;
                    return;
                }
            }
        }
        let Ok(body_str) = String::from_utf8(body_bytes) else {
            write_http_json(
                &mut stream,
                "400 Bad Request",
                "{\"error\":\"invalid_utf8_body\",\"authority\":false}",
            )
            .await;
            return;
        };

        let bundle_cfg = state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .policy_bundle
            .clone();
        let now_unix = now_epoch_secs();
        let outcome = tokio::task::spawn_blocking(move || {
            validate_and_apply_policy_bundle(&bundle_cfg, &body_str, now_unix)
        })
        .await;

        match outcome {
            Ok(Ok(meta)) => {
                {
                    let mut guard = state.write().unwrap_or_else(|e| e.into_inner());
                    guard.active_policy_version = Some(meta.version);
                    if meta.hwm > guard.active_policy_hwm {
                        guard.active_policy_hwm = meta.hwm;
                    }
                }
                let resp_body = format!(
                    "{{\"applied\":true,\"version\":{},\"hwm\":{},\"expiresAtUnix\":{},\"sha256\":\"{}\",\"nftApplied\":{},\"authority\":false}}",
                    meta.version, meta.hwm, meta.expires_at_unix, meta.sha256, meta.nft_applied
                );
                write_http_json(&mut stream, "200 OK", &resp_body).await;
            }
            Ok(Err((status, err_body))) => {
                write_http_json(&mut stream, status, &err_body).await;
            }
            Err(e) => {
                write_http_json(
                    &mut stream,
                    "500 Internal Server Error",
                    &format!(
                        "{{\"error\":\"bundle_worker_failed\",\"detail\":\"{}\",\"authority\":false}}",
                        json_escape(&e.to_string())
                    ),
                )
                .await;
            }
        }
        return;
    }

    let (status, body) = {
        let guard = state.read().unwrap_or_else(|e| e.into_inner());
        route_http_request(&guard, &first_line)
    };
    write_http_json(&mut stream, status, &body).await;
}

fn spawn_c192_probe_loop(
    mut scheduler: CoprimeC192Scheduler,
    target_map: HashMap<String, PathBuf>,
    probe_state: Arc<RwLock<ManagerState>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let sched_start = tokio::time::Instant::now();
        let in_flight: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
        loop {
            let Some((ts_ms, exit_id)) = scheduler.next_probe() else {
                return;
            };
            let deadline = sched_start + Duration::from_millis(ts_ms);
            time::sleep_until(deadline).await;
            let Some(sock) = target_map.get(&exit_id).cloned() else {
                continue;
            };
            let acquired = in_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(exit_id.clone());
            if !acquired {
                // Prior probe to this slow/hung socket is still timing out; do not stack
                // duplicates or stall probes to healthy paths.
                continue;
            }
            let st = probe_state.clone();
            let inflight_ref = in_flight.clone();
            tokio::spawn(async move {
                let now_ms = st.read().unwrap_or_else(|e| e.into_inner()).now_ms();
                let sample = probe_unix_status(&sock, now_ms).await;
                let done_ms = st.read().unwrap_or_else(|e| e.into_inner()).now_ms();
                let mut stamped = sample;
                stamped.ts_ms = done_ms;
                st.write()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_probe(&exit_id, stamped);
                inflight_ref
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&exit_id);
            });
        }
    })
}

#[tokio::main]
async fn main() -> io::Result<()> {
    pretty_env_logger::init();
    let matches = Command::new("wytunnel_manager")
        .about("WyTunnel read-only c192 probe scheduler, 4-axis per-exit health API, and watch46 detector")
        .arg(
            Arg::new("config")
                .long("config")
                .required(false)
                .value_name("PATH")
                .help("Optional key=value config file (listen, policy, cache, path, target_rtt_ms, freshness_ttl_ms, probes_per_min)"),
        )
        .arg(
            Arg::new("listen")
                .long("listen")
                .required(false)
                .value_name("UNIX_SOCK")
                .help("Unix domain socket path for HTTP/JSON API (/status, /v1/paths, /v1/user-health, /v1/preview)"),
        )
        .arg(
            Arg::new("policy")
                .long("policy")
                .required(false)
                .value_name("PATH")
                .help("Optional policy snapshot file for /v1/user-health and /v1/preview"),
        )
        .arg(
            Arg::new("cache")
                .long("cache")
                .required(false)
                .value_name("PATH")
                .help("Optional anti-rollback policy cache file"),
        )
        .arg(
            Arg::new("path")
                .long("path")
                .required(false)
                .action(ArgAction::Append)
                .value_name("EXIT_ID=UNIX_SOCK")
                .help("Monitored exit path mapped to its WyTunnel /status Unix socket (repeatable, up to 8)"),
        )
        .arg(
            Arg::new("target_rtt_ms")
                .long("target-rtt-ms")
                .required(false)
                .value_parser(value_parser!(u32).range(1..=10_000))
                .help("RTT quality threshold in ms (default: 120)"),
        )
        .arg(
            Arg::new("freshness_ttl_ms")
                .long("freshness-ttl-ms")
                .required(false)
                .value_parser(value_parser!(u64).range(500..=60_000))
                .help("Probe freshness TTL in ms (default: 3000)"),
        )
        .arg(
            Arg::new("probes_per_min")
                .long("probes-per-min")
                .required(false)
                .value_parser(value_parser!(u32).range(1..=1200))
                .help("Aggregate coprime probe budget per minute (default: 192)"),
        )
        .arg(
            Arg::new("policy_file")
                .long("policy-file")
                .required(false)
                .value_name("PATH")
                .help("Target policy snapshot file atomically updated by POST /v1/policy-bundle (defaults to --policy)"),
        )
        .arg(
            Arg::new("policy_hwm_file")
                .long("policy-hwm-file")
                .required(false)
                .value_name("PATH")
                .help("Durable flock-locked high-water-mark file for monotonic policy bundle versioning (defaults to <policy-file>.hwm)"),
        )
        .arg(
            Arg::new("policy_bundle_key")
                .long("policy-bundle-key")
                .required(false)
                .value_name("SECRET")
                .help("Optional HMAC-BLAKE2s-256 secret key required on POST /v1/policy-bundle"),
        )
        .arg(
            Arg::new("policy_bundle_key_file")
                .long("policy-bundle-key-file")
                .required(false)
                .value_name("PATH")
                .help("Optional 0600 file containing the HMAC-BLAKE2s-256 secret key for POST /v1/policy-bundle"),
        )
        .arg(
            Arg::new("apply_nft_cmd")
                .long("apply-nft-cmd")
                .required(false)
                .value_name("CMD")
                .help("Optional nftables command executed as `<CMD> -c -f` then `<CMD> -f` when nftScript is supplied in POST /v1/policy-bundle"),
        )
        .arg(
            Arg::new("policy_bundle_max_bytes")
                .long("policy-bundle-max-bytes")
                .required(false)
                .value_parser(value_parser!(u64).range(1024..=16_777_216))
                .help("Maximum HTTP body bytes accepted on POST /v1/policy-bundle (default: 2097152)"),
        )
        .get_matches();

    let mut listen_path: Option<PathBuf> = None;
    let mut policy_path: Option<PathBuf> = None;
    let mut cache_path: Option<PathBuf> = None;
    let mut targets: Vec<PathTarget> = Vec::new();
    let mut target_rtt_ms = DEFAULT_TARGET_RTT_MS;
    let mut freshness_ttl_ms = DEFAULT_FRESHNESS_TTL_MS;
    let mut probes_per_min = DEFAULT_PROBES_PER_MIN;
    let mut bundle_cfg = PolicyBundleConfig::default();

    if let Some(cfg_path) = matches.get_one::<String>("config") {
        for (k, v) in parse_config_file(Path::new(cfg_path))? {
            match k.as_str() {
                "listen" => listen_path = Some(PathBuf::from(v)),
                "policy" => policy_path = Some(PathBuf::from(v)),
                "cache" => cache_path = Some(PathBuf::from(v)),
                "path" => targets.push(parse_path_spec(&v)?),
                "target_rtt_ms" => {
                    target_rtt_ms = v.parse::<u32>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid target_rtt_ms")
                    })?;
                }
                "freshness_ttl_ms" => {
                    freshness_ttl_ms = v.parse::<u64>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid freshness_ttl_ms")
                    })?;
                }
                "probes_per_min" => {
                    probes_per_min = v.parse::<u32>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid probes_per_min")
                    })?;
                }
                "policy_file" => bundle_cfg.policy_file = Some(PathBuf::from(v)),
                "policy_hwm_file" => bundle_cfg.hwm_file = Some(PathBuf::from(v)),
                "policy_bundle_key" => {
                    bundle_cfg.bundle_key =
                        Some(parse_non_empty_bundle_key(&v, "policy_bundle_key")?);
                }
                "policy_bundle_key_file" => {
                    let raw = std::fs::read_to_string(&v)?;
                    bundle_cfg.bundle_key =
                        Some(parse_non_empty_bundle_key(&raw, "policy_bundle_key_file")?);
                }
                "apply_nft_cmd" => bundle_cfg.apply_nft_cmd = Some(v),
                "policy_bundle_max_bytes" => {
                    bundle_cfg.max_bytes = v.parse::<usize>().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "invalid policy_bundle_max_bytes",
                        )
                    })?;
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("unknown manager config key: '{other}'"),
                    ));
                }
            }
        }
    }

    if let Some(v) = matches.get_one::<String>("listen") {
        listen_path = Some(PathBuf::from(v));
    }
    if let Some(v) = matches.get_one::<String>("policy") {
        policy_path = Some(PathBuf::from(v));
    }
    if let Some(v) = matches.get_one::<String>("cache") {
        cache_path = Some(PathBuf::from(v));
    }
    if let Some(vals) = matches.get_many::<String>("path") {
        for raw in vals {
            targets.push(parse_path_spec(raw)?);
        }
    }
    if let Some(&v) = matches.get_one::<u32>("target_rtt_ms") {
        target_rtt_ms = v;
    }
    if let Some(&v) = matches.get_one::<u64>("freshness_ttl_ms") {
        freshness_ttl_ms = v;
    }
    if let Some(&v) = matches.get_one::<u32>("probes_per_min") {
        probes_per_min = v;
    }
    if let Some(v) = matches.get_one::<String>("policy_file") {
        bundle_cfg.policy_file = Some(PathBuf::from(v));
    }
    if let Some(v) = matches.get_one::<String>("policy_hwm_file") {
        bundle_cfg.hwm_file = Some(PathBuf::from(v));
    }
    if let Some(v) = matches.get_one::<String>("policy_bundle_key") {
        bundle_cfg.bundle_key = Some(parse_non_empty_bundle_key(v, "--policy-bundle-key")?);
    }
    if let Some(v) = matches.get_one::<String>("policy_bundle_key_file") {
        let raw = std::fs::read_to_string(v)?;
        bundle_cfg.bundle_key = Some(parse_non_empty_bundle_key(
            &raw,
            "--policy-bundle-key-file",
        )?);
    }
    if let Some(v) = matches.get_one::<String>("apply_nft_cmd") {
        bundle_cfg.apply_nft_cmd = Some(v.clone());
    }
    if let Some(&v) = matches.get_one::<u64>("policy_bundle_max_bytes") {
        bundle_cfg.max_bytes = v as usize;
    }
    if bundle_cfg.policy_file.is_none() {
        bundle_cfg.policy_file = policy_path.clone();
    }
    if bundle_cfg.hwm_file.is_none()
        && let Some(ref pf) = bundle_cfg.policy_file
    {
        let mut p = pf.as_os_str().to_os_string();
        p.push(".hwm");
        bundle_cfg.hwm_file = Some(PathBuf::from(p));
    }

    if targets.len() > MAX_SCHEDULED_PATHS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("at most {MAX_SCHEDULED_PATHS} paths are supported per manager"),
        ));
    }
    let listen_sock = listen_path.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "--listen <UNIX_SOCK> (or config listen=) is required",
        )
    })?;

    let exit_ids: Vec<String> = targets.iter().map(|t| t.exit_id.clone()).collect();
    let target_map: HashMap<String, PathBuf> = targets
        .into_iter()
        .map(|t| (t.exit_id, t.status_sock))
        .collect();
    let scheduler = CoprimeC192Scheduler::new(exit_ids.clone(), probes_per_min);
    let max_gap_ms = scheduler.max_per_path_gap_ms();
    let state = Arc::new(RwLock::new(ManagerState::new_with_bundle(
        &exit_ids,
        probes_per_min,
        max_gap_ms,
        freshness_ttl_ms,
        target_rtt_ms,
        policy_path,
        cache_path,
        bundle_cfg,
    )));

    // Spawn non-blocking monotonic-deadline coprime c192 probe loop when paths are configured.
    if !target_map.is_empty() {
        drop(spawn_c192_probe_loop(scheduler, target_map, state.clone()));
    }

    if listen_sock.exists() {
        let _ = std::fs::remove_file(&listen_sock);
    }
    if let Some(parent) = listen_sock.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(&listen_sock)?;
    info!(
        "WyTunnel manager listening on {} (paths={}, c{}, max_gap={}ms, ttl={}ms, authority=false)",
        listen_sock.display(),
        exit_ids.len(),
        probes_per_min,
        max_gap_ms,
        freshness_ttl_ms
    );

    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let st = state.clone();
                tokio::spawn(handle_client(stream, st));
            }
            Err(e) => {
                warn!("Manager unix socket accept error: {e}");
                time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coprime_c192_scheduler_respects_budget_and_max_gap_for_1_to_8_paths() {
        for n in 1..=8usize {
            let paths: Vec<String> = (0..n).map(|i| format!("exit-{i}")).collect();
            let mut sched = CoprimeC192Scheduler::new(paths.clone(), DEFAULT_PROBES_PER_MIN);
            assert!((312..=313).contains(&sched.next_interval_ms()));
            assert!(
                sched.max_per_path_gap_ms() <= 2505,
                "n={n}: max_gap_ms={} exceeds 2505ms",
                sched.max_per_path_gap_ms()
            );

            let mut last_seen: HashMap<String, u64> = HashMap::new();
            let mut prev_exit: Option<String> = None;
            let mut max_observed_gap = 0u64;
            for _ in 0..DEFAULT_PROBES_PER_MIN {
                let (ts_ms, eid) = sched.next_probe().unwrap();
                if n >= 2 {
                    assert_ne!(
                        prev_exit.as_deref(),
                        Some(eid.as_str()),
                        "n={n}: adjacent ticks must not probe the same path"
                    );
                }
                if let Some(prev_ts) = last_seen.insert(eid.clone(), ts_ms) {
                    max_observed_gap = max_observed_gap.max(ts_ms - prev_ts);
                }
                prev_exit = Some(eid);
            }
            assert_eq!(last_seen.len(), n, "every path must be visited");
            assert!(
                max_observed_gap <= 2505,
                "n={n}: observed max gap {max_observed_gap}ms > 2505ms"
            );
        }
    }

    #[test]
    fn per_exit_health_never_substitutes_neighbor_and_watch46_detects_cofailure() {
        let dir = std::env::temp_dir().join(format!("wt_mgr_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.txt");
        let now_sec = now_epoch_secs();
        std::fs::write(
            &pol,
            format!(
                "meta version=1 min_grant_gen=1 issued_at={} expires_at={}\n\
                 exit id=nl-1a node=nl-1 bridge=br-1 if=wl3_nl1a ip=203.0.113.11 country=NL geo=verified status=healthy\n\
                 exit id=de-1a node=de-1 bridge=br-1 if=wl3_de1a ip=198.51.100.21 country=DE geo=verified status=healthy\n\
                 scope level=global id=* allow_countries=NL,DE\n\
                 key id=alice-k user=alice client_ip=10.250.1.2 grant_gen=1\n\
                 rule key=alice-k match=default action=pin_ip:nl-1a\n",
                now_sec - 10,
                now_sec + 3600
            ),
        )
        .unwrap();

        let mut st = ManagerState::new(
            &["nl-1a".to_string(), "de-1a".to_string()],
            DEFAULT_PROBES_PER_MIN,
            2500,
            DEFAULT_FRESHNESS_TTL_MS,
            DEFAULT_TARGET_RTT_MS,
            Some(pol),
            None,
        );
        // Clean baseline: watch46 MUST report NO_REPEAT_SIGNAL with authority=false.
        let w0 = st.watch46.evaluate_at(1000);
        assert_eq!(w0.classification, "NO_REPEAT_SIGNAL");
        assert!(!w0.authority);

        // de-1a is super healthy, while alice's pinned nl-1a has NO_REPLY!
        st.record_probe(
            "de-1a",
            ProbeSample {
                ts_ms: 1000,
                replied: true,
                rtt_ms: Some(15),
                healthy_streams: 1,
                rekeys_completed: 2,
                local_error: false,
            },
        );
        st.record_probe(
            "nl-1a",
            ProbeSample {
                ts_ms: 1000,
                replied: false,
                rtt_ms: None,
                healthy_streams: 0,
                rekeys_completed: 0,
                local_error: false,
            },
        );

        let mut params = HashMap::new();
        params.insert("key_id".to_string(), "alice-k".to_string());
        let user_json = st.handle_user_query(&params, true);
        // Alice MUST see her pinned nl-1a as NO_REPLY / isHealthy=false — NEVER masked by de-1a!
        assert!(user_json.contains("\"exitId\":\"nl-1a\""), "{user_json}");
        assert!(
            user_json.contains("\"availability\":\"NO_REPLY\""),
            "{user_json}"
        );
        assert!(user_json.contains("\"isHealthy\":false"), "{user_json}");
        assert!(user_json.contains("\"substituted\":false"), "{user_json}");
        assert!(user_json.contains("\"authority\":false"), "{user_json}");

        // Co-failure on both nl-1a and de-1a across two separate 3s buckets -> REVIEW + sharedBlockPairs!
        st.watch46.record("nl-1a", 5000, true);
        st.watch46.record("de-1a", 5200, true);
        st.watch46.record("nl-1a", 12000, true);
        st.watch46.record("de-1a", 12400, true);
        let w1 = st.watch46.evaluate_at(15000);
        assert_eq!(w1.classification, "REVIEW");
        assert!(!w1.authority);
        assert_eq!(
            w1.shared_block_pairs,
            vec![("de-1a".to_string(), "nl-1a".to_string())]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unix_socket_http_api_serves_status_paths_user_health_and_preview() {
        let dir = std::env::temp_dir().join(format!("wt_mgr_uds_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("mgr.sock");

        let st = Arc::new(RwLock::new(ManagerState::new(
            &["nl-1a".to_string()],
            DEFAULT_PROBES_PER_MIN,
            2500,
            DEFAULT_FRESHNESS_TTL_MS,
            DEFAULT_TARGET_RTT_MS,
            None,
            None,
        )));
        let listener = UnixListener::bind(&sock_path).unwrap();
        let srv_state = st.clone();
        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                handle_client(stream, srv_state.clone()).await;
            }
        });

        for endpoint in ["/status", "/v1/paths", "/v1/preview?key_id=alice"] {
            let mut client = UnixStream::connect(&sock_path).await.unwrap();
            let req = format!("GET {endpoint} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "{endpoint}: {resp}");
            assert!(resp.contains("\"authority\":false"), "{endpoint}: {resp}");
        }

        srv.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn hung_path_sockets_do_not_stall_c192_probes_to_healthy_paths() {
        let dir = std::env::temp_dir().join(format!("wt_mgr_iso_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let good_sock = dir.join("good.sock");
        let hung_sock = dir.join("hung.sock");
        let good_listener = UnixListener::bind(&good_sock).unwrap();
        let hung_listener = UnixListener::bind(&hung_sock).unwrap();

        let good_srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = good_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let body = "{\"healthyStreams\":1,\"poolRttMs\":18.0,\"rekeysCompleted\":1}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        let hung_srv = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let Ok((s, _)) = hung_listener.accept().await else {
                    break;
                };
                // Accept and never reply (forces 500ms probe timeout).
                held.push(s);
            }
        });

        let exit_ids = vec!["good-1".to_string(), "hung-1".to_string()];
        let mut target_map = HashMap::new();
        target_map.insert("good-1".to_string(), good_sock);
        target_map.insert("hung-1".to_string(), hung_sock);

        // 1200 probes/min = 50ms tick (100ms per-path cadence) while hung socket blocks for 500ms!
        let sched = CoprimeC192Scheduler::new(exit_ids.clone(), 1200);
        let st = Arc::new(RwLock::new(ManagerState::new(
            &exit_ids,
            1200,
            100,
            DEFAULT_FRESHNESS_TTL_MS,
            DEFAULT_TARGET_RTT_MS,
            None,
            None,
        )));
        let loop_task = spawn_c192_probe_loop(sched, target_map, st.clone());
        time::sleep(Duration::from_millis(450)).await;
        loop_task.abort();
        good_srv.abort();
        hung_srv.abort();

        let guard = st.read().unwrap();
        let good = &guard.indicators["good-1"];
        // If probes were serial, hung-1's 500ms timeout would have restricted good-1 to <= 1 sample!
        assert!(
            good.samples_total >= 3,
            "hung socket stalled healthy path probes (only {} samples in 450ms)",
            good.samples_total
        );
        let sum = good.summary_at(guard.now_ms(), PolicyAuthStatus::Allowed);
        assert_eq!(sum.freshness, FreshnessStatus::Fresh);
        assert_eq!(sum.availability, AvailabilityStatus::Replied);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sha256_and_hmac_blake2s256_match_cross_language_node_vectors() {
        // Exact canonical vectors verified against Node.js v24 `node:crypto`:
        //   createHash('sha256').update('hello').digest('hex')
        //   createHmac('blake2s256', '0123456789abcdef0123456789abcdef').update('hello').digest('hex')
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert_eq!(
            hmac_blake2s256_hex(b"0123456789abcdef0123456789abcdef", b"hello"),
            "0afe9cbf3578e981aef7e0aabc7d2589ef05c03c83b9bd9a14a49860a45d7f68"
        );
        // Canonical bundle MAC vectors verified against Node.js v24 `node:crypto` and
        // pinned identically in bridge-agent `wytunnel-v05-client.test.ts`:
        let pol_sha = sha256_hex(b"meta version=1\n");
        assert_eq!(
            pol_sha,
            "c2f21ead95b86fb68ecbd98fabe29a8e677bfa355c2952f7b0365e6d6242eff1"
        );
        let mac_in = build_policy_bundle_mac_input(1, 1_900_000_000, &pol_sha, None);
        let mac_hex = hmac_blake2s256_hex(b"0123456789abcdef0123456789abcdef", mac_in.as_bytes());
        assert_eq!(
            mac_hex,
            "7f0d4512bd0b3bfeb0d8aabdc7bcd545036b66215696d4b75e5c825a9f121f62"
        );
        let mac_in_nft = build_policy_bundle_mac_input(
            2,
            1_900_000_123,
            &pol_sha,
            Some("table inet wt_test {}\n"),
        );
        let mac_hex_nft =
            hmac_blake2s256_hex(b"0123456789abcdef0123456789abcdef", mac_in_nft.as_bytes());
        assert_eq!(
            mac_hex_nft,
            "8f9d2096d2d3001b0e789787cdea8c0e062254c5b2c38d8a09387325e3c396fe"
        );
    }

    #[test]
    fn policy_bundle_nft_dry_run_failure_leaves_policy_and_hwm_untouched() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("wt_mgr_nft_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let hwm_path = dir.join("policy.hwm");
        let nft_log = dir.join("nft_calls.log");
        let mock_nft = dir.join("mock-nft.sh");

        // Mock nft script: logs args; fails `-c -f` whenever the staged file contains "INVALID_NFT".
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> \"{}\"\nif [ \"$1\" = \"-c\" ] && [ \"$2\" = \"-f\" ]; then\n  if grep -q INVALID_NFT \"$3\"; then\n    echo \"syntax error in nftables script\" >&2\n    exit 1\n  fi\n  exit 0\nfi\nif [ \"$1\" = \"-f\" ]; then\n  exit 0\nfi\nexit 2\n",
            nft_log.display()
        );
        std::fs::write(&mock_nft, script).unwrap();
        let mut perms = std::fs::metadata(&mock_nft).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&mock_nft, perms).unwrap();

        let secret = b"0123456789abcdef0123456789abcdef".to_vec();
        let cfg = PolicyBundleConfig {
            policy_file: Some(pol_path.clone()),
            hwm_file: Some(hwm_path.clone()),
            bundle_key: Some(secret.clone()),
            apply_nft_cmd: Some(mock_nft.to_string_lossy().to_string()),
            max_bytes: DEFAULT_POLICY_BUNDLE_MAX_BYTES,
        };

        let now = now_epoch_secs();
        let exp = now + 600;
        let pol1 = format!(
            "meta version=1 min_grant_gen=1 issued_at={} expires_at={exp}\n\
             exit id=nl-1a node=nl-1 bridge=br-1 if=wl3_nl1a ip=203.0.113.11 country=NL geo=verified status=healthy\n\
             scope level=global id=* allow_countries=NL\n\
             key id=alice-k user=alice client_ip=10.250.1.2 grant_gen=1\n\
             rule key=alice-k match=default action=pin_ip:nl-1a\n",
            now.saturating_sub(5)
        );
        let sha1 = sha256_hex(pol1.as_bytes());

        // 1. Failing nft dry-run (`-c -f`) MUST return 422 and leave policy.txt absent & HWM at 0!
        let bad_nft = "table inet wt { INVALID_NFT }\n";
        let mac_bad = hmac_blake2s256_hex(
            &secret,
            build_policy_bundle_mac_input(1, exp, &sha1, Some(bad_nft)).as_bytes(),
        );
        let body_bad = format!(
            "{{\"version\":1,\"expiresAtUnix\":{exp},\"sha256\":\"{sha1}\",\"hmacBlake2s\":\"{mac_bad}\",\"policyText\":\"{}\",\"nftScript\":\"{}\"}}",
            json_escape(&pol1),
            json_escape(bad_nft)
        );
        let res_bad = validate_and_apply_policy_bundle(&cfg, &body_bad, now);
        match res_bad {
            Err((status, body)) => {
                assert_eq!(status, "422 Unprocessable Entity");
                assert!(body.contains("nft_validation_or_apply_failed"), "{body}");
                assert!(
                    !body.contains('\n'),
                    "error JSON must not contain raw newlines: {body}"
                );
            }
            Ok(_) => panic!("expected nft dry-run failure"),
        }
        assert!(
            !pol_path.exists(),
            "policy.txt must not be written when nft dry-run fails"
        );
        assert_eq!(
            std::fs::read_to_string(&hwm_path)
                .unwrap_or_default()
                .trim(),
            "",
            ".hwm must remain uncommitted when nft dry-run fails"
        );

        // 2. Valid nft script passes `-c -f` then `-f`, applies policy.txt, and commits .hwm=1.
        let ok_nft = "table inet wt_ok {}\n";
        let mac_ok = hmac_blake2s256_hex(
            &secret,
            build_policy_bundle_mac_input(1, exp, &sha1, Some(ok_nft)).as_bytes(),
        );
        let body_ok = format!(
            "{{\"version\":1,\"expiresAtUnix\":{exp},\"sha256\":\"{sha1}\",\"hmacBlake2s\":\"{mac_ok}\",\"policyText\":\"{}\",\"nftScript\":\"{}\"}}",
            json_escape(&pol1),
            json_escape(ok_nft)
        );
        let applied = validate_and_apply_policy_bundle(&cfg, &body_ok, now).unwrap();
        assert_eq!(applied.version, 1);
        assert_eq!(applied.hwm, 1);
        assert!(applied.nft_applied);
        assert!(
            std::fs::read_to_string(&pol_path)
                .unwrap()
                .contains("version=1")
        );
        assert_eq!(std::fs::read_to_string(&hwm_path).unwrap().trim(), "1");
        let calls = std::fs::read_to_string(&nft_log).unwrap();
        let lines: Vec<&str> = calls.lines().collect();
        // Call 1: failed `-c -f`; Call 2: passing `-c -f`; Call 3: apply `-f`!
        assert_eq!(
            lines.len(),
            3,
            "expected dry-run(fail), dry-run(ok), apply: {calls}"
        );
        assert!(lines[0].starts_with("-c -f "));
        assert!(lines[1].starts_with("-c -f "));
        assert!(lines[2].starts_with("-f "));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn policy_bundle_endpoint_enforces_hwm_monotonicity_mac_expiry_and_size_cap() {
        let dir = std::env::temp_dir().join(format!("wt_mgr_bundle_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("mgr.sock");
        let pol_path = dir.join("policy.txt");
        let hwm_path = dir.join("policy.hwm");
        let secret = b"0123456789abcdef0123456789abcdef".to_vec();

        let bundle_cfg = PolicyBundleConfig {
            policy_file: Some(pol_path.clone()),
            hwm_file: Some(hwm_path.clone()),
            bundle_key: Some(secret.clone()),
            apply_nft_cmd: None,
            max_bytes: 4096,
        };
        let st = Arc::new(RwLock::new(ManagerState::new_with_bundle(
            &["nl-1a".to_string()],
            DEFAULT_PROBES_PER_MIN,
            2500,
            DEFAULT_FRESHNESS_TTL_MS,
            DEFAULT_TARGET_RTT_MS,
            Some(pol_path.clone()),
            None,
            bundle_cfg,
        )));

        let listener = UnixListener::bind(&sock_path).unwrap();
        let srv_state = st.clone();
        let srv = tokio::spawn(async move {
            for _ in 0..7 {
                let (stream, _) = listener.accept().await.unwrap();
                handle_client(stream, srv_state.clone()).await;
            }
        });

        let now = now_epoch_secs();
        let make_policy = |ver: u64, exp: u64| {
            format!(
                "meta version={ver} min_grant_gen=1 issued_at={} expires_at={exp}\n\
                 exit id=nl-1a node=nl-1 bridge=br-1 if=wl3_nl1a ip=203.0.113.11 country=NL geo=verified status=healthy\n\
                 scope level=global id=* allow_countries=NL\n\
                 key id=alice-k user=alice client_ip=10.250.1.2 grant_gen=1\n\
                 rule key=alice-k match=default action=pin_ip:nl-1a\n",
                now.saturating_sub(5)
            )
        };
        let make_body = |ver: u64, exp: u64, pol: &str, sha: &str, mac: &str| {
            let escaped = pol
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n");
            format!(
                "{{\"version\":{ver},\"expiresAtUnix\":{exp},\"sha256\":\"{sha}\",\"hmacBlake2s\":\"{mac}\",\"policyText\":\"{escaped}\"}}"
            )
        };
        let post_bundle = |body: String| {
            let sock = sock_path.clone();
            async move {
                let mut cli = UnixStream::connect(&sock).await.unwrap();
                let req = format!(
                    "POST /v1/policy-bundle HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                cli.write_all(req.as_bytes()).await.unwrap();
                let mut resp = String::new();
                cli.read_to_string(&mut resp).await.unwrap();
                resp
            }
        };

        // 1. Valid v1 apply -> 200 OK
        let pol1 = make_policy(1, now + 600);
        let sha1 = sha256_hex(pol1.as_bytes());
        let mac1 = hmac_blake2s256_hex(
            &secret,
            build_policy_bundle_mac_input(1, now + 600, &sha1, None).as_bytes(),
        );
        let r1 = post_bundle(make_body(1, now + 600, &pol1, &sha1, &mac1)).await;
        assert!(r1.starts_with("HTTP/1.1 200 OK"), "{r1}");
        assert!(r1.contains("\"version\":1"), "{r1}");
        assert_eq!(std::fs::read_to_string(&hwm_path).unwrap().trim(), "1");

        // 2. Valid monotonic v2 apply -> 200 OK
        let pol2 = make_policy(2, now + 900);
        let sha2 = sha256_hex(pol2.as_bytes());
        let mac2 = hmac_blake2s256_hex(
            &secret,
            build_policy_bundle_mac_input(2, now + 900, &sha2, None).as_bytes(),
        );
        let r2 = post_bundle(make_body(2, now + 900, &pol2, &sha2, &mac2)).await;
        assert!(r2.starts_with("HTTP/1.1 200 OK"), "{r2}");
        assert!(r2.contains("\"hwm\":2"), "{r2}");
        assert_eq!(std::fs::read_to_string(&hwm_path).unwrap().trim(), "2");

        // 3. Rollback v1 replay -> 409 Conflict (policy.txt and .hwm remain at v2!)
        let r_rb = post_bundle(make_body(1, now + 600, &pol1, &sha1, &mac1)).await;
        assert!(r_rb.starts_with("HTTP/1.1 409 Conflict"), "{r_rb}");
        assert!(r_rb.contains("rollback_rejected"), "{r_rb}");
        assert_eq!(std::fs::read_to_string(&hwm_path).unwrap().trim(), "2");
        assert!(
            std::fs::read_to_string(&pol_path)
                .unwrap()
                .contains("version=2")
        );

        // 4. Expired bundle v3 -> 422 Unprocessable Entity
        let exp_past = now.saturating_sub(10);
        let pol3 = make_policy(3, exp_past);
        let sha3 = sha256_hex(pol3.as_bytes());
        let mac3 = hmac_blake2s256_hex(
            &secret,
            build_policy_bundle_mac_input(3, exp_past, &sha3, None).as_bytes(),
        );
        let r_exp = post_bundle(make_body(3, exp_past, &pol3, &sha3, &mac3)).await;
        assert!(
            r_exp.starts_with("HTTP/1.1 422 Unprocessable Entity"),
            "{r_exp}"
        );
        assert!(r_exp.contains("bundle_expired"), "{r_exp}");

        // 5. Tampered MAC on v3 -> 403 Forbidden
        let pol3_ok = make_policy(3, now + 900);
        let sha3_ok = sha256_hex(pol3_ok.as_bytes());
        let bad_mac = "0".repeat(64);
        let r_mac = post_bundle(make_body(3, now + 900, &pol3_ok, &sha3_ok, &bad_mac)).await;
        assert!(r_mac.starts_with("HTTP/1.1 403 Forbidden"), "{r_mac}");
        assert!(r_mac.contains("invalid_hmac_blake2s"), "{r_mac}");

        // 6. Oversized body (> 4096B max_bytes) -> 413 Payload Too Large
        let huge = "a".repeat(5000);
        let r_big = post_bundle(huge).await;
        assert!(
            r_big.starts_with("HTTP/1.1 413 Payload Too Large"),
            "{r_big}"
        );

        // 7. GET /v1/preview reflects delivered v2 policy with authority=false!
        let mut cli = UnixStream::connect(&sock_path).await.unwrap();
        cli.write_all(b"GET /v1/preview?key_id=alice-k HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut preview = String::new();
        cli.read_to_string(&mut preview).await.unwrap();
        assert!(preview.starts_with("HTTP/1.1 200 OK"), "{preview}");
        assert!(preview.contains("\"policyVersion\":2"), "{preview}");
        assert!(preview.contains("\"authority\":false"), "{preview}");

        srv.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_empty_policy_bundle_key() {
        assert!(parse_non_empty_bundle_key("", "--policy-bundle-key").is_err());
        assert!(parse_non_empty_bundle_key("   \n\t ", "--policy-bundle-key-file").is_err());
        assert_eq!(
            parse_non_empty_bundle_key("  secret-key \n", "--policy-bundle-key-file").unwrap(),
            b"secret-key"
        );
    }
}
