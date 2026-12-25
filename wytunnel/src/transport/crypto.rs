use crate::transport::Direction;
use crate::utils::decode_base64_lenient;
use blake2::Blake2sMac;
use blake2::digest::Mac;
use blake2::digest::consts::{U8, U16, U32};
use std::fs;
use std::io;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectionalKeys {
    pub base_key: [u8; 32],
    pub esp_spi: u32,
    pub l2tp_sid: u32,
    pub l2tp_cookie: u64,
    pub utcp_tag: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionKeyMaterial {
    pub key: [u8; 32],
    pub salt: [u8; 4],
}

#[derive(Clone, Debug)]
pub struct PskMaterial {
    pub c2s: DirectionalKeys,
    pub s2c: DirectionalKeys,
}

fn derive_32(key: &[u8; 32], label: &[u8], extra: &[u8]) -> [u8; 32] {
    let mut mac = Blake2sMac::<U32>::new_from_slice(key).expect("32-byte BLAKE2s key");
    mac.update(label);
    mac.update(extra);
    mac.finalize().into_bytes().into()
}

pub(crate) fn keyed_mac_8(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 8] {
    let mut mac = Blake2sMac::<U8>::new_from_slice(key).expect("32-byte BLAKE2s key");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

pub(crate) fn keyed_mac_16(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 16] {
    let mut mac = Blake2sMac::<U16>::new_from_slice(key).expect("32-byte BLAKE2s key");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

pub(crate) fn verify_mac_8(key: &[u8; 32], parts: &[&[u8]], expected: &[u8]) -> bool {
    let mut mac = Blake2sMac::<U8>::new_from_slice(key).expect("32-byte BLAKE2s key");
    for part in parts {
        mac.update(part);
    }
    mac.verify_slice(expected).is_ok()
}

pub(crate) fn verify_mac_16(key: &[u8; 32], parts: &[&[u8]], expected: &[u8]) -> bool {
    let mut mac = Blake2sMac::<U16>::new_from_slice(key).expect("32-byte BLAKE2s key");
    for part in parts {
        mac.update(part);
    }
    mac.verify_slice(expected).is_ok()
}

fn clamp_spi(raw: u32) -> u32 {
    if raw < 0x0000_0100 {
        raw | 0x0000_0100
    } else {
        raw
    }
}

fn non_zero_u32(raw: u32) -> u32 {
    if raw == 0 { 1 } else { raw }
}

fn derive_dir(psk: &[u8; 32], tag: &[u8]) -> DirectionalKeys {
    let base_key = derive_32(psk, b"wytunnel-v1-base-key-", tag);
    let ids = derive_32(psk, b"wytunnel-v1-wire-ids-", tag);
    let esp_spi = clamp_spi(u32::from_be_bytes(ids[0..4].try_into().unwrap()));
    let l2tp_sid = non_zero_u32(u32::from_be_bytes(ids[4..8].try_into().unwrap()));
    let l2tp_cookie = u64::from_be_bytes(ids[8..16].try_into().unwrap());
    let utcp_tag = non_zero_u32(u32::from_be_bytes(ids[16..20].try_into().unwrap()));
    DirectionalKeys {
        base_key,
        esp_spi,
        l2tp_sid,
        l2tp_cookie,
        utcp_tag,
    }
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

impl PskMaterial {
    pub fn from_bytes(psk: [u8; 32]) -> Self {
        let c2s = derive_dir(&psk, b"c2s");
        let mut s2c = derive_dir(&psk, b"s2c");
        if s2c.esp_spi == c2s.esp_spi {
            s2c.esp_spi = clamp_spi(s2c.esp_spi ^ 0x0001_0000);
        }
        if s2c.l2tp_sid == c2s.l2tp_sid {
            s2c.l2tp_sid = non_zero_u32(s2c.l2tp_sid ^ 0x0001_0000);
        }
        if s2c.l2tp_cookie == c2s.l2tp_cookie {
            s2c.l2tp_cookie ^= 1;
        }
        if s2c.utcp_tag == c2s.utcp_tag {
            s2c.utcp_tag = non_zero_u32(s2c.utcp_tag ^ 0x0001_0000);
        }
        Self { c2s, s2c }
    }

    pub fn parse_str(raw: &str) -> io::Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PSK must not be empty",
            ));
        }
        if let Some(bytes) = decode_hex_32(trimmed) {
            return Ok(Self::from_bytes(bytes));
        }
        let decoded = decode_base64_lenient(trimmed).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "PSK must be 32-byte base64/base64url or 64-char hex",
            )
        })?;
        let bytes: [u8; 32] = decoded.try_into().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "PSK must decode to exactly 32 bytes",
            )
        })?;
        Ok(Self::from_bytes(bytes))
    }

    pub fn from_file(path: &Path) -> io::Result<Self> {
        let content = fs::read_to_string(path)?;
        Self::parse_str(&content)
    }

    pub fn for_direction(&self, dir: Direction) -> &DirectionalKeys {
        match dir {
            Direction::ClientToServer => &self.c2s,
            Direction::ServerToClient => &self.s2c,
        }
    }

    pub fn derive_session_key(&self, dir: Direction, boot_id: [u8; 8]) -> SessionKeyMaterial {
        let base = &self.for_direction(dir).base_key;
        let key = derive_32(base, b"wytunnel-v1-sess-key", &boot_id);
        let salt_full = derive_32(base, b"wytunnel-v1-sess-salt", &boot_id);
        let salt: [u8; 4] = salt_full[0..4].try_into().unwrap();
        SessionKeyMaterial { key, salt }
    }

    /// Derives wire identifiers (`esp_spi`, `l2tp_sid`, `l2tp_cookie`, `utcp_tag`) for `(dir, epoch)`.
    ///
    /// Epoch `0` returns the exact legacy base directional keys for full backward compatibility.
    /// Higher epochs derive fresh independent wire identifiers while keeping `base_key` anchored
    /// to the directional PSK so control-plane AEAD stays consistent across rotations.
    pub fn derive_epoch_keys(&self, dir: Direction, epoch: u32) -> DirectionalKeys {
        let base = self.for_direction(dir);
        if epoch == 0 {
            return base.clone();
        }
        let ids = derive_32(
            &base.base_key,
            b"wytunnel-v1-epoch-wire-ids",
            &epoch.to_be_bytes(),
        );
        let mut esp_spi = clamp_spi(u32::from_be_bytes(ids[0..4].try_into().unwrap()));
        let mut l2tp_sid = non_zero_u32(u32::from_be_bytes(ids[4..8].try_into().unwrap()));
        let mut l2tp_cookie = u64::from_be_bytes(ids[8..16].try_into().unwrap());
        let mut utcp_tag = non_zero_u32(u32::from_be_bytes(ids[16..20].try_into().unwrap()));
        if esp_spi == base.esp_spi {
            esp_spi = clamp_spi(esp_spi ^ 0x0002_0000);
        }
        if l2tp_sid == base.l2tp_sid {
            l2tp_sid = non_zero_u32(l2tp_sid ^ 0x0002_0000);
        }
        if l2tp_cookie == base.l2tp_cookie {
            l2tp_cookie ^= 2;
        }
        if utcp_tag == base.utcp_tag {
            utcp_tag = non_zero_u32(utcp_tag ^ 0x0002_0000);
        }
        DirectionalKeys {
            base_key: base.base_key,
            esp_spi,
            l2tp_sid,
            l2tp_cookie,
            utcp_tag,
        }
    }

    /// Derives epoch-specific data-plane [`SessionKeyMaterial`] for `(dir, boot_id, epoch)`.
    ///
    /// Epoch `0` matches [`Self::derive_session_key`] identically.
    pub fn derive_epoch_session_key(
        &self,
        dir: Direction,
        boot_id: [u8; 8],
        epoch: u32,
    ) -> SessionKeyMaterial {
        if epoch == 0 {
            return self.derive_session_key(dir, boot_id);
        }
        let base = &self.for_direction(dir).base_key;
        let mut ctx = [0u8; 12];
        ctx[0..8].copy_from_slice(&boot_id);
        ctx[8..12].copy_from_slice(&epoch.to_be_bytes());
        let key = derive_32(base, b"wytunnel-v1-epoch-sess-key", &ctx);
        let salt_full = derive_32(base, b"wytunnel-v1-epoch-sess-salt", &ctx);
        let salt: [u8; 4] = salt_full[0..4].try_into().unwrap();
        SessionKeyMaterial { key, salt }
    }
}

/// RFC 4303 64-packet sliding anti-replay window.
#[derive(Clone, Debug, Default)]
pub struct ReplayWindow {
    highest: u64,
    bitmap: u64,
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.highest = 0;
        self.bitmap = 0;
    }

    pub fn check_and_accept(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest = seq;
            return true;
        }
        let diff = self.highest - seq;
        if diff >= 64 {
            return false;
        }
        let mask = 1u64 << diff;
        if (self.bitmap & mask) != 0 {
            return false;
        }
        self.bitmap |= mask;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psk_derives_distinct_directional_keys_and_nonreserved_spis() {
        let psk = PskMaterial::from_bytes([0x42u8; 32]);
        assert_ne!(psk.c2s.base_key, psk.s2c.base_key);
        assert!(psk.c2s.esp_spi >= 0x0000_0100);
        assert!(psk.s2c.esp_spi >= 0x0000_0100);
        assert_ne!(psk.c2s.esp_spi, psk.s2c.esp_spi);
        assert_ne!(psk.c2s.l2tp_sid, 0);
        assert_ne!(psk.s2c.l2tp_sid, 0);
        assert_ne!(psk.c2s.l2tp_sid, psk.s2c.l2tp_sid);
        assert_ne!(psk.c2s.l2tp_cookie, psk.s2c.l2tp_cookie);
        assert_ne!(psk.c2s.utcp_tag, psk.s2c.utcp_tag);
    }

    #[test]
    fn psk_parses_base64_and_hex() {
        let raw = [0xab; 32];
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let a = PskMaterial::parse_str(&hex).expect("hex psk");
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, raw);
        let b = PskMaterial::parse_str(&b64).expect("base64 psk");
        assert_eq!(a.c2s, b.c2s);
        assert_eq!(a.s2c, b.s2c);
        assert!(PskMaterial::parse_str("too-short").is_err());
    }

    #[test]
    fn session_keys_differ_per_boot_id() {
        let psk = PskMaterial::from_bytes([0x11; 32]);
        let s1 = psk.derive_session_key(Direction::ClientToServer, [1; 8]);
        let s2 = psk.derive_session_key(Direction::ClientToServer, [2; 8]);
        let s3 = psk.derive_session_key(Direction::ServerToClient, [1; 8]);
        assert_ne!(s1.key, s2.key);
        assert_ne!(s1.key, s3.key);
    }

    #[test]
    fn replay_window_rejects_zero_duplicates_and_old_accepts_ooo() {
        let mut w = ReplayWindow::new();
        assert!(!w.check_and_accept(0));
        assert!(w.check_and_accept(1));
        assert!(!w.check_and_accept(1));
        assert!(w.check_and_accept(10));
        assert!(w.check_and_accept(5));
        assert!(!w.check_and_accept(5));
        assert!(w.check_and_accept(74));
        assert!(!w.check_and_accept(10)); // 74 - 10 == 64 -> outside 64-entry window
        assert!(w.check_and_accept(11)); // 74 - 11 == 63 -> inside window
        assert!(!w.check_and_accept(11));
        w.reset();
        assert!(w.check_and_accept(1));
    }

    #[test]
    fn epoch_keys_and_session_keys_preserve_epoch0_and_rotate_distinctly() {
        let psk = PskMaterial::from_bytes([0x5a; 32]);
        let boot = [0x12u8; 8];
        assert_eq!(
            psk.derive_epoch_keys(Direction::ClientToServer, 0),
            *psk.for_direction(Direction::ClientToServer)
        );
        assert_eq!(
            psk.derive_epoch_session_key(Direction::ClientToServer, boot, 0),
            psk.derive_session_key(Direction::ClientToServer, boot)
        );

        let k0 = psk.derive_epoch_keys(Direction::ClientToServer, 0);
        let k1 = psk.derive_epoch_keys(Direction::ClientToServer, 1);
        let k2 = psk.derive_epoch_keys(Direction::ClientToServer, 2);
        assert_eq!(k0.base_key, k1.base_key);
        assert_eq!(k1.base_key, k2.base_key);
        assert_ne!(k0.esp_spi, k1.esp_spi);
        assert_ne!(k1.esp_spi, k2.esp_spi);
        assert!(k1.esp_spi >= 0x100 && k2.esp_spi >= 0x100);
        assert_ne!(k0.l2tp_sid, k1.l2tp_sid);
        assert_ne!(k0.l2tp_cookie, k1.l2tp_cookie);
        assert_ne!(k0.utcp_tag, k1.utcp_tag);

        let s0 = psk.derive_epoch_session_key(Direction::ClientToServer, boot, 0);
        let s1 = psk.derive_epoch_session_key(Direction::ClientToServer, boot, 1);
        let s2 = psk.derive_epoch_session_key(Direction::ClientToServer, boot, 2);
        assert_ne!(s0.key, s1.key);
        assert_ne!(s1.key, s2.key);
        assert_ne!(s0.salt, s1.salt);
    }
}
