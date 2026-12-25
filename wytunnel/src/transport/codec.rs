use crate::transport::crypto::{
    DirectionalKeys, SessionKeyMaterial, keyed_mac_8, keyed_mac_16, verify_mac_8, verify_mac_16,
};
use crate::transport::{CipherMode, TransportKind};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, XChaCha20Poly1305, XNonce};
use rand::RngCore;

pub const IPV4_HDR_LEN: usize = 20;
pub const IPV6_HDR_LEN: usize = 40;
pub const TCP_HDR_LEN: usize = 20;
pub const UDP_HDR_LEN: usize = 8;
pub const OUTER_MTU_MAX: usize = 1500;
pub const AEAD_IV_LEN: usize = 8;
pub const AEAD_TAG_LEN: usize = 16;
pub const NONE_MAC_LEN: usize = 8;
pub const CTRL_XNONCE_LEN: usize = 24;
pub const CTRL_NONE_MAC_LEN: usize = 16;

pub const fn transport_header_len(kind: TransportKind) -> usize {
    match kind {
        TransportKind::Esp => 8,     // SPI(4) + Seq(4)
        TransportKind::L2tpv3 => 16, // SessionID(4) + Cookie(8) + Seq(4)
        TransportKind::Faketcp => 8, // Tag(4) + Seq(4) inside TCP payload
        TransportKind::Udp => 8,     // Tag(4) + Seq(4) inside UDP payload
    }
}

pub const fn max_inner_payload_len(kind: TransportKind, cipher: CipherMode) -> usize {
    let outer = IPV4_HDR_LEN
        + match kind {
            TransportKind::Faketcp => TCP_HDR_LEN,
            TransportKind::Udp => UDP_HDR_LEN,
            TransportKind::Esp | TransportKind::L2tpv3 => 0,
        };
    let hdr = transport_header_len(kind);
    let crypto = match cipher {
        CipherMode::ChaCha20Poly1305 => AEAD_IV_LEN + AEAD_TAG_LEN,
        CipherMode::None => NONE_MAC_LEN,
    };
    OUTER_MTU_MAX - outer - hdr - crypto
}

/// Maximum inner L3 IP packet payload carried inside symmetric FakeTCP `FrameKind::SealedData`.
///
/// Overhead breakdown (1500B outer MTU):
/// - Outer IPv4 (20B) or IPv6 (40B) + Outer TCP (20B)
/// - Outer `FrameKind::SealedData` mux header (6B)
/// - `TransportKind::Faketcp` wire header (8B: tag + seq32)
/// - AEAD IV (8B) + Tag (16B) for `ChaCha20Poly1305` (or 8B MAC for `None`)
/// - Inner `FrameKind::Data` mux header (6B)
///
/// Yields 1416B over IPv4 / 1396B over IPv6 with `ChaCha20Poly1305`.
pub const fn max_symmetric_faketcp_sealed_inner_payload_len(
    cipher: CipherMode,
    ipv6_outer: bool,
) -> usize {
    let outer_ip = if ipv6_outer {
        IPV6_HDR_LEN
    } else {
        IPV4_HDR_LEN
    };
    let outer = outer_ip + TCP_HDR_LEN + crate::mux::MUX_HEADER_LEN;
    let hdr = transport_header_len(TransportKind::Faketcp);
    let crypto = match cipher {
        CipherMode::ChaCha20Poly1305 => AEAD_IV_LEN + AEAD_TAG_LEN,
        CipherMode::None => NONE_MAC_LEN,
    };
    OUTER_MTU_MAX - outer - hdr - crypto - crate::mux::MUX_HEADER_LEN
}

fn write_transport_header(
    kind: TransportKind,
    dir_keys: &DirectionalKeys,
    seq32: u32,
    dst: &mut Vec<u8>,
) {
    match kind {
        TransportKind::Esp => {
            dst.extend_from_slice(&dir_keys.esp_spi.to_be_bytes());
            dst.extend_from_slice(&seq32.to_be_bytes());
        }
        TransportKind::L2tpv3 => {
            dst.extend_from_slice(&dir_keys.l2tp_sid.to_be_bytes());
            dst.extend_from_slice(&dir_keys.l2tp_cookie.to_be_bytes());
            dst.extend_from_slice(&seq32.to_be_bytes());
        }
        TransportKind::Faketcp | TransportKind::Udp => {
            dst.extend_from_slice(&dir_keys.utcp_tag.to_be_bytes());
            dst.extend_from_slice(&seq32.to_be_bytes());
        }
    }
}

fn verify_and_extract_seq32(
    kind: TransportKind,
    dir_keys: &DirectionalKeys,
    packet: &[u8],
) -> Option<u32> {
    let hlen = transport_header_len(kind);
    if packet.len() < hlen {
        return None;
    }
    match kind {
        TransportKind::Esp => {
            let spi = u32::from_be_bytes(packet[0..4].try_into().ok()?);
            if spi != dir_keys.esp_spi {
                return None;
            }
            Some(u32::from_be_bytes(packet[4..8].try_into().ok()?))
        }
        TransportKind::L2tpv3 => {
            let sid = u32::from_be_bytes(packet[0..4].try_into().ok()?);
            let cookie = u64::from_be_bytes(packet[4..12].try_into().ok()?);
            if sid != dir_keys.l2tp_sid || cookie != dir_keys.l2tp_cookie {
                return None;
            }
            Some(u32::from_be_bytes(packet[12..16].try_into().ok()?))
        }
        TransportKind::Faketcp | TransportKind::Udp => {
            let tag = u32::from_be_bytes(packet[0..4].try_into().ok()?);
            if tag != dir_keys.utcp_tag {
                return None;
            }
            Some(u32::from_be_bytes(packet[4..8].try_into().ok()?))
        }
    }
}

/// Returns true if a raw payload carries the reserved `seq == 0` control marker.
pub fn is_control_packet(kind: TransportKind, packet: &[u8]) -> bool {
    let hlen = transport_header_len(kind);
    if packet.len() < hlen {
        return false;
    }
    let seq_off = hlen - 4;
    packet[seq_off..hlen] == [0, 0, 0, 0]
}

fn make_aead_nonce(salt: [u8; 4], seq64: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&salt);
    nonce[4..12].copy_from_slice(&seq64.to_be_bytes());
    nonce
}

pub fn seal_data_packet(
    kind: TransportKind,
    cipher: CipherMode,
    dir_keys: &DirectionalKeys,
    session: &SessionKeyMaterial,
    seq: u64,
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    if seq == 0 {
        return None;
    }
    let seq32 = seq as u32;
    if seq32 == 0 {
        // Reserve low-32 == 0 for control packets; callers skip multiples of 2^32.
        return None;
    }
    let hlen = transport_header_len(kind);
    match cipher {
        CipherMode::ChaCha20Poly1305 => {
            let mut out = Vec::with_capacity(hlen + AEAD_IV_LEN + plaintext.len() + AEAD_TAG_LEN);
            write_transport_header(kind, dir_keys, seq32, &mut out);
            out.extend_from_slice(&seq.to_be_bytes());
            let nonce_bytes = make_aead_nonce(session.salt, seq);
            let aead = ChaCha20Poly1305::new((&session.key).into());
            let ct = aead
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: plaintext,
                        aad: &out[..hlen + AEAD_IV_LEN],
                    },
                )
                .ok()?;
            out.extend_from_slice(&ct);
            Some(out)
        }
        CipherMode::None => {
            let mut out = Vec::with_capacity(hlen + plaintext.len() + NONE_MAC_LEN);
            write_transport_header(kind, dir_keys, seq32, &mut out);
            out.extend_from_slice(plaintext);
            let tag = keyed_mac_8(&session.key, &[&out]);
            out.extend_from_slice(&tag);
            Some(out)
        }
    }
}

pub fn open_data_packet(
    kind: TransportKind,
    cipher: CipherMode,
    dir_keys: &DirectionalKeys,
    session: &SessionKeyMaterial,
    packet: &[u8],
) -> Option<(u64, Vec<u8>)> {
    let seq32 = verify_and_extract_seq32(kind, dir_keys, packet)?;
    if seq32 == 0 {
        return None;
    }
    let hlen = transport_header_len(kind);
    match cipher {
        CipherMode::ChaCha20Poly1305 => {
            if packet.len() < hlen + AEAD_IV_LEN + AEAD_TAG_LEN {
                return None;
            }
            let seq64 = u64::from_be_bytes(packet[hlen..hlen + AEAD_IV_LEN].try_into().ok()?);
            if (seq64 as u32) != seq32 || seq64 == 0 {
                return None;
            }
            let nonce_bytes = make_aead_nonce(session.salt, seq64);
            let aead = ChaCha20Poly1305::new((&session.key).into());
            let pt = aead
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &packet[hlen + AEAD_IV_LEN..],
                        aad: &packet[..hlen + AEAD_IV_LEN],
                    },
                )
                .ok()?;
            Some((seq64, pt))
        }
        CipherMode::None => {
            if packet.len() < hlen + NONE_MAC_LEN {
                return None;
            }
            let body_end = packet.len() - NONE_MAC_LEN;
            if !verify_mac_8(&session.key, &[&packet[..body_end]], &packet[body_end..]) {
                return None;
            }
            Some((u64::from(seq32), packet[hlen..body_end].to_vec()))
        }
    }
}

pub fn seal_control_packet(
    kind: TransportKind,
    cipher: CipherMode,
    dir_keys: &DirectionalKeys,
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let hlen = transport_header_len(kind);
    match cipher {
        CipherMode::ChaCha20Poly1305 => {
            let mut xnonce = [0u8; CTRL_XNONCE_LEN];
            rand::rng().fill_bytes(&mut xnonce);
            let mut out =
                Vec::with_capacity(hlen + CTRL_XNONCE_LEN + plaintext.len() + AEAD_TAG_LEN);
            write_transport_header(kind, dir_keys, 0, &mut out);
            out.extend_from_slice(&xnonce);
            let aead = XChaCha20Poly1305::new((&dir_keys.base_key).into());
            let ct = aead
                .encrypt(
                    XNonce::from_slice(&xnonce),
                    Payload {
                        msg: plaintext,
                        aad: &out[..hlen + CTRL_XNONCE_LEN],
                    },
                )
                .ok()?;
            out.extend_from_slice(&ct);
            Some(out)
        }
        CipherMode::None => {
            let mut out = Vec::with_capacity(hlen + plaintext.len() + CTRL_NONE_MAC_LEN);
            write_transport_header(kind, dir_keys, 0, &mut out);
            out.extend_from_slice(plaintext);
            let tag = keyed_mac_16(&dir_keys.base_key, &[b"wytunnel-v1-ctrl", &out]);
            out.extend_from_slice(&tag);
            Some(out)
        }
    }
}

pub fn open_control_packet(
    kind: TransportKind,
    cipher: CipherMode,
    dir_keys: &DirectionalKeys,
    packet: &[u8],
) -> Option<Vec<u8>> {
    let seq32 = verify_and_extract_seq32(kind, dir_keys, packet)?;
    if seq32 != 0 {
        return None;
    }
    let hlen = transport_header_len(kind);
    match cipher {
        CipherMode::ChaCha20Poly1305 => {
            if packet.len() < hlen + CTRL_XNONCE_LEN + AEAD_TAG_LEN {
                return None;
            }
            let xnonce = &packet[hlen..hlen + CTRL_XNONCE_LEN];
            let aead = XChaCha20Poly1305::new((&dir_keys.base_key).into());
            aead.decrypt(
                XNonce::from_slice(xnonce),
                Payload {
                    msg: &packet[hlen + CTRL_XNONCE_LEN..],
                    aad: &packet[..hlen + CTRL_XNONCE_LEN],
                },
            )
            .ok()
        }
        CipherMode::None => {
            if packet.len() < hlen + CTRL_NONE_MAC_LEN {
                return None;
            }
            let body_end = packet.len() - CTRL_NONE_MAC_LEN;
            if !verify_mac_16(
                &dir_keys.base_key,
                &[b"wytunnel-v1-ctrl", &packet[..body_end]],
                &packet[body_end..],
            ) {
                return None;
            }
            Some(packet[hlen..body_end].to_vec())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::Direction;
    use crate::transport::crypto::PskMaterial;

    #[test]
    fn roundtrip_all_transports_and_ciphers() {
        let psk = PskMaterial::from_bytes([0x5a; 32]);
        let dir = psk.for_direction(Direction::ClientToServer);
        let sess = psk.derive_session_key(Direction::ClientToServer, [7; 8]);
        let payload = b"hello-wire-payload";

        for kind in [
            TransportKind::Esp,
            TransportKind::L2tpv3,
            TransportKind::Faketcp,
            TransportKind::Udp,
        ] {
            for cipher in [CipherMode::ChaCha20Poly1305, CipherMode::None] {
                assert!(max_inner_payload_len(kind, cipher) >= 1400);
                let pkt = seal_data_packet(kind, cipher, dir, &sess, 42, payload)
                    .expect("seal data packet");
                assert!(!is_control_packet(kind, &pkt));
                let (seq, opened) =
                    open_data_packet(kind, cipher, dir, &sess, &pkt).expect("open data packet");
                assert_eq!(seq, 42);
                assert_eq!(opened, payload);
            }
        }
        assert_eq!(
            max_inner_payload_len(TransportKind::Udp, CipherMode::ChaCha20Poly1305),
            1440
        );
        assert_eq!(
            max_symmetric_faketcp_sealed_inner_payload_len(CipherMode::ChaCha20Poly1305, false),
            1416
        );
        assert_eq!(
            max_symmetric_faketcp_sealed_inner_payload_len(CipherMode::ChaCha20Poly1305, true),
            1396
        );
    }

    #[test]
    fn rejects_single_bit_flip_and_wrong_direction_reflection() {
        let psk = PskMaterial::from_bytes([0x99; 32]);
        let c2s = psk.for_direction(Direction::ClientToServer);
        let s2c = psk.for_direction(Direction::ServerToClient);
        let sess_c2s = psk.derive_session_key(Direction::ClientToServer, [3; 8]);
        let sess_s2c = psk.derive_session_key(Direction::ServerToClient, [3; 8]);

        for kind in [
            TransportKind::Esp,
            TransportKind::L2tpv3,
            TransportKind::Faketcp,
            TransportKind::Udp,
        ] {
            for cipher in [CipherMode::ChaCha20Poly1305, CipherMode::None] {
                let pkt = seal_data_packet(kind, cipher, c2s, &sess_c2s, 1, b"secret-data")
                    .expect("seal");
                assert!(open_data_packet(kind, cipher, s2c, &sess_s2c, &pkt).is_none());
                for idx in [0, 4, pkt.len() / 2, pkt.len() - 1] {
                    let mut bad = pkt.clone();
                    bad[idx] ^= 0x01;
                    assert!(
                        open_data_packet(kind, cipher, c2s, &sess_c2s, &bad).is_none(),
                        "tamper at {idx} accepted for {kind:?}/{cipher:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn control_packet_seq_zero_roundtrip_under_base_key() {
        let psk = PskMaterial::from_bytes([0x33; 32]);
        let c2s = psk.for_direction(Direction::ClientToServer);
        let s2c = psk.for_direction(Direction::ServerToClient);
        let ctrl = b"transport-ping-control-body";

        for kind in [
            TransportKind::Esp,
            TransportKind::L2tpv3,
            TransportKind::Faketcp,
            TransportKind::Udp,
        ] {
            for cipher in [CipherMode::ChaCha20Poly1305, CipherMode::None] {
                let pkt = seal_control_packet(kind, cipher, c2s, ctrl).expect("seal control");
                assert!(is_control_packet(kind, &pkt));
                let opened = open_control_packet(kind, cipher, c2s, &pkt).expect("open control");
                assert_eq!(opened, ctrl);
                assert!(open_control_packet(kind, cipher, s2c, &pkt).is_none());
                let mut bad = pkt.clone();
                let last = bad.len() - 1;
                bad[last] ^= 0x80;
                assert!(open_control_packet(kind, cipher, c2s, &bad).is_none());
            }
        }
    }
}
