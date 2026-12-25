//! Minimal 6-byte binary client-multiplexing frame codec and sticky stream selector
//! for persistent multi-stream FakeTCP pools.
//!
//! Wire layout inside each FakeTCP payload (before optional FEC):
//! ```text
//! [0..4] client_session_id (u32 big-endian; 0 for stream-level control frames)
//! [4]    flags: 0x01 = DATA, 0x02 = PING, 0x03 = PONG, 0x04 = DRAIN_NOTICE, 0x05 = POOL_HELLO
//! [5]    version: 0x01
//! [6..]  payload (UDP datagram for DATA; 8-byte u64 BE timestamp_us for PING/PONG or pool_id for POOL_HELLO; empty for DRAIN)
//! ```

use std::net::SocketAddr;

pub const MUX_HEADER_LEN: usize = 6;
pub const MUX_VERSION: u8 = 1;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    Data = 0x01,
    Ping = 0x02,
    Pong = 0x03,
    DrainNotice = 0x04,
    PoolHello = 0x05,
    TransportPing = 0x06,
    TransportPong = 0x07,
    TransportConfirm = 0x08,
    SealedData = 0x09,
    TransportRekeyOffer = 0x0a,
    TransportRekeyAck = 0x0b,
}

impl FrameKind {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::Data),
            0x02 => Some(Self::Ping),
            0x03 => Some(Self::Pong),
            0x04 => Some(Self::DrainNotice),
            0x05 => Some(Self::PoolHello),
            0x06 => Some(Self::TransportPing),
            0x07 => Some(Self::TransportPong),
            0x08 => Some(Self::TransportConfirm),
            0x09 => Some(Self::SealedData),
            0x0a => Some(Self::TransportRekeyOffer),
            0x0b => Some(Self::TransportRekeyAck),
            _ => None,
        }
    }
}

/// Payload for `TransportPing`, `TransportPong`, and `TransportConfirm` control frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportControlPayload {
    pub probe_id: u32,
    pub tx_transport_id: u8,
    pub rx_transport_id: u8,
    pub boot_id: [u8; 8],
    pub challenge: u64,
    pub echoed_challenge: u64,
    pub timestamp_us: u64,
    /// Optional 4-byte peer inbound budget grant piggybacked on `TransportPong`.
    pub inbound_grant: Option<[u8; 4]>,
}

pub const TRANSPORT_CONTROL_PAYLOAD_LEN: usize = 38;
pub const TRANSPORT_CONTROL_GRANT_LEN: usize = 4;

/// Payload for sealed `TransportRekeyOffer` and `TransportRekeyAck` control frames (20 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportRekeyPayload {
    pub epoch: u32,
    pub boot_id: [u8; 8],
    pub nonce: u64,
}

pub const TRANSPORT_REKEY_PAYLOAD_LEN: usize = 20;

pub fn encode_transport_rekey(
    headroom: usize,
    kind: FrameKind,
    p: &TransportRekeyPayload,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(TRANSPORT_REKEY_PAYLOAD_LEN);
    body.extend_from_slice(&p.epoch.to_be_bytes());
    body.extend_from_slice(&p.boot_id);
    body.extend_from_slice(&p.nonce.to_be_bytes());
    encode_with_headroom(headroom, 0, kind, &body)
}

pub fn decode_transport_rekey(payload: &[u8]) -> Option<TransportRekeyPayload> {
    if payload.len() != TRANSPORT_REKEY_PAYLOAD_LEN {
        return None;
    }
    Some(TransportRekeyPayload {
        epoch: u32::from_be_bytes(payload[0..4].try_into().ok()?),
        boot_id: payload[4..12].try_into().ok()?,
        nonce: u64::from_be_bytes(payload[12..20].try_into().ok()?),
    })
}

pub fn encode_transport_control(
    headroom: usize,
    kind: FrameKind,
    p: &TransportControlPayload,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(TRANSPORT_CONTROL_PAYLOAD_LEN + TRANSPORT_CONTROL_GRANT_LEN);
    body.extend_from_slice(&p.probe_id.to_be_bytes());
    body.push(p.tx_transport_id);
    body.push(p.rx_transport_id);
    body.extend_from_slice(&p.boot_id);
    body.extend_from_slice(&p.challenge.to_be_bytes());
    body.extend_from_slice(&p.echoed_challenge.to_be_bytes());
    body.extend_from_slice(&p.timestamp_us.to_be_bytes());
    if kind == FrameKind::TransportPong
        && let Some(grant) = p.inbound_grant
    {
        body.extend_from_slice(&grant);
    }
    encode_with_headroom(headroom, 0, kind, &body)
}

pub fn decode_transport_control(payload: &[u8]) -> Option<TransportControlPayload> {
    if payload.len() < TRANSPORT_CONTROL_PAYLOAD_LEN {
        return None;
    }
    let inbound_grant =
        if payload.len() >= TRANSPORT_CONTROL_PAYLOAD_LEN + TRANSPORT_CONTROL_GRANT_LEN {
            Some(
                payload[TRANSPORT_CONTROL_PAYLOAD_LEN
                    ..TRANSPORT_CONTROL_PAYLOAD_LEN + TRANSPORT_CONTROL_GRANT_LEN]
                    .try_into()
                    .ok()?,
            )
        } else {
            None
        };
    Some(TransportControlPayload {
        probe_id: u32::from_be_bytes(payload[0..4].try_into().ok()?),
        tx_transport_id: payload[4],
        rx_transport_id: payload[5],
        boot_id: payload[6..14].try_into().ok()?,
        challenge: u64::from_be_bytes(payload[14..22].try_into().ok()?),
        echoed_challenge: u64::from_be_bytes(payload[22..30].try_into().ok()?),
        timestamp_us: u64::from_be_bytes(payload[30..38].try_into().ok()?),
        inbound_grant,
    })
}

/// Decoded zero-copy view of a mux frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MuxFrame<'a> {
    pub session_id: u32,
    pub kind: FrameKind,
    pub payload: &'a [u8],
}

/// Writes the 6-byte mux header into `dst[..MUX_HEADER_LEN]`.
#[inline]
pub fn write_header(dst: &mut [u8], session_id: u32, kind: FrameKind) {
    debug_assert!(dst.len() >= MUX_HEADER_LEN);
    dst[0..4].copy_from_slice(&session_id.to_be_bytes());
    dst[4] = kind as u8;
    dst[5] = MUX_VERSION;
}

/// Encodes a complete mux frame into a newly allocated buffer (with `headroom` leading zero bytes
/// reserved for optional FEC data header).
pub fn encode_with_headroom(
    headroom: usize,
    session_id: u32,
    kind: FrameKind,
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = vec![0u8; headroom + MUX_HEADER_LEN + payload.len()];
    write_header(&mut buf[headroom..], session_id, kind);
    buf[headroom + MUX_HEADER_LEN..].copy_from_slice(payload);
    buf
}

/// Encodes a stream-level `PING` frame carrying an 8-byte microsecond timestamp.
pub fn encode_ping(headroom: usize, timestamp_us: u64) -> Vec<u8> {
    encode_with_headroom(headroom, 0, FrameKind::Ping, &timestamp_us.to_be_bytes())
}

/// Encodes a stream-level `PONG` frame echoing the 8-byte microsecond timestamp.
pub fn encode_pong(headroom: usize, timestamp_us: u64) -> Vec<u8> {
    encode_with_headroom(headroom, 0, FrameKind::Pong, &timestamp_us.to_be_bytes())
}

/// Encodes a stream-level `DRAIN_NOTICE` frame notifying the server that the stream is rotating out.
pub fn encode_drain_notice(headroom: usize) -> Vec<u8> {
    encode_with_headroom(headroom, 0, FrameKind::DrainNotice, &[])
}

/// Encodes a stream-level `POOL_HELLO` frame binding this stream to a client pool instance ID.
pub fn encode_pool_hello(headroom: usize, pool_id: u64) -> Vec<u8> {
    encode_with_headroom(headroom, 0, FrameKind::PoolHello, &pool_id.to_be_bytes())
}

/// Decodes a mux frame. Returns `None` if truncated, wrong version, or unknown frame kind.
pub fn decode(frame: &[u8]) -> Option<MuxFrame<'_>> {
    if frame.len() < MUX_HEADER_LEN || frame[5] != MUX_VERSION {
        return None;
    }
    let session_id = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    let kind = FrameKind::from_byte(frame[4])?;
    Some(MuxFrame {
        session_id,
        kind,
        payload: &frame[MUX_HEADER_LEN..],
    })
}

/// Extracts an 8-byte big-endian `u64` from `PING`, `PONG`, or `POOL_HELLO` payloads.
pub fn decode_u64(payload: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = payload.get(..8)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

/// Extracts the 8-byte big-endian timestamp from a `PING` or `PONG` payload.
pub fn decode_timestamp_us(payload: &[u8]) -> Option<u64> {
    decode_u64(payload)
}

/// Murmur3 64-bit finalizer (avalanche mixer) so FNV-1a low bits do not exhibit parity bias
/// when client IP octets and source ports are correlated.
#[inline]
fn finalize_hash(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

/// Deterministic FNV-1a sticky hash selecting one stream ID from `healthy_streams` for a client
/// UDP endpoint. Avoids per-packet striping (which causes reordering and hurts inner TCP).
pub fn select_sticky_stream(client_addr: SocketAddr, healthy_streams: &[u64]) -> Option<u64> {
    if healthy_streams.is_empty() {
        return None;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let feed = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(0x0100_0000_01b3);
        }
    };
    match client_addr {
        SocketAddr::V4(v4) => {
            feed(&mut hash, &v4.ip().octets());
            feed(&mut hash, &v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            feed(&mut hash, &v6.ip().octets());
            feed(&mut hash, &v6.port().to_be_bytes());
        }
    }
    let mixed = finalize_hash(hash);
    Some(healthy_streams[(mixed as usize) % healthy_streams.len()])
}

/// Deterministic FNV-1a sticky fallback selector keyed by numeric `session_id` (used on the
/// server side when failing over downlink packets away from a dead or draining stream).
pub fn select_sticky_stream_by_id(session_id: u32, healthy_streams: &[u64]) -> Option<u64> {
    if healthy_streams.is_empty() {
        return None;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in session_id.to_be_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let mixed = finalize_hash(hash);
    Some(healthy_streams[(mixed as usize) % healthy_streams.len()])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_data_frame() {
        let payload = b"sample-udp-datagram";
        let buf = encode_with_headroom(6, 0x1234_5678, FrameKind::Data, payload);
        assert_eq!(buf.len(), 6 + MUX_HEADER_LEN + payload.len());
        let decoded = decode(&buf[6..]).expect("valid mux frame");
        assert_eq!(decoded.session_id, 0x1234_5678);
        assert_eq!(decoded.kind, FrameKind::Data);
        assert_eq!(decoded.payload, payload);
    }

    #[test]
    fn roundtrip_ping_pong_and_drain() {
        let ts = 123_456_789_u64;
        let ping = encode_ping(0, ts);
        let decoded = decode(&ping).unwrap();
        assert_eq!(decoded.kind, FrameKind::Ping);
        assert_eq!(decode_timestamp_us(decoded.payload), Some(ts));

        let pong = encode_pong(0, ts);
        let decoded = decode(&pong).unwrap();
        assert_eq!(decoded.kind, FrameKind::Pong);
        assert_eq!(decode_timestamp_us(decoded.payload), Some(ts));

        let drain = encode_drain_notice(0);
        let decoded = decode(&drain).unwrap();
        assert_eq!(decoded.kind, FrameKind::DrainNotice);
        assert!(decoded.payload.is_empty());
    }

    #[test]
    fn rejects_invalid_frames() {
        assert!(decode(&[]).is_none());
        assert!(decode(&[0, 0, 0, 1, 1]).is_none()); // too short
        assert!(decode(&[0, 0, 0, 1, 1, 2]).is_none()); // bad version
        assert!(decode(&[0, 0, 0, 1, 99, 1]).is_none()); // bad kind
    }

    #[test]
    fn sticky_selection_is_deterministic_and_distributed() {
        let streams: Vec<u64> = (1..=10).collect();
        let addr: SocketAddr = "203.0.113.10:51820".parse().unwrap();
        let first = select_sticky_stream(addr, &streams).unwrap();
        for _ in 0..10 {
            assert_eq!(select_sticky_stream(addr, &streams), Some(first));
        }

        // Across 100 distinct clients, multiple streams should be utilized.
        let mut used = std::collections::HashSet::new();
        for port in 40000..40100u16 {
            let client = SocketAddr::from(([198, 51, 100, (port % 250) as u8], port));
            used.insert(select_sticky_stream(client, &streams).unwrap());
        }
        assert!(used.len() >= 8, "expected broad distribution, got {used:?}");
        assert_eq!(select_sticky_stream(addr, &[]), None);
        let by_id = select_sticky_stream_by_id(42, &streams).unwrap();
        assert_eq!(select_sticky_stream_by_id(42, &streams), Some(by_id));
        assert_eq!(select_sticky_stream_by_id(42, &[]), None);
    }

    #[test]
    fn roundtrip_transport_control_frames() {
        let payload = TransportControlPayload {
            probe_id: 0x1122_3344,
            tx_transport_id: 1,
            rx_transport_id: 2,
            boot_id: [1, 2, 3, 4, 5, 6, 7, 8],
            challenge: 0x0102_0304_0506_0708,
            echoed_challenge: 0xa1a2_a3a4_a5a6_a7a8,
            timestamp_us: 987_654_321,
            inbound_grant: None,
        };
        for kind in [
            FrameKind::TransportPing,
            FrameKind::TransportPong,
            FrameKind::TransportConfirm,
        ] {
            let buf = encode_transport_control(4, kind, &payload);
            let frame = decode(&buf[4..]).expect("valid control frame");
            assert_eq!(frame.session_id, 0);
            assert_eq!(frame.kind, kind);
            assert_eq!(frame.payload.len(), TRANSPORT_CONTROL_PAYLOAD_LEN);
            assert_eq!(decode_transport_control(frame.payload), Some(payload));
        }
        assert!(decode_transport_control(&[0u8; TRANSPORT_CONTROL_PAYLOAD_LEN - 1]).is_none());

        // Backward-compatible trailing 4-byte inbound_grant on TransportPong.
        let grant = [0x01, 0x2c, 0x00, 0x40];
        let with_grant = TransportControlPayload {
            inbound_grant: Some(grant),
            ..payload
        };
        let pong_buf = encode_transport_control(0, FrameKind::TransportPong, &with_grant);
        let pong_frame = decode(&pong_buf).expect("valid pong with grant");
        assert_eq!(
            pong_frame.payload.len(),
            TRANSPORT_CONTROL_PAYLOAD_LEN + TRANSPORT_CONTROL_GRANT_LEN
        );
        assert_eq!(
            decode_transport_control(pong_frame.payload),
            Some(with_grant)
        );

        // Partial trailing bytes (< 4) decode safely as None.
        let mut short_tail = pong_frame.payload[..TRANSPORT_CONTROL_PAYLOAD_LEN].to_vec();
        short_tail.extend_from_slice(&[0xaa, 0xbb]);
        assert_eq!(decode_transport_control(&short_tail), Some(payload));
    }

    #[test]
    fn roundtrip_sealed_data_frame() {
        let ciphertext = b"\xde\xad\xbe\xef-sealed-payload";
        let buf = encode_with_headroom(6, 0x4242_0001, FrameKind::SealedData, ciphertext);
        assert_eq!(buf[6 + 4], 0x09);
        let decoded = decode(&buf[6..]).expect("valid sealed data frame");
        assert_eq!(decoded.session_id, 0x4242_0001);
        assert_eq!(decoded.kind, FrameKind::SealedData);
        assert_eq!(decoded.payload, ciphertext);
    }

    #[test]
    fn roundtrip_transport_rekey_offer_and_ack() {
        let p = TransportRekeyPayload {
            epoch: 3,
            boot_id: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            nonce: 0x0123_4567_89ab_cdef,
        };
        for kind in [FrameKind::TransportRekeyOffer, FrameKind::TransportRekeyAck] {
            let buf = encode_transport_rekey(0, kind, &p);
            let frame = decode(&buf).expect("valid rekey mux frame");
            assert_eq!(frame.session_id, 0);
            assert_eq!(frame.kind, kind);
            assert_eq!(decode_transport_rekey(frame.payload), Some(p));
        }
        assert!(decode_transport_rekey(&[0u8; TRANSPORT_REKEY_PAYLOAD_LEN - 1]).is_none());
        assert!(decode_transport_rekey(&[0u8; TRANSPORT_REKEY_PAYLOAD_LEN + 1]).is_none());
    }
}
