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
}

impl FrameKind {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::Data),
            0x02 => Some(Self::Ping),
            0x03 => Some(Self::Pong),
            0x04 => Some(Self::DrainNotice),
            0x05 => Some(Self::PoolHello),
            _ => None,
        }
    }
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
}
