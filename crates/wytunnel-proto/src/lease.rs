//! Compact versioned binary codec for client L3 tunnel leases.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Current binary wire format version for [`ClientLease`].
pub const LEASE_WIRE_VERSION: u8 = 1;

const FLAG_HAS_IPV6: u8 = 0x01;

/// Errors returned while encoding or decoding a [`ClientLease`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeaseCodecError {
    Truncated,
    UnsupportedVersion(u8),
    InvalidFlags(u8),
    InvalidUtf8,
    TrailingBytes(usize),
    TooManyDnsV4(usize),
    TooManyDnsV6(usize),
    ExitIdTooLong(usize),
}

impl fmt::Display for LeaseCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "client lease buffer is truncated"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported client lease version {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid client lease flags 0x{fl:02x}"),
            Self::InvalidUtf8 => write!(f, "client lease exit_id is not valid UTF-8"),
            Self::TrailingBytes(n) => write!(f, "client lease has {n} trailing bytes"),
            Self::TooManyDnsV4(n) => write!(f, "too many IPv4 DNS entries ({n} > 255)"),
            Self::TooManyDnsV6(n) => write!(f, "too many IPv6 DNS entries ({n} > 255)"),
            Self::ExitIdTooLong(n) => write!(f, "exit_id too long ({n} > 65535 bytes)"),
        }
    }
}

impl std::error::Error for LeaseCodecError {}

/// Assigned client L3 addressing, DNS, MTU, and policy metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientLease {
    /// Assigned client IPv4 `/32` address.
    pub ipv4: Ipv4Addr,
    /// Optional assigned client IPv6 `/128` address.
    pub ipv6: Option<Ipv6Addr>,
    /// Assigned IPv4 DNS servers.
    pub dns_v4: Vec<Ipv4Addr>,
    /// Assigned IPv6 DNS servers.
    pub dns_v6: Vec<Ipv6Addr>,
    /// Inner tunnel MTU in bytes.
    pub mtu: u16,
    /// Policy snapshot version governing this lease.
    pub policy_version: u64,
    /// Lease expiration timestamp in Unix epoch seconds.
    pub expires_at_unix: u64,
    /// Assigned exit identifier.
    pub exit_id: String,
}

impl ClientLease {
    /// Encodes the lease into a compact, versioned, length-prefixed binary representation.
    pub fn encode(&self) -> Result<Vec<u8>, LeaseCodecError> {
        let dns_v4_len = u8::try_from(self.dns_v4.len())
            .map_err(|_| LeaseCodecError::TooManyDnsV4(self.dns_v4.len()))?;
        let dns_v6_len = u8::try_from(self.dns_v6.len())
            .map_err(|_| LeaseCodecError::TooManyDnsV6(self.dns_v6.len()))?;
        let exit_bytes = self.exit_id.as_bytes();
        let exit_len = u16::try_from(exit_bytes.len())
            .map_err(|_| LeaseCodecError::ExitIdTooLong(exit_bytes.len()))?;

        let cap = 1
            + 1
            + 4
            + if self.ipv6.is_some() { 16 } else { 0 }
            + 2
            + 8
            + 8
            + 1
            + self.dns_v4.len() * 4
            + 1
            + self.dns_v6.len() * 16
            + 2
            + exit_bytes.len();
        let mut out = Vec::with_capacity(cap);

        out.push(LEASE_WIRE_VERSION);
        let flags = if self.ipv6.is_some() {
            FLAG_HAS_IPV6
        } else {
            0
        };
        out.push(flags);
        out.extend_from_slice(&self.ipv4.octets());
        if let Some(ip6) = self.ipv6 {
            out.extend_from_slice(&ip6.octets());
        }
        out.extend_from_slice(&self.mtu.to_be_bytes());
        out.extend_from_slice(&self.policy_version.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());

        out.push(dns_v4_len);
        for ip in &self.dns_v4 {
            out.extend_from_slice(&ip.octets());
        }
        out.push(dns_v6_len);
        for ip in &self.dns_v6 {
            out.extend_from_slice(&ip.octets());
        }
        out.extend_from_slice(&exit_len.to_be_bytes());
        out.extend_from_slice(exit_bytes);
        Ok(out)
    }

    /// Decodes a [`ClientLease`] with strict version, flag, UTF-8, and length bounds checks.
    pub fn decode(buf: &[u8]) -> Result<Self, LeaseCodecError> {
        let mut pos = 0usize;

        let read_exact = |pos: &mut usize, n: usize| -> Result<&[u8], LeaseCodecError> {
            let end = pos.checked_add(n).ok_or(LeaseCodecError::Truncated)?;
            if end > buf.len() {
                return Err(LeaseCodecError::Truncated);
            }
            let slice = &buf[*pos..end];
            *pos = end;
            Ok(slice)
        };

        let version = read_exact(&mut pos, 1)?[0];
        if version != LEASE_WIRE_VERSION {
            return Err(LeaseCodecError::UnsupportedVersion(version));
        }

        let flags = read_exact(&mut pos, 1)?[0];
        if (flags & !FLAG_HAS_IPV6) != 0 {
            return Err(LeaseCodecError::InvalidFlags(flags));
        }

        let v4_raw: [u8; 4] = read_exact(&mut pos, 4)?
            .try_into()
            .map_err(|_| LeaseCodecError::Truncated)?;
        let ipv4 = Ipv4Addr::from(v4_raw);

        let ipv6 = if (flags & FLAG_HAS_IPV6) != 0 {
            let v6_raw: [u8; 16] = read_exact(&mut pos, 16)?
                .try_into()
                .map_err(|_| LeaseCodecError::Truncated)?;
            Some(Ipv6Addr::from(v6_raw))
        } else {
            None
        };

        let mtu = u16::from_be_bytes(
            read_exact(&mut pos, 2)?
                .try_into()
                .map_err(|_| LeaseCodecError::Truncated)?,
        );
        let policy_version = u64::from_be_bytes(
            read_exact(&mut pos, 8)?
                .try_into()
                .map_err(|_| LeaseCodecError::Truncated)?,
        );
        let expires_at_unix = u64::from_be_bytes(
            read_exact(&mut pos, 8)?
                .try_into()
                .map_err(|_| LeaseCodecError::Truncated)?,
        );

        let dns_v4_count = usize::from(read_exact(&mut pos, 1)?[0]);
        let dns_v4_bytes = read_exact(&mut pos, dns_v4_count * 4)?;
        let mut dns_v4 = Vec::with_capacity(dns_v4_count);
        for chunk in dns_v4_bytes.chunks_exact(4) {
            let octets: [u8; 4] = chunk.try_into().map_err(|_| LeaseCodecError::Truncated)?;
            dns_v4.push(Ipv4Addr::from(octets));
        }

        let dns_v6_count = usize::from(read_exact(&mut pos, 1)?[0]);
        let dns_v6_bytes = read_exact(&mut pos, dns_v6_count * 16)?;
        let mut dns_v6 = Vec::with_capacity(dns_v6_count);
        for chunk in dns_v6_bytes.chunks_exact(16) {
            let octets: [u8; 16] = chunk.try_into().map_err(|_| LeaseCodecError::Truncated)?;
            dns_v6.push(Ipv6Addr::from(octets));
        }

        let exit_len = usize::from(u16::from_be_bytes(
            read_exact(&mut pos, 2)?
                .try_into()
                .map_err(|_| LeaseCodecError::Truncated)?,
        ));
        let exit_raw = read_exact(&mut pos, exit_len)?;
        let exit_id = std::str::from_utf8(exit_raw)
            .map_err(|_| LeaseCodecError::InvalidUtf8)?
            .to_owned();

        if pos != buf.len() {
            return Err(LeaseCodecError::TrailingBytes(buf.len() - pos));
        }

        Ok(Self {
            ipv4,
            ipv6,
            dns_v4,
            dns_v6,
            mtu,
            policy_version,
            expires_at_unix,
            exit_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_ipv4_only_and_dual_stack() {
        let v4_only = ClientLease {
            ipv4: Ipv4Addr::new(10, 240, 0, 17),
            ipv6: None,
            dns_v4: vec![],
            dns_v6: vec![],
            mtu: 1280,
            policy_version: 1,
            expires_at_unix: 1_750_000_000,
            exit_id: String::new(),
        };
        let enc_v4 = v4_only.encode().unwrap();
        assert_eq!(ClientLease::decode(&enc_v4).unwrap(), v4_only);

        let dual = ClientLease {
            ipv4: Ipv4Addr::new(10, 240, 1, 9),
            ipv6: Some("fd00:1234::9".parse().unwrap()),
            dns_v4: vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)],
            dns_v6: vec!["2606:4700:4700::1111".parse().unwrap()],
            mtu: 1380,
            policy_version: 42,
            expires_at_unix: 1_800_000_123,
            exit_id: "de-fra-01".to_string(),
        };
        let enc_dual = dual.encode().unwrap();
        assert_eq!(ClientLease::decode(&enc_dual).unwrap(), dual);
    }

    #[test]
    fn decode_rejects_truncation_version_flags_utf8_and_trailing_bytes() {
        let lease = ClientLease {
            ipv4: Ipv4Addr::new(10, 240, 2, 5),
            ipv6: Some("fd00::5".parse().unwrap()),
            dns_v4: vec![Ipv4Addr::new(9, 9, 9, 9)],
            dns_v6: vec!["2001:4860:4860::8888".parse().unwrap()],
            mtu: 1280,
            policy_version: 7,
            expires_at_unix: 1_900_000_000,
            exit_id: "nl-ams-2".to_string(),
        };
        let valid = lease.encode().unwrap();

        // Every strict prefix must fail with Truncated.
        for prefix_len in 0..valid.len() {
            assert_eq!(
                ClientLease::decode(&valid[..prefix_len]),
                Err(LeaseCodecError::Truncated),
                "prefix len {prefix_len} must fail"
            );
        }

        // Unsupported version.
        let mut bad_ver = valid.clone();
        bad_ver[0] = 99;
        assert_eq!(
            ClientLease::decode(&bad_ver),
            Err(LeaseCodecError::UnsupportedVersion(99))
        );

        // Unknown flag bits.
        let mut bad_flags = valid.clone();
        bad_flags[1] = 0x81;
        assert_eq!(
            ClientLease::decode(&bad_flags),
            Err(LeaseCodecError::InvalidFlags(0x81))
        );

        // Invalid UTF-8 in exit_id.
        let mut bad_utf8 = valid.clone();
        let last = bad_utf8.len() - 1;
        bad_utf8[last] = 0xff;
        assert_eq!(
            ClientLease::decode(&bad_utf8),
            Err(LeaseCodecError::InvalidUtf8)
        );

        // Trailing garbage bytes.
        let mut with_extra = valid.clone();
        with_extra.extend_from_slice(&[0xaa, 0xbb]);
        assert_eq!(
            ClientLease::decode(&with_extra),
            Err(LeaseCodecError::TrailingBytes(2))
        );
    }

    #[test]
    fn encode_rejects_oversized_collections() {
        let mut lease = ClientLease {
            ipv4: Ipv4Addr::new(10, 0, 0, 1),
            ipv6: None,
            dns_v4: vec![Ipv4Addr::new(1, 1, 1, 1); 256],
            dns_v6: vec![],
            mtu: 1280,
            policy_version: 1,
            expires_at_unix: 100,
            exit_id: "exit-1".to_string(),
        };
        assert_eq!(lease.encode(), Err(LeaseCodecError::TooManyDnsV4(256)));

        lease.dns_v4.clear();
        lease.dns_v6 = vec![Ipv6Addr::LOCALHOST; 256];
        assert_eq!(lease.encode(), Err(LeaseCodecError::TooManyDnsV6(256)));

        lease.dns_v6.clear();
        lease.exit_id = "x".repeat(65_536);
        assert_eq!(lease.encode(), Err(LeaseCodecError::ExitIdTooLong(65_536)));
    }
}
