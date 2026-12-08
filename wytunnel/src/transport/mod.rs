pub mod codec;
pub mod coordinator;
pub mod crypto;
pub mod raw;

/// Wire transport protocol identifier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TransportKind {
    #[default]
    Faketcp = 0,
    Esp = 1,
    L2tpv3 = 2,
}

impl TransportKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Faketcp => "faketcp",
            Self::Esp => "esp",
            Self::L2tpv3 => "l2tpv3",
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
            _ => None,
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "faketcp" => Some(Self::Faketcp),
            "esp" => Some(Self::Esp),
            "l2tpv3" => Some(Self::L2tpv3),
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
