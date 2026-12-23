//! The kinds of artifact a server offers a device, and how a device reports what became of one.
//! What signs an artifact is its release manifest: `crate::manifest`.
use crate::trust::MAX_TRUST_STORE_BYTES;

/// The most bytes one `Chunk` carries.
pub const MAX_CHUNK: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum ArtifactKind {
    Configuration = 1,
    Tables = 2,
    Firmware = 3,
    Trust = 4,
}

impl ArtifactKind {
    /// By value.
    pub const ALL: [ArtifactKind; 4] = [
        Self::Configuration,
        Self::Tables,
        Self::Firmware,
        Self::Trust,
    ];
    /// The order a device fetches in: a new trust store can carry the key that signs the rest.
    pub const FETCH_ORDER: [ArtifactKind; 4] = [
        Self::Trust,
        Self::Configuration,
        Self::Tables,
        Self::Firmware,
    ];

    pub fn from_u32(v: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|k| *k as u32 == v)
    }

    /// Position in `ALL`, for arrays keyed by kind.
    pub fn index(self) -> usize {
        self as usize - 1
    }

    /// The largest body of this kind a device accepts.
    pub fn max_size(self) -> u64 {
        match self {
            Self::Configuration => 64 * 1024,
            Self::Tables => 1024 * 1024,
            Self::Firmware => 16 * 1024 * 1024,
            Self::Trust => MAX_TRUST_STORE_BYTES as u64,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Outcome {
    Applied = 1,
    Refused = 2,
    Failed = 3,
}

impl Outcome {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::Applied),
            2 => Some(Self::Refused),
            3 => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Why an artifact `Failed`. A `Refused` one is reported under its refusal's code instead
/// (`crate::refusal::Refusal::code`), so 1 to 4 are what format 1 devices reported refusals under.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum Reason {
    None = 0,
    Signature = 1,
    NotNewer = 2,
    TooBig = 3,
    WrongDevice = 4,
    Hash = 5,
    Apply = 6,
    Storage = 7,
}

impl Reason {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Signature),
            2 => Some(Self::NotNewer),
            3 => Some(Self::TooBig),
            4 => Some(Self::WrongDevice),
            5 => Some(Self::Hash),
            6 => Some(Self::Apply),
            7 => Some(Self::Storage),
            _ => None,
        }
    }
}
