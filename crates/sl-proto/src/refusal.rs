//! Why a v2 object was refused (spec 7). The codes are stable: a device reports them on the
//! control lane, so a code is never reused or renumbered.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not the shape the format requires.
    Malformed,
    /// Decodes, but re-encoding does not reproduce the bytes: CBOR, or a frame's block, not in
    /// its one encoding.
    NonCanonical,
    /// Over its size cap.
    TooLarge,
    /// A signed object of another kind.
    WrongContentType,
    /// A `format` version this build does not speak.
    UnsupportedFormat,
    /// A critical header label, or a payload key below 1000, that this build does not know.
    UnknownCritical,
    /// A known key signed with an algorithm this build does not know.
    UnknownAlgorithm,
    BadSignature,
    ThresholdNotMet,
    WrongHardware,
    /// Past its `fresh_until`.
    Stale,
    /// Not newer than what the device already holds.
    NotNewer,
    /// A frame whose blocks do not chain to its stated hashes.
    BrokenChain,
    /// A certificate serial the trust store revokes.
    Revoked,
    /// An identity certificate that does not name the host.
    WrongHost,
    /// A compression or codec this build does not carry, a block version included.
    Unsupported,
    /// A frame from a device other than its certificate's.
    WrongDevice,
    /// A trust store chain that does not start at the pinned root.
    NotPinned,
}

impl Refusal {
    pub fn code(self) -> u16 {
        match self {
            Refusal::Malformed => 1,
            Refusal::NonCanonical => 2,
            Refusal::TooLarge => 3,
            Refusal::WrongContentType => 4,
            Refusal::UnsupportedFormat => 5,
            Refusal::UnknownCritical => 6,
            Refusal::UnknownAlgorithm => 7,
            Refusal::BadSignature => 8,
            Refusal::ThresholdNotMet => 9,
            Refusal::WrongHardware => 10,
            Refusal::Stale => 11,
            Refusal::NotNewer => 12,
            Refusal::BrokenChain => 13,
            Refusal::Revoked => 14,
            Refusal::WrongHost => 15,
            Refusal::Unsupported => 16,
            Refusal::WrongDevice => 17,
            Refusal::NotPinned => 18,
        }
    }

    /// The refusal `code` names, or `None` for a code of a later protocol.
    pub fn from_code(code: u16) -> Option<Refusal> {
        const ALL: [Refusal; 18] = [
            Refusal::Malformed,
            Refusal::NonCanonical,
            Refusal::TooLarge,
            Refusal::WrongContentType,
            Refusal::UnsupportedFormat,
            Refusal::UnknownCritical,
            Refusal::UnknownAlgorithm,
            Refusal::BadSignature,
            Refusal::ThresholdNotMet,
            Refusal::WrongHardware,
            Refusal::Stale,
            Refusal::NotNewer,
            Refusal::BrokenChain,
            Refusal::Revoked,
            Refusal::WrongHost,
            Refusal::Unsupported,
            Refusal::WrongDevice,
            Refusal::NotPinned,
        ];
        ALL.into_iter().find(|r| r.code() == code)
    }
}

#[cfg(test)]
mod tests {
    use super::Refusal;

    #[test]
    fn a_code_reads_back_as_its_refusal() {
        let known: Vec<Refusal> = (0..=u16::MAX).filter_map(Refusal::from_code).collect();
        assert_eq!(known.len(), 18);
        for code in 1..=18 {
            assert_eq!(Refusal::from_code(code).map(Refusal::code), Some(code));
        }
    }
}
