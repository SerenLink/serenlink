/// Why a byte string could not be decoded, or why an encoder refused a value: an encoder that
/// refuses (the v2 block codec's `encode`) gives the error its decoder gives for the same value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Input ended before the value did.
    Truncated,
    /// A number did not fit its type, or is one the one encoding rules out: a varint not in
    /// its shortest form, a v2 block column's local id lower than the previous column's.
    Overflow,
    /// An enum tag or version byte was not recognised.
    BadTag(u8),
    /// A declared length or count cannot be satisfied by the input.
    BadLength,
    BadUtf8,
    /// Input continued after the value ended.
    Trailing,
    /// The encoding is known but not available in this build.
    Unsupported,
    /// A block declares more records than the caller allows.
    TooManyRecords,
}
