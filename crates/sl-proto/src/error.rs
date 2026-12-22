/// Why a byte string could not be decoded, or why an encoder refused a value: an encoder that
/// refuses (the v2 block codec's `encode`) gives the error its decoder gives for the same value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Input ended before the value did.
    Truncated,
    /// A number did not fit its type.
    Overflow,
    /// An enum tag was not recognised, or a v1 version byte.
    BadTag(u8),
    /// The version byte of a v2 block this build does not read.
    UnsupportedVersion(u8),
    /// A v2 value that could be read, but is not in its one encoding: a varint not in its
    /// shortest form, a bit-packed run not at its smallest width or not padded with zeros,
    /// scaled units that do not encode back to themselves, a block column with a lower local id
    /// than the column before it, or written like its signal's previous column, or its samples
    /// out of time order.
    NonCanonical,
    /// Parts of a v2 block that each read, but contradict each other: two defines of one local
    /// id, a column whose value type is not its define's, or a gap within the block's boot that
    /// ends before it starts.
    Inconsistent,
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
