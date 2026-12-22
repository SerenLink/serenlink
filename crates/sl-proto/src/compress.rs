use alloc::vec::Vec;

use crate::error::DecodeError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Compression {
    None = 0,
    /// zstd level 1. The level adds little; the columnar layout does the work.
    Zstd = 1,
}

impl Compression {
    pub fn from_u8(v: u8) -> Option<Compression> {
        match v {
            0 => Some(Compression::None),
            1 => Some(Compression::Zstd),
            _ => None,
        }
    }
}

pub fn compress(compression: Compression, data: &[u8]) -> Result<Vec<u8>, DecodeError> {
    match compression {
        Compression::None => Ok(data.to_vec()),
        Compression::Zstd => zstd_compress(data),
    }
}

/// Decompress, refusing to produce more than `max_len` bytes. zstd data may be several frames,
/// skippable ones included, and state any window libzstd takes, as v1 has always read it; v2
/// takes [`decompress_one`].
pub fn decompress(
    compression: Compression,
    data: &[u8],
    max_len: usize,
) -> Result<Vec<u8>, DecodeError> {
    match compression {
        Compression::None if data.len() > max_len => Err(DecodeError::BadLength),
        Compression::None => Ok(data.to_vec()),
        Compression::Zstd => zstd_decompress(data, max_len),
    }
}

/// As [`decompress`], but zstd data must be exactly one zstd frame (RFC 8878), with nothing
/// before or after it: no second frame, no skippable frame, no trailing byte. Over `max_len`,
/// or a window over 8 MiB, is `BadLength`; anything but one whole frame is another error.
pub(crate) fn decompress_one(
    compression: Compression,
    data: &[u8],
    max_len: usize,
) -> Result<Vec<u8>, DecodeError> {
    match compression {
        Compression::None => decompress(compression, data, max_len),
        Compression::Zstd => zstd_decompress_one(data, max_len),
    }
}

/// In a zstd frame's descriptor byte, the fifth: no window byte follows, and the window is the
/// content size (RFC 8878, 3.1.1.1).
#[cfg(feature = "zstd")]
const SINGLE_SEGMENT: u8 = 1 << 5;

/// Whether a zstd frame's window byte states a window over 8 MiB (spec 3.3). Read from the bytes:
/// libzstd's one-call decompression takes any window up to its build's maximum, which differs
/// between 32 and 64 bits. The byte is an exponent (5 bits, from 1 KiB) above a mantissa in
/// eighths (3 bits), so a greater byte is always a larger window, and 8 MiB is exponent 13,
/// mantissa 0. A single-segment frame has no such byte: its window is its content size, which
/// `zstd_decompress_one` holds to `max_len` through [`stated_content_size`].
#[cfg(feature = "zstd")]
fn window_over_8_mib(frame: &[u8]) -> bool {
    const WINDOW_8_MIB: u8 = 13 << 3;
    matches!(frame, [_, _, _, _, descriptor, window, ..]
        if descriptor & SINGLE_SEGMENT == 0 && *window > WINDOW_8_MIB)
}

/// The content size a zstd frame's header states, or `None` if it states none or is cut before
/// its end. Read from the bytes (RFC 8878, 3.1.1.1: descriptor, window byte unless
/// single-segment, dictionary id, content size), since libzstd's `ZSTD_getFrameContentSize` gives
/// 2^64 - 1 for "not stated" and 2^64 - 2 for "error", and a header can state either as a size.
#[cfg(feature = "zstd")]
fn stated_content_size(frame: &[u8]) -> Option<u64> {
    let descriptor = *frame.get(4)?;
    let single_segment = descriptor & SINGLE_SEGMENT != 0;
    let dictionary_id = [0, 1, 2, 4][usize::from(descriptor & 3)];
    let at = 5 + usize::from(!single_segment) + dictionary_id;
    let (len, offset) = match descriptor >> 6 {
        0 if !single_segment => return None,
        0 => (1, 0),
        1 => (2, 256),
        2 => (4, 0),
        _ => (8, 0),
    };
    let mut size = [0; 8];
    size[..len].copy_from_slice(frame.get(at..at + len)?);
    Some(u64::from_le_bytes(size).saturating_add(offset))
}

#[cfg(feature = "zstd")]
fn zstd_decompress_one(data: &[u8], max_len: usize) -> Result<Vec<u8>, DecodeError> {
    use zstd::zstd_safe::{self, zstd_sys};

    // By its magic number: libzstd also reads skippable frames and, as the `zstd` crate builds
    // it, the formats from before 1.0, and measures either as a frame.
    let magic = data.first_chunk::<4>().ok_or(DecodeError::Truncated)?;
    if *magic != zstd_sys::ZSTD_MAGICNUMBER.to_le_bytes() {
        return Err(DecodeError::BadTag(magic[0]));
    }
    if window_over_8_mib(data) {
        return Err(DecodeError::BadLength);
    }
    // A size the frame states is held to the cap before anything is decompressed.
    if stated_content_size(data).is_some_and(|n| n > max_len as u64) {
        return Err(DecodeError::BadLength);
    }
    match zstd_safe::find_frame_compressed_size(data) {
        Ok(len) if len == data.len() => {}
        Ok(_) => return Err(DecodeError::Trailing),
        Err(_) => return Err(DecodeError::Truncated),
    }
    let mut out = Vec::with_capacity(max_len);
    // libzstd returns an error as its code negated.
    let too_small =
        0usize.wrapping_sub(zstd_sys::ZSTD_ErrorCode::ZSTD_error_dstSize_tooSmall as usize);
    match zstd_safe::decompress(&mut out, data) {
        Ok(_) => Ok(out),
        Err(code) if code == too_small => Err(DecodeError::BadLength),
        Err(_) => Err(DecodeError::Truncated),
    }
}

#[cfg(feature = "zstd")]
fn zstd_compress(data: &[u8]) -> Result<Vec<u8>, DecodeError> {
    zstd::bulk::compress(data, 1).map_err(|_| DecodeError::Unsupported)
}

#[cfg(feature = "zstd")]
fn zstd_decompress(data: &[u8], max_len: usize) -> Result<Vec<u8>, DecodeError> {
    zstd::bulk::decompress(data, max_len).map_err(|_| DecodeError::BadLength)
}

#[cfg(not(feature = "zstd"))]
fn zstd_compress(_data: &[u8]) -> Result<Vec<u8>, DecodeError> {
    Err(DecodeError::Unsupported)
}

#[cfg(not(feature = "zstd"))]
fn zstd_decompress(_data: &[u8], _max_len: usize) -> Result<Vec<u8>, DecodeError> {
    Err(DecodeError::Unsupported)
}

#[cfg(not(feature = "zstd"))]
fn zstd_decompress_one(_data: &[u8], _max_len: usize) -> Result<Vec<u8>, DecodeError> {
    Err(DecodeError::Unsupported)
}
