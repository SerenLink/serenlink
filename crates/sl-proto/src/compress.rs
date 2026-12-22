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

/// Whether a zstd frame's header states a window over 8 MiB (spec 3.3). Read from the bytes:
/// libzstd's one-call decompression takes any window up to its build's maximum, which differs
/// between 32 and 64 bits. RFC 8878, 3.1.1.1: after the magic, a descriptor byte, then, unless
/// its single-segment bit is set, a window byte. That byte is an exponent (5 bits, from 1 KiB)
/// above a mantissa in eighths (3 bits), so a greater byte is always a larger window, and 8 MiB is
/// exponent 13, mantissa 0. A single-segment frame's window is its content size, which the
/// caller holds to its own cap.
#[cfg(feature = "zstd")]
fn window_over_8_mib(frame: &[u8]) -> bool {
    const SINGLE_SEGMENT: u8 = 1 << 5;
    const WINDOW_8_MIB: u8 = 13 << 3;
    matches!(frame, [_, _, _, _, descriptor, window, ..]
        if descriptor & SINGLE_SEGMENT == 0 && *window > WINDOW_8_MIB)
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
    if matches!(zstd_safe::get_frame_content_size(data), Ok(Some(n)) if n > max_len as u64) {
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
