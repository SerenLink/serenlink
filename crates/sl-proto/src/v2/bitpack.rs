//! Bit packing for block codec v2 (spec 3.1): a run of unsigned values written at the
//! smallest width that holds the largest, as one width byte (0 to 64) then the values,
//! least significant bit first, padded with zero bits to a whole byte. Signed values go
//! through zigzag first, so small magnitudes of either sign stay narrow.
use alloc::vec;
use alloc::vec::Vec;

use crate::error::DecodeError;

pub fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

pub fn unzigzag(u: u64) -> i64 {
    ((u >> 1) as i64) ^ -((u & 1) as i64)
}

pub fn pack(out: &mut Vec<u8>, values: &[u64]) {
    let width = values
        .iter()
        .copied()
        .max()
        .map_or(0, |m| 64 - m.leading_zeros());
    out.push(width as u8);
    if width == 0 {
        return;
    }
    let (mut acc, mut bits) = (0u128, 0u32);
    for &v in values {
        acc |= u128::from(v) << bits;
        bits += width;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push(acc as u8);
    }
}

/// Read `n` values at `*pos`. The caller bounds `n` (a block's record allowance). A width
/// other than the smallest that holds the largest value (0 for an empty run), and padding other
/// than zeros, are refused as `NonCanonical`, so a run has exactly one encoding. A width over 64
/// is no width: `BadTag(width)`.
pub fn unpack(buf: &[u8], pos: &mut usize, n: usize) -> Result<Vec<u64>, DecodeError> {
    let tag = *buf.get(*pos).ok_or(DecodeError::Truncated)?;
    *pos += 1;
    if tag > 64 {
        return Err(DecodeError::BadTag(tag));
    }
    if n == 0 && tag > 0 {
        return Err(DecodeError::NonCanonical);
    }
    let width = tag;
    if width == 0 {
        return Ok(vec![0; n]);
    }
    let width = u32::from(width);
    let need = (n as u128 * u128::from(width)).div_ceil(8);
    if need > (buf.len() - *pos) as u128 {
        return Err(DecodeError::Truncated);
    }
    let mask = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let mut out = Vec::with_capacity(n);
    let (mut acc, mut bits) = (0u128, 0u32);
    for _ in 0..n {
        while bits < width {
            acc |= u128::from(buf[*pos]) << bits;
            *pos += 1;
            bits += 8;
        }
        out.push((acc as u64) & mask);
        acc >>= width;
        bits -= width;
    }
    if acc != 0 {
        return Err(DecodeError::NonCanonical);
    }
    let max = out.iter().copied().max().unwrap_or(0);
    if 64 - max.leading_zeros() != width {
        return Err(DecodeError::NonCanonical);
    }
    Ok(out)
}
