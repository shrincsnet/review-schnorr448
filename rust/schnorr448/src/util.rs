//! Constant-time byte comparison, secure zeroization, and zero-allocation hex helpers.

use core::{fmt, hint::black_box};

use schnorr448_ffi as ffi;

use crate::{Error, Result};

/// Securely overwrites `buf` with zeros using `decaf448_zeroize`, resisting
/// compiler dead-store elimination.
#[inline]
pub fn zeroize(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    // SAFETY: `buf` is a valid, mutable, contiguous slice of `buf.len()` bytes.
    unsafe {
        ffi::decaf448_zeroize(buf.as_mut_ptr().cast(), buf.len());
    }
}

/// Compares two byte slices in constant time with respect to their contents
/// when their lengths match.
#[inline]
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff = black_box(diff | (x ^ y));
    }
    black_box(diff) == 0
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

pub(crate) fn fmt_hex_lower(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for &byte in bytes {
        let pair = [
            HEX_LOWER[(byte >> 4) as usize],
            HEX_LOWER[(byte & 0x0f) as usize],
        ];
        // SAFETY: `HEX_LOWER` contains strictly ASCII bytes.
        let s = unsafe { core::str::from_utf8_unchecked(&pair) };
        f.write_str(s)?;
    }
    Ok(())
}

pub(crate) fn fmt_hex_upper(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for &byte in bytes {
        let pair = [
            HEX_UPPER[(byte >> 4) as usize],
            HEX_UPPER[(byte & 0x0f) as usize],
        ];
        // SAFETY: `HEX_UPPER` contains strictly ASCII bytes.
        let s = unsafe { core::str::from_utf8_unchecked(&pair) };
        f.write_str(s)?;
    }
    Ok(())
}

#[inline]
fn decode_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes an exact-length hexadecimal string into `[u8; N]`.
/// If `wipe_on_err` is true, any partially decoded secret bytes are zeroized on failure.
pub(crate) fn decode_hex<const N: usize>(s: &str, wipe_on_err: bool) -> Result<[u8; N]> {
    let raw = s.as_bytes();
    if raw.len() != N * 2 {
        return Err(Error::InvalidHex);
    }
    let mut out = [0u8; N];
    for (i, chunk) in raw.chunks_exact(2).enumerate() {
        let (Some(hi), Some(lo)) = (decode_nibble(chunk[0]), decode_nibble(chunk[1])) else {
            if wipe_on_err {
                zeroize(&mut out);
            }
            return Err(Error::InvalidHex);
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}
