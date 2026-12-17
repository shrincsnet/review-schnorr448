//! Safe Rust wrappers for the underlying RFC 9496 Decaf448 scalar and group primitives.

use core::{
    fmt,
    ops::{Add, Mul, Neg, Sub},
    str::FromStr,
};

use schnorr448_ffi as ffi;

use crate::{
    Error, Result,
    util::{ct_eq, decode_hex, fmt_hex_lower, fmt_hex_upper, zeroize},
};

/// Canonical encoded Decaf448 scalar length in bytes (`56`).
pub const SCALAR_LEN: usize = ffi::DECAF448_SCALAR_LEN;

/// Wide scalar input length in this library (`112` bytes).
pub const WIDE_SCALAR_LEN: usize = ffi::DECAF448_WIDE_SCALAR_LEN;

/// Canonical encoded RFC 9496 Decaf448 group element length in bytes (`56`).
pub const ELEMENT_LEN: usize = ffi::DECAF448_ELEMENT_LEN;

/// Unreduced 112-byte little-endian scalar input for reduction modulo `l`.
pub type WideScalar = [u8; WIDE_SCALAR_LEN];

/// Canonical scalar in `Z_l` (`[0, l - 1]`), where
/// `l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885`.
///
/// Secret scalar bytes are automatically wiped via [`zeroize`] when dropped, and
/// [`fmt::Debug`] redacts the underlying value.
#[derive(Clone)]
pub struct Scalar(pub(crate) ffi::decaf448_scalar_t);

impl Scalar {
    /// Returns the additive identity scalar `0`.
    #[must_use]
    pub const fn zero() -> Self {
        Self(ffi::decaf448_scalar_t {
            bytes: [0u8; SCALAR_LEN],
        })
    }

    /// Returns the multiplicative identity scalar `1`.
    #[must_use]
    pub const fn one() -> Self {
        let mut bytes = [0u8; SCALAR_LEN];
        bytes[0] = 1;
        Self(ffi::decaf448_scalar_t { bytes })
    }

    /// Parses a canonical 56-byte little-endian scalar strictly in `[0, l - 1]`.
    pub fn from_bytes(mut bytes: [u8; SCALAR_LEN]) -> Result<Self> {
        let raw = ffi::decaf448_scalar_t { bytes };
        zeroize(&mut bytes);
        // SAFETY: `raw` is a valid aligned `decaf448_scalar_t` on the stack.
        let rc = unsafe { ffi::decaf448_scalar_validate(&raw) };
        if rc != ffi::DECAF448_OK {
            let mut wipe = raw;
            zeroize(&mut wipe.bytes);
            return Err(Error::InvalidScalar);
        }
        Ok(Self(raw))
    }

    /// Parses a canonical scalar from a 56-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        if slice.len() != SCALAR_LEN {
            return Err(Error::InvalidLength {
                expected: SCALAR_LEN,
                actual: slice.len(),
            });
        }
        let mut buf = [0u8; SCALAR_LEN];
        buf.copy_from_slice(slice);
        Self::from_bytes(buf)
    }

    /// Reduces a 112-byte little-endian integer modulo `l`. For the 64-byte
    /// input described in RFC 9496 §5.4, append 48 zero bytes.
    #[must_use]
    pub fn from_wide_bytes(mut wide: WideScalar) -> Self {
        let mut raw_wide = ffi::decaf448_wide_scalar_t { bytes: wide };
        zeroize(&mut wide);
        let mut out = ffi::decaf448_scalar_t {
            bytes: [0u8; SCALAR_LEN],
        };
        // SAFETY: Both `out` and `raw_wide` are valid stack structs.
        let rc = unsafe { ffi::decaf448_scalar_reduce_wide(&mut out, &raw_wide) };
        zeroize(&mut raw_wide.bytes);
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Returns true if this scalar equals `0` (evaluated in constant time).
    #[must_use]
    pub fn is_zero(&self) -> bool {
        ct_eq(&self.0.bytes, &[0u8; SCALAR_LEN])
    }

    /// Returns a copy of the canonical 56-byte little-endian scalar encoding.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SCALAR_LEN] {
        self.0.bytes
    }

    /// Borrows the canonical 56-byte little-endian scalar encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SCALAR_LEN] {
        &self.0.bytes
    }

    /// Computes `(self + rhs) mod l` in constant time.
    #[must_use]
    pub fn add_mod(&self, rhs: &Self) -> Self {
        let mut out = ffi::decaf448_scalar_t {
            bytes: [0u8; SCALAR_LEN],
        };
        // SAFETY: `self.0` and `rhs.0` are validated canonical scalars; `out` is valid.
        let rc = unsafe { ffi::decaf448_scalar_add(&mut out, &self.0, &rhs.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Computes `(self - rhs) mod l` in constant time.
    #[must_use]
    pub fn sub_mod(&self, rhs: &Self) -> Self {
        let mut out = ffi::decaf448_scalar_t {
            bytes: [0u8; SCALAR_LEN],
        };
        // SAFETY: `self.0` and `rhs.0` are validated canonical scalars; `out` is valid.
        let rc = unsafe { ffi::decaf448_scalar_sub(&mut out, &self.0, &rhs.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Computes `(self * rhs) mod l` in constant time.
    #[must_use]
    pub fn mul_mod(&self, rhs: &Self) -> Self {
        let mut out = ffi::decaf448_scalar_t {
            bytes: [0u8; SCALAR_LEN],
        };
        // SAFETY: `self.0` and `rhs.0` are validated canonical scalars; `out` is valid.
        let rc = unsafe { ffi::decaf448_scalar_mul(&mut out, &self.0, &rhs.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Computes `(-self) mod l` in constant time.
    #[must_use]
    pub fn neg_mod(&self) -> Self {
        let mut out = ffi::decaf448_scalar_t {
            bytes: [0u8; SCALAR_LEN],
        };
        // SAFETY: `self.0` is a validated canonical scalar; `out` is valid.
        let rc = unsafe { ffi::decaf448_scalar_neg(&mut out, &self.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }
}

impl Drop for Scalar {
    fn drop(&mut self) {
        zeroize(&mut self.0.bytes);
    }
}

impl fmt::Debug for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scalar([REDACTED])")
    }
}

impl PartialEq for Scalar {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0.bytes, &other.0.bytes)
    }
}

impl Eq for Scalar {}

impl TryFrom<[u8; SCALAR_LEN]> for Scalar {
    type Error = Error;

    fn try_from(bytes: [u8; SCALAR_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8]> for Scalar {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

impl FromStr for Scalar {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes = decode_hex::<SCALAR_LEN>(s, true)?;
        Self::from_bytes(bytes)
    }
}

impl Add for Scalar {
    type Output = Scalar;

    fn add(self, rhs: Scalar) -> Scalar {
        self.add_mod(&rhs)
    }
}

impl Add<&Scalar> for Scalar {
    type Output = Scalar;

    fn add(self, rhs: &Scalar) -> Scalar {
        self.add_mod(rhs)
    }
}

impl Add<&Scalar> for &Scalar {
    type Output = Scalar;

    fn add(self, rhs: &Scalar) -> Scalar {
        self.add_mod(rhs)
    }
}

impl Sub for Scalar {
    type Output = Scalar;

    fn sub(self, rhs: Scalar) -> Scalar {
        self.sub_mod(&rhs)
    }
}

impl Sub<&Scalar> for Scalar {
    type Output = Scalar;

    fn sub(self, rhs: &Scalar) -> Scalar {
        self.sub_mod(rhs)
    }
}

impl Sub<&Scalar> for &Scalar {
    type Output = Scalar;

    fn sub(self, rhs: &Scalar) -> Scalar {
        self.sub_mod(rhs)
    }
}

impl Mul for Scalar {
    type Output = Scalar;

    fn mul(self, rhs: Scalar) -> Scalar {
        self.mul_mod(&rhs)
    }
}

impl Mul<&Scalar> for Scalar {
    type Output = Scalar;

    fn mul(self, rhs: &Scalar) -> Scalar {
        self.mul_mod(rhs)
    }
}

impl Mul<&Scalar> for &Scalar {
    type Output = Scalar;

    fn mul(self, rhs: &Scalar) -> Scalar {
        self.mul_mod(rhs)
    }
}

impl Neg for Scalar {
    type Output = Scalar;

    fn neg(self) -> Scalar {
        self.neg_mod()
    }
}

impl Neg for &Scalar {
    type Output = Scalar;

    fn neg(self) -> Scalar {
        self.neg_mod()
    }
}

/// Canonical 56-byte RFC 9496 Decaf448 prime-order group element.
#[derive(Copy, Clone)]
pub struct Element(pub(crate) ffi::decaf448_element_t);

impl Element {
    /// Returns the group identity element (`00..00`).
    #[must_use]
    pub fn identity() -> Self {
        let mut out = ffi::decaf448_element_t {
            bytes: [0u8; ELEMENT_LEN],
        };
        // SAFETY: `out` is a valid stack `decaf448_element_t`.
        let rc = unsafe { ffi::decaf448_element_identity(&mut out) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Returns the RFC 9496 Section 5 Decaf448 base generator `G`.
    #[must_use]
    pub fn generator() -> Self {
        let mut out = ffi::decaf448_element_t {
            bytes: [0u8; ELEMENT_LEN],
        };
        // SAFETY: `out` is a valid stack `decaf448_element_t`.
        let rc = unsafe { ffi::decaf448_element_generator(&mut out) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Validates and constructs a canonical Decaf448 element from 56 bytes.
    pub fn from_bytes(bytes: [u8; ELEMENT_LEN]) -> Result<Self> {
        let raw = ffi::decaf448_element_t { bytes };
        // SAFETY: `raw` is a valid stack `decaf448_element_t`.
        let rc = unsafe { ffi::decaf448_element_validate(&raw) };
        if rc != ffi::DECAF448_OK {
            return Err(Error::InvalidElement);
        }
        Ok(Self(raw))
    }

    /// Validates and constructs a canonical Decaf448 element from a byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let bytes: [u8; ELEMENT_LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: ELEMENT_LEN,
            actual: slice.len(),
        })?;
        Self::from_bytes(bytes)
    }

    /// Returns true if `self` is the group identity element.
    #[must_use]
    pub fn is_identity(&self) -> bool {
        *self == Self::identity()
    }

    /// Returns the canonical 56-byte RFC 9496 encoding.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; ELEMENT_LEN] {
        self.0.bytes
    }

    /// Borrows the canonical 56-byte RFC 9496 encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ELEMENT_LEN] {
        &self.0.bytes
    }

    /// Computes `scalar * G` in constant time with respect to `scalar`.
    #[must_use]
    pub fn scalar_mul_base(scalar: &Scalar) -> Self {
        let mut out = ffi::decaf448_element_t {
            bytes: [0u8; ELEMENT_LEN],
        };
        // SAFETY: `scalar.0` is a validated canonical scalar; `out` is valid.
        let rc = unsafe { ffi::decaf448_element_scalarmul_base(&mut out, &scalar.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Computes `scalar * self` in constant time with respect to `scalar`.
    #[must_use]
    pub fn scalar_mul(&self, scalar: &Scalar) -> Self {
        let mut out = ffi::decaf448_element_t {
            bytes: [0u8; ELEMENT_LEN],
        };
        // SAFETY: `self.0` and `scalar.0` are validated; `out` is valid.
        let rc = unsafe { ffi::decaf448_element_scalarmul(&mut out, &self.0, &scalar.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Computes `self + rhs` in the Decaf448 group.
    #[must_use]
    pub fn add_elem(&self, rhs: &Self) -> Self {
        let mut out = ffi::decaf448_element_t {
            bytes: [0u8; ELEMENT_LEN],
        };
        // SAFETY: `self.0` and `rhs.0` are validated elements; `out` is valid.
        let rc = unsafe { ffi::decaf448_element_add(&mut out, &self.0, &rhs.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Computes `self - rhs` in the Decaf448 group.
    #[must_use]
    pub fn sub_elem(&self, rhs: &Self) -> Self {
        let mut out = ffi::decaf448_element_t {
            bytes: [0u8; ELEMENT_LEN],
        };
        // SAFETY: `self.0` and `rhs.0` are validated elements; `out` is valid.
        let rc = unsafe { ffi::decaf448_element_sub(&mut out, &self.0, &rhs.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Computes `-self` in the Decaf448 group.
    #[must_use]
    pub fn neg_elem(&self) -> Self {
        let mut out = ffi::decaf448_element_t {
            bytes: [0u8; ELEMENT_LEN],
        };
        // SAFETY: `self.0` is a validated element; `out` is valid.
        let rc = unsafe { ffi::decaf448_element_neg(&mut out, &self.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }
}

impl PartialEq for Element {
    fn eq(&self, other: &Self) -> bool {
        // SAFETY: Both `self.0` and `other.0` are validated canonical encodings.
        unsafe { ffi::decaf448_element_equal(&self.0, &other.0) == ffi::DECAF448_OK }
    }
}

impl Eq for Element {}

impl PartialOrd for Element {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Element {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.0.bytes.cmp(&other.0.bytes)
    }
}

impl core::hash::Hash for Element {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        // Every `Element` is validated as a unique canonical RFC 9496 encoding,
        // so byte hashing is strictly consistent with `PartialEq`.
        self.0.bytes.hash(state);
    }
}

impl fmt::Debug for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Element(")?;
        fmt_hex_lower(&self.0.bytes, f)?;
        f.write_str(")")
    }
}

impl fmt::Display for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::LowerHex for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::UpperHex for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_upper(&self.0.bytes, f)
    }
}

impl FromStr for Element {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes = decode_hex::<ELEMENT_LEN>(s, false)?;
        Self::from_bytes(bytes)
    }
}

impl AsRef<[u8]> for Element {
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl AsRef<[u8; ELEMENT_LEN]> for Element {
    fn as_ref(&self) -> &[u8; ELEMENT_LEN] {
        &self.0.bytes
    }
}

impl From<Element> for [u8; ELEMENT_LEN] {
    fn from(elem: Element) -> Self {
        elem.0.bytes
    }
}

impl TryFrom<[u8; ELEMENT_LEN]> for Element {
    type Error = Error;

    fn try_from(bytes: [u8; ELEMENT_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8]> for Element {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

impl Add for Element {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        self.add_elem(&rhs)
    }
}

impl Add<&Element> for &Element {
    type Output = Element;

    fn add(self, rhs: &Element) -> Element {
        self.add_elem(rhs)
    }
}

impl Sub for Element {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        self.sub_elem(&rhs)
    }
}

impl Sub<&Element> for &Element {
    type Output = Element;

    fn sub(self, rhs: &Element) -> Element {
        self.sub_elem(rhs)
    }
}

impl Neg for Element {
    type Output = Self;

    fn neg(self) -> Self {
        self.neg_elem()
    }
}

impl Neg for &Element {
    type Output = Element;

    fn neg(self) -> Element {
        self.neg_elem()
    }
}

impl Mul<&Scalar> for Element {
    type Output = Element;

    fn mul(self, rhs: &Scalar) -> Element {
        self.scalar_mul(rhs)
    }
}

impl Mul<Scalar> for Element {
    type Output = Element;

    fn mul(self, rhs: Scalar) -> Element {
        self.scalar_mul(&rhs)
    }
}

impl Mul<&Scalar> for &Element {
    type Output = Element;

    fn mul(self, rhs: &Scalar) -> Element {
        self.scalar_mul(rhs)
    }
}
