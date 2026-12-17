//! Decaf448 secret keys, public keys, keypairs, and homomorphic additive tweaks.

use core::{fmt, str::FromStr};

use schnorr448_ffi as ffi;

use crate::{
    AuxRand, Digest, Error, Result, Signature,
    decaf448::{Element, Scalar, WideScalar},
    schnorr,
    util::{ct_eq, decode_hex, fmt_hex_lower, fmt_hex_upper, zeroize},
};

/// Canonical encoded Decaf448 secret key length in bytes (`56`).
pub const SECRET_KEY_LEN: usize = ffi::DECAF448_SCALAR_LEN;

/// Canonical encoded Decaf448 public key length in bytes (`56`).
pub const PUBLIC_KEY_LEN: usize = ffi::DECAF448_PUBKEY_LEN;

/// Canonical encoded Decaf448 additive tweak length in bytes (`56`).
pub const TWEAK_LEN: usize = ffi::DECAF448_SCALAR_LEN;

/// Canonical 56-byte additive tweak scalar in `[0, l - 1]`.
///
/// Unlike [`SecretKey`], a [`Tweak`] may equal `0` (representing the identity
/// no-op tweak). Secret tweak bytes are wiped on [`Drop`] and redacted in
/// [`fmt::Debug`].
#[repr(transparent)]
#[derive(Clone)]
pub struct Tweak(pub(crate) ffi::decaf448_tweak_t);

impl Tweak {
    /// Returns the zero tweak (`0`), which leaves keys unchanged under additive tweaking.
    #[must_use]
    pub const fn zero() -> Self {
        Self(ffi::decaf448_tweak_t {
            bytes: [0u8; TWEAK_LEN],
        })
    }

    /// Validates and constructs a canonical tweak in `[0, l - 1]` from 56 little-endian bytes.
    pub fn from_bytes(mut bytes: [u8; TWEAK_LEN]) -> Result<Self> {
        let mut raw = ffi::decaf448_tweak_t { bytes };
        zeroize(&mut bytes);
        let as_scalar = ffi::decaf448_scalar_t { bytes: raw.bytes };
        // SAFETY: `as_scalar` is a valid stack `decaf448_scalar_t`.
        let rc = unsafe { ffi::decaf448_scalar_validate(&as_scalar) };
        let mut wipe_scalar = as_scalar;
        zeroize(&mut wipe_scalar.bytes);
        if rc != ffi::DECAF448_OK {
            zeroize(&mut raw.bytes);
            return Err(Error::InvalidTweak);
        }
        Ok(Self(raw))
    }

    /// Validates and constructs a canonical tweak from a 56-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        if slice.len() != TWEAK_LEN {
            return Err(Error::InvalidLength {
                expected: TWEAK_LEN,
                actual: slice.len(),
            });
        }
        let mut buf = [0u8; TWEAK_LEN];
        buf.copy_from_slice(slice);
        Self::from_bytes(buf)
    }

    /// Derives a canonical tweak by reducing 112 little-endian bytes modulo `l`.
    #[must_use]
    pub fn from_wide_bytes(wide: WideScalar) -> Self {
        let scalar = Scalar::from_wide_bytes(wide);
        Self::from_scalar(&scalar)
    }

    /// Converts a canonical [`Scalar`] into a [`Tweak`].
    #[must_use]
    pub fn from_scalar(scalar: &Scalar) -> Self {
        Self(ffi::decaf448_tweak_t {
            bytes: scalar.to_bytes(),
        })
    }

    /// Converts this [`Tweak`] into a [`Scalar`].
    #[must_use]
    pub fn to_scalar(&self) -> Scalar {
        Scalar(ffi::decaf448_scalar_t {
            bytes: self.0.bytes,
        })
    }

    /// Returns a copy of the canonical 56-byte little-endian tweak encoding.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; TWEAK_LEN] {
        self.0.bytes
    }

    /// Borrows the canonical 56-byte little-endian tweak encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; TWEAK_LEN] {
        &self.0.bytes
    }
}

impl Drop for Tweak {
    fn drop(&mut self) {
        zeroize(&mut self.0.bytes);
    }
}

impl fmt::Debug for Tweak {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tweak([REDACTED])")
    }
}

impl PartialEq for Tweak {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0.bytes, &other.0.bytes)
    }
}

impl Eq for Tweak {}

impl From<&Scalar> for Tweak {
    fn from(scalar: &Scalar) -> Self {
        Self::from_scalar(scalar)
    }
}

impl TryFrom<[u8; TWEAK_LEN]> for Tweak {
    type Error = Error;

    fn try_from(bytes: [u8; TWEAK_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8]> for Tweak {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

impl FromStr for Tweak {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes = decode_hex::<TWEAK_LEN>(s, true)?;
        Self::from_bytes(bytes)
    }
}

/// Canonical 56-byte Decaf448 secret key encoding a non-zero scalar strictly in `[1, l - 1]`.
///
/// Key material is automatically wiped via [`zeroize`] on [`Drop`], compared in
/// constant time, and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct SecretKey(pub(crate) ffi::decaf448_seckey_t);

impl SecretKey {
    /// Validates and constructs a secret key from 56 little-endian bytes.
    ///
    /// Rejects `0` and values `>= l` with [`Error::InvalidSecretKey`].
    pub fn from_bytes(mut bytes: [u8; SECRET_KEY_LEN]) -> Result<Self> {
        let mut raw = ffi::decaf448_seckey_t { bytes };
        zeroize(&mut bytes);
        // SAFETY: `raw` is a valid stack `decaf448_seckey_t`.
        let rc = unsafe { ffi::decaf448_seckey_validate(&raw) };
        if rc != ffi::DECAF448_OK {
            zeroize(&mut raw.bytes);
            return Err(Error::InvalidSecretKey);
        }
        Ok(Self(raw))
    }

    /// Validates and constructs a secret key from a 56-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        if slice.len() != SECRET_KEY_LEN {
            return Err(Error::InvalidLength {
                expected: SECRET_KEY_LEN,
                actual: slice.len(),
            });
        }
        let mut buf = [0u8; SECRET_KEY_LEN];
        buf.copy_from_slice(slice);
        Self::from_bytes(buf)
    }

    /// Constructs a [`SecretKey`] from a non-zero [`Scalar`], rejecting `0` with
    /// [`Error::InvalidSecretKey`].
    pub fn from_scalar(scalar: &Scalar) -> Result<Self> {
        Self::from_bytes(scalar.to_bytes())
    }

    /// Returns this secret key as a canonical [`Scalar`].
    #[must_use]
    pub fn to_scalar(&self) -> Scalar {
        Scalar(ffi::decaf448_scalar_t {
            bytes: self.0.bytes,
        })
    }

    /// Returns a copy of the 56-byte little-endian secret key encoding.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SECRET_KEY_LEN] {
        self.0.bytes
    }

    /// Borrows the 56-byte little-endian secret key encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_LEN] {
        &self.0.bytes
    }

    /// Derives the corresponding canonical Decaf448 [`PublicKey`] (`self * G`) in constant time.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_secret_key(self)
    }

    /// Bundles this secret key together with its precomputed [`PublicKey`].
    #[must_use]
    pub fn keypair(&self) -> Keypair {
        Keypair::from_secret_key(self.clone())
    }

    /// Computes the additively tweaked secret key `(self + tweak) mod l` in constant time.
    ///
    /// Preserves homomorphism with [`PublicKey::tweak_add`]:
    /// `sk.tweak_add(t)?.public_key() == sk.public_key().tweak_add(t)?`.
    ///
    /// Returns [`Error::DerivationFailed`] if `(self + tweak) mod l == 0`.
    pub fn tweak_add(&self, tweak: &Tweak) -> Result<Self> {
        let mut out = ffi::decaf448_seckey_t {
            bytes: [0u8; SECRET_KEY_LEN],
        };
        // SAFETY: `self.0` and `tweak.0` are validated canonical inputs; `out` is valid.
        let rc = unsafe { ffi::decaf448_seckey_tweak_add(&mut out, &self.0, &tweak.0) };
        if rc != ffi::DECAF448_OK {
            zeroize(&mut out.bytes);
            // Both `self` and `tweak` are already canonical, so `ERR_INVALID_KEY`
            // occurs strictly when `(sk + tweak) mod l == 0`.
            return Err(match rc {
                ffi::DECAF448_ERR_INVALID_KEY => Error::DerivationFailed,
                other => Error::from_proto_status(other, false),
            });
        }
        Ok(Self(out))
    }

    /// Signs a 32-byte pre-hashed `digest` using hedged deterministic Schnorr signing.
    ///
    /// Passing `aux_rand = None` behaves identically to `Some(&[0u8; 32])` along a
    /// branchless path and produces strictly deterministic signatures.
    pub fn sign(&self, digest: &Digest, aux_rand: Option<&AuxRand>) -> Result<Signature> {
        schnorr::sign(self, digest, aux_rand)
    }

    /// Signs a 32-byte `digest` deterministically (`aux_rand = None`).
    pub fn sign_deterministic(&self, digest: &Digest) -> Result<Signature> {
        schnorr::sign(self, digest, None)
    }

    /// Signs a 32-byte `digest` hedged with 32 bytes of auxiliary randomness `aux_rand`.
    pub fn sign_hedged(&self, digest: &Digest, aux_rand: &AuxRand) -> Result<Signature> {
        schnorr::sign(self, digest, Some(aux_rand))
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        zeroize(&mut self.0.bytes);
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0.bytes, &other.0.bytes)
    }
}

impl Eq for SecretKey {}

impl TryFrom<[u8; SECRET_KEY_LEN]> for SecretKey {
    type Error = Error;

    fn try_from(bytes: [u8; SECRET_KEY_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8]> for SecretKey {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

impl FromStr for SecretKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes = decode_hex::<SECRET_KEY_LEN>(s, true)?;
        Self::from_bytes(bytes)
    }
}

/// Canonical 56-byte RFC 9496 Decaf448 public key encoding a non-identity group element.
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey(pub(crate) ffi::decaf448_pubkey_t);

impl PublicKey {
    /// Derives the canonical public key `sk * G` corresponding to `sk`.
    #[must_use]
    pub fn from_secret_key(sk: &SecretKey) -> Self {
        let mut out = ffi::decaf448_pubkey_t {
            bytes: [0u8; PUBLIC_KEY_LEN],
        };
        // SAFETY: `sk.0` is guaranteed canonical in `[1, l - 1]`; `out` is valid.
        let rc = unsafe { ffi::decaf448_pubkey_from_seckey(&mut out, &sk.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Validates and constructs a public key from 56 canonical RFC 9496 bytes.
    ///
    /// Rejects non-canonical field elements (`>= p`), negative elements (`LSB == 1`),
    /// non-square encodings, and the identity element (`00..00`) with
    /// [`Error::InvalidPublicKey`].
    pub fn from_bytes(bytes: [u8; PUBLIC_KEY_LEN]) -> Result<Self> {
        let raw = ffi::decaf448_pubkey_t { bytes };
        // SAFETY: `raw` is a valid stack `decaf448_pubkey_t`.
        let rc = unsafe { ffi::decaf448_pubkey_validate(&raw) };
        if rc != ffi::DECAF448_OK {
            return Err(Error::InvalidPublicKey);
        }
        Ok(Self(raw))
    }

    /// Validates and constructs a public key from a 56-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let bytes: [u8; PUBLIC_KEY_LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: PUBLIC_KEY_LEN,
            actual: slice.len(),
        })?;
        Self::from_bytes(bytes)
    }

    /// Converts a non-identity [`Element`] into a [`PublicKey`], rejecting the identity
    /// element with [`Error::InvalidPublicKey`].
    pub fn try_from_element(elem: Element) -> Result<Self> {
        Self::from_bytes(elem.to_bytes())
    }

    /// Converts this public key into its underlying Decaf448 group [`Element`].
    #[must_use]
    pub const fn to_element(&self) -> Element {
        Element(ffi::decaf448_element_t {
            bytes: self.0.bytes,
        })
    }

    /// Returns the canonical 56-byte RFC 9496 public key encoding.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.bytes
    }

    /// Borrows the canonical 56-byte RFC 9496 public key encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0.bytes
    }

    /// Computes the additively tweaked public key `self + tweak * G` in constant time
    /// with respect to `tweak`.
    ///
    /// Returns [`Error::DerivationFailed`] if the tweaked result cancels to the
    /// group identity element.
    pub fn tweak_add(&self, tweak: &Tweak) -> Result<Self> {
        let mut out = ffi::decaf448_pubkey_t {
            bytes: [0u8; PUBLIC_KEY_LEN],
        };
        // SAFETY: `self.0` and `tweak.0` are validated canonical inputs; `out` is valid.
        let rc = unsafe { ffi::decaf448_pubkey_tweak_add(&mut out, &self.0, &tweak.0) };
        if rc != ffi::DECAF448_OK {
            return Err(match rc {
                ffi::DECAF448_ERR_INVALID_KEY => Error::DerivationFailed,
                other => Error::from_proto_status(other, true),
            });
        }
        Ok(Self(out))
    }

    /// Strictly verifies a 112-byte Schnorr [`Signature`] over a 32-byte `digest`.
    pub fn verify(&self, digest: &Digest, signature: &Signature) -> Result<()> {
        schnorr::verify(self, digest, signature)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKey(")?;
        fmt_hex_lower(&self.0.bytes, f)?;
        f.write_str(")")
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::LowerHex for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::UpperHex for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_upper(&self.0.bytes, f)
    }
}

impl FromStr for PublicKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes = decode_hex::<PUBLIC_KEY_LEN>(s, false)?;
        Self::from_bytes(bytes)
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl AsRef<[u8; PUBLIC_KEY_LEN]> for PublicKey {
    fn as_ref(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0.bytes
    }
}

impl From<&SecretKey> for PublicKey {
    fn from(sk: &SecretKey) -> Self {
        sk.public_key()
    }
}

impl From<PublicKey> for [u8; PUBLIC_KEY_LEN] {
    fn from(pk: PublicKey) -> Self {
        pk.0.bytes
    }
}

impl TryFrom<[u8; PUBLIC_KEY_LEN]> for PublicKey {
    type Error = Error;

    fn try_from(bytes: [u8; PUBLIC_KEY_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8]> for PublicKey {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

impl TryFrom<Element> for PublicKey {
    type Error = Error;

    fn try_from(elem: Element) -> Result<Self> {
        Self::try_from_element(elem)
    }
}

/// Paired Decaf448 [`SecretKey`] and precomputed [`PublicKey`].
#[derive(Clone, PartialEq, Eq)]
pub struct Keypair {
    secret: SecretKey,
    public: PublicKey,
}

impl Keypair {
    /// Constructs a keypair from a validated [`SecretKey`].
    #[must_use]
    pub fn from_secret_key(secret: SecretKey) -> Self {
        let public = secret.public_key();
        Self { secret, public }
    }

    /// Validates 56 secret key bytes and derives the paired [`PublicKey`].
    pub fn from_bytes(bytes: [u8; SECRET_KEY_LEN]) -> Result<Self> {
        Ok(Self::from_secret_key(SecretKey::from_bytes(bytes)?))
    }

    /// Validates a 56-byte secret key slice and derives the paired [`PublicKey`].
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        Ok(Self::from_secret_key(SecretKey::from_slice(slice)?))
    }

    /// Borrows the secret key.
    #[must_use]
    pub const fn secret_key(&self) -> &SecretKey {
        &self.secret
    }

    /// Borrows the public key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Additively tweaks the keypair by `tweak`.
    pub fn tweak_add(&self, tweak: &Tweak) -> Result<Self> {
        Ok(Self::from_secret_key(self.secret.tweak_add(tweak)?))
    }

    /// Signs a 32-byte `digest` with optional 32-byte auxiliary randomness `aux_rand`.
    pub fn sign(&self, digest: &Digest, aux_rand: Option<&AuxRand>) -> Result<Signature> {
        self.secret.sign(digest, aux_rand)
    }

    /// Signs a 32-byte `digest` deterministically (`aux_rand = None`).
    pub fn sign_deterministic(&self, digest: &Digest) -> Result<Signature> {
        self.secret.sign_deterministic(digest)
    }

    /// Signs a 32-byte `digest` hedged with `aux_rand`.
    pub fn sign_hedged(&self, digest: &Digest, aux_rand: &AuxRand) -> Result<Signature> {
        self.secret.sign_hedged(digest, aux_rand)
    }

    /// Verifies a Schnorr `signature` over `digest` against this keypair's public key.
    pub fn verify(&self, digest: &Digest, signature: &Signature) -> Result<()> {
        self.public.verify(digest, signature)
    }
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keypair")
            .field("secret", &self.secret)
            .field("public", &self.public)
            .finish()
    }
}

impl From<SecretKey> for Keypair {
    fn from(secret: SecretKey) -> Self {
        Self::from_secret_key(secret)
    }
}
