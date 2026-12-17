//! Hedged deterministic SHA-256 Schnorr signatures over Decaf448 (32-byte digests).

use core::{fmt, ptr, str::FromStr};

use schnorr448_ffi as ffi;

use crate::{
    Error, PublicKey, Result, SecretKey,
    decaf448::{ELEMENT_LEN, Element, SCALAR_LEN, Scalar},
    keys::PUBLIC_KEY_LEN,
    util::{decode_hex, fmt_hex_lower, fmt_hex_upper, zeroize},
};

/// Canonical `(R || s)` Schnorr signature length in bytes (`112`).
pub const SIGNATURE_LEN: usize = ffi::SCHNORR448_SIG_LEN;

/// Fixed pre-hashed message digest length in bytes (`32`).
pub const DIGEST_LEN: usize = ffi::SCHNORR448_DIGEST_LEN;

/// Auxiliary randomness length in bytes (`32`).
pub const AUX_RAND_LEN: usize = ffi::SCHNORR448_AUX_RAND_LEN;

/// Fixed 32-byte pre-hashed message digest signed and verified by Schnorr.
pub type Digest = [u8; DIGEST_LEN];

/// Optional 32-byte auxiliary randomness hedging deterministic Schnorr nonce derivation.
pub type AuxRand = [u8; AUX_RAND_LEN];

/// Canonical 112-byte Schnorr signature `(R || s)` over Decaf448.
///
/// Consists of a canonical 56-byte RFC 9496 Decaf448 nonce commitment `R`
/// (`bytes[0..56]`) followed by a canonical 56-byte little-endian scalar `s`
/// strictly in `[0, l - 1]` (`bytes[56..112]`).
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Signature(pub(crate) ffi::schnorr448_sig_t);

impl Signature {
    /// Validates and constructs a canonical 112-byte `(R || s)` Schnorr signature.
    ///
    /// Rejects non-canonical `R` encodings or `s >= l` with [`Error::InvalidSignature`].
    pub fn from_bytes(bytes: [u8; SIGNATURE_LEN]) -> Result<Self> {
        let mut r = ffi::decaf448_element_t {
            bytes: [0u8; ELEMENT_LEN],
        };
        r.bytes.copy_from_slice(&bytes[..ELEMENT_LEN]);

        let mut s = ffi::decaf448_scalar_t {
            bytes: [0u8; SCALAR_LEN],
        };
        s.bytes.copy_from_slice(&bytes[ELEMENT_LEN..]);

        // SAFETY: `r` and `s` are valid stack structs.
        let r_ok = unsafe { ffi::decaf448_element_validate(&r) == ffi::DECAF448_OK };
        // SAFETY: `s` is a valid stack `decaf448_scalar_t`.
        let s_ok = unsafe { ffi::decaf448_scalar_validate(&s) == ffi::DECAF448_OK };

        if !r_ok || !s_ok {
            return Err(Error::InvalidSignature);
        }
        Ok(Self(ffi::schnorr448_sig_t { bytes }))
    }

    /// Validates and constructs a canonical Schnorr signature from a 112-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let bytes: [u8; SIGNATURE_LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: SIGNATURE_LEN,
            actual: slice.len(),
        })?;
        Self::from_bytes(bytes)
    }

    /// Constructs a signature from raw 56-byte `R` and `s` components, validating both.
    pub fn from_components(r: [u8; ELEMENT_LEN], s: [u8; SCALAR_LEN]) -> Result<Self> {
        let mut bytes = [0u8; SIGNATURE_LEN];
        bytes[..ELEMENT_LEN].copy_from_slice(&r);
        bytes[ELEMENT_LEN..].copy_from_slice(&s);
        Self::from_bytes(bytes)
    }

    /// Returns the canonical 112-byte `(R || s)` signature encoding.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        self.0.bytes
    }

    /// Borrows the canonical 112-byte `(R || s)` signature encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0.bytes
    }

    /// Returns the 56-byte canonical nonce commitment `R` (`bytes[0..56]`).
    #[must_use]
    pub fn r_bytes(&self) -> &[u8; ELEMENT_LEN] {
        self.0.bytes[..ELEMENT_LEN]
            .try_into()
            .expect("signature R slice has exact length 56")
    }

    /// Returns the 56-byte canonical response scalar `s` (`bytes[56..112]`).
    #[must_use]
    pub fn s_bytes(&self) -> &[u8; SCALAR_LEN] {
        self.0.bytes[ELEMENT_LEN..]
            .try_into()
            .expect("signature s slice has exact length 56")
    }

    /// Returns the nonce commitment `R` as a validated Decaf448 [`Element`].
    #[must_use]
    pub fn r_element(&self) -> Element {
        Element(ffi::decaf448_element_t {
            bytes: *self.r_bytes(),
        })
    }

    /// Returns the response scalar `s` as a validated [`Scalar`].
    #[must_use]
    pub fn s_scalar(&self) -> Scalar {
        Scalar(ffi::decaf448_scalar_t {
            bytes: *self.s_bytes(),
        })
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signature(")?;
        fmt_hex_lower(&self.0.bytes, f)?;
        f.write_str(")")
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::LowerHex for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::UpperHex for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_upper(&self.0.bytes, f)
    }
}

impl FromStr for Signature {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes = decode_hex::<SIGNATURE_LEN>(s, false)?;
        Self::from_bytes(bytes)
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl AsRef<[u8; SIGNATURE_LEN]> for Signature {
    fn as_ref(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0.bytes
    }
}

impl From<Signature> for [u8; SIGNATURE_LEN] {
    fn from(sig: Signature) -> Self {
        sig.0.bytes
    }
}

impl TryFrom<[u8; SIGNATURE_LEN]> for Signature {
    type Error = Error;

    fn try_from(bytes: [u8; SIGNATURE_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8]> for Signature {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

pub(crate) fn sign_seckey_raw(
    sk: &ffi::decaf448_seckey_t,
    digest: &Digest,
    aux_rand: Option<&AuxRand>,
) -> Result<Signature> {
    let raw_digest = ffi::schnorr448_digest_t { bytes: *digest };
    let mut raw_aux = aux_rand.map(|aux| ffi::schnorr448_aux_rand_t { bytes: *aux });
    let aux_ptr = match &raw_aux {
        Some(a) => ptr::from_ref(a),
        None => ptr::null(),
    };

    let mut out_sig = ffi::schnorr448_sig_t {
        bytes: [0u8; SIGNATURE_LEN],
    };
    // SAFETY: `out_sig`, `sk`, and `raw_digest` are valid structs;
    // `aux_ptr` is either null or points to `raw_aux` for the duration of the call.
    let rc = unsafe { ffi::schnorr448_sign(&mut out_sig, sk, &raw_digest, aux_ptr) };
    if let Some(a) = &mut raw_aux {
        zeroize(&mut a.bytes);
    }

    if rc != ffi::SCHNORR448_OK {
        return Err(Error::from_proto_status(rc, false));
    }
    Ok(Signature(out_sig))
}

/// Produces a 112-byte hedged deterministic Schnorr [`Signature`] over a 32-byte
/// pre-hashed `digest` under `sk`.
///
/// Passing `aux_rand = None` yields the same deterministic signature as
/// `Some(&[0u8; 32])`.
pub fn sign(sk: &SecretKey, digest: &Digest, aux_rand: Option<&AuxRand>) -> Result<Signature> {
    sign_seckey_raw(&sk.0, digest, aux_rand)
}

/// Strictly verifies a 112-byte `(R || s)` Schnorr [`Signature`] over a 32-byte
/// `digest` against [`PublicKey`] `pk`.
pub fn verify(pk: &PublicKey, digest: &Digest, sig: &Signature) -> Result<()> {
    let raw_digest = ffi::schnorr448_digest_t { bytes: *digest };
    // SAFETY: `pk.0`, `raw_digest`, and `sig.0` are valid stack structs.
    let rc = unsafe { ffi::schnorr448_verify(&pk.0, &raw_digest, &sig.0) };
    if rc != ffi::SCHNORR448_OK {
        return Err(Error::from_proto_status(rc, true));
    }
    Ok(())
}

/// Verifies raw unparsed public key (`56` B) and signature (`112` B) byte arrays
/// over a 32-byte `digest` in a single C ABI call.
///
/// Returns [`Error::InvalidPublicKey`] if `pk` is non-canonical or identity,
/// [`Error::InvalidSignature`] if `R` is non-canonical or `s >= l`, or
/// [`Error::VerificationFailed`] if `s * G != R + e * P`.
pub fn verify_raw(
    pk: &[u8; PUBLIC_KEY_LEN],
    digest: &Digest,
    sig: &[u8; SIGNATURE_LEN],
) -> Result<()> {
    let raw_pk = ffi::decaf448_pubkey_t { bytes: *pk };
    let raw_digest = ffi::schnorr448_digest_t { bytes: *digest };
    let raw_sig = ffi::schnorr448_sig_t { bytes: *sig };
    // SAFETY: `raw_pk`, `raw_digest`, and `raw_sig` are valid stack structs.
    let rc = unsafe { ffi::schnorr448_verify(&raw_pk, &raw_digest, &raw_sig) };
    if rc != ffi::SCHNORR448_OK {
        return Err(Error::from_proto_status(rc, true));
    }
    Ok(())
}
