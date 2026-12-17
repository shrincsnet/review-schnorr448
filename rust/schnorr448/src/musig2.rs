//! **MuSig2*** ($n$-of-$n$ two-round Schnorr multi-signatures modeled on BIP-0327)
//! over the RFC 9496 **Decaf448** prime-order elliptic curve group.
//!
//! Aggregated MuSig2* signatures use the same 112-byte [`Signature`] format as
//! single-signer signatures. Verify the result with [`crate::verify`] or
//! [`PublicKey::verify`].
//!
//! Build [`KeyAggContext`] locally from the agreed ordered signer list and
//! tweaks; never accept a serialized context or session from an untrusted party.
//! Callers check membership and match each signer to its nonce and partial
//! signature.
//!
//! # Nonce Safety
//!
//! [`SecNonce`] is **linear (move-only)**: it implements neither [`Copy`] nor
//! [`Clone`], is consumed by value in [`Session::partial_sign`], and is
//! unconditionally zeroized via `decaf448_zeroize` both inside C and on [`Drop`].
//! This prevents accidental secret-nonce reuse at compile time.

use core::{
    fmt,
    mem::{align_of, size_of},
    ptr,
    str::FromStr,
};

use schnorr448_ffi as ffi;

use crate::{
    AuxRand, Digest, Error, PublicKey, Result, SecretKey, Signature, Tweak,
    decaf448::{ELEMENT_LEN, SCALAR_LEN},
    keys::{PUBLIC_KEY_LEN, TWEAK_LEN},
    schnorr::SIGNATURE_LEN,
    util::{decode_hex, fmt_hex_lower, fmt_hex_upper, zeroize},
};

/// Caller-supplied fresh MuSig2* session randomness length in bytes (`32`).
pub const SESSION_RAND_LEN: usize = ffi::SCHNORR448_MUSIG2_SESSION_RAND_LEN;
/// Single-use MuSig2* secret nonce length in bytes (`168`).
pub const SECNONCE_LEN: usize = ffi::SCHNORR448_MUSIG2_SECNONCE_LEN;
/// Individual signer MuSig2* public nonce length in bytes (`112`).
pub const PUBNONCE_LEN: usize = ffi::SCHNORR448_MUSIG2_PUBNONCE_LEN;
/// Aggregated MuSig2* public nonce length in bytes (`112`).
pub const AGGNONCE_LEN: usize = ffi::SCHNORR448_MUSIG2_AGGNONCE_LEN;
/// MuSig2* partial signature scalar length in bytes (`56`).
pub const PARTIAL_SIG_LEN: usize = ffi::SCHNORR448_MUSIG2_PSIG_LEN;
/// Cached MuSig2* key-aggregation context length in bytes (`200`).
pub const KEYAGG_CTX_LEN: usize = ffi::SCHNORR448_MUSIG2_KEYAGG_CTX_LEN;
/// Cached MuSig2* signing session length in bytes (`368`).
pub const SESSION_LEN: usize = ffi::SCHNORR448_MUSIG2_SESSION_LEN;

/// Caller-supplied 32-byte fresh session randomness for [`nonce_gen`].
pub type SessionRand = [u8; SESSION_RAND_LEN];

/// Single-use MuSig2* secret nonce `(k1, k2, pk)` bound to a signer's public key.
///
/// This type intentionally does **not** implement [`Copy`] or [`Clone`]: it is
/// consumed by value in [`Session::partial_sign`] and unconditionally wiped via
/// `decaf448_zeroize` on use and on [`Drop`]. [`fmt::Debug`] redacts all bytes.
///
/// A signing attempt consumes the nonce even when the call returns an error.
///
/// ```compile_fail,E0382
/// use schnorr448::{SecNonce, SecretKey, Session};
///
/// fn use_once(session: &Session, nonce: SecNonce, key: &SecretKey) {
///     let _ = session.partial_sign(nonce, key);
///     let _ = session.partial_sign(nonce, key); // nonce has moved
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn require_clone<T: Clone>() {}
/// require_clone::<schnorr448::SecNonce>();
/// ```
#[repr(transparent)]
pub struct SecNonce(pub(crate) ffi::schnorr448_musig2_secnonce_t);

impl SecNonce {
    /// Returns the signer [`PublicKey`] bound to this secret nonce at generation time.
    #[must_use]
    pub const fn public_key(&self) -> PublicKey {
        PublicKey(self.0.pk)
    }
}

impl Drop for SecNonce {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a contiguous 168-byte `#[repr(C)]` struct.
        unsafe {
            ffi::decaf448_zeroize(
                (&raw mut self.0).cast(),
                size_of::<ffi::schnorr448_musig2_secnonce_t>(),
            );
        }
    }
}

impl fmt::Debug for SecNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecNonce([REDACTED])")
    }
}

/// Individual signer 112-byte MuSig2* public nonce `R1 || R2`.
///
/// Both `R1` (`bytes[0..56]`) and `R2` (`bytes[56..112]`) are validated canonical
/// non-identity RFC 9496 Decaf448 elements.
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PubNonce(pub(crate) ffi::schnorr448_musig2_pubnonce_t);

impl PubNonce {
    /// Validates and constructs a [`PubNonce`] from 112 bytes (`R1 || R2`).
    ///
    /// Rejects non-canonical encodings or identity components with [`Error::InvalidNonce`].
    pub fn from_bytes(bytes: [u8; PUBNONCE_LEN]) -> Result<Self> {
        let mut r1 = ffi::decaf448_pubkey_t {
            bytes: [0u8; PUBLIC_KEY_LEN],
        };
        let mut r2 = ffi::decaf448_pubkey_t {
            bytes: [0u8; PUBLIC_KEY_LEN],
        };
        r1.bytes.copy_from_slice(&bytes[..PUBLIC_KEY_LEN]);
        r2.bytes.copy_from_slice(&bytes[PUBLIC_KEY_LEN..]);
        // SAFETY: `r1` and `r2` are valid stack `decaf448_pubkey_t` structs.
        let r1_ok = unsafe { ffi::decaf448_pubkey_validate(&r1) == ffi::DECAF448_OK };
        let r2_ok = unsafe { ffi::decaf448_pubkey_validate(&r2) == ffi::DECAF448_OK };
        if !r1_ok || !r2_ok {
            return Err(Error::InvalidNonce);
        }
        Ok(Self(ffi::schnorr448_musig2_pubnonce_t { bytes }))
    }

    /// Validates and constructs a [`PubNonce`] from a 112-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let bytes: [u8; PUBNONCE_LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: PUBNONCE_LEN,
            actual: slice.len(),
        })?;
        Self::from_bytes(bytes)
    }

    /// Returns the canonical 112-byte `(R1 || R2)` encoding.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; PUBNONCE_LEN] {
        self.0.bytes
    }

    /// Borrows the canonical 112-byte `(R1 || R2)` encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PUBNONCE_LEN] {
        &self.0.bytes
    }
}

impl fmt::Debug for PubNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PubNonce(")?;
        fmt_hex_lower(&self.0.bytes, f)?;
        f.write_str(")")
    }
}

impl fmt::Display for PubNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::LowerHex for PubNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::UpperHex for PubNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_upper(&self.0.bytes, f)
    }
}

impl FromStr for PubNonce {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_bytes(decode_hex::<PUBNONCE_LEN>(s, false)?)
    }
}

impl AsRef<[u8]> for PubNonce {
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl AsRef<[u8; PUBNONCE_LEN]> for PubNonce {
    fn as_ref(&self) -> &[u8; PUBNONCE_LEN] {
        &self.0.bytes
    }
}

impl From<PubNonce> for [u8; PUBNONCE_LEN] {
    fn from(pn: PubNonce) -> Self {
        pn.0.bytes
    }
}

impl TryFrom<[u8; PUBNONCE_LEN]> for PubNonce {
    type Error = Error;

    fn try_from(bytes: [u8; PUBNONCE_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8]> for PubNonce {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

/// Aggregated 112-byte MuSig2* public nonce `R1 || R2`.
///
/// Per BIP-0327 (`cbytes_ext` / `cpoint_ext`), either component may be the
/// canonical identity element (`[0u8; 56]`); non-canonical encodings are rejected.
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AggNonce(pub(crate) ffi::schnorr448_musig2_aggnonce_t);

impl AggNonce {
    /// Validates and constructs an [`AggNonce`] from 112 bytes (`R1 || R2`),
    /// permitting canonical identity components (`[0u8; 56]`) per BIP-0327.
    ///
    /// Rejects non-canonical element encodings with [`Error::InvalidNonce`].
    pub fn from_bytes(bytes: [u8; AGGNONCE_LEN]) -> Result<Self> {
        let mut r1 = ffi::decaf448_element_t {
            bytes: [0u8; ELEMENT_LEN],
        };
        let mut r2 = ffi::decaf448_element_t {
            bytes: [0u8; ELEMENT_LEN],
        };
        r1.bytes.copy_from_slice(&bytes[..ELEMENT_LEN]);
        r2.bytes.copy_from_slice(&bytes[ELEMENT_LEN..]);
        // SAFETY: `r1` and `r2` are valid stack `decaf448_element_t` structs.
        let r1_ok = unsafe { ffi::decaf448_element_validate(&r1) == ffi::DECAF448_OK };
        let r2_ok = unsafe { ffi::decaf448_element_validate(&r2) == ffi::DECAF448_OK };
        if !r1_ok || !r2_ok {
            return Err(Error::InvalidNonce);
        }
        Ok(Self(ffi::schnorr448_musig2_aggnonce_t { bytes }))
    }

    /// Validates and constructs an [`AggNonce`] from a 112-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let bytes: [u8; AGGNONCE_LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: AGGNONCE_LEN,
            actual: slice.len(),
        })?;
        Self::from_bytes(bytes)
    }

    /// Returns the canonical 112-byte `(R1 || R2)` encoding.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; AGGNONCE_LEN] {
        self.0.bytes
    }

    /// Borrows the canonical 112-byte `(R1 || R2)` encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; AGGNONCE_LEN] {
        &self.0.bytes
    }
}

impl fmt::Debug for AggNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AggNonce(")?;
        fmt_hex_lower(&self.0.bytes, f)?;
        f.write_str(")")
    }
}

impl fmt::Display for AggNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::LowerHex for AggNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::UpperHex for AggNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_upper(&self.0.bytes, f)
    }
}

impl FromStr for AggNonce {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_bytes(decode_hex::<AGGNONCE_LEN>(s, false)?)
    }
}

impl AsRef<[u8]> for AggNonce {
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl AsRef<[u8; AGGNONCE_LEN]> for AggNonce {
    fn as_ref(&self) -> &[u8; AGGNONCE_LEN] {
        &self.0.bytes
    }
}

impl From<AggNonce> for [u8; AGGNONCE_LEN] {
    fn from(an: AggNonce) -> Self {
        an.0.bytes
    }
}

impl TryFrom<[u8; AGGNONCE_LEN]> for AggNonce {
    type Error = Error;

    fn try_from(bytes: [u8; AGGNONCE_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8]> for AggNonce {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

/// Canonical 56-byte MuSig2* partial signature scalar `s_i` strictly in `[0, l - 1]`.
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PartialSignature(pub(crate) ffi::schnorr448_musig2_psig_t);

impl PartialSignature {
    /// Validates and constructs a [`PartialSignature`] from 56 little-endian bytes.
    ///
    /// Rejects non-canonical scalars (`>= l`) with [`Error::InvalidPartialSig`].
    pub fn from_bytes(bytes: [u8; PARTIAL_SIG_LEN]) -> Result<Self> {
        let s = ffi::decaf448_scalar_t { bytes };
        // SAFETY: `s` is a valid stack `decaf448_scalar_t`.
        let ok = unsafe { ffi::decaf448_scalar_validate(&s) == ffi::DECAF448_OK };
        if !ok {
            return Err(Error::InvalidPartialSig);
        }
        Ok(Self(ffi::schnorr448_musig2_psig_t { bytes }))
    }

    /// Validates and constructs a [`PartialSignature`] from a 56-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let bytes: [u8; PARTIAL_SIG_LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: PARTIAL_SIG_LEN,
            actual: slice.len(),
        })?;
        Self::from_bytes(bytes)
    }

    /// Returns the canonical 56-byte little-endian scalar encoding.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; PARTIAL_SIG_LEN] {
        self.0.bytes
    }

    /// Borrows the canonical 56-byte little-endian scalar encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PARTIAL_SIG_LEN] {
        &self.0.bytes
    }
}

impl fmt::Debug for PartialSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PartialSignature(")?;
        fmt_hex_lower(&self.0.bytes, f)?;
        f.write_str(")")
    }
}

impl fmt::Display for PartialSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::LowerHex for PartialSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::UpperHex for PartialSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_upper(&self.0.bytes, f)
    }
}

impl FromStr for PartialSignature {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_bytes(decode_hex::<PARTIAL_SIG_LEN>(s, false)?)
    }
}

impl AsRef<[u8]> for PartialSignature {
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl AsRef<[u8; PARTIAL_SIG_LEN]> for PartialSignature {
    fn as_ref(&self) -> &[u8; PARTIAL_SIG_LEN] {
        &self.0.bytes
    }
}

impl From<PartialSignature> for [u8; PARTIAL_SIG_LEN] {
    fn from(psig: PartialSignature) -> Self {
        psig.0.bytes
    }
}

impl TryFrom<[u8; PARTIAL_SIG_LEN]> for PartialSignature {
    type Error = Error;

    fn try_from(bytes: [u8; PARTIAL_SIG_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8]> for PartialSignature {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

/// Cached 200-byte MuSig2* key-aggregation context.
///
/// Stores the (possibly tweaked) aggregate public key `Q`, accumulated additive
/// tweak scalar `tacc`, participant public-key list hash `L`, and second distinct
/// participant key sentinel.
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
pub struct KeyAggContext(pub(crate) ffi::schnorr448_musig2_keyagg_ctx_t);

impl KeyAggContext {
    /// Non-interactively aggregates `pubkeys` into a [`KeyAggContext`] using the
    /// MuSig2* second-distinct-key optimization (`a_i = 1`).
    ///
    /// Duplicate keys are supported per BIP-0327. Output depends on the order of
    /// `pubkeys` — call [`sort_pubkeys`] beforehand for canonical order-independent
    /// aggregation.
    pub fn aggregate(pubkeys: &[PublicKey]) -> Result<Self> {
        key_agg(pubkeys)
    }

    /// Applies a plain additive [`Tweak`] (`Q' = Q + t * G`, `tacc' = (tacc + t) mod l`),
    /// returning the updated [`KeyAggContext`].
    ///
    /// Supports arbitrary-length tweak chains, including multi-level non-hardened BIP-32
    /// tweaks from [`crate::ExtendedPublicKey::derive_child_with_tweak`].
    ///
    /// Returns [`Error::DerivationFailed`] if `Q + t * G` cancels to the identity element.
    pub fn apply_tweak(&self, tweak: &Tweak) -> Result<Self> {
        let mut out = ffi::schnorr448_musig2_keyagg_ctx_t {
            agg_pubkey: ffi::decaf448_pubkey_t {
                bytes: [0u8; PUBLIC_KEY_LEN],
            },
            tweak_acc: ffi::decaf448_tweak_t {
                bytes: [0u8; TWEAK_LEN],
            },
            keyagg_list_hash: [0u8; 32],
            second_key: [0u8; PUBLIC_KEY_LEN],
        };
        // SAFETY: `self.0` and `tweak.0` are validated; `out` is a valid stack struct.
        let rc = unsafe { ffi::schnorr448_musig2_apply_tweak(&mut out, &self.0, &tweak.0) };
        if rc != ffi::SCHNORR448_OK {
            zeroize(&mut out.tweak_acc.bytes);
            return Err(Error::from_proto_status(rc, true));
        }
        Ok(Self(out))
    }

    /// Returns the current (possibly tweaked) aggregate [`PublicKey`] `Q`.
    #[must_use]
    pub const fn aggregate_public_key(&self) -> PublicKey {
        PublicKey(self.0.agg_pubkey)
    }

    /// Returns the accumulated additive [`Tweak`] scalar `tacc` mod `l`.
    #[must_use]
    pub const fn tweak_acc(&self) -> Tweak {
        Tweak(self.0.tweak_acc)
    }

    /// Returns the 32-byte tagged SHA-256 hash `L` of the participant public-key list.
    #[must_use]
    pub const fn keyagg_list_hash(&self) -> &[u8; 32] {
        &self.0.keyagg_list_hash
    }

    /// Initializes a cached MuSig2* signing [`Session`] from this context, `aggnonce`,
    /// and 32-byte `digest`.
    pub fn start_session(&self, aggnonce: &AggNonce, digest: &Digest) -> Result<Session> {
        Session::new(self, aggnonce, digest)
    }

    /// Serializes this context into its canonical 200-byte C ABI representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; KEYAGG_CTX_LEN] {
        let mut out = [0u8; KEYAGG_CTX_LEN];
        out[0..56].copy_from_slice(&self.0.agg_pubkey.bytes);
        out[56..112].copy_from_slice(&self.0.tweak_acc.bytes);
        out[112..144].copy_from_slice(&self.0.keyagg_list_hash);
        out[144..200].copy_from_slice(&self.0.second_key);
        out
    }

    /// Validates and deserializes a [`KeyAggContext`] from its 200-byte C ABI representation.
    ///
    /// Rejects non-canonical encodings with [`Error::InvalidContext`]. This
    /// checks field formats only. Recompute the context from the agreed keys
    /// and tweaks before relying on data received from another party.
    pub fn from_bytes(bytes: [u8; KEYAGG_CTX_LEN]) -> Result<Self> {
        let mut agg_pubkey = ffi::decaf448_pubkey_t {
            bytes: [0u8; PUBLIC_KEY_LEN],
        };
        let mut tweak_acc = ffi::decaf448_tweak_t {
            bytes: [0u8; TWEAK_LEN],
        };
        let mut keyagg_list_hash = [0u8; 32];
        let mut second_key = [0u8; PUBLIC_KEY_LEN];

        agg_pubkey.bytes.copy_from_slice(&bytes[0..56]);
        tweak_acc.bytes.copy_from_slice(&bytes[56..112]);
        keyagg_list_hash.copy_from_slice(&bytes[112..144]);
        second_key.copy_from_slice(&bytes[144..200]);

        let tacc_scalar = ffi::decaf448_scalar_t {
            bytes: tweak_acc.bytes,
        };
        // SAFETY: All inputs are valid stack structs.
        let pk_ok = unsafe { ffi::decaf448_pubkey_validate(&agg_pubkey) == ffi::DECAF448_OK };
        let tacc_ok = unsafe { ffi::decaf448_scalar_validate(&tacc_scalar) == ffi::DECAF448_OK };
        let second_ok = if second_key == [0u8; PUBLIC_KEY_LEN] {
            true
        } else {
            let sk2 = ffi::decaf448_pubkey_t { bytes: second_key };
            // SAFETY: `sk2` is a valid stack `decaf448_pubkey_t`.
            unsafe { ffi::decaf448_pubkey_validate(&sk2) == ffi::DECAF448_OK }
        };
        if !pk_ok || !tacc_ok || !second_ok {
            return Err(Error::InvalidContext);
        }

        Ok(Self(ffi::schnorr448_musig2_keyagg_ctx_t {
            agg_pubkey,
            tweak_acc,
            keyagg_list_hash,
            second_key,
        }))
    }

    /// Validates and deserializes a [`KeyAggContext`] from a 200-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let bytes: [u8; KEYAGG_CTX_LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: KEYAGG_CTX_LEN,
            actual: slice.len(),
        })?;
        Self::from_bytes(bytes)
    }
}

impl fmt::Debug for KeyAggContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyAggContext")
            .field("agg_pubkey", &self.aggregate_public_key())
            .finish_non_exhaustive()
    }
}

/// Cached 368-byte MuSig2* signing session.
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
pub struct Session(pub(crate) ffi::schnorr448_musig2_session_t);

impl Session {
    /// Initializes a cached MuSig2* signing [`Session`] from `ctx`, `aggnonce`, and 32-byte `digest`.
    ///
    /// Substitutes `final_nonce = G` whenever `R1 + b * R2 == identity` per BIP-0327.
    pub fn new(ctx: &KeyAggContext, aggnonce: &AggNonce, digest: &Digest) -> Result<Self> {
        let raw_digest = ffi::schnorr448_digest_t { bytes: *digest };
        let mut out = ffi::schnorr448_musig2_session_t {
            keyagg_ctx: ctx.0,
            nonce_coeff: ffi::decaf448_scalar_t {
                bytes: [0u8; SCALAR_LEN],
            },
            final_nonce: ffi::decaf448_pubkey_t {
                bytes: [0u8; PUBLIC_KEY_LEN],
            },
            challenge: ffi::decaf448_scalar_t {
                bytes: [0u8; SCALAR_LEN],
            },
        };
        // SAFETY: `out`, `ctx.0`, `aggnonce.0`, and `raw_digest` are valid stack structs.
        let rc = unsafe {
            ffi::schnorr448_musig2_session_init(&mut out, &ctx.0, &aggnonce.0, &raw_digest)
        };
        if rc != ffi::SCHNORR448_OK {
            return Err(Error::from_proto_status(rc, true));
        }
        Ok(Self(out))
    }

    /// Returns the cached [`KeyAggContext`] bound to this signing session.
    #[must_use]
    pub const fn keyagg_context(&self) -> KeyAggContext {
        KeyAggContext(self.0.keyagg_ctx)
    }

    /// Returns the final effective nonce commitment `R` for this signing session.
    #[must_use]
    pub const fn final_nonce(&self) -> PublicKey {
        PublicKey(self.0.final_nonce)
    }

    /// Produces a 56-byte [`PartialSignature`] for this session, consuming `secnonce` by value.
    ///
    /// Verifies in constant time that `sk.public_key() == secnonce.public_key()`,
    /// unconditionally wipes `secnonce` on both success and error paths, and performs
    /// BIP-0327 footnote-13 fault-detection self-verification before returning.
    pub fn partial_sign(&self, mut secnonce: SecNonce, sk: &SecretKey) -> Result<PartialSignature> {
        let mut out = ffi::schnorr448_musig2_psig_t {
            bytes: [0u8; PARTIAL_SIG_LEN],
        };
        // SAFETY: `out`, `secnonce.0`, `sk.0`, and `self.0` are valid stack structs.
        // `secnonce.0` is unconditionally wiped inside C and again on `Drop`.
        let rc = unsafe {
            ffi::schnorr448_musig2_partial_sign(&mut out, &mut secnonce.0, &sk.0, &self.0)
        };
        drop(secnonce);
        if rc != ffi::SCHNORR448_OK {
            return Err(Error::from_proto_status(rc, false));
        }
        Ok(PartialSignature(out))
    }

    /// Verifies an individual signer's [`PartialSignature`] against their [`PubNonce`] and
    /// [`PublicKey`] for this session (enabling identifiable aborts).
    pub fn partial_verify(
        &self,
        psig: &PartialSignature,
        pubnonce: &PubNonce,
        pk: &PublicKey,
    ) -> Result<()> {
        // SAFETY: `psig.0`, `pubnonce.0`, `pk.0`, and `self.0` are valid stack structs.
        let rc =
            unsafe { ffi::schnorr448_musig2_partial_verify(&psig.0, &pubnonce.0, &pk.0, &self.0) };
        if rc != ffi::SCHNORR448_OK {
            return Err(Error::from_proto_status(rc, true));
        }
        Ok(())
    }

    /// Aggregates `psigs` for this session into a Decaf448 Schnorr [`Signature`].
    /// Check the result with [`crate::verify`].
    ///
    /// Returns [`Error::InvalidSignerCount`] if `psigs` is empty or exceeds `u32::MAX`.
    pub fn aggregate_partial_sigs(&self, psigs: &[PartialSignature]) -> Result<Signature> {
        if psigs.is_empty() {
            return Err(Error::InvalidSignerCount);
        }
        let mut out = ffi::schnorr448_sig_t {
            bytes: [0u8; SIGNATURE_LEN],
        };
        // SAFETY: `PartialSignature` is `#[repr(transparent)]` over `schnorr448_musig2_psig_t`,
        // `psigs` is non-empty, and `out`/`self.0` are valid stack structs.
        let rc = unsafe {
            ffi::schnorr448_musig2_partial_sig_agg(
                &mut out,
                psigs.as_ptr().cast::<ffi::schnorr448_musig2_psig_t>(),
                psigs.len(),
                &self.0,
            )
        };
        if rc != ffi::SCHNORR448_OK {
            return Err(Error::from_proto_status(rc, true));
        }
        Ok(Signature(out))
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("agg_pubkey", &self.keyagg_context().aggregate_public_key())
            .field("final_nonce", &self.final_nonce())
            .finish_non_exhaustive()
    }
}

/// Optional defense-in-depth inputs bound into [`nonce_gen`]'s transcript.
#[derive(Copy, Clone, Debug, Default)]
pub struct NonceGenOptions<'a> {
    /// Optional signer secret key for hedged nonce generation.
    pub seckey: Option<&'a SecretKey>,
    /// Optional aggregate public key bound into the nonce transcript.
    pub agg_pubkey: Option<&'a PublicKey>,
    /// Optional 32-byte message digest bound into the nonce transcript.
    pub digest: Option<&'a Digest>,
    /// Optional application-specific auxiliary input bytes (`len <= u32::MAX`).
    pub extra_in: Option<&'a [u8]>,
}

/// Sorts `pubkeys` in-place in ascending unsigned lexicographical byte order (BIP-0327 `KeySort`).
///
/// Performs zero heap allocation. Returns [`Error::InvalidSignerCount`] if `pubkeys` is empty
/// or exceeds `u32::MAX`.
pub fn sort_pubkeys(pubkeys: &mut [PublicKey]) -> Result<()> {
    if pubkeys.is_empty() {
        return Err(Error::InvalidSignerCount);
    }
    // SAFETY: `PublicKey` is `#[repr(transparent)]` over `decaf448_pubkey_t`,
    // and `pubkeys` is non-empty.
    let rc = unsafe {
        ffi::schnorr448_musig2_key_sort(
            pubkeys.as_mut_ptr().cast::<ffi::decaf448_pubkey_t>(),
            pubkeys.len(),
        )
    };
    if rc != ffi::SCHNORR448_OK {
        return Err(Error::from_proto_status(rc, true));
    }
    Ok(())
}

/// Non-interactively aggregates `pubkeys` into a cached [`KeyAggContext`].
///
/// Equivalent to [`KeyAggContext::aggregate`].
pub fn key_agg(pubkeys: &[PublicKey]) -> Result<KeyAggContext> {
    if pubkeys.is_empty() {
        return Err(Error::InvalidSignerCount);
    }
    let mut out = ffi::schnorr448_musig2_keyagg_ctx_t {
        agg_pubkey: ffi::decaf448_pubkey_t {
            bytes: [0u8; PUBLIC_KEY_LEN],
        },
        tweak_acc: ffi::decaf448_tweak_t {
            bytes: [0u8; TWEAK_LEN],
        },
        keyagg_list_hash: [0u8; 32],
        second_key: [0u8; PUBLIC_KEY_LEN],
    };
    // SAFETY: `PublicKey` is `#[repr(transparent)]` over `decaf448_pubkey_t`,
    // `pubkeys` is non-empty, and `out` is a valid stack struct.
    let rc = unsafe {
        ffi::schnorr448_musig2_key_agg(
            &mut out,
            pubkeys.as_ptr().cast::<ffi::decaf448_pubkey_t>(),
            pubkeys.len(),
        )
    };
    if rc != ffi::SCHNORR448_OK {
        return Err(Error::from_proto_status(rc, true));
    }
    Ok(KeyAggContext(out))
}

/// Generates a fresh single-use MuSig2* `(SecNonce, PubNonce)` pair bound to `pk`
/// from caller-supplied 32-byte fresh `session_rand` and optional defense-in-depth `opts`.
pub fn nonce_gen(
    session_rand: &SessionRand,
    pk: &PublicKey,
    opts: NonceGenOptions<'_>,
) -> Result<(SecNonce, PubNonce)> {
    let mut raw_rand = ffi::schnorr448_musig2_session_rand_t {
        bytes: *session_rand,
    };
    let sk_ptr = match opts.seckey {
        Some(sk) => ptr::from_ref(&sk.0),
        None => ptr::null(),
    };
    let aggpk_ptr = match opts.agg_pubkey {
        Some(aggpk) => ptr::from_ref(&aggpk.0),
        None => ptr::null(),
    };
    let raw_digest = opts.digest.map(|d| ffi::schnorr448_digest_t { bytes: *d });
    let digest_ptr = match &raw_digest {
        Some(d) => ptr::from_ref(d),
        None => ptr::null(),
    };
    let (extra_ptr, extra_len) = match opts.extra_in {
        Some(bytes) if !bytes.is_empty() => (bytes.as_ptr(), bytes.len()),
        _ => (ptr::null(), 0),
    };

    let mut out_sn = ffi::schnorr448_musig2_secnonce_t {
        k1: ffi::decaf448_scalar_t {
            bytes: [0u8; SCALAR_LEN],
        },
        k2: ffi::decaf448_scalar_t {
            bytes: [0u8; SCALAR_LEN],
        },
        pk: ffi::decaf448_pubkey_t {
            bytes: [0u8; PUBLIC_KEY_LEN],
        },
    };
    let mut out_pn = ffi::schnorr448_musig2_pubnonce_t {
        bytes: [0u8; PUBNONCE_LEN],
    };

    // SAFETY: All required pointers point to valid stack structs; optional pointers are
    // either null or valid for the duration of the call (`extra_ptr == null` only when
    // `extra_len == 0`).
    let rc = unsafe {
        ffi::schnorr448_musig2_nonce_gen(
            &mut out_sn,
            &mut out_pn,
            &raw_rand,
            sk_ptr,
            &pk.0,
            aggpk_ptr,
            digest_ptr,
            extra_ptr,
            extra_len,
        )
    };
    zeroize(&mut raw_rand.bytes);

    if rc != ffi::SCHNORR448_OK {
        // SAFETY: `out_sn` is a contiguous 168-byte `#[repr(C)]` struct.
        unsafe {
            ffi::decaf448_zeroize(
                (&raw mut out_sn).cast(),
                size_of::<ffi::schnorr448_musig2_secnonce_t>(),
            );
        }
        return Err(Error::from_proto_status(rc, true));
    }
    Ok((SecNonce(out_sn), PubNonce(out_pn)))
}

/// Generates a deterministic counter-mode MuSig2* `(SecNonce, PubNonce)` pair for
/// RNG-less embedded devices.
///
/// The caller MUST guarantee that `counter` is strictly monotonic and never reused
/// with the same `sk`.
pub fn counter_nonce_gen(
    counter: u64,
    sk: &SecretKey,
    pk: &PublicKey,
    agg_pubkey: Option<&PublicKey>,
    digest: Option<&Digest>,
    extra_in: Option<&[u8]>,
) -> Result<(SecNonce, PubNonce)> {
    let aggpk_ptr = match agg_pubkey {
        Some(aggpk) => ptr::from_ref(&aggpk.0),
        None => ptr::null(),
    };
    let raw_digest = digest.map(|d| ffi::schnorr448_digest_t { bytes: *d });
    let digest_ptr = match &raw_digest {
        Some(d) => ptr::from_ref(d),
        None => ptr::null(),
    };
    let (extra_ptr, extra_len) = match extra_in {
        Some(bytes) if !bytes.is_empty() => (bytes.as_ptr(), bytes.len()),
        _ => (ptr::null(), 0),
    };

    let mut out_sn = ffi::schnorr448_musig2_secnonce_t {
        k1: ffi::decaf448_scalar_t {
            bytes: [0u8; SCALAR_LEN],
        },
        k2: ffi::decaf448_scalar_t {
            bytes: [0u8; SCALAR_LEN],
        },
        pk: ffi::decaf448_pubkey_t {
            bytes: [0u8; PUBLIC_KEY_LEN],
        },
    };
    let mut out_pn = ffi::schnorr448_musig2_pubnonce_t {
        bytes: [0u8; PUBNONCE_LEN],
    };

    // SAFETY: All required pointers point to valid stack structs; optional pointers are
    // either null or valid for the duration of the call (`extra_ptr == null` only when
    // `extra_len == 0`).
    let rc = unsafe {
        ffi::schnorr448_musig2_counter_nonce_gen(
            &mut out_sn,
            &mut out_pn,
            counter,
            &sk.0,
            &pk.0,
            aggpk_ptr,
            digest_ptr,
            extra_ptr,
            extra_len,
        )
    };
    if rc != ffi::SCHNORR448_OK {
        // SAFETY: `out_sn` is a contiguous 168-byte `#[repr(C)]` struct.
        unsafe {
            ffi::decaf448_zeroize(
                (&raw mut out_sn).cast(),
                size_of::<ffi::schnorr448_musig2_secnonce_t>(),
            );
        }
        return Err(Error::from_proto_status(rc, true));
    }
    Ok((SecNonce(out_sn), PubNonce(out_pn)))
}

/// Aggregates `pubnonces` from all participants into a single 112-byte [`AggNonce`].
///
/// Permits identity components in the aggregated result per BIP-0327 `cbytes_ext`.
/// Returns [`Error::InvalidSignerCount`] if `pubnonces` is empty or exceeds `u32::MAX`.
pub fn nonce_agg(pubnonces: &[PubNonce]) -> Result<AggNonce> {
    if pubnonces.is_empty() {
        return Err(Error::InvalidSignerCount);
    }
    let mut out = ffi::schnorr448_musig2_aggnonce_t {
        bytes: [0u8; AGGNONCE_LEN],
    };
    // SAFETY: `PubNonce` is `#[repr(transparent)]` over `schnorr448_musig2_pubnonce_t`,
    // `pubnonces` is non-empty, and `out` is a valid stack struct.
    let rc = unsafe {
        ffi::schnorr448_musig2_nonce_agg(
            &mut out,
            pubnonces
                .as_ptr()
                .cast::<ffi::schnorr448_musig2_pubnonce_t>(),
            pubnonces.len(),
        )
    };
    if rc != ffi::SCHNORR448_OK {
        return Err(Error::from_proto_status(rc, true));
    }
    Ok(AggNonce(out))
}

/// Stateless last-signer MuSig2* signing (BIP-0327 `DeterministicSign`) requiring no
/// persistent [`SecNonce`] state or RNG.
///
/// Recomputes the [`KeyAggContext`] internally from the ordered `pubkeys` and
/// plain additive `tweaks`, verifies that `sk.public_key()` appears in `pubkeys`,
/// and derives `(k1, k2)` deterministically (or hedged with `aux_rand`).
/// Passing `aux_rand = None` yields the same public nonce and partial signature
/// as `Some(&[0u8; 32])`. This profile accepts identity components in
/// `agg_other_nonce`.
pub fn deterministic_sign(
    sk: &SecretKey,
    agg_other_nonce: &AggNonce,
    pubkeys: &[PublicKey],
    tweaks: &[Tweak],
    digest: &Digest,
    aux_rand: Option<&AuxRand>,
) -> Result<(PubNonce, PartialSignature)> {
    if pubkeys.is_empty() {
        return Err(Error::InvalidSignerCount);
    }
    let tweaks_ptr = if tweaks.is_empty() {
        ptr::null()
    } else {
        tweaks.as_ptr().cast::<ffi::decaf448_tweak_t>()
    };
    let raw_digest = ffi::schnorr448_digest_t { bytes: *digest };
    let mut raw_aux = aux_rand.map(|aux| ffi::schnorr448_aux_rand_t { bytes: *aux });
    let aux_ptr = match &raw_aux {
        Some(a) => ptr::from_ref(a),
        None => ptr::null(),
    };

    let mut out_pn = ffi::schnorr448_musig2_pubnonce_t {
        bytes: [0u8; PUBNONCE_LEN],
    };
    let mut out_psig = ffi::schnorr448_musig2_psig_t {
        bytes: [0u8; PARTIAL_SIG_LEN],
    };

    // SAFETY: `PublicKey` and `Tweak` are `#[repr(transparent)]` over their FFI
    // counterparts, `pubkeys` is non-empty, `tweaks_ptr` is null iff `tweaks` is
    // empty, and `aux_ptr` is either null or points to `raw_aux`.
    let rc = unsafe {
        ffi::schnorr448_musig2_deterministic_sign(
            &mut out_pn,
            &mut out_psig,
            &sk.0,
            &agg_other_nonce.0,
            pubkeys.as_ptr().cast::<ffi::decaf448_pubkey_t>(),
            pubkeys.len(),
            tweaks_ptr,
            tweaks.len(),
            &raw_digest,
            aux_ptr,
        )
    };
    if let Some(a) = &mut raw_aux {
        zeroize(&mut a.bytes);
    }

    if rc != ffi::SCHNORR448_OK {
        return Err(Error::from_proto_status(rc, false));
    }
    Ok((PubNonce(out_pn), PartialSignature(out_psig)))
}

// Compile-time layout assertions guaranteeing sound zero-copy slice FFI casts.
const _: () = {
    assert!(size_of::<PublicKey>() == size_of::<ffi::decaf448_pubkey_t>());
    assert!(align_of::<PublicKey>() == align_of::<ffi::decaf448_pubkey_t>());
    assert!(size_of::<Tweak>() == size_of::<ffi::decaf448_tweak_t>());
    assert!(align_of::<Tweak>() == align_of::<ffi::decaf448_tweak_t>());
    assert!(size_of::<SecNonce>() == size_of::<ffi::schnorr448_musig2_secnonce_t>());
    assert!(align_of::<SecNonce>() == align_of::<ffi::schnorr448_musig2_secnonce_t>());
    assert!(size_of::<PubNonce>() == size_of::<ffi::schnorr448_musig2_pubnonce_t>());
    assert!(align_of::<PubNonce>() == align_of::<ffi::schnorr448_musig2_pubnonce_t>());
    assert!(size_of::<AggNonce>() == size_of::<ffi::schnorr448_musig2_aggnonce_t>());
    assert!(align_of::<AggNonce>() == align_of::<ffi::schnorr448_musig2_aggnonce_t>());
    assert!(size_of::<PartialSignature>() == size_of::<ffi::schnorr448_musig2_psig_t>());
    assert!(align_of::<PartialSignature>() == align_of::<ffi::schnorr448_musig2_psig_t>());
    assert!(size_of::<KeyAggContext>() == size_of::<ffi::schnorr448_musig2_keyagg_ctx_t>());
    assert!(align_of::<KeyAggContext>() == align_of::<ffi::schnorr448_musig2_keyagg_ctx_t>());
    assert!(size_of::<Session>() == size_of::<ffi::schnorr448_musig2_session_t>());
    assert!(align_of::<Session>() == align_of::<ffi::schnorr448_musig2_session_t>());
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ExtendedSecretKey;

    #[test]
    fn unit_two_of_two_roundtrip_and_secnonce_redaction() {
        let sk0 = ExtendedSecretKey::master_from_seed(b"unit-musig2-signer-0-seed-0001")
            .unwrap()
            .secret_key();
        let sk1 = ExtendedSecretKey::master_from_seed(b"unit-musig2-signer-1-seed-0002")
            .unwrap()
            .secret_key();
        let pks = [sk0.public_key(), sk1.public_key()];

        let ctx = KeyAggContext::aggregate(&pks).unwrap();
        let digest = [0x5Au8; 32];

        let (sn0, pn0) = nonce_gen(
            &[0x11u8; 32],
            &pks[0],
            NonceGenOptions {
                seckey: Some(&sk0),
                agg_pubkey: Some(&ctx.aggregate_public_key()),
                digest: Some(&digest),
                extra_in: Some(b"unit"),
            },
        )
        .unwrap();
        assert_eq!(sn0.public_key(), pks[0]);
        assert_eq!(std::format!("{sn0:?}"), "SecNonce([REDACTED])");

        let (sn1, pn1) = counter_nonce_gen(
            1,
            &sk1,
            &pks[1],
            Some(&ctx.aggregate_public_key()),
            Some(&digest),
            None,
        )
        .unwrap();

        let aggnonce = nonce_agg(&[pn0, pn1]).unwrap();
        let session = ctx.start_session(&aggnonce, &digest).unwrap();

        let psig0 = session.partial_sign(sn0, &sk0).unwrap();
        let psig1 = session.partial_sign(sn1, &sk1).unwrap();
        session.partial_verify(&psig0, &pn0, &pks[0]).unwrap();
        session.partial_verify(&psig1, &pn1, &pks[1]).unwrap();

        let sig = session.aggregate_partial_sigs(&[psig0, psig1]).unwrap();
        crate::verify(&ctx.aggregate_public_key(), &digest, &sig).unwrap();
    }
}
