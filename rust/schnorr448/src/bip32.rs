//! HMAC-SHA256 BIP-32-like hierarchical key derivation over Decaf448.

use core::{fmt, ptr::NonNull, str::FromStr};

use schnorr448_ffi as ffi;

use crate::{
    AuxRand, Digest, Error, PublicKey, Result, SecretKey, Signature, Tweak,
    keys::{PUBLIC_KEY_LEN, SECRET_KEY_LEN, TWEAK_LEN},
    util::{ct_eq, decode_hex, fmt_hex_lower, fmt_hex_upper, zeroize},
};

/// BIP-32 chain code length in bytes (`32`).
pub const CHAIN_CODE_LEN: usize = ffi::SCHNORR448_CHAINCODE_LEN;

/// Serialized extended key (`xprv` / `xpub`) length in bytes (`88` = `56` + `32`).
pub const EXTENDED_KEY_LEN: usize = SECRET_KEY_LEN + CHAIN_CODE_LEN;

/// Minimum permitted master seed length in bytes (`16` bytes = 128 bits).
pub const MIN_SEED_LEN: usize = 16;

/// Bit 31 mask distinguishing hardened (`>= 0x8000_0000`) from normal (`< 0x8000_0000`) child indices.
pub const HARDENED_BIT: u32 = ffi::SCHNORR448_HARDENED_BIT;

/// 32-byte HMAC-SHA256 chain code bound to an extended key.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainCode(pub(crate) ffi::schnorr448_chaincode_t);

impl ChainCode {
    /// Constructs a chain code from 32 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; CHAIN_CODE_LEN]) -> Self {
        Self(ffi::schnorr448_chaincode_t { bytes })
    }

    /// Constructs a chain code from a 32-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let bytes: [u8; CHAIN_CODE_LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: CHAIN_CODE_LEN,
            actual: slice.len(),
        })?;
        Ok(Self::from_bytes(bytes))
    }

    /// Returns the 32-byte chain code array.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; CHAIN_CODE_LEN] {
        self.0.bytes
    }

    /// Borrows the 32-byte chain code array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CHAIN_CODE_LEN] {
        &self.0.bytes
    }
}

impl fmt::Debug for ChainCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChainCode(")?;
        fmt_hex_lower(&self.0.bytes, f)?;
        f.write_str(")")
    }
}

impl fmt::Display for ChainCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::LowerHex for ChainCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::UpperHex for ChainCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_upper(&self.0.bytes, f)
    }
}

impl FromStr for ChainCode {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Ok(Self::from_bytes(decode_hex::<CHAIN_CODE_LEN>(s, false)?))
    }
}

impl AsRef<[u8]> for ChainCode {
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl AsRef<[u8; CHAIN_CODE_LEN]> for ChainCode {
    fn as_ref(&self) -> &[u8; CHAIN_CODE_LEN] {
        &self.0.bytes
    }
}

impl From<[u8; CHAIN_CODE_LEN]> for ChainCode {
    fn from(bytes: [u8; CHAIN_CODE_LEN]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl From<ChainCode> for [u8; CHAIN_CODE_LEN] {
    fn from(cc: ChainCode) -> Self {
        cc.0.bytes
    }
}

impl TryFrom<&[u8]> for ChainCode {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

/// BIP-32 child derivation index (normal `0..2^31` or hardened `2^31..2^32`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChildIndex(u32);

impl ChildIndex {
    /// Constructs a non-hardened child index in `0..0x8000_0000`.
    ///
    /// Returns [`Error::InvalidChildIndex`] if `index >= HARDENED_BIT`.
    pub const fn normal(index: u32) -> Result<Self> {
        if index >= HARDENED_BIT {
            return Err(Error::InvalidChildIndex);
        }
        Ok(Self(index))
    }

    /// Constructs a hardened child index (`HARDENED_BIT | index`) for `index` in `0..0x8000_0000`.
    ///
    /// Returns [`Error::InvalidChildIndex`] if `index >= HARDENED_BIT`.
    pub const fn hardened(index: u32) -> Result<Self> {
        if index >= HARDENED_BIT {
            return Err(Error::InvalidChildIndex);
        }
        Ok(Self(HARDENED_BIT | index))
    }

    /// Wraps a raw 32-bit BIP-32 index (`>= 0x8000_0000` is hardened, `< 0x8000_0000` is normal).
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw 32-bit BIP-32 index (including [`HARDENED_BIT`] if hardened).
    #[must_use]
    pub const fn to_raw(self) -> u32 {
        self.0
    }

    /// Returns the 31-bit index value with [`HARDENED_BIT`] cleared (`0..0x8000_0000`).
    #[must_use]
    pub const fn index(self) -> u32 {
        self.0 & !HARDENED_BIT
    }

    /// Returns true if this child index is hardened (`>= 0x8000_0000`).
    #[must_use]
    pub const fn is_hardened(self) -> bool {
        (self.0 & HARDENED_BIT) != 0
    }

    /// Returns true if this child index is non-hardened (`< 0x8000_0000`).
    #[must_use]
    pub const fn is_normal(self) -> bool {
        !self.is_hardened()
    }
}

impl From<u32> for ChildIndex {
    fn from(raw: u32) -> Self {
        Self::from_raw(raw)
    }
}

impl From<&ChildIndex> for ChildIndex {
    fn from(idx: &ChildIndex) -> Self {
        *idx
    }
}

impl From<&u32> for ChildIndex {
    fn from(raw: &u32) -> Self {
        Self::from_raw(*raw)
    }
}

impl From<ChildIndex> for u32 {
    fn from(idx: ChildIndex) -> Self {
        idx.to_raw()
    }
}

impl fmt::Display for ChildIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_hardened() {
            write!(f, "{}'", self.index())
        } else {
            write!(f, "{}", self.index())
        }
    }
}

impl FromStr for ChildIndex {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let (digits, hardened) = if let Some(rest) = s
            .strip_suffix('\'')
            .or_else(|| s.strip_suffix('h'))
            .or_else(|| s.strip_suffix('H'))
        {
            (rest, true)
        } else {
            (s, false)
        };

        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidChildIndex);
        }
        let value = digits
            .parse::<u32>()
            .map_err(|_| Error::InvalidChildIndex)?;
        if hardened {
            Self::hardened(value)
        } else {
            Self::normal(value)
        }
    }
}

fn validate_and_strip_path_prefix(path: &str) -> Result<Option<&str>> {
    if path.is_empty() {
        return Err(Error::InvalidChildIndex);
    }
    if path == "m" || path == "M" {
        return Ok(None);
    }
    if let Some(rest) = path.strip_prefix("m/").or_else(|| path.strip_prefix("M/")) {
        if rest.is_empty() {
            return Err(Error::InvalidChildIndex);
        }
        Ok(Some(rest))
    } else {
        Ok(Some(path))
    }
}

/// Extended private key (`xprv`: 56-byte [`SecretKey`] + 32-byte [`ChainCode`] = 88 bytes).
///
/// Both the secret key and chain code are wiped via [`zeroize`] when dropped,
/// compared in constant time, and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct ExtendedSecretKey(pub(crate) ffi::schnorr448_xprv_t);

/// Convenience type alias for [`ExtendedSecretKey`].
pub type Xprv = ExtendedSecretKey;

impl ExtendedSecretKey {
    /// Derives a master extended secret key from `seed` (`seed.len() >= 16`).
    ///
    /// Returns [`Error::InvalidSeed`] if `seed` is shorter than [`MIN_SEED_LEN`].
    pub fn master_from_seed(seed: &[u8]) -> Result<Self> {
        let mut out = ffi::schnorr448_xprv_t {
            seckey: ffi::decaf448_seckey_t {
                bytes: [0u8; SECRET_KEY_LEN],
            },
            chain_code: ffi::schnorr448_chaincode_t {
                bytes: [0u8; CHAIN_CODE_LEN],
            },
        };
        let seed_ptr = if seed.is_empty() {
            NonNull::<u8>::dangling().as_ptr()
        } else {
            seed.as_ptr()
        };
        // SAFETY: `out` is a valid stack `schnorr448_xprv_t`; `seed_ptr` is non-null
        // and valid for `seed.len()` bytes.
        let rc = unsafe { ffi::schnorr448_bip32_master_from_seed(&mut out, seed_ptr, seed.len()) };
        if rc != ffi::SCHNORR448_OK {
            zeroize(&mut out.seckey.bytes);
            zeroize(&mut out.chain_code.bytes);
            return Err(Error::from_proto_status(rc, false));
        }
        Ok(Self(out))
    }

    /// Combines a validated [`SecretKey`] and [`ChainCode`] into an [`ExtendedSecretKey`].
    #[must_use]
    pub fn from_parts(seckey: SecretKey, chain_code: ChainCode) -> Self {
        Self(ffi::schnorr448_xprv_t {
            seckey: ffi::decaf448_seckey_t {
                bytes: seckey.to_bytes(),
            },
            chain_code: chain_code.0,
        })
    }

    /// Parses an 88-byte serialized extended secret key (`seckey[56] || chain_code[32]`).
    pub fn from_bytes(mut bytes: [u8; EXTENDED_KEY_LEN]) -> Result<Self> {
        let mut sk_bytes = [0u8; SECRET_KEY_LEN];
        let mut cc_bytes = [0u8; CHAIN_CODE_LEN];
        sk_bytes.copy_from_slice(&bytes[..SECRET_KEY_LEN]);
        cc_bytes.copy_from_slice(&bytes[SECRET_KEY_LEN..]);
        zeroize(&mut bytes);

        let sk_res = SecretKey::from_bytes(sk_bytes);
        zeroize(&mut sk_bytes);
        let sk = match sk_res {
            Ok(sk) => sk,
            Err(err) => {
                zeroize(&mut cc_bytes);
                return Err(err);
            }
        };
        let cc = ChainCode::from_bytes(cc_bytes);
        zeroize(&mut cc_bytes);
        Ok(Self::from_parts(sk, cc))
    }

    /// Parses an extended secret key from an 88-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        if slice.len() != EXTENDED_KEY_LEN {
            return Err(Error::InvalidLength {
                expected: EXTENDED_KEY_LEN,
                actual: slice.len(),
            });
        }
        let mut buf = [0u8; EXTENDED_KEY_LEN];
        buf.copy_from_slice(slice);
        Self::from_bytes(buf)
    }

    /// Serializes this extended secret key into 88 bytes (`seckey[56] || chain_code[32]`).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; EXTENDED_KEY_LEN] {
        let mut out = [0u8; EXTENDED_KEY_LEN];
        out[..SECRET_KEY_LEN].copy_from_slice(&self.0.seckey.bytes);
        out[SECRET_KEY_LEN..].copy_from_slice(&self.0.chain_code.bytes);
        out
    }

    /// Returns a cloned [`SecretKey`] for this extended key.
    #[must_use]
    pub fn secret_key(&self) -> SecretKey {
        SecretKey(self.0.seckey)
    }

    /// Borrows the raw 56-byte secret key bytes.
    #[must_use]
    pub fn secret_key_bytes(&self) -> &[u8; SECRET_KEY_LEN] {
        &self.0.seckey.bytes
    }

    /// Returns the 32-byte [`ChainCode`].
    #[must_use]
    pub const fn chain_code(&self) -> ChainCode {
        ChainCode(self.0.chain_code)
    }

    /// Derives the standalone [`PublicKey`] corresponding to this extended secret key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.to_extended_public().public_key()
    }

    /// Derives the [`ExtendedPublicKey`] (`xpub`) corresponding to this extended secret key.
    #[must_use]
    pub fn to_extended_public(&self) -> ExtendedPublicKey {
        ExtendedPublicKey::from_extended_secret(self)
    }

    /// Derives a hardened or non-hardened child [`ExtendedSecretKey`] at `index`.
    pub fn derive_child(&self, index: impl Into<ChildIndex>) -> Result<Self> {
        let idx = index.into();
        let mut out = ffi::schnorr448_xprv_t {
            seckey: ffi::decaf448_seckey_t {
                bytes: [0u8; SECRET_KEY_LEN],
            },
            chain_code: ffi::schnorr448_chaincode_t {
                bytes: [0u8; CHAIN_CODE_LEN],
            },
        };
        // SAFETY: `self.0` is validated and `out` is a valid stack `schnorr448_xprv_t`.
        let rc = unsafe { ffi::schnorr448_bip32_derive_xprv(&mut out, &self.0, idx.to_raw()) };
        if rc != ffi::SCHNORR448_OK {
            zeroize(&mut out.seckey.bytes);
            zeroize(&mut out.chain_code.bytes);
            return Err(Error::from_proto_status(rc, false));
        }
        Ok(Self(out))
    }

    /// Iteratively derives a descendant [`ExtendedSecretKey`] along an iterator of child indices.
    pub fn derive_path<I>(&self, path: I) -> Result<Self>
    where
        I: IntoIterator,
        I::Item: Into<ChildIndex>,
    {
        let mut current = self.clone();
        for step in path {
            current = current.derive_child(step)?;
        }
        Ok(current)
    }

    /// Derives a descendant [`ExtendedSecretKey`] along a BIP-32 path string such as
    /// `"m/44'/0'/0/7"` or `"44h/0h/0/7"`.
    pub fn derive_path_str(&self, path: &str) -> Result<Self> {
        let Some(rest) = validate_and_strip_path_prefix(path)? else {
            return Ok(self.clone());
        };
        let mut current = self.clone();
        for segment in rest.split('/') {
            let idx = ChildIndex::from_str(segment)?;
            current = current.derive_child(idx)?;
        }
        Ok(current)
    }

    /// Signs a 32-byte `digest` with this extended key's secret key and optional `aux_rand`.
    pub fn sign(&self, digest: &Digest, aux_rand: Option<&AuxRand>) -> Result<Signature> {
        crate::schnorr::sign_seckey_raw(&self.0.seckey, digest, aux_rand)
    }

    /// Signs a 32-byte `digest` deterministically (`aux_rand = None`).
    pub fn sign_deterministic(&self, digest: &Digest) -> Result<Signature> {
        self.sign(digest, None)
    }

    /// Signs a 32-byte `digest` hedged with `aux_rand`.
    pub fn sign_hedged(&self, digest: &Digest, aux_rand: &AuxRand) -> Result<Signature> {
        self.sign(digest, Some(aux_rand))
    }
}

impl Drop for ExtendedSecretKey {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid contiguous 88-byte `#[repr(C)]` struct.
        unsafe {
            ffi::decaf448_zeroize(
                (&raw mut self.0).cast(),
                core::mem::size_of::<ffi::schnorr448_xprv_t>(),
            );
        }
    }
}

impl fmt::Debug for ExtendedSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExtendedSecretKey([REDACTED])")
    }
}

impl PartialEq for ExtendedSecretKey {
    fn eq(&self, other: &Self) -> bool {
        let sk_eq = ct_eq(&self.0.seckey.bytes, &other.0.seckey.bytes);
        let cc_eq = ct_eq(&self.0.chain_code.bytes, &other.0.chain_code.bytes);
        sk_eq & cc_eq
    }
}

impl Eq for ExtendedSecretKey {}

impl TryFrom<[u8; EXTENDED_KEY_LEN]> for ExtendedSecretKey {
    type Error = Error;

    fn try_from(bytes: [u8; EXTENDED_KEY_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8]> for ExtendedSecretKey {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

impl FromStr for ExtendedSecretKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes = decode_hex::<EXTENDED_KEY_LEN>(s, true)?;
        Self::from_bytes(bytes)
    }
}

/// Extended public key (`xpub`: 56-byte [`PublicKey`] + 32-byte [`ChainCode`] = 88 bytes).
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtendedPublicKey(pub(crate) ffi::schnorr448_xpub_t);

/// Convenience type alias for [`ExtendedPublicKey`].
pub type Xpub = ExtendedPublicKey;

impl ExtendedPublicKey {
    /// Derives the extended public key (`pubkey = xprv.seckey * G`, preserving `chain_code`)
    /// from `xprv`.
    #[must_use]
    pub fn from_extended_secret(xprv: &ExtendedSecretKey) -> Self {
        let mut out = ffi::schnorr448_xpub_t {
            pubkey: ffi::decaf448_pubkey_t {
                bytes: [0u8; PUBLIC_KEY_LEN],
            },
            chain_code: ffi::schnorr448_chaincode_t {
                bytes: [0u8; CHAIN_CODE_LEN],
            },
        };
        // SAFETY: `xprv.0` has a validated canonical secret key; `out` is valid.
        let rc = unsafe { ffi::schnorr448_bip32_xpub_from_xprv(&mut out, &xprv.0) };
        debug_assert_eq!(rc, ffi::SCHNORR448_OK);
        Self(out)
    }

    /// Combines a validated [`PublicKey`] and [`ChainCode`] into an [`ExtendedPublicKey`].
    #[must_use]
    pub const fn from_parts(pubkey: PublicKey, chain_code: ChainCode) -> Self {
        Self(ffi::schnorr448_xpub_t {
            pubkey: pubkey.0,
            chain_code: chain_code.0,
        })
    }

    /// Parses an 88-byte serialized extended public key (`pubkey[56] || chain_code[32]`).
    pub fn from_bytes(bytes: [u8; EXTENDED_KEY_LEN]) -> Result<Self> {
        let pk = PublicKey::from_slice(&bytes[..PUBLIC_KEY_LEN])?;
        let cc = ChainCode::from_slice(&bytes[PUBLIC_KEY_LEN..])?;
        Ok(Self::from_parts(pk, cc))
    }

    /// Parses an extended public key from an 88-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let bytes: [u8; EXTENDED_KEY_LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: EXTENDED_KEY_LEN,
            actual: slice.len(),
        })?;
        Self::from_bytes(bytes)
    }

    /// Serializes this extended public key into 88 bytes (`pubkey[56] || chain_code[32]`).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; EXTENDED_KEY_LEN] {
        let mut out = [0u8; EXTENDED_KEY_LEN];
        out[..PUBLIC_KEY_LEN].copy_from_slice(&self.0.pubkey.bytes);
        out[PUBLIC_KEY_LEN..].copy_from_slice(&self.0.chain_code.bytes);
        out
    }

    /// Returns the 56-byte [`PublicKey`].
    #[must_use]
    pub const fn public_key(&self) -> PublicKey {
        PublicKey(self.0.pubkey)
    }

    /// Borrows the canonical 56-byte public key bytes.
    #[must_use]
    pub const fn public_key_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0.pubkey.bytes
    }

    /// Returns the 32-byte [`ChainCode`].
    #[must_use]
    pub const fn chain_code(&self) -> ChainCode {
        ChainCode(self.0.chain_code)
    }

    /// Derives a non-hardened child [`ExtendedPublicKey`] at `index`.
    ///
    /// Preserves exact byte-for-byte homomorphism with [`ExtendedSecretKey::derive_child`]:
    /// for any non-hardened index `i`, `xprv.derive_child(i)?.to_extended_public()`
    /// equals `xprv.to_extended_public().derive_child(i)?`.
    ///
    /// Returns [`Error::HardenedPublicDerivation`] if `index` is hardened (`>= 0x8000_0000`).
    pub fn derive_child(&self, index: impl Into<ChildIndex>) -> Result<Self> {
        let idx = index.into();
        let mut out = ffi::schnorr448_xpub_t {
            pubkey: ffi::decaf448_pubkey_t {
                bytes: [0u8; PUBLIC_KEY_LEN],
            },
            chain_code: ffi::schnorr448_chaincode_t {
                bytes: [0u8; CHAIN_CODE_LEN],
            },
        };
        // SAFETY: `self.0` is validated and `out` is a valid stack `schnorr448_xpub_t`.
        let rc = unsafe { ffi::schnorr448_bip32_derive_xpub(&mut out, &self.0, idx.to_raw()) };
        if rc != ffi::SCHNORR448_OK {
            return Err(Error::from_proto_status(rc, true));
        }
        Ok(Self(out))
    }

    /// Derives a non-hardened child [`ExtendedPublicKey`] together with its intermediate
    /// canonical additive [`Tweak`] scalar at `index`.
    ///
    /// The returned [`Tweak`] satisfies `self.public_key().tweak_add(&tweak)? == child.public_key()`
    /// and can be supplied directly to [`crate::musig2::KeyAggContext::apply_tweak`] for
    /// BIP-32 watch-only derivation over a MuSig2* aggregate public key.
    ///
    /// Returns [`Error::HardenedPublicDerivation`] if `index` is hardened (`>= 0x8000_0000`).
    pub fn derive_child_with_tweak(&self, index: impl Into<ChildIndex>) -> Result<(Self, Tweak)> {
        let idx = index.into();
        let mut out_xpub = ffi::schnorr448_xpub_t {
            pubkey: ffi::decaf448_pubkey_t {
                bytes: [0u8; PUBLIC_KEY_LEN],
            },
            chain_code: ffi::schnorr448_chaincode_t {
                bytes: [0u8; CHAIN_CODE_LEN],
            },
        };
        let mut out_tweak = ffi::decaf448_tweak_t {
            bytes: [0u8; TWEAK_LEN],
        };
        // SAFETY: `self.0` is validated and `out_xpub`/`out_tweak` are valid stack structs.
        let rc = unsafe {
            ffi::schnorr448_bip32_derive_xpub_tweak(
                &mut out_xpub,
                &mut out_tweak,
                &self.0,
                idx.to_raw(),
            )
        };
        if rc != ffi::SCHNORR448_OK {
            zeroize(&mut out_tweak.bytes);
            return Err(Error::from_proto_status(rc, true));
        }
        Ok((Self(out_xpub), Tweak(out_tweak)))
    }

    /// Iteratively derives a descendant [`ExtendedPublicKey`] along an iterator of
    /// non-hardened child indices.
    pub fn derive_path<I>(&self, path: I) -> Result<Self>
    where
        I: IntoIterator,
        I::Item: Into<ChildIndex>,
    {
        let mut current = *self;
        for step in path {
            current = current.derive_child(step)?;
        }
        Ok(current)
    }

    /// Derives a descendant [`ExtendedPublicKey`] along a non-hardened BIP-32 path string
    /// such as `"0/7"` or `"M/0/7"`.
    ///
    /// Returns [`Error::HardenedPublicDerivation`] if any step in `path` is hardened.
    pub fn derive_path_str(&self, path: &str) -> Result<Self> {
        let Some(rest) = validate_and_strip_path_prefix(path)? else {
            return Ok(*self);
        };
        let mut current = *self;
        for segment in rest.split('/') {
            let idx = ChildIndex::from_str(segment)?;
            current = current.derive_child(idx)?;
        }
        Ok(current)
    }

    /// Verifies a Schnorr `signature` over `digest` against this extended public key.
    pub fn verify(&self, digest: &Digest, signature: &Signature) -> Result<()> {
        self.public_key().verify(digest, signature)
    }
}

impl fmt::Debug for ExtendedPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtendedPublicKey")
            .field("pubkey", &self.public_key())
            .field("chain_code", &self.chain_code())
            .finish()
    }
}

impl fmt::Display for ExtendedPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.pubkey.bytes, f)?;
        fmt_hex_lower(&self.0.chain_code.bytes, f)
    }
}

impl fmt::LowerHex for ExtendedPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.pubkey.bytes, f)?;
        fmt_hex_lower(&self.0.chain_code.bytes, f)
    }
}

impl fmt::UpperHex for ExtendedPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_upper(&self.0.pubkey.bytes, f)?;
        fmt_hex_upper(&self.0.chain_code.bytes, f)
    }
}

impl FromStr for ExtendedPublicKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes = decode_hex::<EXTENDED_KEY_LEN>(s, false)?;
        Self::from_bytes(bytes)
    }
}

impl From<&ExtendedSecretKey> for ExtendedPublicKey {
    fn from(xprv: &ExtendedSecretKey) -> Self {
        xprv.to_extended_public()
    }
}

impl From<ExtendedPublicKey> for [u8; EXTENDED_KEY_LEN] {
    fn from(xpub: ExtendedPublicKey) -> Self {
        xpub.to_bytes()
    }
}

impl TryFrom<[u8; EXTENDED_KEY_LEN]> for ExtendedPublicKey {
    type Error = Error;

    fn try_from(bytes: [u8; EXTENDED_KEY_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8]> for ExtendedPublicKey {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

/// Derives a master [`ExtendedSecretKey`] from `seed` (`seed.len() >= 16`).
pub fn master_from_seed(seed: &[u8]) -> Result<ExtendedSecretKey> {
    ExtendedSecretKey::master_from_seed(seed)
}

/// Extracts the [`ExtendedPublicKey`] corresponding to `xprv`.
#[must_use]
pub fn to_extended_public(xprv: &ExtendedSecretKey) -> ExtendedPublicKey {
    xprv.to_extended_public()
}

/// Derives a hardened or non-hardened child [`ExtendedSecretKey`] from `parent` at `index`.
pub fn derive_child_secret(
    parent: &ExtendedSecretKey,
    index: impl Into<ChildIndex>,
) -> Result<ExtendedSecretKey> {
    parent.derive_child(index)
}

/// Derives a non-hardened child [`ExtendedPublicKey`] from `parent` at `index`.
pub fn derive_child_public(
    parent: &ExtendedPublicKey,
    index: impl Into<ChildIndex>,
) -> Result<ExtendedPublicKey> {
    parent.derive_child(index)
}

/// Derives a non-hardened child [`ExtendedPublicKey`] and its intermediate additive
/// [`Tweak`] scalar from `parent` at `index`.
pub fn derive_child_public_with_tweak(
    parent: &ExtendedPublicKey,
    index: impl Into<ChildIndex>,
) -> Result<(ExtendedPublicKey, Tweak)> {
    parent.derive_child_with_tweak(index)
}
