//! Error and result types for the `schnorr448` crate.

use core::{ffi::c_int, fmt};

use schnorr448_ffi as ffi;

/// Result alias used throughout the `schnorr448` crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors returned by Decaf448 key, Schnorr signature, BIP-32, and MuSig2* operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    /// Secret key is zero or not a canonical scalar (`>= l`).
    InvalidSecretKey,
    /// Public key is not a canonical RFC 9496 Decaf448 encoding or equals the identity element.
    InvalidPublicKey,
    /// Signature has a non-canonical `R` encoding or scalar `s >= l`.
    InvalidSignature,
    /// Schnorr or MuSig2* partial signature verification equation did not hold.
    VerificationFailed,
    /// BIP-32 master seed is shorter than [`crate::MIN_SEED_LEN`] (16 bytes).
    InvalidSeed,
    /// Hardened child index (`>= 0x8000_0000`) is not supported for public derivation.
    HardenedPublicDerivation,
    /// Derived master key, child key, aggregate key, tweaked key, or nonce cancelled to zero/identity.
    DerivationFailed,
    /// Signer, nonce, or partial-signature slice is empty or exceeds `u32::MAX`.
    InvalidSignerCount,
    /// MuSig2* nonce is non-canonical, identity (where disallowed), zeroed, or pk-mismatched.
    InvalidNonce,
    /// MuSig2* `KeyAggContext` or `Session` contains non-canonical or invalid fields.
    InvalidContext,
    /// MuSig2* partial signature scalar is non-canonical (`>= l`).
    InvalidPartialSig,
    /// MuSig2* `extra_in` slice length exceeds `u32::MAX`.
    InvalidExtraInput,
    /// Additive tweak is not a canonical scalar (`>= l`).
    InvalidTweak,
    /// Scalar is not canonical (`>= l`).
    InvalidScalar,
    /// Group element is not a valid canonical RFC 9496 Section 5.3.1 Decaf448 encoding.
    InvalidElement,
    /// Input byte slice length did not match the expected fixed size.
    InvalidLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length provided.
        actual: usize,
    },
    /// Hexadecimal string has invalid length or contains non-hexadecimal characters.
    InvalidHex,
    /// BIP-32 child index or derivation path string is malformed or out of range (`>= 2^31`).
    InvalidChildIndex,
}

impl Error {
    pub(crate) fn from_proto_status(rc: c_int, key_is_public: bool) -> Self {
        match rc {
            ffi::SCHNORR448_ERR_INVALID_KEY => {
                if key_is_public {
                    Self::InvalidPublicKey
                } else {
                    Self::InvalidSecretKey
                }
            }
            ffi::SCHNORR448_ERR_INVALID_SIG => Self::InvalidSignature,
            ffi::SCHNORR448_ERR_VERIFY_FAILED => Self::VerificationFailed,
            ffi::SCHNORR448_ERR_INVALID_SEED => Self::InvalidSeed,
            ffi::SCHNORR448_ERR_HARDENED_PUB => Self::HardenedPublicDerivation,
            ffi::SCHNORR448_ERR_DERIVATION => Self::DerivationFailed,
            ffi::SCHNORR448_ERR_INVALID_SIGNER_COUNT => Self::InvalidSignerCount,
            ffi::SCHNORR448_ERR_INVALID_NONCE => Self::InvalidNonce,
            ffi::SCHNORR448_ERR_INVALID_CONTEXT => Self::InvalidContext,
            ffi::SCHNORR448_ERR_INVALID_PARTIAL_SIG => Self::InvalidPartialSig,
            ffi::SCHNORR448_ERR_INVALID_EXTRA_IN => Self::InvalidExtraInput,
            ffi::SCHNORR448_ERR_INVALID_TWEAK => Self::InvalidTweak,
            ffi::DECAF448_ERR_INVALID_SCALAR => Self::InvalidScalar,
            ffi::DECAF448_ERR_INVALID_ELEMENT => Self::InvalidElement,
            _other => unreachable!("unexpected C ABI status code: {_other}"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecretKey => {
                f.write_str("invalid Decaf448 secret key (zero or non-canonical >= l)")
            }
            Self::InvalidPublicKey => {
                f.write_str("invalid Decaf448 public key (non-canonical or identity element)")
            }
            Self::InvalidSignature => {
                f.write_str("invalid Schnorr signature encoding (non-canonical R or s >= l)")
            }
            Self::VerificationFailed => f.write_str("Schnorr signature verification failed"),
            Self::InvalidSeed => f.write_str("BIP-32 seed must be at least 16 bytes"),
            Self::HardenedPublicDerivation => {
                f.write_str("cannot derive hardened child index from extended public key")
            }
            Self::DerivationFailed => {
                f.write_str("derived key, aggregate key, or nonce cancelled to zero/identity")
            }
            Self::InvalidSignerCount => {
                f.write_str("invalid MuSig2* signer, nonce, or partial-signature count")
            }
            Self::InvalidNonce => f.write_str(
                "invalid MuSig2* nonce (non-canonical, identity, zeroed, or mismatched)",
            ),
            Self::InvalidContext => {
                f.write_str("invalid MuSig2* key-aggregation context or signing session")
            }
            Self::InvalidPartialSig => {
                f.write_str("invalid MuSig2* partial signature scalar (non-canonical >= l)")
            }
            Self::InvalidExtraInput => f.write_str("MuSig2* extra_in length exceeds u32::MAX"),
            Self::InvalidTweak => f.write_str("invalid Decaf448 tweak scalar (non-canonical >= l)"),
            Self::InvalidScalar => f.write_str("invalid Decaf448 scalar (non-canonical >= l)"),
            Self::InvalidElement => f.write_str("invalid RFC 9496 Decaf448 element encoding"),
            Self::InvalidLength { expected, actual } => {
                write!(f, "expected {expected} bytes, got {actual}")
            }
            Self::InvalidHex => f.write_str("invalid hexadecimal string"),
            Self::InvalidChildIndex => f.write_str("invalid BIP-32 child index or derivation path"),
        }
    }
}

impl core::error::Error for Error {}
