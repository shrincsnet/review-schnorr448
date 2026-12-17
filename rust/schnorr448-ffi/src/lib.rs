//! Raw `#[no_std]` Rust FFI bindings for `include/schnorr448.h` and
//! `include/decaf448.h` (`libschnorr448.a` + `libdecaf448.a`).
//!
//! This crate intentionally mirrors the C headers verbatim with C-shaped names,
//! `#[repr(C)]` byte-wrapper structs, status code constants, and raw pointers.
//! Use the `schnorr448` crate for safe, zeroizing, idiomatic Rust types.

#![no_std]
#![allow(non_camel_case_types)]

#[cfg(test)]
extern crate std;

use core::{
    ffi::{c_int, c_void},
    mem::{align_of, offset_of, size_of},
};

// ============================================================================
// Encoded Byte Lengths & Protocol Constants (`decaf448.h` + `schnorr448.h`)
// ============================================================================

/// Canonical encoded scalar length in bytes (`DECAF448_SCALAR_LEN`).
pub const DECAF448_SCALAR_LEN: usize = 56;
/// Wide scalar input length in bytes for the decaf448 C API.
pub const DECAF448_WIDE_SCALAR_LEN: usize = 112;
/// Canonical encoded Decaf448 group element length in bytes (`DECAF448_ELEMENT_LEN`).
pub const DECAF448_ELEMENT_LEN: usize = 56;
/// Canonical encoded Decaf448 public key length in bytes (`DECAF448_PUBKEY_LEN`).
pub const DECAF448_PUBKEY_LEN: usize = 56;

/// Canonical `(R || s)` Schnorr signature length in bytes (`SCHNORR448_SIG_LEN`).
pub const SCHNORR448_SIG_LEN: usize = 112;
/// Fixed pre-hashed Schnorr message digest length in bytes (`SCHNORR448_DIGEST_LEN`).
pub const SCHNORR448_DIGEST_LEN: usize = 32;
/// Auxiliary randomness length in bytes (`SCHNORR448_AUX_RAND_LEN`).
pub const SCHNORR448_AUX_RAND_LEN: usize = 32;
/// BIP-32 chain code length in bytes (`SCHNORR448_CHAINCODE_LEN`).
pub const SCHNORR448_CHAINCODE_LEN: usize = 32;
/// Bit 31 flag distinguishing hardened (`>= 0x8000_0000`) BIP-32 child indices.
pub const SCHNORR448_HARDENED_BIT: u32 = 0x8000_0000;

/// MuSig2* caller-supplied session randomness length in bytes (`SCHNORR448_MUSIG2_SESSION_RAND_LEN`).
pub const SCHNORR448_MUSIG2_SESSION_RAND_LEN: usize = 32;
/// MuSig2* single-use secret nonce length in bytes (`SCHNORR448_MUSIG2_SECNONCE_LEN`).
pub const SCHNORR448_MUSIG2_SECNONCE_LEN: usize = 168;
/// MuSig2* individual signer public nonce length in bytes (`SCHNORR448_MUSIG2_PUBNONCE_LEN`).
pub const SCHNORR448_MUSIG2_PUBNONCE_LEN: usize = 112;
/// MuSig2* aggregated public nonce length in bytes (`SCHNORR448_MUSIG2_AGGNONCE_LEN`).
pub const SCHNORR448_MUSIG2_AGGNONCE_LEN: usize = 112;
/// MuSig2* partial signature scalar length in bytes (`SCHNORR448_MUSIG2_PSIG_LEN`).
pub const SCHNORR448_MUSIG2_PSIG_LEN: usize = 56;
/// MuSig2* cached key-aggregation context length in bytes (`SCHNORR448_MUSIG2_KEYAGG_CTX_LEN`).
pub const SCHNORR448_MUSIG2_KEYAGG_CTX_LEN: usize = 200;
/// MuSig2* cached signing session length in bytes (`SCHNORR448_MUSIG2_SESSION_LEN`).
pub const SCHNORR448_MUSIG2_SESSION_LEN: usize = 368;

// ============================================================================
// Status & Error Codes (`decaf448_status_t` + `schnorr448_status_t`)
// ============================================================================

/// Core C status code type (`decaf448_status_t`).
pub type decaf448_status_t = c_int;
/// Protocol C status code type (`schnorr448_status_t`).
pub type schnorr448_status_t = c_int;

/// Operation succeeded (or compared group elements are equal).
pub const DECAF448_OK: c_int = 0;
/// A required pointer argument was `NULL`.
pub const DECAF448_ERR_NULL_PTR: c_int = -1;
/// Scalar is not canonical (`>= l`).
pub const DECAF448_ERR_INVALID_SCALAR: c_int = -2;
/// Element is not a valid canonical RFC 9496 Section 5.3.1 encoding.
pub const DECAF448_ERR_INVALID_ELEMENT: c_int = -3;
/// Secret/public key is invalid, zero, or the group identity element.
pub const DECAF448_ERR_INVALID_KEY: c_int = -4;
/// Tweak is not a canonical scalar (`>= l`).
pub const DECAF448_ERR_INVALID_TWEAK: c_int = -5;
/// Both Decaf448 elements are valid canonical encodings, but unequal.
pub const DECAF448_ERR_NOT_EQUAL: c_int = -6;

/// Operation succeeded (`SCHNORR448_OK`, aliases `DECAF448_OK`).
pub const SCHNORR448_OK: c_int = DECAF448_OK;
/// A required pointer argument was `NULL` (`SCHNORR448_ERR_NULL_PTR`, aliases `DECAF448_ERR_NULL_PTR`).
pub const SCHNORR448_ERR_NULL_PTR: c_int = DECAF448_ERR_NULL_PTR;
/// Secret/public key is invalid, zero, or the group identity element (`SCHNORR448_ERR_INVALID_KEY`).
pub const SCHNORR448_ERR_INVALID_KEY: c_int = DECAF448_ERR_INVALID_KEY;
/// Additive tweak scalar is not canonical (`>= l`) (`SCHNORR448_ERR_INVALID_TWEAK`).
pub const SCHNORR448_ERR_INVALID_TWEAK: c_int = DECAF448_ERR_INVALID_TWEAK;
/// Signature has non-canonical `R` or scalar `s >= l`.
pub const SCHNORR448_ERR_INVALID_SIG: c_int = -100;
/// Schnorr or partial signature verification equation did not hold.
pub const SCHNORR448_ERR_VERIFY_FAILED: c_int = -101;
/// BIP-32 master seed length is shorter than 16 bytes.
pub const SCHNORR448_ERR_INVALID_SEED: c_int = -102;
/// Hardened index rejected for public child key derivation.
pub const SCHNORR448_ERR_HARDENED_PUB: c_int = -103;
/// Derived key, aggregate key, or nonce cancelled to zero/identity.
pub const SCHNORR448_ERR_DERIVATION: c_int = -104;
/// Signer, nonce, or partial-signature count is `0` or exceeds `UINT32_MAX`.
pub const SCHNORR448_ERR_INVALID_SIGNER_COUNT: c_int = -105;
/// Nonce is non-canonical, identity (where disallowed), zeroed, or mismatched.
pub const SCHNORR448_ERR_INVALID_NONCE: c_int = -106;
/// `KeyAggContext` or `Session` contains non-canonical or invalid fields.
pub const SCHNORR448_ERR_INVALID_CONTEXT: c_int = -107;
/// Partial signature scalar is non-canonical (`>= l`).
pub const SCHNORR448_ERR_INVALID_PARTIAL_SIG: c_int = -108;
/// `extra_in_len` exceeds `UINT32_MAX`.
pub const SCHNORR448_ERR_INVALID_EXTRA_IN: c_int = -109;

// ============================================================================
// C ABI Fixed-Length Byte Wrappers (`#[repr(C)]`)
// ============================================================================

/// Canonical 56-byte little-endian scalar in `[0, l - 1]` (`decaf448_scalar_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_scalar_t {
    /// Little-endian encoded scalar bytes.
    pub bytes: [u8; DECAF448_SCALAR_LEN],
}

/// Unreduced 112-byte little-endian wide scalar (`decaf448_wide_scalar_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_wide_scalar_t {
    /// Little-endian wide scalar bytes.
    pub bytes: [u8; DECAF448_WIDE_SCALAR_LEN],
}

/// Canonical 56-byte RFC 9496 Decaf448 group element (`decaf448_element_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_element_t {
    /// Canonical RFC 9496 encoded element bytes.
    pub bytes: [u8; DECAF448_ELEMENT_LEN],
}

/// Canonical 56-byte non-zero secret key scalar in `[1, l - 1]` (`decaf448_seckey_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_seckey_t {
    /// Little-endian secret key bytes.
    pub bytes: [u8; DECAF448_SCALAR_LEN],
}

/// Canonical 56-byte non-identity Decaf448 public key (`decaf448_pubkey_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_pubkey_t {
    /// Canonical RFC 9496 public key bytes.
    pub bytes: [u8; DECAF448_PUBKEY_LEN],
}

/// Canonical 56-byte additive tweak scalar in `[0, l - 1]` (`decaf448_tweak_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_tweak_t {
    /// Little-endian tweak scalar bytes.
    pub bytes: [u8; DECAF448_SCALAR_LEN],
}

/// Canonical 112-byte `(R || s)` Schnorr signature (`schnorr448_sig_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct schnorr448_sig_t {
    /// Canonical 56-byte `R` followed by canonical 56-byte `s`.
    pub bytes: [u8; SCHNORR448_SIG_LEN],
}

/// Fixed 32-byte pre-hashed message digest (`schnorr448_digest_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct schnorr448_digest_t {
    /// Pre-hashed 32-byte message digest.
    pub bytes: [u8; SCHNORR448_DIGEST_LEN],
}

/// Optional 32-byte auxiliary randomness for hedged signing (`schnorr448_aux_rand_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct schnorr448_aux_rand_t {
    /// Auxiliary randomness bytes.
    pub bytes: [u8; SCHNORR448_AUX_RAND_LEN],
}

/// 32-byte BIP-32 chain code (`schnorr448_chaincode_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct schnorr448_chaincode_t {
    /// Chain code bytes.
    pub bytes: [u8; SCHNORR448_CHAINCODE_LEN],
}

/// Extended private key: 56-byte secret key + 32-byte chain code (`schnorr448_xprv_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct schnorr448_xprv_t {
    /// Canonical 56-byte secret key.
    pub seckey: decaf448_seckey_t,
    /// 32-byte BIP-32 chain code.
    pub chain_code: schnorr448_chaincode_t,
}

/// Extended public key: 56-byte public key + 32-byte chain code (`schnorr448_xpub_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct schnorr448_xpub_t {
    /// Canonical 56-byte public key.
    pub pubkey: decaf448_pubkey_t,
    /// 32-byte BIP-32 chain code.
    pub chain_code: schnorr448_chaincode_t,
}

/// 32-byte caller-supplied fresh MuSig2* session randomness (`schnorr448_musig2_session_rand_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct schnorr448_musig2_session_rand_t {
    /// Session randomness bytes.
    pub bytes: [u8; SCHNORR448_MUSIG2_SESSION_RAND_LEN],
}

/// 112-byte individual signer MuSig2* public nonce `R1 || R2` (`schnorr448_musig2_pubnonce_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct schnorr448_musig2_pubnonce_t {
    /// Canonical 56-byte non-identity `R1` followed by canonical 56-byte non-identity `R2`.
    pub bytes: [u8; SCHNORR448_MUSIG2_PUBNONCE_LEN],
}

/// 112-byte aggregated MuSig2* public nonce `R1 || R2` (`schnorr448_musig2_aggnonce_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct schnorr448_musig2_aggnonce_t {
    /// Canonical 56-byte `R1` (identity allowed) followed by canonical 56-byte `R2` (identity allowed).
    pub bytes: [u8; SCHNORR448_MUSIG2_AGGNONCE_LEN],
}

/// 56-byte canonical MuSig2* partial signature scalar (`schnorr448_musig2_psig_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct schnorr448_musig2_psig_t {
    /// Little-endian canonical scalar `s_i` in `[0, l - 1]`.
    pub bytes: [u8; SCHNORR448_MUSIG2_PSIG_LEN],
}

/// Single-use 168-byte MuSig2* secret nonce `(k1, k2, pk)` (`schnorr448_musig2_secnonce_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct schnorr448_musig2_secnonce_t {
    /// First secret nonce scalar `k1`.
    pub k1: decaf448_scalar_t,
    /// Second secret nonce scalar `k2`.
    pub k2: decaf448_scalar_t,
    /// Signer public key bound at nonce generation.
    pub pk: decaf448_pubkey_t,
}

/// Cached 200-byte MuSig2* key-aggregation context (`schnorr448_musig2_keyagg_ctx_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct schnorr448_musig2_keyagg_ctx_t {
    /// Current (possibly tweaked) aggregate public key `Q`.
    pub agg_pubkey: decaf448_pubkey_t,
    /// Accumulated additive tweak scalar `tacc` mod `l`.
    pub tweak_acc: decaf448_tweak_t,
    /// Tagged SHA-256 hash `L` of the participant public key list.
    pub keyagg_list_hash: [u8; 32],
    /// Second distinct public key in the list (or all zeros if all keys are equal).
    pub second_key: [u8; 56],
}

/// Cached 368-byte MuSig2* signing session (`schnorr448_musig2_session_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct schnorr448_musig2_session_t {
    /// Cached key-aggregation context for this signing session.
    pub keyagg_ctx: schnorr448_musig2_keyagg_ctx_t,
    /// Aggregated nonce binding coefficient `b`.
    pub nonce_coeff: decaf448_scalar_t,
    /// Final effective nonce commitment `R` (substituted with `G` if `R1 + b * R2 == I`).
    pub final_nonce: decaf448_pubkey_t,
    /// Standard Schnorr challenge scalar `e`.
    pub challenge: decaf448_scalar_t,
}

// Compile-time ABI layout assertions mirroring `src/c_api.zig` and `deps/decaf448.zig/src/c_api.zig`.
const _: () = {
    assert!(size_of::<decaf448_scalar_t>() == 56 && align_of::<decaf448_scalar_t>() == 1);
    assert!(offset_of!(decaf448_scalar_t, bytes) == 0);
    assert!(
        size_of::<decaf448_wide_scalar_t>() == 112 && align_of::<decaf448_wide_scalar_t>() == 1
    );
    assert!(offset_of!(decaf448_wide_scalar_t, bytes) == 0);
    assert!(size_of::<decaf448_element_t>() == 56 && align_of::<decaf448_element_t>() == 1);
    assert!(offset_of!(decaf448_element_t, bytes) == 0);
    assert!(size_of::<decaf448_seckey_t>() == 56 && align_of::<decaf448_seckey_t>() == 1);
    assert!(offset_of!(decaf448_seckey_t, bytes) == 0);
    assert!(size_of::<decaf448_pubkey_t>() == 56 && align_of::<decaf448_pubkey_t>() == 1);
    assert!(offset_of!(decaf448_pubkey_t, bytes) == 0);
    assert!(size_of::<decaf448_tweak_t>() == 56 && align_of::<decaf448_tweak_t>() == 1);
    assert!(offset_of!(decaf448_tweak_t, bytes) == 0);

    assert!(size_of::<schnorr448_sig_t>() == 112 && align_of::<schnorr448_sig_t>() == 1);
    assert!(offset_of!(schnorr448_sig_t, bytes) == 0);
    assert!(size_of::<schnorr448_digest_t>() == 32 && align_of::<schnorr448_digest_t>() == 1);
    assert!(offset_of!(schnorr448_digest_t, bytes) == 0);
    assert!(size_of::<schnorr448_aux_rand_t>() == 32 && align_of::<schnorr448_aux_rand_t>() == 1);
    assert!(offset_of!(schnorr448_aux_rand_t, bytes) == 0);
    assert!(size_of::<schnorr448_chaincode_t>() == 32 && align_of::<schnorr448_chaincode_t>() == 1);
    assert!(offset_of!(schnorr448_chaincode_t, bytes) == 0);

    assert!(size_of::<schnorr448_xprv_t>() == 88 && align_of::<schnorr448_xprv_t>() == 1);
    assert!(offset_of!(schnorr448_xprv_t, seckey) == 0);
    assert!(offset_of!(schnorr448_xprv_t, chain_code) == 56);

    assert!(size_of::<schnorr448_xpub_t>() == 88 && align_of::<schnorr448_xpub_t>() == 1);
    assert!(offset_of!(schnorr448_xpub_t, pubkey) == 0);
    assert!(offset_of!(schnorr448_xpub_t, chain_code) == 56);

    assert!(
        size_of::<schnorr448_musig2_session_rand_t>() == 32
            && align_of::<schnorr448_musig2_session_rand_t>() == 1
    );
    assert!(offset_of!(schnorr448_musig2_session_rand_t, bytes) == 0);
    assert!(
        size_of::<schnorr448_musig2_pubnonce_t>() == 112
            && align_of::<schnorr448_musig2_pubnonce_t>() == 1
    );
    assert!(offset_of!(schnorr448_musig2_pubnonce_t, bytes) == 0);
    assert!(
        size_of::<schnorr448_musig2_aggnonce_t>() == 112
            && align_of::<schnorr448_musig2_aggnonce_t>() == 1
    );
    assert!(offset_of!(schnorr448_musig2_aggnonce_t, bytes) == 0);
    assert!(
        size_of::<schnorr448_musig2_psig_t>() == 56 && align_of::<schnorr448_musig2_psig_t>() == 1
    );
    assert!(offset_of!(schnorr448_musig2_psig_t, bytes) == 0);

    assert!(
        size_of::<schnorr448_musig2_secnonce_t>() == 168
            && align_of::<schnorr448_musig2_secnonce_t>() == 1
    );
    assert!(offset_of!(schnorr448_musig2_secnonce_t, k1) == 0);
    assert!(offset_of!(schnorr448_musig2_secnonce_t, k2) == 56);
    assert!(offset_of!(schnorr448_musig2_secnonce_t, pk) == 112);

    assert!(
        size_of::<schnorr448_musig2_keyagg_ctx_t>() == 200
            && align_of::<schnorr448_musig2_keyagg_ctx_t>() == 1
    );
    assert!(offset_of!(schnorr448_musig2_keyagg_ctx_t, agg_pubkey) == 0);
    assert!(offset_of!(schnorr448_musig2_keyagg_ctx_t, tweak_acc) == 56);
    assert!(offset_of!(schnorr448_musig2_keyagg_ctx_t, keyagg_list_hash) == 112);
    assert!(offset_of!(schnorr448_musig2_keyagg_ctx_t, second_key) == 144);

    assert!(
        size_of::<schnorr448_musig2_session_t>() == 368
            && align_of::<schnorr448_musig2_session_t>() == 1
    );
    assert!(offset_of!(schnorr448_musig2_session_t, keyagg_ctx) == 0);
    assert!(offset_of!(schnorr448_musig2_session_t, nonce_coeff) == 200);
    assert!(offset_of!(schnorr448_musig2_session_t, final_nonce) == 256);
    assert!(offset_of!(schnorr448_musig2_session_t, challenge) == 312);
};

// ============================================================================
// External C Symbols (`libdecaf448.a` + `libschnorr448.a`)
// ============================================================================

unsafe extern "C" {
    // ------------------------------------------------------------------------
    // Core Decaf448 Scalar Arithmetic mod l (`decaf448.h`)
    // ------------------------------------------------------------------------

    /// Validate that `s` is a canonical little-endian scalar in `[0, l - 1]`.
    pub fn decaf448_scalar_validate(s: *const decaf448_scalar_t) -> c_int;

    /// Reduce a 112-byte little-endian unsigned integer modulo `l` into `out`.
    pub fn decaf448_scalar_reduce_wide(
        out: *mut decaf448_scalar_t,
        wide: *const decaf448_wide_scalar_t,
    ) -> c_int;

    /// Compute `out = (a + b) mod l` for canonical scalars `a` and `b`.
    pub fn decaf448_scalar_add(
        out: *mut decaf448_scalar_t,
        a: *const decaf448_scalar_t,
        b: *const decaf448_scalar_t,
    ) -> c_int;

    /// Compute `out = (a - b) mod l` for canonical scalars `a` and `b`.
    pub fn decaf448_scalar_sub(
        out: *mut decaf448_scalar_t,
        a: *const decaf448_scalar_t,
        b: *const decaf448_scalar_t,
    ) -> c_int;

    /// Compute `out = (a * b) mod l` for canonical scalars `a` and `b`.
    pub fn decaf448_scalar_mul(
        out: *mut decaf448_scalar_t,
        a: *const decaf448_scalar_t,
        b: *const decaf448_scalar_t,
    ) -> c_int;

    /// Compute `out = (-a) mod l` for canonical scalar `a`.
    pub fn decaf448_scalar_neg(out: *mut decaf448_scalar_t, a: *const decaf448_scalar_t) -> c_int;

    // ------------------------------------------------------------------------
    // Core Decaf448 Prime-Order Group Operations (`decaf448.h`)
    // ------------------------------------------------------------------------

    /// Write the canonical 56-byte encoding of the group identity element (`00..00`) to `out`.
    pub fn decaf448_element_identity(out: *mut decaf448_element_t) -> c_int;

    /// Write the canonical 56-byte encoding of the RFC 9496 Decaf448 generator `G` to `out`.
    pub fn decaf448_element_generator(out: *mut decaf448_element_t) -> c_int;

    /// Validate that `elem` is a canonical RFC 9496 Decaf448 group element encoding.
    pub fn decaf448_element_validate(elem: *const decaf448_element_t) -> c_int;

    /// Validate and compare two canonical Decaf448 group elements in constant time.
    pub fn decaf448_element_equal(
        a: *const decaf448_element_t,
        b: *const decaf448_element_t,
    ) -> c_int;

    /// Compute `out = a + b` in the Decaf448 group.
    pub fn decaf448_element_add(
        out: *mut decaf448_element_t,
        a: *const decaf448_element_t,
        b: *const decaf448_element_t,
    ) -> c_int;

    /// Compute `out = a - b` in the Decaf448 group.
    pub fn decaf448_element_sub(
        out: *mut decaf448_element_t,
        a: *const decaf448_element_t,
        b: *const decaf448_element_t,
    ) -> c_int;

    /// Compute `out = -a` in the Decaf448 group.
    pub fn decaf448_element_neg(
        out: *mut decaf448_element_t,
        a: *const decaf448_element_t,
    ) -> c_int;

    /// Compute `out = scalar * point` in constant time with respect to `scalar`.
    pub fn decaf448_element_scalarmul(
        out: *mut decaf448_element_t,
        point: *const decaf448_element_t,
        scalar: *const decaf448_scalar_t,
    ) -> c_int;

    /// Compute `out = scalar * G` in constant time with respect to `scalar`.
    pub fn decaf448_element_scalarmul_base(
        out: *mut decaf448_element_t,
        scalar: *const decaf448_scalar_t,
    ) -> c_int;

    // ------------------------------------------------------------------------
    // Core Private / Public Keys, Tweaking & Zeroization (`decaf448.h`)
    // ------------------------------------------------------------------------

    /// Validate that `sk` is a canonical non-zero secret key scalar in `[1, l - 1]`.
    pub fn decaf448_seckey_validate(sk: *const decaf448_seckey_t) -> c_int;

    /// Validate that `pk` is a canonical non-identity Decaf448 public key.
    pub fn decaf448_pubkey_validate(pk: *const decaf448_pubkey_t) -> c_int;

    /// Derive the canonical public key `out_pk = sk * G` from secret key `sk`.
    pub fn decaf448_pubkey_from_seckey(
        out_pk: *mut decaf448_pubkey_t,
        sk: *const decaf448_seckey_t,
    ) -> c_int;

    /// Compute the additively tweaked secret key `out_sk = (sk + tweak) mod l`.
    pub fn decaf448_seckey_tweak_add(
        out_sk: *mut decaf448_seckey_t,
        sk: *const decaf448_seckey_t,
        tweak: *const decaf448_tweak_t,
    ) -> c_int;

    /// Compute the additively tweaked public key `out_pk = pk + tweak * G`.
    pub fn decaf448_pubkey_tweak_add(
        out_pk: *mut decaf448_pubkey_t,
        pk: *const decaf448_pubkey_t,
        tweak: *const decaf448_tweak_t,
    ) -> c_int;

    /// Overwrite `len` bytes starting at `ptr` with zeros without dead-store elimination.
    pub fn decaf448_zeroize(ptr: *mut c_void, len: usize);

    // ------------------------------------------------------------------------
    // Hedged Deterministic SHA-256 Schnorr Signatures (`schnorr448.h`)
    // ------------------------------------------------------------------------

    /// Sign a 32-byte `digest` under secret key `sk` with optional 32-byte `aux_rand`
    /// (`NULL` behaves identically to 32 zero bytes for pure determinism).
    pub fn schnorr448_sign(
        out_sig: *mut schnorr448_sig_t,
        sk: *const decaf448_seckey_t,
        digest: *const schnorr448_digest_t,
        aux_rand: *const schnorr448_aux_rand_t,
    ) -> c_int;

    /// Verify a 112-byte `(R || s)` Schnorr signature `sig` over `digest` against `pk`.
    pub fn schnorr448_verify(
        pk: *const decaf448_pubkey_t,
        digest: *const schnorr448_digest_t,
        sig: *const schnorr448_sig_t,
    ) -> c_int;

    // ------------------------------------------------------------------------
    // HMAC-SHA256 BIP-32-Like Hierarchical Key Derivation (`schnorr448.h`)
    // ------------------------------------------------------------------------

    /// Derive a master extended private key `out_xprv` from `seed` (`seed_len >= 16`).
    pub fn schnorr448_bip32_master_from_seed(
        out_xprv: *mut schnorr448_xprv_t,
        seed: *const u8,
        seed_len: usize,
    ) -> c_int;

    /// Derive the extended public key `out_xpub` from extended private key `xprv`.
    pub fn schnorr448_bip32_xpub_from_xprv(
        out_xpub: *mut schnorr448_xpub_t,
        xprv: *const schnorr448_xprv_t,
    ) -> c_int;

    /// Derive child extended private key `out_child` from `parent` at `index`.
    pub fn schnorr448_bip32_derive_xprv(
        out_child: *mut schnorr448_xprv_t,
        parent: *const schnorr448_xprv_t,
        index: u32,
    ) -> c_int;

    /// Derive non-hardened child extended public key `out_child` from `parent` at `index`.
    pub fn schnorr448_bip32_derive_xpub(
        out_child: *mut schnorr448_xpub_t,
        parent: *const schnorr448_xpub_t,
        index: u32,
    ) -> c_int;

    /// Derive non-hardened child extended public key `out_child` and its intermediate
    /// additive tweak scalar `out_tweak` from `parent` at `index`.
    pub fn schnorr448_bip32_derive_xpub_tweak(
        out_child: *mut schnorr448_xpub_t,
        out_tweak: *mut decaf448_tweak_t,
        parent: *const schnorr448_xpub_t,
        index: u32,
    ) -> c_int;

    // ------------------------------------------------------------------------
    // MuSig2* (BIP-0327) n-of-n Two-Round Schnorr Multi-Signatures (`schnorr448.h`)
    // ------------------------------------------------------------------------

    /// Sort `count` public keys in-place in ascending unsigned lexicographical byte order.
    pub fn schnorr448_musig2_key_sort(pubkeys: *mut decaf448_pubkey_t, count: usize) -> c_int;

    /// Non-interactively aggregate `count` public keys into cached context `out_ctx`.
    pub fn schnorr448_musig2_key_agg(
        out_ctx: *mut schnorr448_musig2_keyagg_ctx_t,
        pubkeys: *const decaf448_pubkey_t,
        count: usize,
    ) -> c_int;

    /// Apply plain additive `tweak` (`Q' = Q + t * G`, `tacc' = (tacc + t) mod l`) to `ctx`.
    pub fn schnorr448_musig2_apply_tweak(
        out_ctx: *mut schnorr448_musig2_keyagg_ctx_t,
        ctx: *const schnorr448_musig2_keyagg_ctx_t,
        tweak: *const decaf448_tweak_t,
    ) -> c_int;

    /// Generate a fresh single-use MuSig2* `(out_secnonce, out_pubnonce)` pair bound to `pk`.
    pub fn schnorr448_musig2_nonce_gen(
        out_secnonce: *mut schnorr448_musig2_secnonce_t,
        out_pubnonce: *mut schnorr448_musig2_pubnonce_t,
        session_rand: *const schnorr448_musig2_session_rand_t,
        sk: *const decaf448_seckey_t,
        pk: *const decaf448_pubkey_t,
        aggpk: *const decaf448_pubkey_t,
        digest: *const schnorr448_digest_t,
        extra_in: *const u8,
        extra_in_len: usize,
    ) -> c_int;

    /// Generate a deterministic counter-mode MuSig2* `(out_secnonce, out_pubnonce)` pair.
    pub fn schnorr448_musig2_counter_nonce_gen(
        out_secnonce: *mut schnorr448_musig2_secnonce_t,
        out_pubnonce: *mut schnorr448_musig2_pubnonce_t,
        counter: u64,
        sk: *const decaf448_seckey_t,
        pk: *const decaf448_pubkey_t,
        aggpk: *const decaf448_pubkey_t,
        digest: *const schnorr448_digest_t,
        extra_in: *const u8,
        extra_in_len: usize,
    ) -> c_int;

    /// Aggregate `count` individual signer public nonces into `out_aggnonce`.
    pub fn schnorr448_musig2_nonce_agg(
        out_aggnonce: *mut schnorr448_musig2_aggnonce_t,
        pubnonces: *const schnorr448_musig2_pubnonce_t,
        count: usize,
    ) -> c_int;

    /// Initialize a cached MuSig2* signing session `out_session`.
    pub fn schnorr448_musig2_session_init(
        out_session: *mut schnorr448_musig2_session_t,
        keyagg_ctx: *const schnorr448_musig2_keyagg_ctx_t,
        aggnonce: *const schnorr448_musig2_aggnonce_t,
        digest: *const schnorr448_digest_t,
    ) -> c_int;

    /// Produce a 56-byte partial signature `out_psig`, unconditionally wiping `secnonce`.
    pub fn schnorr448_musig2_partial_sign(
        out_psig: *mut schnorr448_musig2_psig_t,
        secnonce: *mut schnorr448_musig2_secnonce_t,
        sk: *const decaf448_seckey_t,
        session: *const schnorr448_musig2_session_t,
    ) -> c_int;

    /// Verify an individual signer's partial signature `psig` against `pubnonce`, `pk`, and `session`.
    pub fn schnorr448_musig2_partial_verify(
        psig: *const schnorr448_musig2_psig_t,
        pubnonce: *const schnorr448_musig2_pubnonce_t,
        pk: *const decaf448_pubkey_t,
        session: *const schnorr448_musig2_session_t,
    ) -> c_int;

    /// Aggregate `count` partial signatures for `session` into a 112-byte Schnorr signature.
    pub fn schnorr448_musig2_partial_sig_agg(
        out_sig: *mut schnorr448_sig_t,
        psigs: *const schnorr448_musig2_psig_t,
        count: usize,
        session: *const schnorr448_musig2_session_t,
    ) -> c_int;

    /// Stateless last-signer MuSig2* signing (`DeterministicSign`) with optional `aux_rand`.
    pub fn schnorr448_musig2_deterministic_sign(
        out_pubnonce: *mut schnorr448_musig2_pubnonce_t,
        out_psig: *mut schnorr448_musig2_psig_t,
        sk: *const decaf448_seckey_t,
        aggothernonce: *const schnorr448_musig2_aggnonce_t,
        pubkeys: *const decaf448_pubkey_t,
        pubkey_count: usize,
        tweaks: *const decaf448_tweak_t,
        tweak_count: usize,
        digest: *const schnorr448_digest_t,
        aux_rand: *const schnorr448_aux_rand_t,
    ) -> c_int;
}

#[cfg(test)]
mod tests {
    use core::ptr;

    use super::*;

    #[test]
    fn c_abi_layouts_and_constants_match_headers() {
        assert_eq!(DECAF448_SCALAR_LEN, 56);
        assert_eq!(DECAF448_WIDE_SCALAR_LEN, 112);
        assert_eq!(DECAF448_ELEMENT_LEN, 56);
        assert_eq!(DECAF448_PUBKEY_LEN, 56);
        assert_eq!(SCHNORR448_SIG_LEN, 112);
        assert_eq!(SCHNORR448_DIGEST_LEN, 32);
        assert_eq!(SCHNORR448_AUX_RAND_LEN, 32);
        assert_eq!(SCHNORR448_CHAINCODE_LEN, 32);
        assert_eq!(SCHNORR448_HARDENED_BIT, 0x8000_0000);

        assert_eq!(SCHNORR448_MUSIG2_SESSION_RAND_LEN, 32);
        assert_eq!(SCHNORR448_MUSIG2_SECNONCE_LEN, 168);
        assert_eq!(SCHNORR448_MUSIG2_PUBNONCE_LEN, 112);
        assert_eq!(SCHNORR448_MUSIG2_AGGNONCE_LEN, 112);
        assert_eq!(SCHNORR448_MUSIG2_PSIG_LEN, 56);
        assert_eq!(SCHNORR448_MUSIG2_KEYAGG_CTX_LEN, 200);
        assert_eq!(SCHNORR448_MUSIG2_SESSION_LEN, 368);

        assert_eq!(DECAF448_OK, 0);
        assert_eq!(DECAF448_ERR_NULL_PTR, -1);
        assert_eq!(DECAF448_ERR_INVALID_SCALAR, -2);
        assert_eq!(DECAF448_ERR_INVALID_ELEMENT, -3);
        assert_eq!(DECAF448_ERR_INVALID_KEY, -4);
        assert_eq!(DECAF448_ERR_INVALID_TWEAK, -5);
        assert_eq!(DECAF448_ERR_NOT_EQUAL, -6);

        assert_eq!(SCHNORR448_OK, 0);
        assert_eq!(SCHNORR448_ERR_NULL_PTR, -1);
        assert_eq!(SCHNORR448_ERR_INVALID_KEY, -4);
        assert_eq!(SCHNORR448_ERR_INVALID_TWEAK, -5);
        assert_eq!(SCHNORR448_ERR_INVALID_SIG, -100);
        assert_eq!(SCHNORR448_ERR_VERIFY_FAILED, -101);
        assert_eq!(SCHNORR448_ERR_INVALID_SEED, -102);
        assert_eq!(SCHNORR448_ERR_HARDENED_PUB, -103);
        assert_eq!(SCHNORR448_ERR_DERIVATION, -104);
        assert_eq!(SCHNORR448_ERR_INVALID_SIGNER_COUNT, -105);
        assert_eq!(SCHNORR448_ERR_INVALID_NONCE, -106);
        assert_eq!(SCHNORR448_ERR_INVALID_CONTEXT, -107);
        assert_eq!(SCHNORR448_ERR_INVALID_PARTIAL_SIG, -108);
        assert_eq!(SCHNORR448_ERR_INVALID_EXTRA_IN, -109);

        assert_eq!(size_of::<schnorr448_xprv_t>(), 88);
        assert_eq!(offset_of!(schnorr448_xprv_t, seckey), 0);
        assert_eq!(offset_of!(schnorr448_xprv_t, chain_code), 56);

        assert_eq!(size_of::<schnorr448_xpub_t>(), 88);
        assert_eq!(offset_of!(schnorr448_xpub_t, pubkey), 0);
        assert_eq!(offset_of!(schnorr448_xpub_t, chain_code), 56);

        assert_eq!(size_of::<schnorr448_musig2_secnonce_t>(), 168);
        assert_eq!(offset_of!(schnorr448_musig2_secnonce_t, k1), 0);
        assert_eq!(offset_of!(schnorr448_musig2_secnonce_t, k2), 56);
        assert_eq!(offset_of!(schnorr448_musig2_secnonce_t, pk), 112);

        assert_eq!(size_of::<schnorr448_musig2_keyagg_ctx_t>(), 200);
        assert_eq!(offset_of!(schnorr448_musig2_keyagg_ctx_t, agg_pubkey), 0);
        assert_eq!(offset_of!(schnorr448_musig2_keyagg_ctx_t, tweak_acc), 56);
        assert_eq!(
            offset_of!(schnorr448_musig2_keyagg_ctx_t, keyagg_list_hash),
            112
        );
        assert_eq!(offset_of!(schnorr448_musig2_keyagg_ctx_t, second_key), 144);

        assert_eq!(size_of::<schnorr448_musig2_session_t>(), 368);
        assert_eq!(offset_of!(schnorr448_musig2_session_t, keyagg_ctx), 0);
        assert_eq!(offset_of!(schnorr448_musig2_session_t, nonce_coeff), 200);
        assert_eq!(offset_of!(schnorr448_musig2_session_t, final_nonce), 256);
        assert_eq!(offset_of!(schnorr448_musig2_session_t, challenge), 312);
    }

    #[test]
    fn ffi_null_guards_and_dual_library_end_to_end() {
        let seed = b"decaf448-rust-ffi-dual-library-seed-0123456789";
        let mut master = schnorr448_xprv_t {
            seckey: decaf448_seckey_t { bytes: [0; 56] },
            chain_code: schnorr448_chaincode_t { bytes: [0; 32] },
        };

        unsafe {
            assert_eq!(
                schnorr448_bip32_master_from_seed(ptr::null_mut(), seed.as_ptr(), seed.len()),
                SCHNORR448_ERR_NULL_PTR
            );
            assert_eq!(
                schnorr448_bip32_master_from_seed(&mut master, ptr::null(), 0),
                SCHNORR448_ERR_NULL_PTR
            );
            assert_eq!(
                schnorr448_bip32_master_from_seed(&mut master, seed.as_ptr(), 15),
                SCHNORR448_ERR_INVALID_SEED
            );
            assert_eq!(
                schnorr448_bip32_master_from_seed(&mut master, seed.as_ptr(), seed.len()),
                SCHNORR448_OK
            );
            assert_eq!(decaf448_seckey_validate(&master.seckey), DECAF448_OK);

            // In-place hardened derivation m / 44' followed by non-hardened / 7.
            let mut acct = master;
            assert_eq!(
                schnorr448_bip32_derive_xprv(&mut acct, &acct, SCHNORR448_HARDENED_BIT | 44),
                SCHNORR448_OK
            );
            let mut acct_xpub = schnorr448_xpub_t {
                pubkey: decaf448_pubkey_t { bytes: [0; 56] },
                chain_code: schnorr448_chaincode_t { bytes: [0; 32] },
            };
            assert_eq!(
                schnorr448_bip32_xpub_from_xprv(&mut acct_xpub, &acct),
                SCHNORR448_OK
            );
            assert_eq!(decaf448_pubkey_validate(&acct_xpub.pubkey), DECAF448_OK);
            assert_eq!(
                schnorr448_bip32_derive_xpub(&mut acct_xpub, &acct_xpub, SCHNORR448_HARDENED_BIT),
                SCHNORR448_ERR_HARDENED_PUB
            );

            let mut child_xprv = acct;
            let mut child_xpub = acct_xpub;
            assert_eq!(
                schnorr448_bip32_derive_xprv(&mut child_xprv, &child_xprv, 7),
                SCHNORR448_OK
            );
            assert_eq!(
                schnorr448_bip32_derive_xpub(&mut child_xpub, &child_xpub, 7),
                SCHNORR448_OK
            );

            let mut direct_pk = decaf448_pubkey_t { bytes: [0; 56] };
            assert_eq!(
                decaf448_pubkey_from_seckey(&mut direct_pk, &child_xprv.seckey),
                DECAF448_OK
            );
            assert_eq!(direct_pk.bytes, child_xpub.pubkey.bytes);
            assert_eq!(child_xprv.chain_code.bytes, child_xpub.chain_code.bytes);

            let digest = schnorr448_digest_t { bytes: [0x42; 32] };
            let zero_aux = schnorr448_aux_rand_t { bytes: [0x00; 32] };
            let aux = schnorr448_aux_rand_t { bytes: [0xA5; 32] };
            let mut sig_null = schnorr448_sig_t { bytes: [0; 112] };
            let mut sig_zero = schnorr448_sig_t { bytes: [0; 112] };
            let mut sig_hedged = schnorr448_sig_t { bytes: [0; 112] };

            assert_eq!(
                schnorr448_sign(&mut sig_null, &child_xprv.seckey, &digest, ptr::null()),
                SCHNORR448_OK
            );
            assert_eq!(
                schnorr448_sign(&mut sig_zero, &child_xprv.seckey, &digest, &zero_aux),
                SCHNORR448_OK
            );
            assert_eq!(
                schnorr448_sign(&mut sig_hedged, &child_xprv.seckey, &digest, &aux),
                SCHNORR448_OK
            );
            assert_eq!(sig_null.bytes, sig_zero.bytes);
            assert_ne!(sig_null.bytes, sig_hedged.bytes);

            assert_eq!(
                schnorr448_verify(&child_xpub.pubkey, &digest, &sig_null),
                SCHNORR448_OK
            );
            assert_eq!(
                schnorr448_verify(&child_xpub.pubkey, &digest, &sig_hedged),
                SCHNORR448_OK
            );

            decaf448_zeroize((&raw mut master).cast(), size_of::<schnorr448_xprv_t>());
            decaf448_zeroize((&raw mut acct).cast(), size_of::<schnorr448_xprv_t>());
            decaf448_zeroize((&raw mut child_xprv).cast(), size_of::<schnorr448_xprv_t>());
            decaf448_zeroize(ptr::null_mut(), 0);
            decaf448_zeroize(ptr::null_mut(), 56);
            assert_eq!(master.seckey.bytes, [0u8; 56]);
            assert_eq!(master.chain_code.bytes, [0u8; 32]);
        }
    }

    #[test]
    fn ffi_matches_independent_python_oracle_vector() {
        fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
            assert_eq!(hex.len(), N * 2);
            let mut out = [0u8; N];
            for (i, pair) in hex.as_bytes().chunks_exact(2).enumerate() {
                let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
                let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
                out[i] = (hi << 4) | lo;
            }
            out
        }

        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = i as u8;
        }
        let expected_sk = decode_hex::<56>(
            "690daa824dd6feec608b2c83bdadefc0999b06404e277dbe40779049b3f1e373\
             5f922bef6e4042d7971eaf875f6941afdd179151c6738925",
        );
        let expected_pk = decode_hex::<56>(
            "2cae703a07e5630f22ea37dfc7faf0198cdb88c6e780a088b47b173dbef35546\
             1ec210a275b7e4739a66c3ec41e7a89ee77879e7feca17c5",
        );
        let expected_cc =
            decode_hex::<32>("54f4dfd4ea5b8fb1af315694ed01a41ebb14760e1cc748a73197b385ab061c65");
        let digest = schnorr448_digest_t {
            bytes: decode_hex::<32>(
                "6a946b351b37bd7b8ca6800318de5ae6a5a21372fc93c83814b38467590fbff8",
            ),
        };
        let expected_sig_hedged = decode_hex::<112>(
            "7eef5118ce5fabfbdb190620de236b4f5a4b8dc0119020ae929696caad127c6e\
             973062ffb1f7bdbf4e357ea40bf8b884603e5f071215eeb0669dd619ce8179a9\
             b638c7f7c5942be857348eb1e7a0bbdf28bf8823647763bf98a01ea7ecbe5580\
             6a8236791fbeee2defd0f8b44934111a",
        );

        unsafe {
            let mut xprv = schnorr448_xprv_t {
                seckey: decaf448_seckey_t { bytes: [0; 56] },
                chain_code: schnorr448_chaincode_t { bytes: [0; 32] },
            };
            assert_eq!(
                schnorr448_bip32_master_from_seed(&mut xprv, seed.as_ptr(), seed.len()),
                SCHNORR448_OK
            );
            assert_eq!(
                schnorr448_bip32_derive_xprv(&mut xprv, &xprv, SCHNORR448_HARDENED_BIT | 44),
                SCHNORR448_OK
            );
            assert_eq!(
                schnorr448_bip32_derive_xprv(&mut xprv, &xprv, 7),
                SCHNORR448_OK
            );
            let mut xpub = schnorr448_xpub_t {
                pubkey: decaf448_pubkey_t { bytes: [0; 56] },
                chain_code: schnorr448_chaincode_t { bytes: [0; 32] },
            };
            assert_eq!(
                schnorr448_bip32_xpub_from_xprv(&mut xpub, &xprv),
                SCHNORR448_OK
            );

            assert_eq!(xprv.seckey.bytes, expected_sk);
            assert_eq!(xprv.chain_code.bytes, expected_cc);
            assert_eq!(xpub.pubkey.bytes, expected_pk);
            assert_eq!(xpub.chain_code.bytes, expected_cc);

            let aux = schnorr448_aux_rand_t { bytes: [0xA5; 32] };
            let mut sig = schnorr448_sig_t { bytes: [0; 112] };
            assert_eq!(
                schnorr448_sign(&mut sig, &xprv.seckey, &digest, &aux),
                SCHNORR448_OK
            );
            assert_eq!(sig.bytes, expected_sig_hedged);
            assert_eq!(
                schnorr448_verify(&xpub.pubkey, &digest, &sig),
                SCHNORR448_OK
            );
        }
    }

    #[test]
    fn ffi_musig2_and_bip32_tweak_end_to_end_and_null_guards() {
        let seeds: [&[u8]; 3] = [
            b"schnorr448-ffi-musig2-signer-0-001",
            b"schnorr448-ffi-musig2-signer-1-002",
            b"schnorr448-ffi-musig2-signer-2-003",
        ];

        unsafe {
            let mut sks = [decaf448_seckey_t { bytes: [0; 56] }; 3];
            let mut pks = [decaf448_pubkey_t { bytes: [0; 56] }; 3];
            for i in 0..3 {
                let mut xprv = schnorr448_xprv_t {
                    seckey: decaf448_seckey_t { bytes: [0; 56] },
                    chain_code: schnorr448_chaincode_t { bytes: [0; 32] },
                };
                assert_eq!(
                    schnorr448_bip32_master_from_seed(&mut xprv, seeds[i].as_ptr(), seeds[i].len()),
                    SCHNORR448_OK
                );
                sks[i] = xprv.seckey;
                assert_eq!(
                    decaf448_pubkey_from_seckey(&mut pks[i], &sks[i]),
                    DECAF448_OK
                );
                decaf448_zeroize((&raw mut xprv).cast(), size_of::<schnorr448_xprv_t>());
            }

            // Null & count guards.
            assert_eq!(
                schnorr448_musig2_key_sort(ptr::null_mut(), 0),
                SCHNORR448_ERR_NULL_PTR
            );
            assert_eq!(
                schnorr448_musig2_key_sort(pks.as_mut_ptr(), 0),
                SCHNORR448_ERR_INVALID_SIGNER_COUNT
            );

            let mut sorted_pks = pks;
            assert_eq!(
                schnorr448_musig2_key_sort(sorted_pks.as_mut_ptr(), 3),
                SCHNORR448_OK
            );

            let mut sorted_sks = [decaf448_seckey_t { bytes: [0; 56] }; 3];
            for i in 0..3 {
                for j in 0..3 {
                    if sorted_pks[i].bytes == pks[j].bytes {
                        sorted_sks[i] = sks[j];
                        break;
                    }
                }
            }

            let mut ctx = schnorr448_musig2_keyagg_ctx_t {
                agg_pubkey: decaf448_pubkey_t { bytes: [0; 56] },
                tweak_acc: decaf448_tweak_t { bytes: [0; 56] },
                keyagg_list_hash: [0; 32],
                second_key: [0; 56],
            };
            assert_eq!(
                schnorr448_musig2_key_agg(&mut ctx, ptr::null(), 0),
                SCHNORR448_ERR_NULL_PTR
            );
            assert_eq!(
                schnorr448_musig2_key_agg(&mut ctx, sorted_pks.as_ptr(), 3),
                SCHNORR448_OK
            );

            // Derive non-hardened BIP-32 child with tweak and apply in-place.
            let mut agg_xpub = schnorr448_xpub_t {
                pubkey: ctx.agg_pubkey,
                chain_code: schnorr448_chaincode_t { bytes: [0x5A; 32] },
            };
            let mut tw = decaf448_tweak_t { bytes: [0; 56] };
            assert_eq!(
                schnorr448_bip32_derive_xpub_tweak(&mut agg_xpub, &mut tw, &agg_xpub, 11),
                SCHNORR448_OK
            );
            assert_eq!(
                schnorr448_musig2_apply_tweak(&mut ctx, &ctx, &tw),
                SCHNORR448_OK
            );
            assert_eq!(ctx.agg_pubkey.bytes, agg_xpub.pubkey.bytes);

            let digest = schnorr448_digest_t { bytes: [0x7E; 32] };
            let rand0 = schnorr448_musig2_session_rand_t { bytes: [0x11; 32] };
            let aux2 = schnorr448_aux_rand_t { bytes: [0x33; 32] };

            let mut sn0 = schnorr448_musig2_secnonce_t {
                k1: decaf448_scalar_t { bytes: [0; 56] },
                k2: decaf448_scalar_t { bytes: [0; 56] },
                pk: decaf448_pubkey_t { bytes: [0; 56] },
            };
            let mut pn0 = schnorr448_musig2_pubnonce_t { bytes: [0; 112] };
            assert_eq!(
                schnorr448_musig2_nonce_gen(
                    &mut sn0,
                    &mut pn0,
                    &rand0,
                    &sorted_sks[0],
                    &sorted_pks[0],
                    &ctx.agg_pubkey,
                    &digest,
                    ptr::null(),
                    1,
                ),
                SCHNORR448_ERR_NULL_PTR
            );
            assert_eq!(
                schnorr448_musig2_nonce_gen(
                    &mut sn0,
                    &mut pn0,
                    &rand0,
                    &sorted_sks[0],
                    &sorted_pks[0],
                    &ctx.agg_pubkey,
                    &digest,
                    b"ffi-extra".as_ptr(),
                    9,
                ),
                SCHNORR448_OK
            );

            let mut sn1 = schnorr448_musig2_secnonce_t {
                k1: decaf448_scalar_t { bytes: [0; 56] },
                k2: decaf448_scalar_t { bytes: [0; 56] },
                pk: decaf448_pubkey_t { bytes: [0; 56] },
            };
            let mut pn1 = schnorr448_musig2_pubnonce_t { bytes: [0; 112] };
            assert_eq!(
                schnorr448_musig2_counter_nonce_gen(
                    &mut sn1,
                    &mut pn1,
                    42,
                    &sorted_sks[1],
                    &sorted_pks[1],
                    &ctx.agg_pubkey,
                    &digest,
                    ptr::null(),
                    0,
                ),
                SCHNORR448_OK
            );

            let other_pns = [pn0, pn1];
            let mut agg_other = schnorr448_musig2_aggnonce_t { bytes: [0; 112] };
            assert_eq!(
                schnorr448_musig2_nonce_agg(&mut agg_other, other_pns.as_ptr(), 2),
                SCHNORR448_OK
            );

            let mut pn2 = schnorr448_musig2_pubnonce_t { bytes: [0; 112] };
            let mut psig2 = schnorr448_musig2_psig_t { bytes: [0; 56] };
            let tweaks = [tw];
            assert_eq!(
                schnorr448_musig2_deterministic_sign(
                    &mut pn2,
                    &mut psig2,
                    &sorted_sks[2],
                    &agg_other,
                    sorted_pks.as_ptr(),
                    3,
                    ptr::null(),
                    1,
                    &digest,
                    &aux2,
                ),
                SCHNORR448_ERR_NULL_PTR
            );
            assert_eq!(
                schnorr448_musig2_deterministic_sign(
                    &mut pn2,
                    &mut psig2,
                    &sorted_sks[2],
                    &agg_other,
                    sorted_pks.as_ptr(),
                    3,
                    tweaks.as_ptr(),
                    1,
                    &digest,
                    &aux2,
                ),
                SCHNORR448_OK
            );

            let all_pns = [pn0, pn1, pn2];
            let mut aggnonce = schnorr448_musig2_aggnonce_t { bytes: [0; 112] };
            assert_eq!(
                schnorr448_musig2_nonce_agg(&mut aggnonce, all_pns.as_ptr(), 3),
                SCHNORR448_OK
            );

            let mut session = schnorr448_musig2_session_t {
                keyagg_ctx: ctx,
                nonce_coeff: decaf448_scalar_t { bytes: [0; 56] },
                final_nonce: decaf448_pubkey_t { bytes: [0; 56] },
                challenge: decaf448_scalar_t { bytes: [0; 56] },
            };
            assert_eq!(
                schnorr448_musig2_session_init(&mut session, &ctx, &aggnonce, &digest),
                SCHNORR448_OK
            );

            // Unconditional secnonce wipe even on NULL required pointer.
            let mut sn_wipe = sn0;
            assert_eq!(
                schnorr448_musig2_partial_sign(
                    ptr::null_mut(),
                    &mut sn_wipe,
                    &sorted_sks[0],
                    &session
                ),
                SCHNORR448_ERR_NULL_PTR
            );
            assert_eq!(sn_wipe.k1.bytes, [0u8; 56]);
            assert_eq!(sn_wipe.k2.bytes, [0u8; 56]);
            assert_eq!(sn_wipe.pk.bytes, [0u8; 56]);

            let mut psig0 = schnorr448_musig2_psig_t { bytes: [0; 56] };
            let mut psig1 = schnorr448_musig2_psig_t { bytes: [0; 56] };
            assert_eq!(
                schnorr448_musig2_partial_sign(&mut psig0, &mut sn0, &sorted_sks[0], &session),
                SCHNORR448_OK
            );
            // Reuse must fail with INVALID_NONCE.
            assert_eq!(
                schnorr448_musig2_partial_sign(&mut psig0, &mut sn0, &sorted_sks[0], &session),
                SCHNORR448_ERR_INVALID_NONCE
            );
            assert_eq!(
                schnorr448_musig2_partial_sign(&mut psig1, &mut sn1, &sorted_sks[1], &session),
                SCHNORR448_OK
            );

            assert_eq!(
                schnorr448_musig2_partial_verify(&psig0, &pn0, &sorted_pks[0], &session),
                SCHNORR448_OK
            );
            assert_eq!(
                schnorr448_musig2_partial_verify(&psig1, &pn1, &sorted_pks[1], &session),
                SCHNORR448_OK
            );
            assert_eq!(
                schnorr448_musig2_partial_verify(&psig2, &pn2, &sorted_pks[2], &session),
                SCHNORR448_OK
            );

            let psigs = [psig0, psig1, psig2];
            let mut agg_sig = schnorr448_sig_t { bytes: [0; 112] };
            assert_eq!(
                schnorr448_musig2_partial_sig_agg(&mut agg_sig, psigs.as_ptr(), 3, &session),
                SCHNORR448_OK
            );
            assert_eq!(
                schnorr448_verify(&agg_xpub.pubkey, &digest, &agg_sig),
                SCHNORR448_OK
            );

            decaf448_zeroize((&raw mut sks).cast(), size_of::<[decaf448_seckey_t; 3]>());
            decaf448_zeroize(
                (&raw mut sorted_sks).cast(),
                size_of::<[decaf448_seckey_t; 3]>(),
            );
        }
    }
}
