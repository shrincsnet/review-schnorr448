//! Freestanding C ABI layer for Decaf448 hedged deterministic SHA-256 Schnorr
//! signatures, HMAC-SHA256 BIP-32-like hierarchical key derivation, and
//! MuSig2* (BIP-0327) n-of-n two-round Schnorr multi-signatures.
//!
//! Exports ONLY the 18 protocol functions declared in `include/schnorr448.h`
//! for `libschnorr448.a` (no core `decaf448_*` symbols) so it links cleanly
//! alongside `libdecaf448.a` with zero duplicate symbols, zero libc
//! dependency, and zero heap allocation.
//!
//! Safety & side-channel invariants:
//! - Every required pointer parameter is nullable and checked; passing `null`
//!   returns `SCHNORR448_ERR_NULL_PTR` without mutating any output buffer.
//!   Optional arguments follow the header contract (`aux_rand` in
//!   `schnorr448_sign`; `aux_rand` and `tweaks` when `tweak_count == 0` in
//!   `schnorr448_musig2_deterministic_sign`; `sk`, `aggpk`, `digest`, and
//!   `extra_in` when `extra_in_len == 0` in `schnorr448_musig2_nonce_gen`;
//!   `aggpk`, `digest`, and `extra_in` when `extra_in_len == 0` in
//!   `schnorr448_musig2_counter_nonce_gen`). Array pointers (`seed`,
//!   `pubkeys`, `pubnonces`, `psigs`) always reject `null` regardless of
//!   length/count.
//! - In `schnorr448_musig2_partial_sign`, a non-null `secnonce` is
//!   unconditionally wiped to all zeros on EVERY return path (including when
//!   other required pointers are `null` or on any error).
//! - All outputs are staged in local stack variables before writing `out.*`, so
//!   in-place pointer aliasing (`out_child == parent`, `out_ctx == ctx`, or
//!   overlapping buffers) is always safe and outputs remain untouched on error.
//! - Every staged secret temporary (`seckey`, `chain_code`, `aux_copy`,
//!   `session_rand`, `tweak`, `secnonce`) is securely wiped via
//!   `defer std.crypto.secureZero` / `defer SecNonce.zeroize` on both success
//!   and error paths.

const std = @import("std");
const decaf448 = @import("decaf448");
const root = @import("root.zig");
const musig2 = @import("musig2.zig");

// ============================================================================
// Status Codes (`schnorr448_status_t` in `include/schnorr448.h`)
// ============================================================================

/// Operation succeeded (aliases `DECAF448_OK`).
pub const SCHNORR448_OK: c_int = 0;

/// A required pointer argument was NULL (aliases `DECAF448_ERR_NULL_PTR`).
pub const SCHNORR448_ERR_NULL_PTR: c_int = -1;

/// Secret/public key is invalid, zero, or the group identity element (aliases `DECAF448_ERR_INVALID_KEY`).
pub const SCHNORR448_ERR_INVALID_KEY: c_int = -4;

/// Additive tweak scalar is not canonical (`>= l`) (aliases `DECAF448_ERR_INVALID_TWEAK`).
pub const SCHNORR448_ERR_INVALID_TWEAK: c_int = -5;

/// Signature has a non-canonical `R` encoding or scalar `s >= l`.
pub const SCHNORR448_ERR_INVALID_SIG: c_int = -100;

/// Signature or partial signature verification equation did not hold.
pub const SCHNORR448_ERR_VERIFY_FAILED: c_int = -101;

/// Master seed length is shorter than 16 bytes.
pub const SCHNORR448_ERR_INVALID_SEED: c_int = -102;

/// Hardened index (`>= 0x80000000`) rejected for public child derivation.
pub const SCHNORR448_ERR_HARDENED_PUB: c_int = -103;

/// Derived master key, child key, aggregate key, or nonce cancelled to zero/identity.
pub const SCHNORR448_ERR_DERIVATION: c_int = -104;

/// Signer, nonce, or partial-signature count is 0 or exceeds `UINT32_MAX`.
pub const SCHNORR448_ERR_INVALID_SIGNER_COUNT: c_int = -105;

/// Nonce is non-canonical, identity (where disallowed), zeroed, or pk-mismatched.
pub const SCHNORR448_ERR_INVALID_NONCE: c_int = -106;

/// `KeyAggContext` or `Session` contains invalid or non-canonical fields.
pub const SCHNORR448_ERR_INVALID_CONTEXT: c_int = -107;

/// Partial signature scalar is non-canonical (`>= l`).
pub const SCHNORR448_ERR_INVALID_PARTIAL_SIG: c_int = -108;

/// `extra_in_len` exceeds `UINT32_MAX`.
pub const SCHNORR448_ERR_INVALID_EXTRA_IN: c_int = -109;

// ============================================================================
// C ABI Wrapper Structs (matching `decaf448.h` and `schnorr448.h`)
// ============================================================================

/// Canonical 56-byte little-endian scalar in `[0, l - 1]` (`decaf448_scalar_t`).
pub const Decaf448Scalar = extern struct { bytes: [56]u8 };

/// Canonical 56-byte non-zero secret key scalar in `[1, l - 1]` (`decaf448_seckey_t`).
pub const Decaf448Seckey = extern struct { bytes: [56]u8 };

/// Canonical 56-byte non-identity public key encoding (`decaf448_pubkey_t`).
pub const Decaf448Pubkey = extern struct { bytes: [56]u8 };

/// Canonical 56-byte additive tweak scalar in `[0, l - 1]` (`decaf448_tweak_t`).
pub const Decaf448Tweak = extern struct { bytes: [56]u8 };

/// Canonical 112-byte Schnorr signature encoding `R || s` (`schnorr448_sig_t`).
pub const Schnorr448Sig = extern struct { bytes: [112]u8 };

/// Fixed 32-byte pre-hashed message digest (`schnorr448_digest_t`).
pub const Schnorr448Digest = extern struct { bytes: [32]u8 };

/// Optional 32-byte auxiliary randomness for hedged signing (`schnorr448_aux_rand_t`).
pub const Schnorr448AuxRand = extern struct { bytes: [32]u8 };

/// 32-byte BIP-32 chain code (`schnorr448_chaincode_t`).
pub const Schnorr448Chaincode = extern struct { bytes: [32]u8 };

/// Extended private key: 56-byte secret key + 32-byte chain code (`schnorr448_xprv_t`).
pub const Schnorr448Xprv = extern struct {
    seckey: Decaf448Seckey,
    chain_code: Schnorr448Chaincode,
};

/// Extended public key: 56-byte public key + 32-byte chain code (`schnorr448_xpub_t`).
pub const Schnorr448Xpub = extern struct {
    pubkey: Decaf448Pubkey,
    chain_code: Schnorr448Chaincode,
};

/// 32-byte caller-supplied fresh session randomness (`schnorr448_musig2_session_rand_t`).
pub const Schnorr448Musig2SessionRand = extern struct { bytes: [32]u8 };

/// 112-byte individual signer public nonce `R1 || R2` (`schnorr448_musig2_pubnonce_t`).
pub const Schnorr448Musig2PubNonce = extern struct { bytes: [112]u8 };

/// 112-byte aggregated public nonce `R1 || R2` (`schnorr448_musig2_aggnonce_t`).
pub const Schnorr448Musig2AggNonce = extern struct { bytes: [112]u8 };

/// 56-byte canonical partial signature scalar (`schnorr448_musig2_psig_t`).
pub const Schnorr448Musig2Psig = extern struct { bytes: [56]u8 };

/// Single-use 168-byte secret nonce `(k1, k2, pk)` (`schnorr448_musig2_secnonce_t`).
pub const Schnorr448Musig2SecNonce = extern struct {
    k1: Decaf448Scalar,
    k2: Decaf448Scalar,
    pk: Decaf448Pubkey,
};

/// Cached 200-byte MuSig2* key-aggregation context (`schnorr448_musig2_keyagg_ctx_t`).
pub const Schnorr448Musig2KeyAggCtx = extern struct {
    agg_pubkey: Decaf448Pubkey,
    tweak_acc: Decaf448Tweak,
    keyagg_list_hash: [32]u8,
    second_key: [56]u8,
};

/// Cached 368-byte MuSig2* signing session (`schnorr448_musig2_session_t`).
pub const Schnorr448Musig2Session = extern struct {
    keyagg_ctx: Schnorr448Musig2KeyAggCtx,
    nonce_coeff: Decaf448Scalar,
    final_nonce: Decaf448Pubkey,
    challenge: Decaf448Scalar,
};

const MAX_PUBKEYS_COUNT: usize = @min(std.math.maxInt(u32), std.math.maxInt(usize) / @sizeOf(Decaf448Pubkey));
const MAX_TWEAKS_COUNT: usize = @min(std.math.maxInt(u32), std.math.maxInt(usize) / @sizeOf(Decaf448Tweak));
const MAX_PUBNONCES_COUNT: usize = @min(std.math.maxInt(u32), std.math.maxInt(usize) / @sizeOf(Schnorr448Musig2PubNonce));
const MAX_PSIGS_COUNT: usize = @min(std.math.maxInt(u32), std.math.maxInt(usize) / @sizeOf(Schnorr448Musig2Psig));

comptime {
    if (@sizeOf(Decaf448Scalar) != 56 or @alignOf(Decaf448Scalar) != 1 or @offsetOf(Decaf448Scalar, "bytes") != 0)
        @compileError("Decaf448Scalar ABI layout mismatch");
    if (@sizeOf(Decaf448Seckey) != 56 or @alignOf(Decaf448Seckey) != 1 or @offsetOf(Decaf448Seckey, "bytes") != 0 or
        @sizeOf(Decaf448Seckey) != @sizeOf(decaf448.SecretKey))
        @compileError("Decaf448Seckey ABI layout mismatch");
    if (@sizeOf(Decaf448Pubkey) != 56 or @alignOf(Decaf448Pubkey) != 1 or @offsetOf(Decaf448Pubkey, "bytes") != 0 or
        @sizeOf(Decaf448Pubkey) != @sizeOf(decaf448.PublicKey))
        @compileError("Decaf448Pubkey ABI layout mismatch");
    if (@sizeOf(Decaf448Tweak) != 56 or @alignOf(Decaf448Tweak) != 1 or @offsetOf(Decaf448Tweak, "bytes") != 0 or
        @sizeOf(Decaf448Tweak) != @sizeOf(decaf448.Tweak))
        @compileError("Decaf448Tweak ABI layout mismatch");
    if (@sizeOf(Schnorr448Sig) != 112 or @alignOf(Schnorr448Sig) != 1 or @offsetOf(Schnorr448Sig, "bytes") != 0)
        @compileError("Schnorr448Sig ABI layout mismatch");
    if (@sizeOf(Schnorr448Digest) != 32 or @alignOf(Schnorr448Digest) != 1 or @offsetOf(Schnorr448Digest, "bytes") != 0)
        @compileError("Schnorr448Digest ABI layout mismatch");
    if (@sizeOf(Schnorr448AuxRand) != 32 or @alignOf(Schnorr448AuxRand) != 1 or @offsetOf(Schnorr448AuxRand, "bytes") != 0)
        @compileError("Schnorr448AuxRand ABI layout mismatch");
    if (@sizeOf(Schnorr448Chaincode) != 32 or @alignOf(Schnorr448Chaincode) != 1 or @offsetOf(Schnorr448Chaincode, "bytes") != 0)
        @compileError("Schnorr448Chaincode ABI layout mismatch");
    if (@sizeOf(Schnorr448Xprv) != 88 or @alignOf(Schnorr448Xprv) != 1 or
        @offsetOf(Schnorr448Xprv, "seckey") != 0 or
        @offsetOf(Schnorr448Xprv, "chain_code") != 56)
        @compileError("Schnorr448Xprv ABI layout mismatch");
    if (@sizeOf(Schnorr448Xpub) != 88 or @alignOf(Schnorr448Xpub) != 1 or
        @offsetOf(Schnorr448Xpub, "pubkey") != 0 or
        @offsetOf(Schnorr448Xpub, "chain_code") != 56)
        @compileError("Schnorr448Xpub ABI layout mismatch");

    if (@sizeOf(Schnorr448Musig2SessionRand) != 32 or @alignOf(Schnorr448Musig2SessionRand) != 1 or
        @offsetOf(Schnorr448Musig2SessionRand, "bytes") != 0 or
        @sizeOf(Schnorr448Musig2SessionRand) != @sizeOf(root.SessionRand))
        @compileError("Schnorr448Musig2SessionRand ABI layout mismatch");
    if (@sizeOf(Schnorr448Musig2PubNonce) != 112 or @alignOf(Schnorr448Musig2PubNonce) != 1 or
        @offsetOf(Schnorr448Musig2PubNonce, "bytes") != 0 or
        @sizeOf(Schnorr448Musig2PubNonce) != @sizeOf(root.PubNonce))
        @compileError("Schnorr448Musig2PubNonce ABI layout mismatch");
    if (@sizeOf(Schnorr448Musig2AggNonce) != 112 or @alignOf(Schnorr448Musig2AggNonce) != 1 or
        @offsetOf(Schnorr448Musig2AggNonce, "bytes") != 0 or
        @sizeOf(Schnorr448Musig2AggNonce) != @sizeOf(root.AggNonce))
        @compileError("Schnorr448Musig2AggNonce ABI layout mismatch");
    if (@sizeOf(Schnorr448Musig2Psig) != 56 or @alignOf(Schnorr448Musig2Psig) != 1 or
        @offsetOf(Schnorr448Musig2Psig, "bytes") != 0 or
        @sizeOf(Schnorr448Musig2Psig) != @sizeOf(root.PartialSignature))
        @compileError("Schnorr448Musig2Psig ABI layout mismatch");
    if (@sizeOf(Schnorr448Musig2SecNonce) != 168 or @alignOf(Schnorr448Musig2SecNonce) != 1 or
        @sizeOf(Schnorr448Musig2SecNonce) != @sizeOf(root.SecNonce) or
        @offsetOf(Schnorr448Musig2SecNonce, "k1") != @offsetOf(root.SecNonce, "k1") or
        @offsetOf(Schnorr448Musig2SecNonce, "k2") != @offsetOf(root.SecNonce, "k2") or
        @offsetOf(Schnorr448Musig2SecNonce, "pk") != @offsetOf(root.SecNonce, "pk"))
        @compileError("Schnorr448Musig2SecNonce ABI layout mismatch");
    if (@sizeOf(Schnorr448Musig2KeyAggCtx) != 200 or @alignOf(Schnorr448Musig2KeyAggCtx) != 1 or
        @sizeOf(Schnorr448Musig2KeyAggCtx) != @sizeOf(root.KeyAggContext) or
        @offsetOf(Schnorr448Musig2KeyAggCtx, "agg_pubkey") != @offsetOf(root.KeyAggContext, "agg_pubkey") or
        @offsetOf(Schnorr448Musig2KeyAggCtx, "tweak_acc") != @offsetOf(root.KeyAggContext, "tweak_acc") or
        @offsetOf(Schnorr448Musig2KeyAggCtx, "keyagg_list_hash") != @offsetOf(root.KeyAggContext, "keyagg_list_hash") or
        @offsetOf(Schnorr448Musig2KeyAggCtx, "second_key") != @offsetOf(root.KeyAggContext, "second_key"))
        @compileError("Schnorr448Musig2KeyAggCtx ABI layout mismatch");
    if (@sizeOf(Schnorr448Musig2Session) != 368 or @alignOf(Schnorr448Musig2Session) != 1 or
        @sizeOf(Schnorr448Musig2Session) != @sizeOf(root.Session) or
        @offsetOf(Schnorr448Musig2Session, "keyagg_ctx") != @offsetOf(root.Session, "keyagg_ctx") or
        @offsetOf(Schnorr448Musig2Session, "nonce_coeff") != @offsetOf(root.Session, "nonce_coeff") or
        @offsetOf(Schnorr448Musig2Session, "final_nonce") != @offsetOf(root.Session, "final_nonce") or
        @offsetOf(Schnorr448Musig2Session, "challenge") != @offsetOf(root.Session, "challenge"))
        @compileError("Schnorr448Musig2Session ABI layout mismatch");
}

/// Maps any native Zig `root.Error` (Schnorr, BIP-32, or MuSig2) onto its
/// C ABI status code exhaustively.
fn statusFromError(err: root.Error) c_int {
    return switch (err) {
        error.InvalidSecretKey, error.InvalidPublicKey => SCHNORR448_ERR_INVALID_KEY,
        error.InvalidTweak => SCHNORR448_ERR_INVALID_TWEAK,
        error.InvalidSignature => SCHNORR448_ERR_INVALID_SIG,
        error.VerificationFailed => SCHNORR448_ERR_VERIFY_FAILED,
        error.InvalidSeed => SCHNORR448_ERR_INVALID_SEED,
        error.HardenedPublicDerivation => SCHNORR448_ERR_HARDENED_PUB,
        error.DerivationFailed => SCHNORR448_ERR_DERIVATION,
        error.InvalidSignerCount => SCHNORR448_ERR_INVALID_SIGNER_COUNT,
        error.InvalidNonce => SCHNORR448_ERR_INVALID_NONCE,
        error.InvalidContext => SCHNORR448_ERR_INVALID_CONTEXT,
        error.InvalidPartialSig => SCHNORR448_ERR_INVALID_PARTIAL_SIG,
        error.InvalidExtraInput => SCHNORR448_ERR_INVALID_EXTRA_IN,
    };
}

fn writeKeyAggCtx(out: *Schnorr448Musig2KeyAggCtx, src: *const root.KeyAggContext) void {
    out.agg_pubkey.bytes = src.agg_pubkey;
    out.tweak_acc.bytes = src.tweak_acc;
    out.keyagg_list_hash = src.keyagg_list_hash;
    out.second_key = src.second_key;
}

// ============================================================================
// Hedged Deterministic SHA-256 Schnorr Signatures (32-Byte Digests)
// ============================================================================

/// Signs a 32-byte `digest` under secret key `sk` with optional 32-byte
/// `aux_rand`, writing the canonical 112-byte `(R || s)` signature to `out_sig`.
///
/// Passing `aux_rand == null` behaves identically to 32 zero bytes for pure
/// determinism. Safe if `out_sig` overlaps any input buffer; wipes staged
/// auxiliary randomness on both success and error paths.
pub export fn schnorr448_sign(
    out_sig: ?*Schnorr448Sig,
    sk: ?*const Decaf448Seckey,
    digest: ?*const Schnorr448Digest,
    aux_rand: ?*const Schnorr448AuxRand,
) callconv(.c) c_int {
    const out_ptr = out_sig orelse return SCHNORR448_ERR_NULL_PTR;
    const sk_ptr = sk orelse return SCHNORR448_ERR_NULL_PTR;
    const digest_ptr = digest orelse return SCHNORR448_ERR_NULL_PTR;

    var aux_copy: ?root.AuxRand = if (aux_rand) |ptr| ptr.bytes else null;
    defer if (aux_copy) |*buf| std.crypto.secureZero(u8, buf);

    const staged: root.Signature = root.sign(sk_ptr.bytes, digest_ptr.bytes, aux_copy) catch |err| {
        return statusFromError(err);
    };
    out_ptr.bytes = staged;
    return SCHNORR448_OK;
}

/// Strictly verifies a 112-byte `(R || s)` Schnorr signature `sig` over a
/// 32-byte `digest` against canonical non-identity public key `pk`.
pub export fn schnorr448_verify(
    pk: ?*const Decaf448Pubkey,
    digest: ?*const Schnorr448Digest,
    sig: ?*const Schnorr448Sig,
) callconv(.c) c_int {
    const pk_ptr = pk orelse return SCHNORR448_ERR_NULL_PTR;
    const digest_ptr = digest orelse return SCHNORR448_ERR_NULL_PTR;
    const sig_ptr = sig orelse return SCHNORR448_ERR_NULL_PTR;

    root.verify(pk_ptr.bytes, digest_ptr.bytes, sig_ptr.bytes) catch |err| {
        return statusFromError(err);
    };
    return SCHNORR448_OK;
}

// ============================================================================
// HMAC-SHA256 BIP-32-Like Hierarchical Key Derivation
// ============================================================================

/// Derives a master extended private key `out_xprv` from `seed[0..seed_len]`
/// (`seed_len >= 16`). `seed == null` always returns `SCHNORR448_ERR_NULL_PTR`,
/// even when `seed_len == 0`. Safe if `out_xprv` overlaps `seed`; wipes staged
/// secret key and chain code on both success and error paths.
pub export fn schnorr448_bip32_master_from_seed(
    out_xprv: ?*Schnorr448Xprv,
    seed: ?[*]const u8,
    seed_len: usize,
) callconv(.c) c_int {
    const out_ptr = out_xprv orelse return SCHNORR448_ERR_NULL_PTR;
    const seed_ptr = seed orelse return SCHNORR448_ERR_NULL_PTR;

    var staged: root.ExtendedSecretKey = root.masterFromSeed(seed_ptr[0..seed_len]) catch |err| {
        return statusFromError(err);
    };
    defer {
        std.crypto.secureZero(u8, &staged.seckey);
        std.crypto.secureZero(u8, &staged.chain_code);
    }

    out_ptr.seckey.bytes = staged.seckey;
    out_ptr.chain_code.bytes = staged.chain_code;
    return SCHNORR448_OK;
}

/// Derives the extended public key `out_xpub` (`pubkey = xprv.seckey * G`,
/// preserving `chain_code`) from `xprv`. Safe if `out_xpub` overlaps `xprv`;
/// wipes staged secret inputs and chain code on both success and error paths.
pub export fn schnorr448_bip32_xpub_from_xprv(
    out_xpub: ?*Schnorr448Xpub,
    xprv: ?*const Schnorr448Xprv,
) callconv(.c) c_int {
    const out_ptr = out_xpub orelse return SCHNORR448_ERR_NULL_PTR;
    const xprv_ptr = xprv orelse return SCHNORR448_ERR_NULL_PTR;

    var in_xprv: root.ExtendedSecretKey = .{
        .seckey = xprv_ptr.seckey.bytes,
        .chain_code = xprv_ptr.chain_code.bytes,
    };
    defer {
        std.crypto.secureZero(u8, &in_xprv.seckey);
        std.crypto.secureZero(u8, &in_xprv.chain_code);
    }

    var staged: root.ExtendedPublicKey = root.toExtendedPublic(in_xprv) catch |err| {
        return statusFromError(err);
    };
    defer std.crypto.secureZero(u8, &staged.chain_code);

    out_ptr.pubkey.bytes = staged.pubkey;
    out_ptr.chain_code.bytes = staged.chain_code;
    return SCHNORR448_OK;
}

/// Derives child extended private key `out_child` from `parent` at `index`
/// (hardened if `index >= 0x80000000`, non-hardened otherwise). Safe for
/// in-place aliasing (`out_child == parent`); wipes all staged parent and child
/// secret keys and chain codes on both success and error paths.
pub export fn schnorr448_bip32_derive_xprv(
    out_child: ?*Schnorr448Xprv,
    parent: ?*const Schnorr448Xprv,
    index: u32,
) callconv(.c) c_int {
    const out_ptr = out_child orelse return SCHNORR448_ERR_NULL_PTR;
    const parent_ptr = parent orelse return SCHNORR448_ERR_NULL_PTR;

    var in_parent: root.ExtendedSecretKey = .{
        .seckey = parent_ptr.seckey.bytes,
        .chain_code = parent_ptr.chain_code.bytes,
    };
    defer {
        std.crypto.secureZero(u8, &in_parent.seckey);
        std.crypto.secureZero(u8, &in_parent.chain_code);
    }

    var staged: root.ExtendedSecretKey = root.deriveChildSecret(in_parent, index) catch |err| {
        return statusFromError(err);
    };
    defer {
        std.crypto.secureZero(u8, &staged.seckey);
        std.crypto.secureZero(u8, &staged.chain_code);
    }

    out_ptr.seckey.bytes = staged.seckey;
    out_ptr.chain_code.bytes = staged.chain_code;
    return SCHNORR448_OK;
}

/// Derives child extended public key `out_child` from `parent` at a non-hardened
/// `index` (`index < 0x80000000`). Safe for in-place aliasing
/// (`out_child == parent`); wipes staged chain codes on both success and error
/// paths.
pub export fn schnorr448_bip32_derive_xpub(
    out_child: ?*Schnorr448Xpub,
    parent: ?*const Schnorr448Xpub,
    index: u32,
) callconv(.c) c_int {
    const out_ptr = out_child orelse return SCHNORR448_ERR_NULL_PTR;
    const parent_ptr = parent orelse return SCHNORR448_ERR_NULL_PTR;

    var in_parent: root.ExtendedPublicKey = .{
        .pubkey = parent_ptr.pubkey.bytes,
        .chain_code = parent_ptr.chain_code.bytes,
    };
    defer std.crypto.secureZero(u8, &in_parent.chain_code);

    var staged: root.ExtendedPublicKey = root.deriveChildPublic(in_parent, index) catch |err| {
        return statusFromError(err);
    };
    defer std.crypto.secureZero(u8, &staged.chain_code);

    out_ptr.pubkey.bytes = staged.pubkey;
    out_ptr.chain_code.bytes = staged.chain_code;
    return SCHNORR448_OK;
}

/// Derives non-hardened child extended public key `out_child` and its
/// intermediate canonical additive tweak scalar `out_tweak` from `parent` at
/// `index` (`index < 0x80000000`). Safe for in-place aliasing
/// (`out_child == parent` or `out_tweak` overlapping `parent`); wipes staged
/// chain codes and tweak on both success and error paths.
pub export fn schnorr448_bip32_derive_xpub_tweak(
    out_child: ?*Schnorr448Xpub,
    out_tweak: ?*Decaf448Tweak,
    parent: ?*const Schnorr448Xpub,
    index: u32,
) callconv(.c) c_int {
    const out_child_ptr = out_child orelse return SCHNORR448_ERR_NULL_PTR;
    const out_tweak_ptr = out_tweak orelse return SCHNORR448_ERR_NULL_PTR;
    const parent_ptr = parent orelse return SCHNORR448_ERR_NULL_PTR;

    var in_parent: root.ExtendedPublicKey = .{
        .pubkey = parent_ptr.pubkey.bytes,
        .chain_code = parent_ptr.chain_code.bytes,
    };
    defer std.crypto.secureZero(u8, &in_parent.chain_code);

    var staged: root.DerivedPublicChild = root.deriveChildPublicWithTweak(in_parent, index) catch |err| {
        return statusFromError(err);
    };
    defer {
        std.crypto.secureZero(u8, &staged.xpub.chain_code);
        std.crypto.secureZero(u8, &staged.tweak);
    }

    out_child_ptr.pubkey.bytes = staged.xpub.pubkey;
    out_child_ptr.chain_code.bytes = staged.xpub.chain_code;
    out_tweak_ptr.bytes = staged.tweak;
    return SCHNORR448_OK;
}

// ============================================================================
// MuSig2* (BIP-0327) n-of-n Two-Round Schnorr Multi-Signatures
// ============================================================================

/// Sorts `count` public keys in-place in ascending unsigned lexicographical
/// byte order. Rejects `pubkeys == null` regardless of `count`.
pub export fn schnorr448_musig2_key_sort(
    pubkeys: ?[*]Decaf448Pubkey,
    count: usize,
) callconv(.c) c_int {
    const pks_ptr = pubkeys orelse return SCHNORR448_ERR_NULL_PTR;
    if (count == 0 or count > MAX_PUBKEYS_COUNT) {
        return SCHNORR448_ERR_INVALID_SIGNER_COUNT;
    }

    const slice: []decaf448.PublicKey = @as([*]decaf448.PublicKey, @ptrCast(pks_ptr))[0..count];
    root.sortPubkeys(slice) catch |err| {
        return statusFromError(err);
    };
    return SCHNORR448_OK;
}

/// Non-interactively aggregates `count` public keys into cached key-aggregation
/// context `out_ctx`. Rejects `null` pointers regardless of `count`; stages
/// output locally so `out_ctx` may overlap `pubkeys[]`.
pub export fn schnorr448_musig2_key_agg(
    out_ctx: ?*Schnorr448Musig2KeyAggCtx,
    pubkeys: ?[*]const Decaf448Pubkey,
    count: usize,
) callconv(.c) c_int {
    const out_ptr = out_ctx orelse return SCHNORR448_ERR_NULL_PTR;
    const pks_ptr = pubkeys orelse return SCHNORR448_ERR_NULL_PTR;
    if (count == 0 or count > MAX_PUBKEYS_COUNT) {
        return SCHNORR448_ERR_INVALID_SIGNER_COUNT;
    }

    const slice: []const decaf448.PublicKey = @as([*]const decaf448.PublicKey, @ptrCast(pks_ptr))[0..count];
    var staged: root.KeyAggContext = undefined;
    musig2.raw.keyAggInto(&staged, slice) catch |err| {
        return statusFromError(err);
    };
    writeKeyAggCtx(out_ptr, &staged);
    return SCHNORR448_OK;
}

/// Applies plain additive `tweak` in `[0, l - 1]` to `ctx`, writing the updated
/// context to `out_ctx`. Safe for in-place aliasing (`out_ctx == ctx` or
/// `out_ctx` overlapping `tweak`); wipes staged tweak scalars on all exit paths.
pub export fn schnorr448_musig2_apply_tweak(
    out_ctx: ?*Schnorr448Musig2KeyAggCtx,
    ctx: ?*const Schnorr448Musig2KeyAggCtx,
    tweak: ?*const Decaf448Tweak,
) callconv(.c) c_int {
    const out_ptr = out_ctx orelse return SCHNORR448_ERR_NULL_PTR;
    const ctx_ptr = ctx orelse return SCHNORR448_ERR_NULL_PTR;
    const tweak_ptr = tweak orelse return SCHNORR448_ERR_NULL_PTR;

    var tweak_copy: decaf448.Tweak = tweak_ptr.bytes;
    defer std.crypto.secureZero(u8, &tweak_copy);

    const ctx_z: *const root.KeyAggContext = @ptrCast(ctx_ptr);
    var staged: root.KeyAggContext = undefined;
    defer std.crypto.secureZero(u8, &staged.tweak_acc);
    musig2.raw.applyTweakInto(&staged, ctx_z, &tweak_copy) catch |err| {
        return statusFromError(err);
    };

    writeKeyAggCtx(out_ptr, &staged);
    return SCHNORR448_OK;
}

/// Generates a fresh single-use `(out_secnonce, out_pubnonce)` pair bound to
/// `pk`. `sk`, `aggpk`, and `digest` are nullable; `extra_in` is nullable iff
/// `extra_in_len == 0`. Wipes all staged secrets on both success and error
/// paths; safe if outputs overlap any input buffer.
pub export fn schnorr448_musig2_nonce_gen(
    out_secnonce: ?*Schnorr448Musig2SecNonce,
    out_pubnonce: ?*Schnorr448Musig2PubNonce,
    session_rand: ?*const Schnorr448Musig2SessionRand,
    sk: ?*const Decaf448Seckey,
    pk: ?*const Decaf448Pubkey,
    aggpk: ?*const Decaf448Pubkey,
    digest: ?*const Schnorr448Digest,
    extra_in: ?[*]const u8,
    extra_in_len: usize,
) callconv(.c) c_int {
    const out_sn_ptr = out_secnonce orelse return SCHNORR448_ERR_NULL_PTR;
    const out_pn_ptr = out_pubnonce orelse return SCHNORR448_ERR_NULL_PTR;
    const rand_ptr = session_rand orelse return SCHNORR448_ERR_NULL_PTR;
    const pk_ptr = pk orelse return SCHNORR448_ERR_NULL_PTR;

    const extra_slice: ?[]const u8 = if (extra_in) |ptr|
        ptr[0..extra_in_len]
    else blk: {
        if (extra_in_len != 0) return SCHNORR448_ERR_NULL_PTR;
        break :blk null;
    };

    var rand_copy: root.SessionRand = rand_ptr.bytes;
    defer std.crypto.secureZero(u8, &rand_copy);

    var sk_buf: root.SecretKey = @splat(0);
    defer std.crypto.secureZero(u8, &sk_buf);
    const sk_arg: ?*const root.SecretKey = if (sk) |ptr| blk: {
        sk_buf = ptr.bytes;
        break :blk &sk_buf;
    } else null;

    var staged_sn: root.SecNonce = .{ .k1 = @splat(0), .k2 = @splat(0), .pk = @splat(0) };
    defer staged_sn.zeroize();
    var staged_pn: root.PubNonce = undefined;

    musig2.raw.nonceGenInto(
        &staged_sn,
        &staged_pn,
        &rand_copy,
        &pk_ptr.bytes,
        sk_arg,
        if (aggpk) |ptr| &ptr.bytes else null,
        if (digest) |ptr| &ptr.bytes else null,
        extra_slice,
    ) catch |err| {
        return statusFromError(err);
    };

    out_sn_ptr.k1.bytes = staged_sn.k1;
    out_sn_ptr.k2.bytes = staged_sn.k2;
    out_sn_ptr.pk.bytes = staged_sn.pk;
    out_pn_ptr.bytes = staged_pn;
    return SCHNORR448_OK;
}

/// Generates a deterministic counter-mode `(out_secnonce, out_pubnonce)` pair
/// with mandatory `sk`. `aggpk` and `digest` are nullable; `extra_in` is
/// nullable iff `extra_in_len == 0`. Wipes all staged secrets on all exit
/// paths; safe if outputs overlap any input buffer.
pub export fn schnorr448_musig2_counter_nonce_gen(
    out_secnonce: ?*Schnorr448Musig2SecNonce,
    out_pubnonce: ?*Schnorr448Musig2PubNonce,
    counter: u64,
    sk: ?*const Decaf448Seckey,
    pk: ?*const Decaf448Pubkey,
    aggpk: ?*const Decaf448Pubkey,
    digest: ?*const Schnorr448Digest,
    extra_in: ?[*]const u8,
    extra_in_len: usize,
) callconv(.c) c_int {
    const out_sn_ptr = out_secnonce orelse return SCHNORR448_ERR_NULL_PTR;
    const out_pn_ptr = out_pubnonce orelse return SCHNORR448_ERR_NULL_PTR;
    const sk_ptr = sk orelse return SCHNORR448_ERR_NULL_PTR;
    const pk_ptr = pk orelse return SCHNORR448_ERR_NULL_PTR;

    const extra_slice: ?[]const u8 = if (extra_in) |ptr|
        ptr[0..extra_in_len]
    else blk: {
        if (extra_in_len != 0) return SCHNORR448_ERR_NULL_PTR;
        break :blk null;
    };

    var sk_copy: root.SecretKey = sk_ptr.bytes;
    defer std.crypto.secureZero(u8, &sk_copy);

    var staged_sn: root.SecNonce = .{ .k1 = @splat(0), .k2 = @splat(0), .pk = @splat(0) };
    defer staged_sn.zeroize();
    var staged_pn: root.PubNonce = undefined;

    musig2.raw.counterNonceGenInto(
        &staged_sn,
        &staged_pn,
        counter,
        &sk_copy,
        &pk_ptr.bytes,
        if (aggpk) |ptr| &ptr.bytes else null,
        if (digest) |ptr| &ptr.bytes else null,
        extra_slice,
    ) catch |err| {
        return statusFromError(err);
    };

    out_sn_ptr.k1.bytes = staged_sn.k1;
    out_sn_ptr.k2.bytes = staged_sn.k2;
    out_sn_ptr.pk.bytes = staged_sn.pk;
    out_pn_ptr.bytes = staged_pn;
    return SCHNORR448_OK;
}

/// Aggregates `count` individual public nonces into `out_aggnonce`. Rejects
/// `null` pointers regardless of `count`; stages output locally so
/// `out_aggnonce` may overlap `pubnonces[]`.
pub export fn schnorr448_musig2_nonce_agg(
    out_aggnonce: ?*Schnorr448Musig2AggNonce,
    pubnonces: ?[*]const Schnorr448Musig2PubNonce,
    count: usize,
) callconv(.c) c_int {
    const out_ptr = out_aggnonce orelse return SCHNORR448_ERR_NULL_PTR;
    const pns_ptr = pubnonces orelse return SCHNORR448_ERR_NULL_PTR;
    if (count == 0 or count > MAX_PUBNONCES_COUNT) {
        return SCHNORR448_ERR_INVALID_SIGNER_COUNT;
    }

    const slice: []const root.PubNonce = @as([*]const root.PubNonce, @ptrCast(pns_ptr))[0..count];
    var staged: root.AggNonce = undefined;
    musig2.raw.nonceAggInto(&staged, slice) catch |err| {
        return statusFromError(err);
    };
    out_ptr.bytes = staged;
    return SCHNORR448_OK;
}

/// Initializes a cached signing session `out_session` from `keyagg_ctx`,
/// `aggnonce`, and 32-byte `digest`. Safe if `out_session` overlaps any input
/// buffer; `out_session` is untouched on error.
pub export fn schnorr448_musig2_session_init(
    out_session: ?*Schnorr448Musig2Session,
    keyagg_ctx: ?*const Schnorr448Musig2KeyAggCtx,
    aggnonce: ?*const Schnorr448Musig2AggNonce,
    digest: ?*const Schnorr448Digest,
) callconv(.c) c_int {
    const out_ptr = out_session orelse return SCHNORR448_ERR_NULL_PTR;
    const ctx_ptr = keyagg_ctx orelse return SCHNORR448_ERR_NULL_PTR;
    const agg_ptr = aggnonce orelse return SCHNORR448_ERR_NULL_PTR;
    const digest_ptr = digest orelse return SCHNORR448_ERR_NULL_PTR;

    const ctx_z: *const root.KeyAggContext = @ptrCast(ctx_ptr);
    var staged: root.Session = undefined;
    musig2.raw.sessionInitInto(&staged, ctx_z, &agg_ptr.bytes, &digest_ptr.bytes) catch |err| {
        return statusFromError(err);
    };
    @as(*root.Session, @ptrCast(out_ptr)).* = staged;
    return SCHNORR448_OK;
}

/// Produces a 56-byte partial signature `out_psig` under `sk` and single-use
/// `secnonce` for `session`.
///
/// Unconditionally wipes `secnonce` whenever `secnonce != null` on EVERY path
/// (including when `out_psig`, `sk`, or `session` is `null`, and on all error
/// returns). Safe if `out_psig` overlaps `secnonce`, `sk`, or `session`.
pub export fn schnorr448_musig2_partial_sign(
    out_psig: ?*Schnorr448Musig2Psig,
    secnonce: ?*Schnorr448Musig2SecNonce,
    sk: ?*const Decaf448Seckey,
    session: ?*const Schnorr448Musig2Session,
) callconv(.c) c_int {
    const sn_ptr = secnonce orelse return SCHNORR448_ERR_NULL_PTR;

    const out_ptr = out_psig orelse {
        std.crypto.secureZero(u8, std.mem.asBytes(sn_ptr));
        return SCHNORR448_ERR_NULL_PTR;
    };
    const sk_ptr = sk orelse {
        std.crypto.secureZero(u8, std.mem.asBytes(sn_ptr));
        return SCHNORR448_ERR_NULL_PTR;
    };
    const session_ptr = session orelse {
        std.crypto.secureZero(u8, std.mem.asBytes(sn_ptr));
        return SCHNORR448_ERR_NULL_PTR;
    };

    // Stage sk before consuming secnonce so overlapping inputs remain safe.
    var sk_copy: root.SecretKey = sk_ptr.bytes;
    defer std.crypto.secureZero(u8, &sk_copy);

    const secnonce_z: *root.SecNonce = @ptrCast(sn_ptr);
    const session_z: *const root.Session = @ptrCast(session_ptr);
    var staged: root.PartialSignature = undefined;
    musig2.raw.partialSignConsume(&staged, secnonce_z, &sk_copy, session_z) catch |err| {
        return statusFromError(err);
    };

    out_ptr.bytes = staged;
    return SCHNORR448_OK;
}

/// Verifies an individual signer's partial signature `psig` against their
/// `pubnonce`, public key `pk`, and cached `session` (identifiable aborts).
pub export fn schnorr448_musig2_partial_verify(
    psig: ?*const Schnorr448Musig2Psig,
    pubnonce: ?*const Schnorr448Musig2PubNonce,
    pk: ?*const Decaf448Pubkey,
    session: ?*const Schnorr448Musig2Session,
) callconv(.c) c_int {
    const psig_ptr = psig orelse return SCHNORR448_ERR_NULL_PTR;
    const pn_ptr = pubnonce orelse return SCHNORR448_ERR_NULL_PTR;
    const pk_ptr = pk orelse return SCHNORR448_ERR_NULL_PTR;
    const session_ptr = session orelse return SCHNORR448_ERR_NULL_PTR;

    const session_z: *const root.Session = @ptrCast(session_ptr);
    musig2.raw.partialVerifyPtr(&psig_ptr.bytes, &pn_ptr.bytes, &pk_ptr.bytes, session_z) catch |err| {
        return statusFromError(err);
    };
    return SCHNORR448_OK;
}

/// Aggregates `count` partial signatures into a 112-byte Schnorr
/// signature `out_sig`. Rejects `null` pointers regardless of `count`; stages
/// output locally so `out_sig` may overlap `psigs[]` or `session`.
pub export fn schnorr448_musig2_partial_sig_agg(
    out_sig: ?*Schnorr448Sig,
    psigs: ?[*]const Schnorr448Musig2Psig,
    count: usize,
    session: ?*const Schnorr448Musig2Session,
) callconv(.c) c_int {
    const out_ptr = out_sig orelse return SCHNORR448_ERR_NULL_PTR;
    const psigs_ptr = psigs orelse return SCHNORR448_ERR_NULL_PTR;
    const session_ptr = session orelse return SCHNORR448_ERR_NULL_PTR;
    if (count == 0 or count > MAX_PSIGS_COUNT) {
        return SCHNORR448_ERR_INVALID_SIGNER_COUNT;
    }

    const slice: []const root.PartialSignature = @as([*]const root.PartialSignature, @ptrCast(psigs_ptr))[0..count];
    const session_z: *const root.Session = @ptrCast(session_ptr);
    var staged: root.Signature = undefined;
    musig2.raw.partialSigAggInto(&staged, slice, session_z) catch |err| {
        return statusFromError(err);
    };
    out_ptr.bytes = staged;
    return SCHNORR448_OK;
}

/// Stateless last-signer MuSig2* signing (`DeterministicSign`) recomputing the
/// key-aggregation context internally from `pubkeys[0..pubkey_count]` and
/// `tweaks[0..tweak_count]` (`tweaks` nullable iff `tweak_count == 0`), with
/// optional 32-byte `aux_rand` (`null` identical to 32 zero bytes). Wipes all
/// staged secrets on all exit paths; safe if outputs overlap any input buffer.
pub export fn schnorr448_musig2_deterministic_sign(
    out_pubnonce: ?*Schnorr448Musig2PubNonce,
    out_psig: ?*Schnorr448Musig2Psig,
    sk: ?*const Decaf448Seckey,
    aggothernonce: ?*const Schnorr448Musig2AggNonce,
    pubkeys: ?[*]const Decaf448Pubkey,
    pubkey_count: usize,
    tweaks: ?[*]const Decaf448Tweak,
    tweak_count: usize,
    digest: ?*const Schnorr448Digest,
    aux_rand: ?*const Schnorr448AuxRand,
) callconv(.c) c_int {
    const out_pn_ptr = out_pubnonce orelse return SCHNORR448_ERR_NULL_PTR;
    const out_psig_ptr = out_psig orelse return SCHNORR448_ERR_NULL_PTR;
    const sk_ptr = sk orelse return SCHNORR448_ERR_NULL_PTR;
    const other_ptr = aggothernonce orelse return SCHNORR448_ERR_NULL_PTR;
    const pks_ptr = pubkeys orelse return SCHNORR448_ERR_NULL_PTR;
    if (tweaks == null and tweak_count != 0) return SCHNORR448_ERR_NULL_PTR;
    const digest_ptr = digest orelse return SCHNORR448_ERR_NULL_PTR;

    if (pubkey_count == 0 or pubkey_count > MAX_PUBKEYS_COUNT) {
        return SCHNORR448_ERR_INVALID_SIGNER_COUNT;
    }
    if (tweak_count > MAX_TWEAKS_COUNT) {
        return SCHNORR448_ERR_INVALID_TWEAK;
    }

    const pks_slice: []const decaf448.PublicKey = @as([*]const decaf448.PublicKey, @ptrCast(pks_ptr))[0..pubkey_count];
    const tweaks_slice: []const decaf448.Tweak = if (tweak_count == 0)
        &.{}
    else
        @as([*]const decaf448.Tweak, @ptrCast(tweaks.?))[0..tweak_count];

    var sk_copy: root.SecretKey = sk_ptr.bytes;
    defer std.crypto.secureZero(u8, &sk_copy);

    var aux_buf: root.AuxRand = @splat(0);
    defer std.crypto.secureZero(u8, &aux_buf);
    const aux_arg: ?*const root.AuxRand = if (aux_rand) |ptr| blk: {
        aux_buf = ptr.bytes;
        break :blk &aux_buf;
    } else null;

    var staged_pn: root.PubNonce = undefined;
    var staged_psig: root.PartialSignature = undefined;
    musig2.raw.deterministicSignInto(
        &staged_pn,
        &staged_psig,
        &sk_copy,
        &other_ptr.bytes,
        pks_slice,
        tweaks_slice,
        &digest_ptr.bytes,
        aux_arg,
    ) catch |err| {
        return statusFromError(err);
    };

    out_pn_ptr.bytes = staged_pn;
    out_psig_ptr.bytes = staged_psig;
    return SCHNORR448_OK;
}

// ============================================================================
// C ABI Parity & Integration Tests
// ============================================================================
// NOTE: `@import("c_header")` is supplied exclusively to the `c_api_tests`
// module in `build.zig` and MUST only appear inside `test` blocks so that
// production builds (`libschnorr448.a` and `check-embedded`) remain pure Zig.

const testing = std.testing;

fn hex56(comptime hex: []const u8) [56]u8 {
    comptime {
        @setEvalBranchQuota(10_000);
        var out: [56]u8 = undefined;
        var out_idx: usize = 0;
        var hi_nibble: ?u4 = null;
        for (hex) |ch| {
            if (ch == ' ' or ch == '\n' or ch == '\r' or ch == '\t') continue;
            const nibble: u4 = switch (ch) {
                '0'...'9' => @intCast(ch - '0'),
                'a'...'f' => @intCast(ch - 'a' + 10),
                'A'...'F' => @intCast(ch - 'A' + 10),
                else => @compileError("invalid hex character"),
            };
            if (hi_nibble) |hi| {
                if (out_idx >= 56) @compileError("hex string exceeds 56 bytes");
                out[out_idx] = (@as(u8, hi) << 4) | @as(u8, nibble);
                out_idx += 1;
                hi_nibble = null;
            } else {
                hi_nibble = nibble;
            }
        }
        if (hi_nibble != null or out_idx != 56) {
            @compileError("hex string must decode to exactly 56 bytes");
        }
        return out;
    }
}

fn fillPattern(comptime len: usize, mul: u8, bias: u8) [len]u8 {
    var out: [len]u8 = undefined;
    for (0..len) |i| {
        out[i] = @as(u8, @truncate(i)) *% mul +% bias;
    }
    return out;
}

fn deterministicSecretKey(mul_step: usize, add_bias: usize, msb: u8) [56]u8 {
    var out: [56]u8 = undefined;
    for (0..55) |i| {
        out[i] = @truncate(i * mul_step + add_bias);
    }
    out[55] = msb;
    return out;
}

fn addBytes56(a: [56]u8, b: [56]u8) [56]u8 {
    var out: [56]u8 = undefined;
    var carry: u1 = 0;
    for (0..56) |i| {
        const s1 = @addWithOverflow(a[i], b[i]);
        const s2 = @addWithOverflow(s1[0], @as(u8, carry));
        out[i] = s2[0];
        carry = s1[1] | s2[1];
    }
    std.debug.assert(carry == 0);
    return out;
}

// Boundary scalar constants (little-endian 56 bytes).
const scalar_zero: [56]u8 = @splat(0);
const scalar_l = hex56(
    "f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
const scalar_l_plus_1 = hex56(
    "f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
const all_ff: [56]u8 = @splat(0xFF);

// Goldilocks prime p = 2^448 - 2^224 - 1 and RFC 9496 B.2 invalid encodings.
const field_p = hex56(
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff" ++
        "feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);
const invalid_elem_non_canonical = hex56(
    "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);
const invalid_elem_negative_lsb = hex56(
    "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f" ++
        "d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
);
const invalid_elem_non_square = hex56(
    "58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f" ++
        "d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0",
);

test "C header parity: macros, status codes, and struct layouts" {
    const c = @import("c_header");

    // Comptime checks verifying exact ABI parity between headers and `c_api.zig`.
    comptime {
        std.debug.assert(c.SCHNORR448_SIG_LEN == 112);
        std.debug.assert(c.SCHNORR448_DIGEST_LEN == 32);
        std.debug.assert(c.SCHNORR448_AUX_RAND_LEN == 32);
        std.debug.assert(c.SCHNORR448_CHAINCODE_LEN == 32);
        std.debug.assert(c.SCHNORR448_HARDENED_BIT == root.HARDENED_BIT);
        std.debug.assert(c.SCHNORR448_MUSIG2_SESSION_RAND_LEN == 32);
        std.debug.assert(c.SCHNORR448_MUSIG2_SECNONCE_LEN == 168);
        std.debug.assert(c.SCHNORR448_MUSIG2_PUBNONCE_LEN == 112);
        std.debug.assert(c.SCHNORR448_MUSIG2_AGGNONCE_LEN == 112);
        std.debug.assert(c.SCHNORR448_MUSIG2_PSIG_LEN == 56);
        std.debug.assert(c.SCHNORR448_MUSIG2_KEYAGG_CTX_LEN == 200);
        std.debug.assert(c.SCHNORR448_MUSIG2_SESSION_LEN == 368);

        std.debug.assert(@as(c_int, c.SCHNORR448_OK) == SCHNORR448_OK);
        std.debug.assert(@as(c_int, c.SCHNORR448_OK) == @as(c_int, c.DECAF448_OK));
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_NULL_PTR) == SCHNORR448_ERR_NULL_PTR);
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_NULL_PTR) == @as(c_int, c.DECAF448_ERR_NULL_PTR));
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_INVALID_KEY) == SCHNORR448_ERR_INVALID_KEY);
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_INVALID_KEY) == @as(c_int, c.DECAF448_ERR_INVALID_KEY));
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_INVALID_TWEAK) == SCHNORR448_ERR_INVALID_TWEAK);
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_INVALID_TWEAK) == @as(c_int, c.DECAF448_ERR_INVALID_TWEAK));
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_INVALID_SIG) == SCHNORR448_ERR_INVALID_SIG);
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_VERIFY_FAILED) == SCHNORR448_ERR_VERIFY_FAILED);
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_INVALID_SEED) == SCHNORR448_ERR_INVALID_SEED);
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_HARDENED_PUB) == SCHNORR448_ERR_HARDENED_PUB);
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_DERIVATION) == SCHNORR448_ERR_DERIVATION);
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_INVALID_SIGNER_COUNT) == SCHNORR448_ERR_INVALID_SIGNER_COUNT);
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_INVALID_NONCE) == SCHNORR448_ERR_INVALID_NONCE);
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_INVALID_CONTEXT) == SCHNORR448_ERR_INVALID_CONTEXT);
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_INVALID_PARTIAL_SIG) == SCHNORR448_ERR_INVALID_PARTIAL_SIG);
        std.debug.assert(@as(c_int, c.SCHNORR448_ERR_INVALID_EXTRA_IN) == SCHNORR448_ERR_INVALID_EXTRA_IN);

        std.debug.assert(@sizeOf(c.decaf448_scalar_t) == @sizeOf(Decaf448Scalar));
        std.debug.assert(@offsetOf(c.decaf448_scalar_t, "bytes") == @offsetOf(Decaf448Scalar, "bytes"));
        std.debug.assert(@sizeOf(c.decaf448_seckey_t) == @sizeOf(Decaf448Seckey));
        std.debug.assert(@offsetOf(c.decaf448_seckey_t, "bytes") == @offsetOf(Decaf448Seckey, "bytes"));
        std.debug.assert(@sizeOf(c.decaf448_pubkey_t) == @sizeOf(Decaf448Pubkey));
        std.debug.assert(@offsetOf(c.decaf448_pubkey_t, "bytes") == @offsetOf(Decaf448Pubkey, "bytes"));
        std.debug.assert(@sizeOf(c.decaf448_tweak_t) == @sizeOf(Decaf448Tweak));
        std.debug.assert(@offsetOf(c.decaf448_tweak_t, "bytes") == @offsetOf(Decaf448Tweak, "bytes"));
        std.debug.assert(@sizeOf(c.schnorr448_sig_t) == @sizeOf(Schnorr448Sig));
        std.debug.assert(@offsetOf(c.schnorr448_sig_t, "bytes") == @offsetOf(Schnorr448Sig, "bytes"));
        std.debug.assert(@sizeOf(c.schnorr448_digest_t) == @sizeOf(Schnorr448Digest));
        std.debug.assert(@offsetOf(c.schnorr448_digest_t, "bytes") == @offsetOf(Schnorr448Digest, "bytes"));
        std.debug.assert(@sizeOf(c.schnorr448_aux_rand_t) == @sizeOf(Schnorr448AuxRand));
        std.debug.assert(@offsetOf(c.schnorr448_aux_rand_t, "bytes") == @offsetOf(Schnorr448AuxRand, "bytes"));
        std.debug.assert(@sizeOf(c.schnorr448_chaincode_t) == @sizeOf(Schnorr448Chaincode));
        std.debug.assert(@offsetOf(c.schnorr448_chaincode_t, "bytes") == @offsetOf(Schnorr448Chaincode, "bytes"));
        std.debug.assert(@sizeOf(c.schnorr448_xprv_t) == @sizeOf(Schnorr448Xprv));
        std.debug.assert(@offsetOf(c.schnorr448_xprv_t, "seckey") == @offsetOf(Schnorr448Xprv, "seckey"));
        std.debug.assert(@offsetOf(c.schnorr448_xprv_t, "chain_code") == @offsetOf(Schnorr448Xprv, "chain_code"));
        std.debug.assert(@sizeOf(c.schnorr448_xpub_t) == @sizeOf(Schnorr448Xpub));
        std.debug.assert(@offsetOf(c.schnorr448_xpub_t, "pubkey") == @offsetOf(Schnorr448Xpub, "pubkey"));
        std.debug.assert(@offsetOf(c.schnorr448_xpub_t, "chain_code") == @offsetOf(Schnorr448Xpub, "chain_code"));

        std.debug.assert(@sizeOf(c.schnorr448_musig2_session_rand_t) == @sizeOf(Schnorr448Musig2SessionRand));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_session_rand_t, "bytes") == 0);
        std.debug.assert(@sizeOf(c.schnorr448_musig2_pubnonce_t) == @sizeOf(Schnorr448Musig2PubNonce));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_pubnonce_t, "bytes") == 0);
        std.debug.assert(@sizeOf(c.schnorr448_musig2_aggnonce_t) == @sizeOf(Schnorr448Musig2AggNonce));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_aggnonce_t, "bytes") == 0);
        std.debug.assert(@sizeOf(c.schnorr448_musig2_psig_t) == @sizeOf(Schnorr448Musig2Psig));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_psig_t, "bytes") == 0);
        std.debug.assert(@sizeOf(c.schnorr448_musig2_secnonce_t) == @sizeOf(Schnorr448Musig2SecNonce));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_secnonce_t, "k1") == @offsetOf(Schnorr448Musig2SecNonce, "k1"));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_secnonce_t, "k2") == @offsetOf(Schnorr448Musig2SecNonce, "k2"));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_secnonce_t, "pk") == @offsetOf(Schnorr448Musig2SecNonce, "pk"));
        std.debug.assert(@sizeOf(c.schnorr448_musig2_keyagg_ctx_t) == @sizeOf(Schnorr448Musig2KeyAggCtx));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_keyagg_ctx_t, "agg_pubkey") == @offsetOf(Schnorr448Musig2KeyAggCtx, "agg_pubkey"));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_keyagg_ctx_t, "tweak_acc") == @offsetOf(Schnorr448Musig2KeyAggCtx, "tweak_acc"));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_keyagg_ctx_t, "keyagg_list_hash") == @offsetOf(Schnorr448Musig2KeyAggCtx, "keyagg_list_hash"));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_keyagg_ctx_t, "second_key") == @offsetOf(Schnorr448Musig2KeyAggCtx, "second_key"));
        std.debug.assert(@sizeOf(c.schnorr448_musig2_session_t) == @sizeOf(Schnorr448Musig2Session));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_session_t, "keyagg_ctx") == @offsetOf(Schnorr448Musig2Session, "keyagg_ctx"));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_session_t, "nonce_coeff") == @offsetOf(Schnorr448Musig2Session, "nonce_coeff"));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_session_t, "final_nonce") == @offsetOf(Schnorr448Musig2Session, "final_nonce"));
        std.debug.assert(@offsetOf(c.schnorr448_musig2_session_t, "challenge") == @offsetOf(Schnorr448Musig2Session, "challenge"));
    }

    // Runtime assertions mirroring all comptime parity checks.
    try testing.expectEqual(@as(usize, 112), c.SCHNORR448_SIG_LEN);
    try testing.expectEqual(@as(usize, 32), c.SCHNORR448_DIGEST_LEN);
    try testing.expectEqual(@as(usize, 32), c.SCHNORR448_AUX_RAND_LEN);
    try testing.expectEqual(@as(usize, 32), c.SCHNORR448_CHAINCODE_LEN);
    try testing.expectEqual(root.HARDENED_BIT, @as(u32, c.SCHNORR448_HARDENED_BIT));
    try testing.expectEqual(@as(usize, 32), c.SCHNORR448_MUSIG2_SESSION_RAND_LEN);
    try testing.expectEqual(@as(usize, 168), c.SCHNORR448_MUSIG2_SECNONCE_LEN);
    try testing.expectEqual(@as(usize, 112), c.SCHNORR448_MUSIG2_PUBNONCE_LEN);
    try testing.expectEqual(@as(usize, 112), c.SCHNORR448_MUSIG2_AGGNONCE_LEN);
    try testing.expectEqual(@as(usize, 56), c.SCHNORR448_MUSIG2_PSIG_LEN);
    try testing.expectEqual(@as(usize, 200), c.SCHNORR448_MUSIG2_KEYAGG_CTX_LEN);
    try testing.expectEqual(@as(usize, 368), c.SCHNORR448_MUSIG2_SESSION_LEN);

    try testing.expectEqual(SCHNORR448_OK, @as(c_int, c.SCHNORR448_OK));
    try testing.expectEqual(SCHNORR448_ERR_NULL_PTR, @as(c_int, c.SCHNORR448_ERR_NULL_PTR));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_KEY, @as(c_int, c.SCHNORR448_ERR_INVALID_KEY));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_TWEAK, @as(c_int, c.SCHNORR448_ERR_INVALID_TWEAK));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_SIG, @as(c_int, c.SCHNORR448_ERR_INVALID_SIG));
    try testing.expectEqual(SCHNORR448_ERR_VERIFY_FAILED, @as(c_int, c.SCHNORR448_ERR_VERIFY_FAILED));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_SEED, @as(c_int, c.SCHNORR448_ERR_INVALID_SEED));
    try testing.expectEqual(SCHNORR448_ERR_HARDENED_PUB, @as(c_int, c.SCHNORR448_ERR_HARDENED_PUB));
    try testing.expectEqual(SCHNORR448_ERR_DERIVATION, @as(c_int, c.SCHNORR448_ERR_DERIVATION));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_SIGNER_COUNT, @as(c_int, c.SCHNORR448_ERR_INVALID_SIGNER_COUNT));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_NONCE, @as(c_int, c.SCHNORR448_ERR_INVALID_NONCE));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_CONTEXT, @as(c_int, c.SCHNORR448_ERR_INVALID_CONTEXT));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_PARTIAL_SIG, @as(c_int, c.SCHNORR448_ERR_INVALID_PARTIAL_SIG));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_EXTRA_IN, @as(c_int, c.SCHNORR448_ERR_INVALID_EXTRA_IN));

    try testing.expectEqual(@as(usize, 56), @sizeOf(c.decaf448_scalar_t));
    try testing.expectEqual(@as(usize, 56), @sizeOf(c.decaf448_seckey_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_seckey_t, "bytes"));
    try testing.expectEqual(@as(usize, 56), @sizeOf(c.decaf448_pubkey_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_pubkey_t, "bytes"));
    try testing.expectEqual(@as(usize, 56), @sizeOf(c.decaf448_tweak_t));
    try testing.expectEqual(@as(usize, 112), @sizeOf(c.schnorr448_sig_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.schnorr448_sig_t, "bytes"));
    try testing.expectEqual(@as(usize, 32), @sizeOf(c.schnorr448_digest_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.schnorr448_digest_t, "bytes"));
    try testing.expectEqual(@as(usize, 32), @sizeOf(c.schnorr448_aux_rand_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.schnorr448_aux_rand_t, "bytes"));
    try testing.expectEqual(@as(usize, 32), @sizeOf(c.schnorr448_chaincode_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.schnorr448_chaincode_t, "bytes"));
    try testing.expectEqual(@as(usize, 88), @sizeOf(c.schnorr448_xprv_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.schnorr448_xprv_t, "seckey"));
    try testing.expectEqual(@as(usize, 56), @offsetOf(c.schnorr448_xprv_t, "chain_code"));
    try testing.expectEqual(@as(usize, 88), @sizeOf(c.schnorr448_xpub_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.schnorr448_xpub_t, "pubkey"));
    try testing.expectEqual(@as(usize, 56), @offsetOf(c.schnorr448_xpub_t, "chain_code"));

    try testing.expectEqual(@as(usize, 32), @sizeOf(c.schnorr448_musig2_session_rand_t));
    try testing.expectEqual(@as(usize, 112), @sizeOf(c.schnorr448_musig2_pubnonce_t));
    try testing.expectEqual(@as(usize, 112), @sizeOf(c.schnorr448_musig2_aggnonce_t));
    try testing.expectEqual(@as(usize, 56), @sizeOf(c.schnorr448_musig2_psig_t));
    try testing.expectEqual(@as(usize, 168), @sizeOf(c.schnorr448_musig2_secnonce_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.schnorr448_musig2_secnonce_t, "k1"));
    try testing.expectEqual(@as(usize, 56), @offsetOf(c.schnorr448_musig2_secnonce_t, "k2"));
    try testing.expectEqual(@as(usize, 112), @offsetOf(c.schnorr448_musig2_secnonce_t, "pk"));
    try testing.expectEqual(@as(usize, 200), @sizeOf(c.schnorr448_musig2_keyagg_ctx_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.schnorr448_musig2_keyagg_ctx_t, "agg_pubkey"));
    try testing.expectEqual(@as(usize, 56), @offsetOf(c.schnorr448_musig2_keyagg_ctx_t, "tweak_acc"));
    try testing.expectEqual(@as(usize, 112), @offsetOf(c.schnorr448_musig2_keyagg_ctx_t, "keyagg_list_hash"));
    try testing.expectEqual(@as(usize, 144), @offsetOf(c.schnorr448_musig2_keyagg_ctx_t, "second_key"));
    try testing.expectEqual(@as(usize, 368), @sizeOf(c.schnorr448_musig2_session_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.schnorr448_musig2_session_t, "keyagg_ctx"));
    try testing.expectEqual(@as(usize, 200), @offsetOf(c.schnorr448_musig2_session_t, "nonce_coeff"));
    try testing.expectEqual(@as(usize, 256), @offsetOf(c.schnorr448_musig2_session_t, "final_nonce"));
    try testing.expectEqual(@as(usize, 312), @offsetOf(c.schnorr448_musig2_session_t, "challenge"));
}

test "C API null-pointer guards across Schnorr & BIP-32 functions and nullable aux_rand" {
    const c = @import("c_header");

    const seed = fillPattern(32, 19, 7);
    const sk: c.decaf448_seckey_t = .{ .bytes = deterministicSecretKey(37, 13, 0x2a) };
    const pk: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(sk.bytes) };
    const digest: c.schnorr448_digest_t = .{ .bytes = fillPattern(32, 23, 5) };
    const aux: c.schnorr448_aux_rand_t = .{ .bytes = fillPattern(32, 31, 11) };
    const zero_aux: c.schnorr448_aux_rand_t = .{ .bytes = @splat(0) };

    var xprv: c.schnorr448_xprv_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_bip32_master_from_seed(&xprv, &seed, seed.len),
    );
    var xpub: c.schnorr448_xpub_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_bip32_xpub_from_xprv(&xpub, &xprv),
    );

    const sentinel_sig: [112]u8 = @splat(0xA5);
    const sentinel_key: [56]u8 = @splat(0x5A);
    const sentinel_cc: [32]u8 = @splat(0xC3);

    var sig_out: c.schnorr448_sig_t = .{ .bytes = sentinel_sig };
    var xprv_out: c.schnorr448_xprv_t = .{
        .seckey = .{ .bytes = sentinel_key },
        .chain_code = .{ .bytes = sentinel_cc },
    };
    var xpub_out: c.schnorr448_xpub_t = .{
        .pubkey = .{ .bytes = sentinel_key },
        .chain_code = .{ .bytes = sentinel_cc },
    };

    // 1. schnorr448_sign: required pointers reject null without mutating output.
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_sign(null, &sk, &digest, &aux),
    );
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_sign(null, &sk, &digest, null),
    );
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_sign(&sig_out, null, &digest, &aux),
    );
    try testing.expectEqual(sentinel_sig, sig_out.bytes);
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_sign(&sig_out, &sk, null, &aux),
    );
    try testing.expectEqual(sentinel_sig, sig_out.bytes);

    // Nullable aux_rand == null succeeds and matches zero-filled aux_rand byte-for-byte.
    var sig_null_aux: c.schnorr448_sig_t = undefined;
    var sig_zero_aux: c.schnorr448_sig_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_sign(&sig_null_aux, &sk, &digest, null),
    );
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_sign(&sig_zero_aux, &sk, &digest, &zero_aux),
    );
    try testing.expectEqual(sig_zero_aux.bytes, sig_null_aux.bytes);
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_verify(&pk, &digest, &sig_null_aux),
    );

    // 2. schnorr448_verify
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_verify(null, &digest, &sig_null_aux),
    );
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_verify(&pk, null, &sig_null_aux),
    );
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_verify(&pk, &digest, null),
    );

    // 3. schnorr448_bip32_master_from_seed (seed == null always fails, even if seed_len == 0).
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_bip32_master_from_seed(null, &seed, seed.len),
    );
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_bip32_master_from_seed(&xprv_out, null, seed.len),
    );
    try testing.expectEqual(sentinel_key, xprv_out.seckey.bytes);
    try testing.expectEqual(sentinel_cc, xprv_out.chain_code.bytes);
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_bip32_master_from_seed(&xprv_out, null, 0),
    );
    try testing.expectEqual(sentinel_key, xprv_out.seckey.bytes);
    try testing.expectEqual(sentinel_cc, xprv_out.chain_code.bytes);

    // 4. schnorr448_bip32_xpub_from_xprv
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_bip32_xpub_from_xprv(null, &xprv),
    );
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_bip32_xpub_from_xprv(&xpub_out, null),
    );
    try testing.expectEqual(sentinel_key, xpub_out.pubkey.bytes);
    try testing.expectEqual(sentinel_cc, xpub_out.chain_code.bytes);

    // 5. schnorr448_bip32_derive_xprv
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_bip32_derive_xprv(null, &xprv, 0),
    );
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_bip32_derive_xprv(null, &xprv, c.SCHNORR448_HARDENED_BIT),
    );
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_bip32_derive_xprv(&xprv_out, null, 0),
    );
    try testing.expectEqual(sentinel_key, xprv_out.seckey.bytes);
    try testing.expectEqual(sentinel_cc, xprv_out.chain_code.bytes);
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_bip32_derive_xprv(&xprv_out, null, c.SCHNORR448_HARDENED_BIT),
    );
    try testing.expectEqual(sentinel_key, xprv_out.seckey.bytes);
    try testing.expectEqual(sentinel_cc, xprv_out.chain_code.bytes);

    // 6. schnorr448_bip32_derive_xpub (null checks precede hardened index check).
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_bip32_derive_xpub(null, &xpub, 0),
    );
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_bip32_derive_xpub(&xpub_out, null, 0),
    );
    try testing.expectEqual(sentinel_key, xpub_out.pubkey.bytes);
    try testing.expectEqual(sentinel_cc, xpub_out.chain_code.bytes);
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_NULL_PTR),
        c.schnorr448_bip32_derive_xpub(&xpub_out, null, c.SCHNORR448_HARDENED_BIT),
    );
    try testing.expectEqual(sentinel_key, xpub_out.pubkey.bytes);
    try testing.expectEqual(sentinel_cc, xpub_out.chain_code.bytes);
}

test "C API cross-compatibility with native Zig root API (Schnorr & BIP-32)" {
    const c = @import("c_header");

    const sk_z: root.SecretKey = deterministicSecretKey(43, 17, 0x2d);
    const pk_z: root.PublicKey = try decaf448.derivePublicKey(sk_z);
    const digest_z: root.Digest = fillPattern(32, 41, 9);
    const aux_z: root.AuxRand = fillPattern(32, 59, 3);

    const sk_c: c.decaf448_seckey_t = .{ .bytes = sk_z };
    const pk_c: c.decaf448_pubkey_t = .{ .bytes = pk_z };
    const digest_c: c.schnorr448_digest_t = .{ .bytes = digest_z };
    const aux_c: c.schnorr448_aux_rand_t = .{ .bytes = aux_z };

    // Sign via Zig `root.sign` (deterministic + hedged), verify via C `c.schnorr448_verify`.
    const sig_zig_det = try root.sign(sk_z, digest_z, null);
    const sig_zig_hedged = try root.sign(sk_z, digest_z, aux_z);
    const sig_zig_det_c: c.schnorr448_sig_t = .{ .bytes = sig_zig_det };
    const sig_zig_hedged_c: c.schnorr448_sig_t = .{ .bytes = sig_zig_hedged };

    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_verify(&pk_c, &digest_c, &sig_zig_det_c),
    );
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_verify(&pk_c, &digest_c, &sig_zig_hedged_c),
    );

    // Sign via C `c.schnorr448_sign`, verify via Zig `root.verify` and compare byte-for-byte.
    var sig_c_det: c.schnorr448_sig_t = undefined;
    var sig_c_hedged: c.schnorr448_sig_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_sign(&sig_c_det, &sk_c, &digest_c, null),
    );
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_sign(&sig_c_hedged, &sk_c, &digest_c, &aux_c),
    );
    try testing.expectEqual(sig_zig_det, sig_c_det.bytes);
    try testing.expectEqual(sig_zig_hedged, sig_c_hedged.bytes);
    try testing.expect(!std.mem.eql(u8, &sig_c_det.bytes, &sig_c_hedged.bytes));
    try root.verify(pk_z, digest_z, sig_c_det.bytes);
    try root.verify(pk_z, digest_z, sig_c_hedged.bytes);

    // BIP-32 byte-for-byte parity between C API and native Zig API over m / 44' / 0' / 0 / 7.
    const seed = fillPattern(48, 67, 13);
    const master_z = try root.masterFromSeed(&seed);
    var master_c: c.schnorr448_xprv_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_bip32_master_from_seed(&master_c, &seed, seed.len),
    );
    try testing.expectEqual(master_z.seckey, master_c.seckey.bytes);
    try testing.expectEqual(master_z.chain_code, master_c.chain_code.bytes);

    const h1_idx: u32 = root.HARDENED_BIT | 44;
    const h2_idx: u32 = root.HARDENED_BIT | 0;
    const h1_z = try root.deriveChildSecret(master_z, h1_idx);
    const h2_z = try root.deriveChildSecret(h1_z, h2_idx);
    const acct_xpub_z = try root.toExtendedPublic(h2_z);

    var h1_c: c.schnorr448_xprv_t = undefined;
    var h2_c: c.schnorr448_xprv_t = undefined;
    var acct_xpub_c: c.schnorr448_xpub_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xprv(&h1_c, &master_c, h1_idx));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xprv(&h2_c, &h1_c, h2_idx));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_xpub_from_xprv(&acct_xpub_c, &h2_c));

    try testing.expectEqual(h1_z.seckey, h1_c.seckey.bytes);
    try testing.expectEqual(h1_z.chain_code, h1_c.chain_code.bytes);
    try testing.expectEqual(h2_z.seckey, h2_c.seckey.bytes);
    try testing.expectEqual(h2_z.chain_code, h2_c.chain_code.bytes);
    try testing.expectEqual(acct_xpub_z.pubkey, acct_xpub_c.pubkey.bytes);
    try testing.expectEqual(acct_xpub_z.chain_code, acct_xpub_c.chain_code.bytes);

    var cur_xprv_z = h2_z;
    var cur_xpub_z = acct_xpub_z;
    var cur_xprv_c = h2_c;
    var cur_xpub_c = acct_xpub_c;
    for ([_]u32{ 0, 7 }) |idx| {
        const next_xprv_z = try root.deriveChildSecret(cur_xprv_z, idx);
        const next_xpub_z = try root.deriveChildPublic(cur_xpub_z, idx);

        var next_xprv_c: c.schnorr448_xprv_t = undefined;
        var next_xpub_c: c.schnorr448_xpub_t = undefined;
        var next_xpub_from_prv_c: c.schnorr448_xpub_t = undefined;
        try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xprv(&next_xprv_c, &cur_xprv_c, idx));
        try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xpub(&next_xpub_c, &cur_xpub_c, idx));
        try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_xpub_from_xprv(&next_xpub_from_prv_c, &next_xprv_c));

        try testing.expectEqual(next_xprv_z.seckey, next_xprv_c.seckey.bytes);
        try testing.expectEqual(next_xprv_z.chain_code, next_xprv_c.chain_code.bytes);
        try testing.expectEqual(next_xpub_z.pubkey, next_xpub_c.pubkey.bytes);
        try testing.expectEqual(next_xpub_z.chain_code, next_xpub_c.chain_code.bytes);
        try testing.expectEqual(next_xpub_from_prv_c.pubkey.bytes, next_xpub_c.pubkey.bytes);
        try testing.expectEqual(next_xpub_from_prv_c.chain_code.bytes, next_xpub_c.chain_code.bytes);

        cur_xprv_z = next_xprv_z;
        cur_xpub_z = next_xpub_z;
        cur_xprv_c = next_xprv_c;
        cur_xpub_c = next_xpub_c;
    }
}

test "C API in-place pointer aliasing matches non-aliased outputs byte-for-byte" {
    const c = @import("c_header");

    const seed = fillPattern(32, 73, 21);
    var master: c.schnorr448_xprv_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_bip32_master_from_seed(&master, &seed, seed.len),
    );

    const hardened_idx: u32 = c.SCHNORR448_HARDENED_BIT | 44;
    const normal_idx: u32 = 19;

    // Non-aliased reference derivations.
    var ref_xprv_hard: c.schnorr448_xprv_t = undefined;
    var ref_xprv_norm: c.schnorr448_xprv_t = undefined;
    var parent_xpub: c.schnorr448_xpub_t = undefined;
    var ref_xpub_norm: c.schnorr448_xpub_t = undefined;

    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xprv(&ref_xprv_hard, &master, hardened_idx));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xprv(&ref_xprv_norm, &master, normal_idx));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_xpub_from_xprv(&parent_xpub, &master));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xpub(&ref_xpub_norm, &parent_xpub, normal_idx));

    // In-place hardened derive_xprv(&xprv, &xprv, idx).
    var xprv_alias = master;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xprv(&xprv_alias, &xprv_alias, hardened_idx));
    try testing.expectEqual(ref_xprv_hard.seckey.bytes, xprv_alias.seckey.bytes);
    try testing.expectEqual(ref_xprv_hard.chain_code.bytes, xprv_alias.chain_code.bytes);

    // In-place non-hardened derive_xprv(&xprv, &xprv, idx).
    xprv_alias = master;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xprv(&xprv_alias, &xprv_alias, normal_idx));
    try testing.expectEqual(ref_xprv_norm.seckey.bytes, xprv_alias.seckey.bytes);
    try testing.expectEqual(ref_xprv_norm.chain_code.bytes, xprv_alias.chain_code.bytes);

    // In-place non-hardened derive_xpub(&xpub, &xpub, idx).
    var xpub_alias = parent_xpub;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xpub(&xpub_alias, &xpub_alias, normal_idx));
    try testing.expectEqual(ref_xpub_norm.pubkey.bytes, xpub_alias.pubkey.bytes);
    try testing.expectEqual(ref_xpub_norm.chain_code.bytes, xpub_alias.chain_code.bytes);

    // Overlapping xpub_from_xprv in a shared 88-byte buffer.
    var shared_xkey: c.schnorr448_xprv_t = master;
    const shared_xpub: *c.schnorr448_xpub_t = @ptrCast(&shared_xkey);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_xpub_from_xprv(shared_xpub, &shared_xkey));
    try testing.expectEqual(parent_xpub.pubkey.bytes, shared_xpub.pubkey.bytes);
    try testing.expectEqual(parent_xpub.chain_code.bytes, shared_xpub.chain_code.bytes);

    // Overlapping master_from_seed where out_xprv overlaps the seed buffer.
    var seed_overlap_buf: [88]u8 = @splat(0);
    seed_overlap_buf[0..32].* = seed;
    const aliased_master: *c.schnorr448_xprv_t = @ptrCast(&seed_overlap_buf);
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_bip32_master_from_seed(aliased_master, &seed_overlap_buf, 32),
    );
    try testing.expectEqual(master.seckey.bytes, aliased_master.seckey.bytes);
    try testing.expectEqual(master.chain_code.bytes, aliased_master.chain_code.bytes);

    // Overlapping schnorr448_sign where out_sig overlaps sk, digest, and aux_rand.
    const digest: c.schnorr448_digest_t = .{ .bytes = fillPattern(32, 37, 15) };
    const aux: c.schnorr448_aux_rand_t = .{ .bytes = fillPattern(32, 83, 4) };
    var ref_sig: c.schnorr448_sig_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_sign(&ref_sig, &master.seckey, &digest, &aux),
    );

    var sig_overlap_sk_digest: [112]u8 = @splat(0);
    sig_overlap_sk_digest[0..56].* = master.seckey.bytes;
    sig_overlap_sk_digest[56..88].* = digest.bytes;
    const aliased_sig: *c.schnorr448_sig_t = @ptrCast(&sig_overlap_sk_digest);
    const aliased_sk: *const c.decaf448_seckey_t = @ptrCast(&sig_overlap_sk_digest[0]);
    const aliased_digest: *const c.schnorr448_digest_t = @ptrCast(&sig_overlap_sk_digest[56]);
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_sign(aliased_sig, aliased_sk, aliased_digest, &aux),
    );
    try testing.expectEqual(ref_sig.bytes, aliased_sig.bytes);

    var sig_overlap_sk_aux: [112]u8 = @splat(0);
    sig_overlap_sk_aux[0..56].* = master.seckey.bytes;
    sig_overlap_sk_aux[80..112].* = aux.bytes;
    const aliased_sig_aux: *c.schnorr448_sig_t = @ptrCast(&sig_overlap_sk_aux);
    const aliased_sk_2: *const c.decaf448_seckey_t = @ptrCast(&sig_overlap_sk_aux[0]);
    const aliased_aux: *const c.schnorr448_aux_rand_t = @ptrCast(&sig_overlap_sk_aux[80]);
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_sign(aliased_sig_aux, aliased_sk_2, &digest, aliased_aux),
    );
    try testing.expectEqual(ref_sig.bytes, aliased_sig_aux.bytes);
}

test "C API error status mappings across all invalid key, sig, seed, and derivation cases" {
    const c = @import("c_header");

    // Direct exhaustive verification of `statusFromError` across all 13 `root.Error` variants.
    try testing.expectEqual(SCHNORR448_ERR_INVALID_KEY, statusFromError(error.InvalidSecretKey));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_KEY, statusFromError(error.InvalidPublicKey));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_TWEAK, statusFromError(error.InvalidTweak));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_SIG, statusFromError(error.InvalidSignature));
    try testing.expectEqual(SCHNORR448_ERR_VERIFY_FAILED, statusFromError(error.VerificationFailed));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_SEED, statusFromError(error.InvalidSeed));
    try testing.expectEqual(SCHNORR448_ERR_HARDENED_PUB, statusFromError(error.HardenedPublicDerivation));
    try testing.expectEqual(SCHNORR448_ERR_DERIVATION, statusFromError(error.DerivationFailed));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_SIGNER_COUNT, statusFromError(error.InvalidSignerCount));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_NONCE, statusFromError(error.InvalidNonce));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_CONTEXT, statusFromError(error.InvalidContext));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_PARTIAL_SIG, statusFromError(error.InvalidPartialSig));
    try testing.expectEqual(SCHNORR448_ERR_INVALID_EXTRA_IN, statusFromError(error.InvalidExtraInput));

    const valid_sk: c.decaf448_seckey_t = .{ .bytes = deterministicSecretKey(53, 29, 0x28) };
    const valid_pk: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(valid_sk.bytes) };
    const other_sk: c.decaf448_seckey_t = .{ .bytes = deterministicSecretKey(61, 7, 0x1e) };
    const other_pk: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(other_sk.bytes) };
    const digest: c.schnorr448_digest_t = .{ .bytes = fillPattern(32, 17, 3) };
    const cc: c.schnorr448_chaincode_t = .{ .bytes = fillPattern(32, 47, 11) };

    var valid_sig: c.schnorr448_sig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_sign(&valid_sig, &valid_sk, &digest, null));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_verify(&valid_pk, &digest, &valid_sig));

    const sentinel_sig: [112]u8 = @splat(0x7E);
    const sentinel_key: [56]u8 = @splat(0x6D);
    const sentinel_cc: [32]u8 = @splat(0x3B);

    var sig_out: c.schnorr448_sig_t = .{ .bytes = sentinel_sig };
    var xprv_out: c.schnorr448_xprv_t = .{
        .seckey = .{ .bytes = sentinel_key },
        .chain_code = .{ .bytes = sentinel_cc },
    };
    var xpub_out: c.schnorr448_xpub_t = .{
        .pubkey = .{ .bytes = sentinel_key },
        .chain_code = .{ .bytes = sentinel_cc },
    };

    // 1. Invalid secret keys (0, l, l + 1, 0xFF..FF) -> SCHNORR448_ERR_INVALID_KEY.
    const invalid_sks = [_][56]u8{ scalar_zero, scalar_l, scalar_l_plus_1, all_ff };
    for (invalid_sks) |bad_sk_bytes| {
        const bad_sk: c.decaf448_seckey_t = .{ .bytes = bad_sk_bytes };
        const bad_xprv: c.schnorr448_xprv_t = .{ .seckey = bad_sk, .chain_code = cc };

        try testing.expectEqual(
            @as(c_int, c.SCHNORR448_ERR_INVALID_KEY),
            c.schnorr448_sign(&sig_out, &bad_sk, &digest, null),
        );
        try testing.expectEqual(sentinel_sig, sig_out.bytes);

        try testing.expectEqual(
            @as(c_int, c.SCHNORR448_ERR_INVALID_KEY),
            c.schnorr448_bip32_xpub_from_xprv(&xpub_out, &bad_xprv),
        );
        try testing.expectEqual(sentinel_key, xpub_out.pubkey.bytes);
        try testing.expectEqual(sentinel_cc, xpub_out.chain_code.bytes);

        try testing.expectEqual(
            @as(c_int, c.SCHNORR448_ERR_INVALID_KEY),
            c.schnorr448_bip32_derive_xprv(&xprv_out, &bad_xprv, 0),
        );
        try testing.expectEqual(sentinel_key, xprv_out.seckey.bytes);
        try testing.expectEqual(sentinel_cc, xprv_out.chain_code.bytes);

        try testing.expectEqual(
            @as(c_int, c.SCHNORR448_ERR_INVALID_KEY),
            c.schnorr448_bip32_derive_xprv(&xprv_out, &bad_xprv, c.SCHNORR448_HARDENED_BIT),
        );
        try testing.expectEqual(sentinel_key, xprv_out.seckey.bytes);
        try testing.expectEqual(sentinel_cc, xprv_out.chain_code.bytes);
    }

    // 2. Invalid/identity public keys -> SCHNORR448_ERR_INVALID_KEY.
    var gen_neg_lsb = decaf448.Element.generator.encode();
    gen_neg_lsb[0] |= 0x01;
    const invalid_pks = [_][56]u8{
        scalar_zero,
        field_p,
        all_ff,
        invalid_elem_non_canonical,
        invalid_elem_negative_lsb,
        gen_neg_lsb,
        invalid_elem_non_square,
    };
    for (invalid_pks) |bad_pk_bytes| {
        const bad_pk: c.decaf448_pubkey_t = .{ .bytes = bad_pk_bytes };
        const bad_xpub: c.schnorr448_xpub_t = .{ .pubkey = bad_pk, .chain_code = cc };

        try testing.expectEqual(
            @as(c_int, c.SCHNORR448_ERR_INVALID_KEY),
            c.schnorr448_verify(&bad_pk, &digest, &valid_sig),
        );
        try testing.expectEqual(
            @as(c_int, c.SCHNORR448_ERR_INVALID_KEY),
            c.schnorr448_bip32_derive_xpub(&xpub_out, &bad_xpub, 0),
        );
        try testing.expectEqual(sentinel_key, xpub_out.pubkey.bytes);
        try testing.expectEqual(sentinel_cc, xpub_out.chain_code.bytes);
    }

    // 3. Non-canonical R or non-canonical s -> SCHNORR448_ERR_INVALID_SIG.
    const invalid_rs = [_][56]u8{
        field_p,
        all_ff,
        invalid_elem_non_canonical,
        invalid_elem_negative_lsb,
        invalid_elem_non_square,
    };
    for (invalid_rs) |bad_r| {
        var bad_sig = valid_sig;
        bad_sig.bytes[0..56].* = bad_r;
        try testing.expectEqual(
            @as(c_int, c.SCHNORR448_ERR_INVALID_SIG),
            c.schnorr448_verify(&valid_pk, &digest, &bad_sig),
        );
    }

    const s_plus_l = addBytes56(valid_sig.bytes[56..112].*, scalar_l);
    const invalid_ss = [_][56]u8{ scalar_l, scalar_l_plus_1, s_plus_l, all_ff };
    for (invalid_ss) |bad_s| {
        var bad_sig = valid_sig;
        bad_sig.bytes[56..112].* = bad_s;
        try testing.expectEqual(
            @as(c_int, c.SCHNORR448_ERR_INVALID_SIG),
            c.schnorr448_verify(&valid_pk, &digest, &bad_sig),
        );
    }

    // 4. Tampered digest, wrong valid pk, and tampered canonical s -> SCHNORR448_ERR_VERIFY_FAILED.
    var bad_digest = digest;
    bad_digest.bytes[0] ^= 0x01;
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_VERIFY_FAILED),
        c.schnorr448_verify(&valid_pk, &bad_digest, &valid_sig),
    );
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_VERIFY_FAILED),
        c.schnorr448_verify(&other_pk, &digest, &valid_sig),
    );

    const r_elem = try decaf448.Element.decode(valid_sig.bytes[0..56].*);
    var bad_r_sig = valid_sig;
    bad_r_sig.bytes[0..56].* = r_elem.add(decaf448.Element.generator).encode();
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_VERIFY_FAILED),
        c.schnorr448_verify(&valid_pk, &digest, &bad_r_sig),
    );

    const s_scalar = try decaf448.Scalar.fromBytesCanonical(valid_sig.bytes[56..112].*);
    var neg_s_sig = valid_sig;
    neg_s_sig.bytes[56..112].* = s_scalar.neg().toBytes();
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_ERR_VERIFY_FAILED),
        c.schnorr448_verify(&valid_pk, &digest, &neg_s_sig),
    );

    // 5. Short seeds (< 16 bytes) -> SCHNORR448_ERR_INVALID_SEED; 16-byte seed succeeds.
    const seed_buf = fillPattern(16, 29, 7);
    for ([_]usize{ 0, 1, 15 }) |short_len| {
        try testing.expectEqual(
            @as(c_int, c.SCHNORR448_ERR_INVALID_SEED),
            c.schnorr448_bip32_master_from_seed(&xprv_out, &seed_buf, short_len),
        );
        try testing.expectEqual(sentinel_key, xprv_out.seckey.bytes);
        try testing.expectEqual(sentinel_cc, xprv_out.chain_code.bytes);
    }
    var min_master: c.schnorr448_xprv_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_bip32_master_from_seed(&min_master, &seed_buf, 16),
    );

    // 6. Hardened index in derive_xpub -> SCHNORR448_ERR_HARDENED_PUB.
    const valid_xpub: c.schnorr448_xpub_t = .{ .pubkey = valid_pk, .chain_code = cc };
    for ([_]u32{ c.SCHNORR448_HARDENED_BIT, c.SCHNORR448_HARDENED_BIT | 1, 0xFFFF_FFFF }) |h_idx| {
        try testing.expectEqual(
            @as(c_int, c.SCHNORR448_ERR_HARDENED_PUB),
            c.schnorr448_bip32_derive_xpub(&xpub_out, &valid_xpub, h_idx),
        );
        try testing.expectEqual(sentinel_key, xpub_out.pubkey.bytes);
        try testing.expectEqual(sentinel_cc, xpub_out.chain_code.bytes);
    }
}

test "C API full dual-library workflow: libdecaf448.a + Schnorr + BIP-32 + zeroize" {
    const c = @import("c_header");

    const seed = "decaf448-c-api-dual-library-workflow-seed-2026";
    var master: c.schnorr448_xprv_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_bip32_master_from_seed(&master, seed.ptr, seed.len),
    );
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_seckey_validate(&master.seckey));

    // Hardened account derivation: m / 44' / 0'.
    var acct: c.schnorr448_xprv_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_bip32_derive_xprv(&acct, &master, c.SCHNORR448_HARDENED_BIT | 44),
    );
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_bip32_derive_xprv(&acct, &acct, c.SCHNORR448_HARDENED_BIT | 0),
    );
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_seckey_validate(&acct.seckey));

    // Extract watch-only xpub and cross-check pubkey with core `decaf448_pubkey_from_seckey`.
    var acct_xpub: c.schnorr448_xpub_t = undefined;
    var acct_pk_direct: c.decaf448_pubkey_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_xpub_from_xprv(&acct_xpub, &acct));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_pubkey_validate(&acct_xpub.pubkey));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_pubkey_from_seckey(&acct_pk_direct, &acct.seckey));
    try testing.expectEqual(acct_pk_direct.bytes, acct_xpub.pubkey.bytes);

    // Derive non-hardened leaf path / 0 / 5 on both private and watch-only public branches.
    var child_xprv = acct;
    var child_xpub = acct_xpub;
    for ([_]u32{ 0, 5 }) |idx| {
        try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xprv(&child_xprv, &child_xprv, idx));
        try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xpub(&child_xpub, &child_xpub, idx));
        try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_seckey_validate(&child_xprv.seckey));
        try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_pubkey_validate(&child_xpub.pubkey));

        var direct_pk: c.decaf448_pubkey_t = undefined;
        try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_pubkey_from_seckey(&direct_pk, &child_xprv.seckey));
        try testing.expectEqual(direct_pk.bytes, child_xpub.pubkey.bytes);
        try testing.expectEqual(child_xprv.chain_code.bytes, child_xpub.chain_code.bytes);
    }

    // Sign with leaf secret key (deterministic and hedged) and verify under watch-only xpub.
    const digest: c.schnorr448_digest_t = .{ .bytes = fillPattern(32, 91, 13) };
    var aux: c.schnorr448_aux_rand_t = .{ .bytes = fillPattern(32, 107, 19) };
    var sig_det: c.schnorr448_sig_t = undefined;
    var sig_hedged: c.schnorr448_sig_t = undefined;

    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_sign(&sig_det, &child_xprv.seckey, &digest, null));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_sign(&sig_hedged, &child_xprv.seckey, &digest, &aux));
    try testing.expect(!std.mem.eql(u8, &sig_det.bytes, &sig_hedged.bytes));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_verify(&child_xpub.pubkey, &digest, &sig_det));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_verify(&child_xpub.pubkey, &digest, &sig_hedged));

    // Zeroize all secret buffers via core `decaf448_zeroize` and verify wiped state.
    c.decaf448_zeroize(&master, @sizeOf(c.schnorr448_xprv_t));
    c.decaf448_zeroize(&acct, @sizeOf(c.schnorr448_xprv_t));
    c.decaf448_zeroize(&child_xprv, @sizeOf(c.schnorr448_xprv_t));
    c.decaf448_zeroize(&aux, @sizeOf(c.schnorr448_aux_rand_t));

    try testing.expectEqual(@as([56]u8, @splat(0)), master.seckey.bytes);
    try testing.expectEqual(@as([32]u8, @splat(0)), master.chain_code.bytes);
    try testing.expectEqual(@as([56]u8, @splat(0)), child_xprv.seckey.bytes);
    try testing.expectEqual(@as([32]u8, @splat(0)), child_xprv.chain_code.bytes);
    try testing.expectEqual(@as([32]u8, @splat(0)), aux.bytes);
    try testing.expectEqual(@as(c_int, c.DECAF448_ERR_INVALID_KEY), c.decaf448_seckey_validate(&master.seckey));
}

test "C API constant-time taint check with timing_safe classify/declassify" {
    const c = @import("c_header");
    const ts = std.crypto.timing_safe;

    var seed = fillPattern(32, 79, 17);
    const digest: c.schnorr448_digest_t = .{ .bytes = fillPattern(32, 31, 7) };
    var aux: c.schnorr448_aux_rand_t = .{ .bytes = fillPattern(32, 53, 23) };

    // Reference public outputs prior to classifying secrets.
    var ref_master: c.schnorr448_xprv_t = undefined;
    var ref_child: c.schnorr448_xprv_t = undefined;
    var ref_xpub: c.schnorr448_xpub_t = undefined;
    var ref_sig: c.schnorr448_sig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_master_from_seed(&ref_master, &seed, seed.len));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xprv(&ref_child, &ref_master, c.SCHNORR448_HARDENED_BIT | 1));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_xpub_from_xprv(&ref_xpub, &ref_child));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_sign(&ref_sig, &ref_child.seckey, &digest, &aux));

    // Classify secret seed and auxiliary randomness.
    ts.classify(&seed);
    ts.classify(&aux.bytes);

    var master: c.schnorr448_xprv_t = undefined;
    defer c.decaf448_zeroize(&master, @sizeOf(c.schnorr448_xprv_t));
    const rc_master = c.schnorr448_bip32_master_from_seed(&master, &seed, seed.len);

    var child: c.schnorr448_xprv_t = undefined;
    defer c.decaf448_zeroize(&child, @sizeOf(c.schnorr448_xprv_t));
    const rc_child = c.schnorr448_bip32_derive_xprv(&child, &master, c.SCHNORR448_HARDENED_BIT | 1);

    var xpub: c.schnorr448_xpub_t = undefined;
    const rc_xpub = c.schnorr448_bip32_xpub_from_xprv(&xpub, &child);

    var sig: c.schnorr448_sig_t = undefined;
    const rc_sig = c.schnorr448_sign(&sig, &child.seckey, &digest, &aux);

    // Declassify inputs and outputs before public assertions.
    ts.declassify(&seed);
    ts.declassify(&aux.bytes);
    ts.declassify(&master.seckey.bytes);
    ts.declassify(&master.chain_code.bytes);
    ts.declassify(&child.seckey.bytes);
    ts.declassify(&child.chain_code.bytes);
    ts.declassify(&xpub.pubkey.bytes);
    ts.declassify(&xpub.chain_code.bytes);
    ts.declassify(&sig.bytes);

    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), rc_master);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), rc_child);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), rc_xpub);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), rc_sig);
    try testing.expectEqual(ref_xpub.pubkey.bytes, xpub.pubkey.bytes);
    try testing.expectEqual(ref_sig.bytes, sig.bytes);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_verify(&xpub.pubkey, &digest, &sig));
}

test "C API null-pointer guards for BIP-32 tweak and all 11 MuSig2 functions (including secnonce wipe)" {
    const c = @import("c_header");

    const sk: c.decaf448_seckey_t = .{ .bytes = deterministicSecretKey(41, 17, 0x25) };
    const pk: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(sk.bytes) };
    const cc: c.schnorr448_chaincode_t = .{ .bytes = fillPattern(32, 23, 7) };
    const xpub: c.schnorr448_xpub_t = .{ .pubkey = pk, .chain_code = cc };
    const digest: c.schnorr448_digest_t = .{ .bytes = fillPattern(32, 31, 9) };
    const rand: c.schnorr448_musig2_session_rand_t = .{ .bytes = fillPattern(32, 13, 3) };
    const tweak: c.decaf448_tweak_t = .{ .bytes = deterministicSecretKey(17, 5, 0x11) };
    const extra = "extra-tag";

    var pks = [_]c.decaf448_pubkey_t{pk};
    var ctx: c.schnorr448_musig2_keyagg_ctx_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_key_agg(&ctx, &pks, 1));

    var base_sn: c.schnorr448_musig2_secnonce_t = undefined;
    var base_pn: c.schnorr448_musig2_pubnonce_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_musig2_nonce_gen(&base_sn, &base_pn, &rand, &sk, &pk, &ctx.agg_pubkey, &digest, extra.ptr, extra.len),
    );
    defer c.decaf448_zeroize(&base_sn, @sizeOf(c.schnorr448_musig2_secnonce_t));

    var pns = [_]c.schnorr448_musig2_pubnonce_t{base_pn};
    var aggnonce: c.schnorr448_musig2_aggnonce_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_agg(&aggnonce, &pns, 1));

    var session: c.schnorr448_musig2_session_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_session_init(&session, &ctx, &aggnonce, &digest));

    var valid_psig: c.schnorr448_musig2_psig_t = undefined;
    var sn_once = base_sn;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_sign(&valid_psig, &sn_once, &sk, &session));
    const psigs = [_]c.schnorr448_musig2_psig_t{valid_psig};

    // Sentinel-filled outputs must remain completely untouched on null-pointer errors.
    const sent56: [56]u8 = @splat(0xA5);
    const sent32: [32]u8 = @splat(0x5A);
    const sent112: [112]u8 = @splat(0xC3);
    const zero_sn_bytes: [168]u8 = @splat(0);

    var xpub_out: c.schnorr448_xpub_t = .{ .pubkey = .{ .bytes = sent56 }, .chain_code = .{ .bytes = sent32 } };
    var tweak_out: c.decaf448_tweak_t = .{ .bytes = sent56 };
    var ctx_out: c.schnorr448_musig2_keyagg_ctx_t = std.mem.bytesToValue(c.schnorr448_musig2_keyagg_ctx_t, &@as([200]u8, @splat(0x6B)));
    const ctx_sent_bytes: [200]u8 = @splat(0x6B);
    var sn_out: c.schnorr448_musig2_secnonce_t = std.mem.bytesToValue(c.schnorr448_musig2_secnonce_t, &@as([168]u8, @splat(0x7C)));
    const sn_sent_bytes: [168]u8 = @splat(0x7C);
    var pn_out: c.schnorr448_musig2_pubnonce_t = .{ .bytes = sent112 };
    var agg_out: c.schnorr448_musig2_aggnonce_t = .{ .bytes = sent112 };
    var sess_out: c.schnorr448_musig2_session_t = std.mem.bytesToValue(c.schnorr448_musig2_session_t, &@as([368]u8, @splat(0x8D)));
    const sess_sent_bytes: [368]u8 = @splat(0x8D);
    var psig_out: c.schnorr448_musig2_psig_t = .{ .bytes = sent56 };
    var sig_out: c.schnorr448_sig_t = .{ .bytes = sent112 };

    // 7. schnorr448_bip32_derive_xpub_tweak
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_bip32_derive_xpub_tweak(null, &tweak_out, &xpub, 0));
    try testing.expectEqual(sent56, tweak_out.bytes);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_bip32_derive_xpub_tweak(&xpub_out, null, &xpub, 0));
    try testing.expectEqual(sent56, xpub_out.pubkey.bytes);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_bip32_derive_xpub_tweak(&xpub_out, &tweak_out, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_bip32_derive_xpub_tweak(&xpub_out, &tweak_out, null, c.SCHNORR448_HARDENED_BIT));
    try testing.expectEqual(sent56, xpub_out.pubkey.bytes);
    try testing.expectEqual(sent56, tweak_out.bytes);

    // 8. schnorr448_musig2_key_sort (NULL fails even when count == 0)
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_key_sort(null, 1));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_key_sort(null, 0));

    // 9. schnorr448_musig2_key_agg (NULL fails even when count == 0)
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_key_agg(null, &pks, 1));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_key_agg(&ctx_out, null, 1));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_key_agg(&ctx_out, null, 0));
    try testing.expectEqualSlices(u8, &ctx_sent_bytes, std.mem.asBytes(&ctx_out));

    // 10. schnorr448_musig2_apply_tweak
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_apply_tweak(null, &ctx, &tweak));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_apply_tweak(&ctx_out, null, &tweak));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_apply_tweak(&ctx_out, &ctx, null));
    try testing.expectEqualSlices(u8, &ctx_sent_bytes, std.mem.asBytes(&ctx_out));

    // 11. schnorr448_musig2_nonce_gen
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_nonce_gen(null, &pn_out, &rand, &sk, &pk, null, null, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_nonce_gen(&sn_out, null, &rand, &sk, &pk, null, null, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_nonce_gen(&sn_out, &pn_out, null, &sk, &pk, null, null, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_nonce_gen(&sn_out, &pn_out, &rand, &sk, null, null, null, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_nonce_gen(&sn_out, &pn_out, &rand, &sk, &pk, null, null, null, 1));
    if (@sizeOf(usize) > 4) {
        const huge: usize = @as(usize, std.math.maxInt(u32)) + 1;
        try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_nonce_gen(&sn_out, &pn_out, &rand, &sk, &pk, null, null, null, huge));
    }
    try testing.expectEqualSlices(u8, &sn_sent_bytes, std.mem.asBytes(&sn_out));
    try testing.expectEqual(sent112, pn_out.bytes);

    // extra_in == NULL with len == 0 matches non-NULL empty extra_in; sk/aggpk/digest all nullable.
    var sn_null_extra: c.schnorr448_musig2_secnonce_t = undefined;
    var pn_null_extra: c.schnorr448_musig2_pubnonce_t = undefined;
    var sn_empty_extra: c.schnorr448_musig2_secnonce_t = undefined;
    var pn_empty_extra: c.schnorr448_musig2_pubnonce_t = undefined;
    defer c.decaf448_zeroize(&sn_null_extra, @sizeOf(c.schnorr448_musig2_secnonce_t));
    defer c.decaf448_zeroize(&sn_empty_extra, @sizeOf(c.schnorr448_musig2_secnonce_t));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_gen(&sn_null_extra, &pn_null_extra, &rand, null, &pk, null, null, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_gen(&sn_empty_extra, &pn_empty_extra, &rand, null, &pk, null, null, extra.ptr, 0));
    try testing.expectEqualSlices(u8, std.mem.asBytes(&sn_null_extra), std.mem.asBytes(&sn_empty_extra));
    try testing.expectEqual(pn_null_extra.bytes, pn_empty_extra.bytes);

    // 12. schnorr448_musig2_counter_nonce_gen (sk is mandatory)
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_counter_nonce_gen(null, &pn_out, 1, &sk, &pk, null, null, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_counter_nonce_gen(&sn_out, null, 1, &sk, &pk, null, null, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_counter_nonce_gen(&sn_out, &pn_out, 1, null, &pk, null, null, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_counter_nonce_gen(&sn_out, &pn_out, 1, &sk, null, null, null, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_counter_nonce_gen(&sn_out, &pn_out, 1, &sk, &pk, null, null, null, 4));
    try testing.expectEqualSlices(u8, &sn_sent_bytes, std.mem.asBytes(&sn_out));
    try testing.expectEqual(sent112, pn_out.bytes);

    // 13. schnorr448_musig2_nonce_agg (NULL fails even when count == 0)
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_nonce_agg(null, &pns, 1));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_nonce_agg(&agg_out, null, 1));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_nonce_agg(&agg_out, null, 0));
    try testing.expectEqual(sent112, agg_out.bytes);

    // 14. schnorr448_musig2_session_init
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_session_init(null, &ctx, &aggnonce, &digest));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_session_init(&sess_out, null, &aggnonce, &digest));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_session_init(&sess_out, &ctx, null, &digest));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_session_init(&sess_out, &ctx, &aggnonce, null));
    try testing.expectEqualSlices(u8, &sess_sent_bytes, std.mem.asBytes(&sess_out));

    // 15. schnorr448_musig2_partial_sign: secnonce MUST be wiped whenever secnonce != NULL,
    //     even when out_psig, sk, or session is NULL!
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_partial_sign(&psig_out, null, &sk, &session));
    try testing.expectEqual(sent56, psig_out.bytes);

    var sn_null_out = base_sn;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_partial_sign(null, &sn_null_out, &sk, &session));
    try testing.expectEqualSlices(u8, &zero_sn_bytes, std.mem.asBytes(&sn_null_out));

    var sn_null_sk = base_sn;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_partial_sign(&psig_out, &sn_null_sk, null, &session));
    try testing.expectEqualSlices(u8, &zero_sn_bytes, std.mem.asBytes(&sn_null_sk));
    try testing.expectEqual(sent56, psig_out.bytes);

    var sn_null_sess = base_sn;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_partial_sign(&psig_out, &sn_null_sess, &sk, null));
    try testing.expectEqualSlices(u8, &zero_sn_bytes, std.mem.asBytes(&sn_null_sess));
    try testing.expectEqual(sent56, psig_out.bytes);

    // 16. schnorr448_musig2_partial_verify
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_partial_verify(null, &base_pn, &pk, &session));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_partial_verify(&valid_psig, null, &pk, &session));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_partial_verify(&valid_psig, &base_pn, null, &session));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_partial_verify(&valid_psig, &base_pn, &pk, null));

    // 17. schnorr448_musig2_partial_sig_agg (NULL fails even when count == 0)
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_partial_sig_agg(null, &psigs, 1, &session));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_partial_sig_agg(&sig_out, null, 1, &session));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_partial_sig_agg(&sig_out, null, 0, &session));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_partial_sig_agg(&sig_out, &psigs, 1, null));
    try testing.expectEqual(sent112, sig_out.bytes);

    // 18. schnorr448_musig2_deterministic_sign (tweaks nullable iff tweak_count == 0; aux_rand nullable and matches [0; 32])
    const zero_aux: c.schnorr448_aux_rand_t = .{ .bytes = @splat(0) };
    const id_other: c.schnorr448_musig2_aggnonce_t = .{ .bytes = @splat(0) };
    const tweaks_arr = [_]c.decaf448_tweak_t{tweak};
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_deterministic_sign(null, &psig_out, &sk, &id_other, &pks, 1, null, 0, &digest, null));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_deterministic_sign(&pn_out, null, &sk, &id_other, &pks, 1, null, 0, &digest, null));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_deterministic_sign(&pn_out, &psig_out, null, &id_other, &pks, 1, null, 0, &digest, null));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_deterministic_sign(&pn_out, &psig_out, &sk, null, &pks, 1, null, 0, &digest, null));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_deterministic_sign(&pn_out, &psig_out, &sk, &id_other, null, 1, null, 0, &digest, null));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_deterministic_sign(&pn_out, &psig_out, &sk, &id_other, null, 0, null, 0, &digest, null));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_deterministic_sign(&pn_out, &psig_out, &sk, &id_other, &pks, 1, null, 1, &digest, null));
    if (@sizeOf(usize) > 4) {
        const huge: usize = @as(usize, std.math.maxInt(u32)) + 1;
        try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_deterministic_sign(&pn_out, &psig_out, &sk, &id_other, &pks, 1, null, huge, &digest, null));
    }
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_NULL_PTR), c.schnorr448_musig2_deterministic_sign(&pn_out, &psig_out, &sk, &id_other, &pks, 1, null, 0, null, null));
    try testing.expectEqual(sent112, pn_out.bytes);
    try testing.expectEqual(sent56, psig_out.bytes);

    var det_pn_null: c.schnorr448_musig2_pubnonce_t = undefined;
    var det_psig_null: c.schnorr448_musig2_psig_t = undefined;
    var det_pn_zero: c.schnorr448_musig2_pubnonce_t = undefined;
    var det_psig_zero: c.schnorr448_musig2_psig_t = undefined;
    var det_pn_empty_tw: c.schnorr448_musig2_pubnonce_t = undefined;
    var det_psig_empty_tw: c.schnorr448_musig2_psig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_deterministic_sign(&det_pn_null, &det_psig_null, &sk, &id_other, &pks, 1, null, 0, &digest, null));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_deterministic_sign(&det_pn_zero, &det_psig_zero, &sk, &id_other, &pks, 1, null, 0, &digest, &zero_aux));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_deterministic_sign(&det_pn_empty_tw, &det_psig_empty_tw, &sk, &id_other, &pks, 1, &tweaks_arr, 0, &digest, null));
    try testing.expectEqual(det_pn_zero.bytes, det_pn_null.bytes);
    try testing.expectEqual(det_psig_zero.bytes, det_psig_null.bytes);
    try testing.expectEqual(det_pn_empty_tw.bytes, det_pn_null.bytes);
    try testing.expectEqual(det_psig_empty_tw.bytes, det_psig_null.bytes);
}

test "C API MuSig2 & BIP-32 tweak error status codes and secnonce zeroization on failure" {
    const c = @import("c_header");

    const sk1: c.decaf448_seckey_t = .{ .bytes = deterministicSecretKey(31, 11, 0x22) };
    const pk1: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(sk1.bytes) };
    const sk2: c.decaf448_seckey_t = .{ .bytes = deterministicSecretKey(59, 19, 0x19) };
    const pk2: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(sk2.bytes) };
    const digest: c.schnorr448_digest_t = .{ .bytes = fillPattern(32, 43, 5) };
    const rand1: c.schnorr448_musig2_session_rand_t = .{ .bytes = fillPattern(32, 17, 3) };
    const cc: c.schnorr448_chaincode_t = .{ .bytes = fillPattern(32, 71, 13) };

    var pks = [_]c.decaf448_pubkey_t{ pk1, pk2 };
    var ctx: c.schnorr448_musig2_keyagg_ctx_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_key_agg(&ctx, &pks, 2));

    var base_sn1: c.schnorr448_musig2_secnonce_t = undefined;
    var pn1: c.schnorr448_musig2_pubnonce_t = undefined;
    var base_sn2: c.schnorr448_musig2_secnonce_t = undefined;
    var pn2: c.schnorr448_musig2_pubnonce_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_gen(&base_sn1, &pn1, &rand1, &sk1, &pk1, &ctx.agg_pubkey, &digest, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_counter_nonce_gen(&base_sn2, &pn2, 7, &sk2, &pk2, &ctx.agg_pubkey, &digest, null, 0));
    defer c.decaf448_zeroize(&base_sn1, @sizeOf(c.schnorr448_musig2_secnonce_t));
    defer c.decaf448_zeroize(&base_sn2, @sizeOf(c.schnorr448_musig2_secnonce_t));

    const pns = [_]c.schnorr448_musig2_pubnonce_t{ pn1, pn2 };
    var aggnonce: c.schnorr448_musig2_aggnonce_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_agg(&aggnonce, &pns, 2));

    var session: c.schnorr448_musig2_session_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_session_init(&session, &ctx, &aggnonce, &digest));

    const zero_sn_bytes: [168]u8 = @splat(0);
    var sn1_ok = base_sn1;
    var psig1: c.schnorr448_musig2_psig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_sign(&psig1, &sn1_ok, &sk1, &session));

    // Stage sk before consuming secnonce when its storage overlaps k1.
    var sn_sk_alias = base_sn1;
    sn_sk_alias.k1.bytes = sk1.bytes;
    const sk_alias: *const c.decaf448_seckey_t = @ptrCast(&sn_sk_alias.k1);
    var psig_sk_alias: c.schnorr448_musig2_psig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_sign(&psig_sk_alias, &sn_sk_alias, sk_alias, &session));
    try testing.expectEqualSlices(u8, &zero_sn_bytes, std.mem.asBytes(&sn_sk_alias));

    // Reuse of wiped secnonce fails immediately with SCHNORR448_ERR_INVALID_NONCE.
    try testing.expectEqualSlices(u8, &zero_sn_bytes, std.mem.asBytes(&sn1_ok));
    var psig_reuse: c.schnorr448_musig2_psig_t = .{ .bytes = @splat(0xEE) };
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_NONCE), c.schnorr448_musig2_partial_sign(&psig_reuse, &sn1_ok, &sk1, &session));
    try testing.expectEqual(@as([56]u8, @splat(0xEE)), psig_reuse.bytes);

    // Signer count == 0 (and > UINT32_MAX on 64-bit) -> SCHNORR448_ERR_INVALID_SIGNER_COUNT.
    var dummy_ctx: c.schnorr448_musig2_keyagg_ctx_t = undefined;
    var dummy_agg: c.schnorr448_musig2_aggnonce_t = undefined;
    var dummy_sig: c.schnorr448_sig_t = undefined;
    const psigs = [_]c.schnorr448_musig2_psig_t{psig1};
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_SIGNER_COUNT), c.schnorr448_musig2_key_sort(&pks, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_SIGNER_COUNT), c.schnorr448_musig2_key_agg(&dummy_ctx, &pks, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_SIGNER_COUNT), c.schnorr448_musig2_nonce_agg(&dummy_agg, &pns, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_SIGNER_COUNT), c.schnorr448_musig2_partial_sig_agg(&dummy_sig, &psigs, 0, &session));
    {
        var det_pn_tmp: c.schnorr448_musig2_pubnonce_t = undefined;
        var det_psig_tmp: c.schnorr448_musig2_psig_t = undefined;
        try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_SIGNER_COUNT), c.schnorr448_musig2_deterministic_sign(&det_pn_tmp, &det_psig_tmp, &sk1, &aggnonce, &pks, 0, null, 0, &digest, null));
    }
    if (@sizeOf(usize) > 4) {
        const over_u32: usize = @as(usize, std.math.maxInt(u32)) + 1;
        try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_SIGNER_COUNT), c.schnorr448_musig2_key_sort(&pks, over_u32));
        try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_SIGNER_COUNT), c.schnorr448_musig2_key_agg(&dummy_ctx, &pks, over_u32));
        try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_SIGNER_COUNT), c.schnorr448_musig2_nonce_agg(&dummy_agg, &pns, over_u32));
        try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_SIGNER_COUNT), c.schnorr448_musig2_partial_sig_agg(&dummy_sig, &psigs, over_u32, &session));
        // extra_in_len > UINT32_MAX -> SCHNORR448_ERR_INVALID_EXTRA_IN; deterministic_sign over_u32 counts.
        var sn_tmp: c.schnorr448_musig2_secnonce_t = undefined;
        var pn_tmp: c.schnorr448_musig2_pubnonce_t = undefined;
        var psig_tmp: c.schnorr448_musig2_psig_t = undefined;
        const dummy_byte: [1]u8 = .{0};
        const dummy_tw: [1]c.decaf448_tweak_t = .{.{ .bytes = scalar_zero }};
        try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_EXTRA_IN), c.schnorr448_musig2_nonce_gen(&sn_tmp, &pn_tmp, &rand1, &sk1, &pk1, null, null, &dummy_byte, over_u32));
        try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_EXTRA_IN), c.schnorr448_musig2_counter_nonce_gen(&sn_tmp, &pn_tmp, 1, &sk1, &pk1, null, null, &dummy_byte, over_u32));
        try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_SIGNER_COUNT), c.schnorr448_musig2_deterministic_sign(&pn_tmp, &psig_tmp, &sk1, &aggnonce, &pks, over_u32, null, 0, &digest, null));
        try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_TWEAK), c.schnorr448_musig2_deterministic_sign(&pn_tmp, &psig_tmp, &sk1, &aggnonce, &pks, 2, &dummy_tw, over_u32, &digest, null));
    }

    // Invalid tweak (>= l) -> SCHNORR448_ERR_INVALID_TWEAK; cancelling tweak -> SCHNORR448_ERR_DERIVATION.
    for ([_][56]u8{ scalar_l, scalar_l_plus_1, all_ff }) |bad_t_bytes| {
        const bad_t: c.decaf448_tweak_t = .{ .bytes = bad_t_bytes };
        try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_TWEAK), c.schnorr448_musig2_apply_tweak(&dummy_ctx, &ctx, &bad_t));
    }
    var single_ctx: c.schnorr448_musig2_keyagg_ctx_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_key_agg(&single_ctx, &pks, 1));
    const single_a = root.musig2.keyAgg(&.{pk1.bytes}) catch unreachable;
    const x1 = try decaf448.Scalar.fromBytesCanonical(sk1.bytes);
    const a1 = blk: {
        // Compute a1 for single key directly from single_ctx via `hash` (for single key, tweak = -(a1 * x1) cancels Q).
        const q1 = try decaf448.Element.decode(single_a.agg_pubkey);
        _ = q1;
        const hash_mod = @import("hash.zig");
        break :blk hash_mod.expandTaggedToScalar(hash_mod.tags.musig_keyagg_coeff, &.{ &single_a.keyagg_list_hash, &pk1.bytes });
    };
    const cancel_tweak: c.decaf448_tweak_t = .{ .bytes = a1.mul(x1).neg().toBytes() };
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_DERIVATION), c.schnorr448_musig2_apply_tweak(&dummy_ctx, &single_ctx, &cancel_tweak));

    // Invalid context -> SCHNORR448_ERR_INVALID_CONTEXT (and partial_sign still wipes secnonce).
    var bad_ctx = ctx;
    bad_ctx.tweak_acc.bytes = scalar_l;
    const zero_tweak: c.decaf448_tweak_t = .{ .bytes = scalar_zero };
    var dummy_sess: c.schnorr448_musig2_session_t = undefined;
    var dummy_pn: c.schnorr448_musig2_pubnonce_t = undefined;
    var dummy_psig: c.schnorr448_musig2_psig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_CONTEXT), c.schnorr448_musig2_apply_tweak(&dummy_ctx, &bad_ctx, &zero_tweak));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_CONTEXT), c.schnorr448_musig2_session_init(&dummy_sess, &bad_ctx, &aggnonce, &digest));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_DERIVATION), c.schnorr448_musig2_deterministic_sign(&dummy_pn, &dummy_psig, &sk1, &aggnonce, &pks, 1, @ptrCast(&cancel_tweak), 1, &digest, null));
    const bad_tweak_c: c.decaf448_tweak_t = .{ .bytes = scalar_l };
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_TWEAK), c.schnorr448_musig2_deterministic_sign(&dummy_pn, &dummy_psig, &sk1, &aggnonce, &pks, 2, @ptrCast(&bad_tweak_c), 1, &digest, null));

    var bad_sess = session;
    bad_sess.challenge.bytes = scalar_l;
    var sn_bad_sess = base_sn1;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_CONTEXT), c.schnorr448_musig2_partial_sign(&dummy_psig, &sn_bad_sess, &sk1, &bad_sess));
    try testing.expectEqualSlices(u8, &zero_sn_bytes, std.mem.asBytes(&sn_bad_sess));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_CONTEXT), c.schnorr448_musig2_partial_verify(&psig1, &pn1, &pk1, &bad_sess));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_CONTEXT), c.schnorr448_musig2_partial_sig_agg(&dummy_sig, &psigs, 1, &bad_sess));

    // Wrong sk (pk mismatch) and invalid sk in partial_sign -> SCHNORR448_ERR_INVALID_NONCE / INVALID_KEY, BOTH wipe secnonce!
    var sn_wrong_sk = base_sn1;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_NONCE), c.schnorr448_musig2_partial_sign(&dummy_psig, &sn_wrong_sk, &sk2, &session));
    try testing.expectEqualSlices(u8, &zero_sn_bytes, std.mem.asBytes(&sn_wrong_sk));

    var sn_bad_sk = base_sn1;
    const bad_sk: c.decaf448_seckey_t = .{ .bytes = scalar_l };
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_KEY), c.schnorr448_musig2_partial_sign(&dummy_psig, &sn_bad_sk, &bad_sk, &session));
    try testing.expectEqualSlices(u8, &zero_sn_bytes, std.mem.asBytes(&sn_bad_sk));

    // Non-canonical / identity PubNonce components -> SCHNORR448_ERR_INVALID_NONCE.
    var id_r1_pn = pn1;
    id_r1_pn.bytes[0..56].* = scalar_zero;
    const bad_pns = [_]c.schnorr448_musig2_pubnonce_t{id_r1_pn};
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_NONCE), c.schnorr448_musig2_nonce_agg(&dummy_agg, &bad_pns, 1));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_NONCE), c.schnorr448_musig2_partial_verify(&psig1, &id_r1_pn, &pk1, &session));

    var noncanon_agg = aggnonce;
    noncanon_agg.bytes[56..112].* = invalid_elem_non_canonical;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_NONCE), c.schnorr448_musig2_session_init(&dummy_sess, &ctx, &noncanon_agg, &digest));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_NONCE), c.schnorr448_musig2_deterministic_sign(&dummy_pn, &dummy_psig, &sk1, &noncanon_agg, &pks, 2, null, 0, &digest, null));

    // Non-canonical partial signature (>= l) -> SCHNORR448_ERR_INVALID_PARTIAL_SIG.
    const bad_psig: c.schnorr448_musig2_psig_t = .{ .bytes = scalar_l };
    const bad_psigs = [_]c.schnorr448_musig2_psig_t{bad_psig};
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_PARTIAL_SIG), c.schnorr448_musig2_partial_verify(&bad_psig, &pn1, &pk1, &session));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_PARTIAL_SIG), c.schnorr448_musig2_partial_sig_agg(&dummy_sig, &bad_psigs, 1, &session));

    // Valid canonical wrong partial signature / swapped pubnonce -> SCHNORR448_ERR_VERIFY_FAILED.
    var wrong_psig = psig1;
    wrong_psig.bytes[0] ^= 0x01;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_VERIFY_FAILED), c.schnorr448_musig2_partial_verify(&wrong_psig, &pn1, &pk1, &session));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_VERIFY_FAILED), c.schnorr448_musig2_partial_verify(&psig1, &pn2, &pk1, &session));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_VERIFY_FAILED), c.schnorr448_musig2_partial_verify(&psig1, &pn1, &pk2, &session));

    // Invalid key in key_agg, nonce_gen, counter_nonce_gen, partial_verify, deterministic_sign, derive_xpub_tweak.
    const bad_pk: c.decaf448_pubkey_t = .{ .bytes = invalid_elem_non_square };
    const bad_pks = [_]c.decaf448_pubkey_t{ pk1, bad_pk };
    var sn_tmp: c.schnorr448_musig2_secnonce_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_KEY), c.schnorr448_musig2_key_agg(&dummy_ctx, &bad_pks, 2));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_KEY), c.schnorr448_musig2_nonce_gen(&sn_tmp, &dummy_pn, &rand1, &sk1, &bad_pk, null, null, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_KEY), c.schnorr448_musig2_nonce_gen(&sn_tmp, &dummy_pn, &rand1, &bad_sk, &pk1, null, null, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_KEY), c.schnorr448_musig2_nonce_gen(&sn_tmp, &dummy_pn, &rand1, &sk1, &pk1, &bad_pk, null, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_KEY), c.schnorr448_musig2_counter_nonce_gen(&sn_tmp, &dummy_pn, 0, &bad_sk, &pk1, null, null, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_KEY), c.schnorr448_musig2_partial_verify(&psig1, &pn1, &bad_pk, &session));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_KEY), c.schnorr448_musig2_deterministic_sign(&dummy_pn, &dummy_psig, &bad_sk, &aggnonce, &pks, 2, null, 0, &digest, null));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_KEY), c.schnorr448_musig2_deterministic_sign(&dummy_pn, &dummy_psig, &sk1, &aggnonce, &bad_pks, 2, null, 0, &digest, null));
    // Signer sk2 not in single-element pubkeys[0..1] == {pk1} -> SCHNORR448_ERR_INVALID_KEY.
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_KEY), c.schnorr448_musig2_deterministic_sign(&dummy_pn, &dummy_psig, &sk2, &aggnonce, &pks, 1, null, 0, &digest, null));

    const valid_xpub: c.schnorr448_xpub_t = .{ .pubkey = pk1, .chain_code = cc };
    const bad_xpub: c.schnorr448_xpub_t = .{ .pubkey = bad_pk, .chain_code = cc };
    var out_xpub: c.schnorr448_xpub_t = undefined;
    var out_tw: c.decaf448_tweak_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_HARDENED_PUB), c.schnorr448_bip32_derive_xpub_tweak(&out_xpub, &out_tw, &valid_xpub, c.SCHNORR448_HARDENED_BIT));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_ERR_INVALID_KEY), c.schnorr448_bip32_derive_xpub_tweak(&out_xpub, &out_tw, &bad_xpub, 0));
}

test "C API MuSig2 & BIP-32 tweak in-place pointer aliasing matches non-aliased outputs" {
    const c = @import("c_header");

    const sk1: c.decaf448_seckey_t = .{ .bytes = deterministicSecretKey(29, 7, 0x24) };
    const pk1: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(sk1.bytes) };
    const sk2: c.decaf448_seckey_t = .{ .bytes = deterministicSecretKey(53, 13, 0x1b) };
    const pk2: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(sk2.bytes) };
    const digest: c.schnorr448_digest_t = .{ .bytes = fillPattern(32, 61, 11) };
    const rand1: c.schnorr448_musig2_session_rand_t = .{ .bytes = fillPattern(32, 37, 5) };
    const aux2: c.schnorr448_aux_rand_t = .{ .bytes = fillPattern(32, 83, 19) };
    const cc: c.schnorr448_chaincode_t = .{ .bytes = fillPattern(32, 47, 3) };

    // 1. derive_xpub_tweak in-place (out_child == parent) and overlapping out_tweak.
    const parent_xpub: c.schnorr448_xpub_t = .{ .pubkey = pk1, .chain_code = cc };
    var ref_child_xpub: c.schnorr448_xpub_t = undefined;
    var ref_tweak: c.decaf448_tweak_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xpub_tweak(&ref_child_xpub, &ref_tweak, &parent_xpub, 9));

    var alias_xpub = parent_xpub;
    var alias_tweak: c.decaf448_tweak_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xpub_tweak(&alias_xpub, &alias_tweak, &alias_xpub, 9));
    try testing.expectEqual(ref_child_xpub.pubkey.bytes, alias_xpub.pubkey.bytes);
    try testing.expectEqual(ref_child_xpub.chain_code.bytes, alias_xpub.chain_code.bytes);
    try testing.expectEqual(ref_tweak.bytes, alias_tweak.bytes);

    // 2. key_agg overlapping pubkeys[] buffer.
    const pks = [_]c.decaf448_pubkey_t{ pk1, pk2 };
    var ref_ctx: c.schnorr448_musig2_keyagg_ctx_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_key_agg(&ref_ctx, &pks, 2));

    var key_agg_buf: [200]u8 = @splat(0);
    key_agg_buf[0..56].* = pk1.bytes;
    key_agg_buf[56..112].* = pk2.bytes;
    const aliased_ctx: *c.schnorr448_musig2_keyagg_ctx_t = @ptrCast(&key_agg_buf);
    const aliased_pks: [*]const c.decaf448_pubkey_t = @ptrCast(&key_agg_buf);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_key_agg(aliased_ctx, aliased_pks, 2));
    try testing.expectEqualSlices(u8, std.mem.asBytes(&ref_ctx), std.mem.asBytes(aliased_ctx));

    // 3. apply_tweak in-place (out_ctx == ctx).
    var ref_tw_ctx: c.schnorr448_musig2_keyagg_ctx_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_apply_tweak(&ref_tw_ctx, &ref_ctx, &ref_tweak));

    var ctx_in_place = ref_ctx;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_apply_tweak(&ctx_in_place, &ctx_in_place, &ref_tweak));
    try testing.expectEqualSlices(u8, std.mem.asBytes(&ref_tw_ctx), std.mem.asBytes(&ctx_in_place));

    // 4. nonce_gen where out_secnonce overlaps session_rand, sk, pk.
    var ref_sn1: c.schnorr448_musig2_secnonce_t = undefined;
    var ref_pn1: c.schnorr448_musig2_pubnonce_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_gen(&ref_sn1, &ref_pn1, &rand1, &sk1, &pk1, &ref_tw_ctx.agg_pubkey, &digest, null, 0));
    defer c.decaf448_zeroize(&ref_sn1, @sizeOf(c.schnorr448_musig2_secnonce_t));

    var ng_buf: [168]u8 = @splat(0);
    defer c.decaf448_zeroize(&ng_buf, ng_buf.len);
    ng_buf[0..32].* = rand1.bytes;
    ng_buf[32..88].* = sk1.bytes;
    ng_buf[88..144].* = pk1.bytes;
    const aliased_sn: *c.schnorr448_musig2_secnonce_t = @ptrCast(&ng_buf);
    var aliased_pn1: c.schnorr448_musig2_pubnonce_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_musig2_nonce_gen(aliased_sn, &aliased_pn1, @ptrCast(&ng_buf[0]), @ptrCast(&ng_buf[32]), @ptrCast(&ng_buf[88]), &ref_tw_ctx.agg_pubkey, &digest, null, 0),
    );
    try testing.expectEqualSlices(u8, std.mem.asBytes(&ref_sn1), std.mem.asBytes(aliased_sn));
    try testing.expectEqual(ref_pn1.bytes, aliased_pn1.bytes);

    // 4b. counter_nonce_gen where out_secnonce overlaps sk, pk, digest.
    var ref_csn: c.schnorr448_musig2_secnonce_t = undefined;
    var ref_cpn: c.schnorr448_musig2_pubnonce_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_counter_nonce_gen(&ref_csn, &ref_cpn, 55, &sk1, &pk1, &ref_tw_ctx.agg_pubkey, &digest, "ctr", 3));
    defer c.decaf448_zeroize(&ref_csn, @sizeOf(c.schnorr448_musig2_secnonce_t));

    var cng_buf: [168]u8 = @splat(0);
    defer c.decaf448_zeroize(&cng_buf, cng_buf.len);
    cng_buf[0..56].* = sk1.bytes;
    cng_buf[56..112].* = pk1.bytes;
    cng_buf[112..144].* = digest.bytes;
    cng_buf[144..147].* = "ctr".*;
    const aliased_csn: *c.schnorr448_musig2_secnonce_t = @ptrCast(&cng_buf);
    var aliased_cpn: c.schnorr448_musig2_pubnonce_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_musig2_counter_nonce_gen(aliased_csn, &aliased_cpn, 55, @ptrCast(&cng_buf[0]), @ptrCast(&cng_buf[56]), &ref_tw_ctx.agg_pubkey, @ptrCast(&cng_buf[112]), &cng_buf[144], 3),
    );
    try testing.expectEqualSlices(u8, std.mem.asBytes(&ref_csn), std.mem.asBytes(aliased_csn));
    try testing.expectEqual(ref_cpn.bytes, aliased_cpn.bytes);

    // 5. deterministic_sign overlapping out_pubnonce with aggothernonce/pubkeys and out_psig with sk/tweaks.
    const agg_other: c.schnorr448_musig2_aggnonce_t = .{ .bytes = ref_pn1.bytes };
    const tweaks_ref = [_]c.decaf448_tweak_t{ref_tweak};
    var ref_pn2: c.schnorr448_musig2_pubnonce_t = undefined;
    var ref_psig2: c.schnorr448_musig2_psig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_deterministic_sign(&ref_pn2, &ref_psig2, &sk2, &agg_other, &pks, 2, &tweaks_ref, 1, &digest, &aux2));

    var det_pn_alias: c.schnorr448_musig2_pubnonce_t = .{ .bytes = agg_other.bytes };
    var det_sk_alias: c.decaf448_seckey_t = sk2;
    defer c.decaf448_zeroize(&det_sk_alias, @sizeOf(c.decaf448_seckey_t));
    const det_psig_alias: *c.schnorr448_musig2_psig_t = @ptrCast(&det_sk_alias);
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_musig2_deterministic_sign(&det_pn_alias, det_psig_alias, &det_sk_alias, @ptrCast(&det_pn_alias), &pks, 2, &tweaks_ref, 1, &digest, &aux2),
    );
    try testing.expectEqual(ref_pn2.bytes, det_pn_alias.bytes);
    try testing.expectEqual(ref_psig2.bytes, det_psig_alias.bytes);

    var det_pks_alias = pks;
    var det_tw_alias = tweaks_ref;
    const det_pn_over_pks: *c.schnorr448_musig2_pubnonce_t = @ptrCast(&det_pks_alias);
    const det_psig_over_tw: *c.schnorr448_musig2_psig_t = @ptrCast(&det_tw_alias);
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_musig2_deterministic_sign(det_pn_over_pks, det_psig_over_tw, &sk2, &agg_other, &det_pks_alias, 2, &det_tw_alias, 1, &digest, &aux2),
    );
    try testing.expectEqual(ref_pn2.bytes, det_pn_over_pks.bytes);
    try testing.expectEqual(ref_psig2.bytes, det_psig_over_tw.bytes);

    // 6. nonce_agg overlapping out_aggnonce with pubnonces[0].
    var pn_arr = [_]c.schnorr448_musig2_pubnonce_t{ ref_pn1, ref_pn2 };
    var ref_agg: c.schnorr448_musig2_aggnonce_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_agg(&ref_agg, &pn_arr, 2));

    const aliased_agg: *c.schnorr448_musig2_aggnonce_t = @ptrCast(&pn_arr[0]);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_agg(aliased_agg, &pn_arr, 2));
    try testing.expectEqual(ref_agg.bytes, aliased_agg.bytes);

    // 7. session_init where out_session overlaps keyagg_ctx (both offset 0 and misaligned offset 20) & aggnonce.
    var ref_session: c.schnorr448_musig2_session_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_session_init(&ref_session, &ref_tw_ctx, &ref_agg, &digest));

    var sess_overlap: [368]u8 = @splat(0);
    sess_overlap[20..220].* = std.mem.asBytes(&ref_tw_ctx).*;
    sess_overlap[220..332].* = ref_agg.bytes;
    sess_overlap[332..364].* = digest.bytes;
    const aliased_sess: *c.schnorr448_musig2_session_t = @ptrCast(&sess_overlap);
    try testing.expectEqual(
        @as(c_int, c.SCHNORR448_OK),
        c.schnorr448_musig2_session_init(aliased_sess, @ptrCast(&sess_overlap[20]), @ptrCast(&sess_overlap[220]), @ptrCast(&sess_overlap[332])),
    );
    try testing.expectEqualSlices(u8, std.mem.asBytes(&ref_session), std.mem.asBytes(aliased_sess));

    // 8. partial_sign where out_psig overlaps secnonce[0..56]: valid psig written & bytes 56..168 wiped!
    var sn1_ref_copy = ref_sn1;
    var ref_psig1: c.schnorr448_musig2_psig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_sign(&ref_psig1, &sn1_ref_copy, &sk1, &ref_session));

    var sn1_overlap = ref_sn1;
    const psig_over_sn: *c.schnorr448_musig2_psig_t = @ptrCast(&sn1_overlap);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_sign(psig_over_sn, &sn1_overlap, &sk1, &ref_session));
    try testing.expectEqual(ref_psig1.bytes, psig_over_sn.bytes);
    try testing.expectEqualSlices(u8, &@as([112]u8, @splat(0)), std.mem.asBytes(&sn1_overlap)[56..168]);

    // 9. partial_sig_agg where out_sig overlaps psigs[].
    var psig_arr = [_]c.schnorr448_musig2_psig_t{ ref_psig1, ref_psig2 };
    var ref_sig: c.schnorr448_sig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_sig_agg(&ref_sig, &psig_arr, 2, &ref_session));

    const aliased_sig: *c.schnorr448_sig_t = @ptrCast(&psig_arr[0]);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_sig_agg(aliased_sig, &psig_arr, 2, &ref_session));
    try testing.expectEqual(ref_sig.bytes, aliased_sig.bytes);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_verify(&ref_tw_ctx.agg_pubkey, &digest, aliased_sig));
}

test "C API MuSig2 cross-compatibility, BIP-32 watch-only tweak, duplicates, and infinity nonces" {
    const c = @import("c_header");

    // 3 signers with distinct keys.
    const sks_z = [3]root.SecretKey{
        deterministicSecretKey(37, 11, 0x26),
        deterministicSecretKey(53, 23, 0x1c),
        deterministicSecretKey(71, 5, 0x2a),
    };
    var pks_z: [3]root.PublicKey = undefined;
    var pks_c: [3]c.decaf448_pubkey_t = undefined;
    for (0..3) |i| {
        pks_z[i] = try decaf448.derivePublicKey(sks_z[i]);
        pks_c[i] = .{ .bytes = pks_z[i] };
    }

    // KeySort parity between Zig and C.
    var sorted_z = pks_z;
    try root.sortPubkeys(&sorted_z);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_key_sort(&pks_c, 3));
    for (0..3) |i| {
        try testing.expectEqual(sorted_z[i], pks_c[i].bytes);
    }

    // Track matching secret keys after sort.
    var sorted_sks: [3]c.decaf448_seckey_t = undefined;
    for (0..3) |i| {
        for (0..3) |j| {
            if (std.mem.eql(u8, &sorted_z[i], &pks_z[j])) {
                sorted_sks[i] = .{ .bytes = sks_z[j] };
                break;
            }
        }
    }

    // KeyAgg parity between Zig and C.
    const ctx_z0 = try root.keyAgg(&sorted_z);
    var ctx_c: c.schnorr448_musig2_keyagg_ctx_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_key_agg(&ctx_c, &pks_c, 3));
    try testing.expectEqualSlices(u8, std.mem.asBytes(&ctx_z0), std.mem.asBytes(&ctx_c));

    // Multi-level BIP-32 watch-only non-hardened derivation (/ 0 / 7 / 42) + apply_tweak parity.
    var cur_xpub_c: c.schnorr448_xpub_t = .{
        .pubkey = ctx_c.agg_pubkey,
        .chain_code = .{ .bytes = fillPattern(32, 89, 13) },
    };
    var cur_xpub_z: root.ExtendedPublicKey = .{
        .pubkey = ctx_z0.agg_pubkey,
        .chain_code = cur_xpub_c.chain_code.bytes,
    };
    var ctx_z = ctx_z0;
    var tweaks_z: [3]root.Tweak = undefined;
    var tweaks_c: [3]c.decaf448_tweak_t = undefined;

    for ([_]u32{ 0, 7, 42 }, 0..) |idx, level| {
        const derived_z = try root.deriveChildPublicWithTweak(cur_xpub_z, idx);
        var tw_c: c.decaf448_tweak_t = undefined;
        try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_bip32_derive_xpub_tweak(&cur_xpub_c, &tw_c, &cur_xpub_c, idx));
        try testing.expectEqual(derived_z.xpub.pubkey, cur_xpub_c.pubkey.bytes);
        try testing.expectEqual(derived_z.xpub.chain_code, cur_xpub_c.chain_code.bytes);
        try testing.expectEqual(derived_z.tweak, tw_c.bytes);

        tweaks_z[level] = derived_z.tweak;
        tweaks_c[level] = tw_c;
        ctx_z = try root.applyTweak(ctx_z, derived_z.tweak);
        try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_apply_tweak(&ctx_c, &ctx_c, &tw_c));
        try testing.expectEqualSlices(u8, std.mem.asBytes(&ctx_z), std.mem.asBytes(&ctx_c));
        try testing.expectEqual(cur_xpub_c.pubkey.bytes, ctx_c.agg_pubkey.bytes);

        cur_xpub_z = derived_z.xpub;
    }

    // Cooperative signing: signer 0 uses nonce_gen, signer 1 uses counter_nonce_gen, signer 2 uses deterministic_sign.
    const digest_z: root.Digest = fillPattern(32, 97, 29);
    const digest_c: c.schnorr448_digest_t = .{ .bytes = digest_z };
    const rand0_z: root.SessionRand = fillPattern(32, 19, 3);
    const rand0_c: c.schnorr448_musig2_session_rand_t = .{ .bytes = rand0_z };
    const extra0 = "c-api-musig2-signer0";
    const aux2_z: root.AuxRand = fillPattern(32, 67, 17);
    const aux2_c: c.schnorr448_aux_rand_t = .{ .bytes = aux2_z };

    var np0_z = try root.nonceGen(rand0_z, sorted_z[0], .{
        .sk = sorted_sks[0].bytes,
        .aggpk = ctx_z.agg_pubkey,
        .digest = digest_z,
        .extra_in = extra0,
    });
    defer np0_z.secnonce.zeroize();
    var sn0_c: c.schnorr448_musig2_secnonce_t = undefined;
    var pn0_c: c.schnorr448_musig2_pubnonce_t = undefined;
    defer c.decaf448_zeroize(&sn0_c, @sizeOf(c.schnorr448_musig2_secnonce_t));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_gen(&sn0_c, &pn0_c, &rand0_c, &sorted_sks[0], &pks_c[0], &ctx_c.agg_pubkey, &digest_c, extra0.ptr, extra0.len));
    try testing.expectEqualSlices(u8, std.mem.asBytes(&np0_z.secnonce), std.mem.asBytes(&sn0_c));
    try testing.expectEqual(np0_z.pubnonce, pn0_c.bytes);

    var np1_z = try root.counterNonceGen(42, sorted_sks[1].bytes, sorted_z[1], ctx_z.agg_pubkey, digest_z, "ctr-42");
    defer np1_z.secnonce.zeroize();
    var sn1_c: c.schnorr448_musig2_secnonce_t = undefined;
    var pn1_c: c.schnorr448_musig2_pubnonce_t = undefined;
    defer c.decaf448_zeroize(&sn1_c, @sizeOf(c.schnorr448_musig2_secnonce_t));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_counter_nonce_gen(&sn1_c, &pn1_c, 42, &sorted_sks[1], &pks_c[1], &ctx_c.agg_pubkey, &digest_c, "ctr-42", 6));
    try testing.expectEqualSlices(u8, std.mem.asBytes(&np1_z.secnonce), std.mem.asBytes(&sn1_c));
    try testing.expectEqual(np1_z.pubnonce, pn1_c.bytes);

    const other_pns_c = [_]c.schnorr448_musig2_pubnonce_t{ pn0_c, pn1_c };
    var agg_other_c: c.schnorr448_musig2_aggnonce_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_agg(&agg_other_c, &other_pns_c, 2));
    const agg_other_z = try root.nonceAgg(&.{ np0_z.pubnonce, np1_z.pubnonce });
    try testing.expectEqual(agg_other_z, agg_other_c.bytes);

    const det2_z = try root.deterministicSign(sorted_sks[2].bytes, agg_other_z, &sorted_z, &tweaks_z, digest_z, aux2_z);
    var pn2_c: c.schnorr448_musig2_pubnonce_t = undefined;
    var psig2_c: c.schnorr448_musig2_psig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_deterministic_sign(&pn2_c, &psig2_c, &sorted_sks[2], &agg_other_c, &pks_c, 3, &tweaks_c, 3, &digest_c, &aux2_c));
    try testing.expectEqual(det2_z.pubnonce, pn2_c.bytes);
    try testing.expectEqual(det2_z.partial_sig, psig2_c.bytes);

    const all_pns_c = [_]c.schnorr448_musig2_pubnonce_t{ pn0_c, pn1_c, pn2_c };
    var aggnonce_c: c.schnorr448_musig2_aggnonce_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_agg(&aggnonce_c, &all_pns_c, 3));

    var session_c: c.schnorr448_musig2_session_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_session_init(&session_c, &ctx_c, &aggnonce_c, &digest_c));
    const session_z = try root.sessionInit(ctx_z, aggnonce_c.bytes, digest_z);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&session_z), std.mem.asBytes(&session_c));

    var psig0_c: c.schnorr448_musig2_psig_t = undefined;
    var psig1_c: c.schnorr448_musig2_psig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_sign(&psig0_c, &sn0_c, &sorted_sks[0], &session_c));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_sign(&psig1_c, &sn1_c, &sorted_sks[1], &session_c));
    const psig0_z = try root.partialSign(&np0_z.secnonce, sorted_sks[0].bytes, session_z);
    const psig1_z = try root.partialSign(&np1_z.secnonce, sorted_sks[1].bytes, session_z);
    try testing.expectEqual(psig0_z, psig0_c.bytes);
    try testing.expectEqual(psig1_z, psig1_c.bytes);

    // Partial verify all 3 signers.
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_verify(&psig0_c, &pn0_c, &pks_c[0], &session_c));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_verify(&psig1_c, &pn1_c, &pks_c[1], &session_c));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_verify(&psig2_c, &pn2_c, &pks_c[2], &session_c));

    // Aggregate and verify with both C `schnorr448_verify` and Zig `root.verify`.
    const all_psigs_c = [_]c.schnorr448_musig2_psig_t{ psig0_c, psig1_c, psig2_c };
    var final_sig_c: c.schnorr448_sig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_sig_agg(&final_sig_c, &all_psigs_c, 3, &session_c));
    const final_sig_z = try root.partialSigAgg(&.{ psig0_z, psig1_z, det2_z.partial_sig }, session_z);
    try testing.expectEqual(final_sig_z, final_sig_c.bytes);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_verify(&cur_xpub_c.pubkey, &digest_c, &final_sig_c));
    try root.verify(cur_xpub_c.pubkey.bytes, digest_z, final_sig_c.bytes);

    // Duplicate-key session `[P0, P0]` (all keys equal -> second_key == [0; 56]).
    const dup_pks = [_]c.decaf448_pubkey_t{ pks_c[0], pks_c[0] };
    var dup_ctx: c.schnorr448_musig2_keyagg_ctx_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_key_agg(&dup_ctx, &dup_pks, 2));
    try testing.expectEqual(scalar_zero, dup_ctx.second_key);

    var dsn0: c.schnorr448_musig2_secnonce_t = undefined;
    var dpn0: c.schnorr448_musig2_pubnonce_t = undefined;
    var dsn1: c.schnorr448_musig2_secnonce_t = undefined;
    var dpn1: c.schnorr448_musig2_pubnonce_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_counter_nonce_gen(&dsn0, &dpn0, 100, &sorted_sks[0], &pks_c[0], &dup_ctx.agg_pubkey, &digest_c, null, 0));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_counter_nonce_gen(&dsn1, &dpn1, 101, &sorted_sks[0], &pks_c[0], &dup_ctx.agg_pubkey, &digest_c, null, 0));
    const dup_pns = [_]c.schnorr448_musig2_pubnonce_t{ dpn0, dpn1 };
    var dup_agg: c.schnorr448_musig2_aggnonce_t = undefined;
    var dup_sess: c.schnorr448_musig2_session_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_agg(&dup_agg, &dup_pns, 2));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_session_init(&dup_sess, &dup_ctx, &dup_agg, &digest_c));
    var dpsig0: c.schnorr448_musig2_psig_t = undefined;
    var dpsig1: c.schnorr448_musig2_psig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_sign(&dpsig0, &dsn0, &sorted_sks[0], &dup_sess));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_sign(&dpsig1, &dsn1, &sorted_sks[0], &dup_sess));
    const dup_psigs = [_]c.schnorr448_musig2_psig_t{ dpsig0, dpsig1 };
    var dup_sig: c.schnorr448_sig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_sig_agg(&dup_sig, &dup_psigs, 2, &dup_sess));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_verify(&dup_ctx.agg_pubkey, &digest_c, &dup_sig));

    // Infinity AggNonce cancellation -> session_init substitutes final_nonce == G.
    var neg_pn0: c.schnorr448_musig2_pubnonce_t = undefined;
    neg_pn0.bytes[0..56].* = (try decaf448.Element.decode(pn0_c.bytes[0..56].*)).neg().encode();
    neg_pn0.bytes[56..112].* = (try decaf448.Element.decode(pn0_c.bytes[56..112].*)).neg().encode();
    const cancel_pns = [_]c.schnorr448_musig2_pubnonce_t{ pn0_c, neg_pn0 };
    var id_agg: c.schnorr448_musig2_aggnonce_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_agg(&id_agg, &cancel_pns, 2));
    try testing.expectEqual(@as([112]u8, @splat(0)), id_agg.bytes);

    var id_sess: c.schnorr448_musig2_session_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_session_init(&id_sess, &ctx_c, &id_agg, &digest_c));
    try testing.expectEqual(decaf448.Element.generator.encode(), id_sess.final_nonce.bytes);
}

test "C API MuSig2 constant-time taint check with timing_safe classify/declassify" {
    const c = @import("c_header");
    const ts = std.crypto.timing_safe;

    var sk0: c.decaf448_seckey_t = .{ .bytes = deterministicSecretKey(43, 9, 0x21) };
    var sk1: c.decaf448_seckey_t = .{ .bytes = deterministicSecretKey(67, 15, 0x1d) };
    const pk0: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(sk0.bytes) };
    const pk1: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(sk1.bytes) };
    const pks = [_]c.decaf448_pubkey_t{ pk0, pk1 };
    const digest: c.schnorr448_digest_t = .{ .bytes = fillPattern(32, 79, 11) };
    var rand0: c.schnorr448_musig2_session_rand_t = .{ .bytes = fillPattern(32, 23, 7) };
    var aux1: c.schnorr448_aux_rand_t = .{ .bytes = fillPattern(32, 59, 19) };

    var ctx: c.schnorr448_musig2_keyagg_ctx_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_key_agg(&ctx, &pks, 2));

    // Classify secret keys, session randomness, and auxiliary randomness.
    ts.classify(&sk0.bytes);
    ts.classify(&sk1.bytes);
    ts.classify(&rand0.bytes);
    ts.classify(&aux1.bytes);

    var sn0: c.schnorr448_musig2_secnonce_t = undefined;
    var pn0: c.schnorr448_musig2_pubnonce_t = undefined;
    defer c.decaf448_zeroize(&sn0, @sizeOf(c.schnorr448_musig2_secnonce_t));
    const rc_ng = c.schnorr448_musig2_nonce_gen(&sn0, &pn0, &rand0, &sk0, &pk0, &ctx.agg_pubkey, &digest, null, 0);
    ts.declassify(&pn0.bytes);

    var agg_other: c.schnorr448_musig2_aggnonce_t = undefined;
    const pns0 = [_]c.schnorr448_musig2_pubnonce_t{pn0};
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_agg(&agg_other, &pns0, 1));

    var pn1: c.schnorr448_musig2_pubnonce_t = undefined;
    var psig1: c.schnorr448_musig2_psig_t = undefined;
    const rc_det = c.schnorr448_musig2_deterministic_sign(&pn1, &psig1, &sk1, &agg_other, &pks, 2, null, 0, &digest, &aux1);
    ts.declassify(&pn1.bytes);
    ts.declassify(&psig1.bytes);

    var aggnonce: c.schnorr448_musig2_aggnonce_t = undefined;
    const both_pns = [_]c.schnorr448_musig2_pubnonce_t{ pn0, pn1 };
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_nonce_agg(&aggnonce, &both_pns, 2));

    var session: c.schnorr448_musig2_session_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_session_init(&session, &ctx, &aggnonce, &digest));

    var psig0: c.schnorr448_musig2_psig_t = undefined;
    const rc_ps = c.schnorr448_musig2_partial_sign(&psig0, &sn0, &sk0, &session);

    ts.declassify(&psig0.bytes);
    ts.declassify(std.mem.asBytes(&sn0));
    ts.declassify(&sk0.bytes);
    ts.declassify(&sk1.bytes);
    ts.declassify(&rand0.bytes);
    ts.declassify(&aux1.bytes);

    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), rc_ng);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), rc_det);
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), rc_ps);

    const both_psigs = [_]c.schnorr448_musig2_psig_t{ psig0, psig1 };
    var sig: c.schnorr448_sig_t = undefined;
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_sig_agg(&sig, &both_psigs, 2, &session));
    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_verify(&ctx.agg_pubkey, &digest, &sig));
}
