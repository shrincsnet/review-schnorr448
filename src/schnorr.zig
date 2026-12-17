//! Hedged deterministic SHA-256 Schnorr signatures over the RFC 9496 **Decaf448**
//! prime-order elliptic curve group for fixed 32-byte message digests.
//!
//! Signature format:
//! - `Signature` is 112 bytes: `R || s`, where `R` (`sig[0..56]`) is the unique
//!   canonical 56-byte RFC 9496 Decaf448 encoding of the nonce commitment
//!   `R = k * G`, and `s` (`sig[56..112]`) is the canonical 56-byte little-endian
//!   scalar `s = (k + e * x) mod l` strictly in `[0, l - 1]`.
//!
//! Domain-separated transcript layouts (tags centralized in `hash.zig`):
//! - Auxiliary randomness mask (56 bytes):
//!   `mask = expandTagged56("decaf448/schnorr/aux", effective_aux)`
//!   where `effective_aux = aux_rand orelse [32]u8{0...}`, then `masked_x = sk XOR mask`.
//! - Nonce scalar `k` (112-byte counter-mode SHA-256 reduced mod `l`):
//!   `k = expandTaggedToScalar("decaf448/schnorr/nonce", masked_x || pk || digest)`.
//! - Challenge scalar `e` (112-byte counter-mode SHA-256 reduced mod `l`):
//!   `e = expandTaggedToScalar("decaf448/schnorr/challenge", R || pk || digest)`.
//!
//! Security & implementation invariants:
//! - **Hedging and determinism** use one masking transcript. Omission of
//!   `aux_rand` produces the same signature as passing 32 zero bytes.
//!   Option presence is public. The equality of the two outputs says
//!   nothing about their execution times. Prefer fresh auxiliary randomness
//!   when available.
//! - **Non-malleability**: `verify` enforces canonical non-identity `pk`, canonical
//!   `R`, and canonical `s < l`, and binds `pk` into both nonce and challenge
//!   transcripts. Decaf448's prime-order group eliminates cofactor ambiguity.
//! - **Zeroization & freestanding**: Zero libc, zero heap allocation, and mandatory
//!   `defer` wiping (`Scalar.zeroize` / `std.crypto.secureZero`) of every secret
//!   stack temporary (`x`, `effective_aux`, `mask`, `masked_x`, `k`, `ex`, `s`) on
//!   both success and error paths.

const std = @import("std");
const decaf448 = @import("decaf448");
const hash = @import("hash.zig");

/// Shared protocol error set across Schnorr and BIP-32 operations.
pub const Error = error{
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidSignature,
    VerificationFailed,
    InvalidSeed,
    HardenedPublicDerivation,
    DerivationFailed,
};

/// Canonical 112-byte Schnorr signature encoding `R || s` (56-byte Decaf448 point +
/// 56-byte little-endian canonical scalar).
pub const Signature = [112]u8;

/// Fixed 32-byte pre-hashed message digest signed and verified by Schnorr.
pub const Digest = [32]u8;

/// Optional 32-byte auxiliary randomness used to hedge deterministic nonce derivation.
pub const AuxRand = [32]u8;

/// Produces a 112-byte hedged deterministic Schnorr signature `(R || s)` over a
/// 32-byte `digest` under canonical non-zero secret key `sk`.
///
/// Passing `aux_rand = null` uses 32 zero bytes, yielding a deterministic
/// signature. Fresh auxiliary randomness is an additional input to the
/// nonce derivation. The signing key, public key and digest are bound to
/// that derivation regardless of whether auxiliary data is supplied.
///
/// Returns `error.InvalidSecretKey` if `sk == 0` or `sk >= l`, or
/// `error.DerivationFailed` if the derived nonce scalar `k` is zero.
/// Wipes all secret stack temporaries (`x`, `effective_aux`, `mask`, `masked_x`,
/// `k`, `ex`, `s`) via `defer` on both success and error paths.
pub fn sign(sk: decaf448.SecretKey, digest: Digest, aux_rand: ?AuxRand) Error!Signature {
    var x = decaf448.Scalar.fromBytesCanonical(sk) catch return error.InvalidSecretKey;
    defer x.zeroize();
    if (x.isZero()) return error.InvalidSecretKey;

    const pk: decaf448.PublicKey = decaf448.Element.scalarMulBase(x).encode();

    var effective_aux: AuxRand = aux_rand orelse @splat(0);
    defer std.crypto.secureZero(u8, &effective_aux);

    var mask: [56]u8 = hash.expandTagged56(hash.tags.schnorr_aux, &.{&effective_aux});
    defer std.crypto.secureZero(u8, &mask);

    var masked_x: [56]u8 = undefined;
    defer std.crypto.secureZero(u8, &masked_x);
    for (0..56) |i| {
        masked_x[i] = sk[i] ^ mask[i];
    }

    var k = hash.expandTaggedToScalar(hash.tags.schnorr_nonce, &.{ &masked_x, &pk, &digest });
    defer k.zeroize();
    if (k.isZero()) return error.DerivationFailed;

    const r_bytes: [56]u8 = decaf448.Element.scalarMulBase(k).encode();
    const e = hash.expandTaggedToScalar(hash.tags.schnorr_challenge, &.{ &r_bytes, &pk, &digest });

    var ex = e.mul(x);
    defer ex.zeroize();

    var s = k.add(ex);
    defer s.zeroize();

    var sig: Signature = undefined;
    sig[0..56].* = r_bytes;
    sig[56..112].* = s.toBytes();
    return sig;
}

/// Strictly verifies a 112-byte Schnorr signature `(R || s)` over a 32-byte
/// `digest` against canonical non-identity public key `pk`.
///
/// Rejects:
/// - `error.InvalidPublicKey`: non-canonical or identity `pk`.
/// - `error.InvalidSignature`: non-canonical `R` in `sig[0..56]` or non-canonical
///   `s >= l` in `sig[56..112]`.
/// - `error.VerificationFailed`: `s * G != R + e * P` in the Decaf448 group.
pub fn verify(pk: decaf448.PublicKey, digest: Digest, sig: Signature) Error!void {
    const p = decaf448.Element.decode(pk) catch return error.InvalidPublicKey;
    if (p.isIdentity()) return error.InvalidPublicKey;

    const r = decaf448.Element.decode(sig[0..56].*) catch return error.InvalidSignature;
    // BIP-Schnorr448SF V3: reject the identity nonce commitment.
    if (r.isIdentity()) return error.InvalidSignature;
    const s = decaf448.Scalar.fromBytesCanonical(sig[56..112].*) catch return error.InvalidSignature;

    const e = hash.expandTaggedToScalar(hash.tags.schnorr_challenge, &.{ sig[0..56], &pk, &digest });

    const lhs = decaf448.Element.scalarMulBase(s);
    const rhs = r.add(p.scalarMul(e));
    if (!lhs.eql(rhs)) return error.VerificationFailed;
}

// ============================================================================
// Unit Tests
// ============================================================================

const testing = std.testing;

/// Compile-time decoder for 56-byte hex test vectors (ignoring ASCII whitespace).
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

/// Encodes a small `u8` integer as a 56-byte little-endian scalar/key.
fn bytesFromU8(v: u8) [56]u8 {
    var out: [56]u8 = @splat(0);
    out[0] = v;
    return out;
}

/// Builds a deterministic canonical 446-bit secret key (`msb <= 0x3e`, strictly in `[1, l - 1]`).
fn deterministicSecretKey(mul_step: usize, add_bias: usize, msb: u8) decaf448.SecretKey {
    var out: decaf448.SecretKey = undefined;
    for (0..55) |i| {
        out[i] = @truncate(i * mul_step + add_bias);
    }
    out[55] = msb;
    return out;
}

/// Builds a deterministic 32-byte test digest parameterized by `seed`.
fn testDigest(seed: u8) Digest {
    var out: Digest = undefined;
    for (0..32) |i| {
        out[i] = @truncate(@as(usize, seed) * 17 + i * 31 + 5);
    }
    return out;
}

/// Builds a deterministic 32-byte auxiliary randomness buffer parameterized by `seed`.
fn testAuxRand(seed: u8) AuxRand {
    var out: AuxRand = undefined;
    for (0..32) |i| {
        out[i] = @truncate(@as(usize, seed) * 29 + i * 43 + 11);
    }
    return out;
}

/// Little-endian 56-byte unsigned addition (used to compute non-canonical `s + l < 2^447`).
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

// Boundary scalar constants (little-endian 56 bytes, group order l = 2^446 - c).
const scalar_zero: [56]u8 = @splat(0);
const scalar_l_minus_1 = hex56(
    "f24458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
const scalar_l = hex56(
    "f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
const scalar_l_plus_1 = hex56(
    "f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
const scalar_pow446 = hex56(
    "00000000 00000000 00000000 00000000 00000000 00000000 00000000" ++
        "00000000 00000000 00000000 00000000 00000000 00000000 00000040",
);
const all_ff: [56]u8 = @splat(0xFF);

// Goldilocks prime p = 2^448 - 2^224 - 1 and p + 1 (non-canonical field encodings).
const field_p = hex56(
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff" ++
        "feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);
const field_p_plus_1 = hex56(
    "00000000 00000000 00000000 00000000 00000000 00000000 00000000" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);

// RFC 9496 Appendix B.2 invalid Decaf448 encodings covering each rejection reason.
const invalid_elem_non_canonical = hex56(
    "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);
const invalid_elem_negative_lsb = hex56(
    "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f" ++
        "d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
);
const invalid_elem_non_square_1 = hex56(
    "58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f" ++
        "d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0",
);
const invalid_elem_non_square_2 = hex56(
    "8ca37ee2 b15693f0 6e910cf4 3c4e32f1 d5551dda 8b1e48cb 6ddd55e4" ++
        "40dbc7b2 96b60191 9a4e4069 f59239ca 247ff693 f7daa42f 086122b1",
);

test "sign and verify round-trip: determinism and null == zero aux_rand" {
    const sk = deterministicSecretKey(37, 13, 0x2a);
    const pk = try decaf448.derivePublicKey(sk);
    const digest = testDigest(0x01);

    // Repeated calls with aux_rand = null are strictly deterministic.
    const sig_null_1 = try sign(sk, digest, null);
    const sig_null_2 = try sign(sk, digest, null);
    try testing.expectEqual(sig_null_1, sig_null_2);
    try verify(pk, digest, sig_null_1);

    // aux_rand = @splat(0) follows the exact same masking path and matches null byte-for-byte.
    const zero_aux: AuxRand = @splat(0);
    const sig_zero_aux = try sign(sk, digest, zero_aux);
    try testing.expectEqual(sig_null_1, sig_zero_aux);
    try verify(pk, digest, sig_zero_aux);

    // Distinct digests under the same key produce distinct valid signatures.
    const digest_other = testDigest(0x02);
    const sig_other = try sign(sk, digest_other, null);
    try testing.expect(!std.mem.eql(u8, &sig_null_1, &sig_other));
    try verify(pk, digest_other, sig_other);
}

test "hedging with distinct non-null aux_rand values produces distinct valid signatures" {
    const sk = deterministicSecretKey(53, 91, 0x31);
    const pk = try decaf448.derivePublicKey(sk);
    const digest = testDigest(0x42);

    const aux1 = testAuxRand(0x01);
    const aux2 = testAuxRand(0x02);
    const aux3: AuxRand = @splat(0xFF);

    const sig_det = try sign(sk, digest, null);
    const sig1 = try sign(sk, digest, aux1);
    const sig1_repeat = try sign(sk, digest, aux1);
    const sig2 = try sign(sk, digest, aux2);
    const sig3 = try sign(sk, digest, aux3);

    // Same aux_rand is still deterministic.
    try testing.expectEqual(sig1, sig1_repeat);

    // All signatures verify under the same public key and digest.
    try verify(pk, digest, sig_det);
    try verify(pk, digest, sig1);
    try verify(pk, digest, sig2);
    try verify(pk, digest, sig3);

    // Distinct aux_rand values produce pairwise distinct signatures and distinct nonces R.
    const sigs = [_]Signature{ sig_det, sig1, sig2, sig3 };
    for (0..sigs.len) |i| {
        for (i + 1..sigs.len) |j| {
            try testing.expect(!std.mem.eql(u8, &sigs[i], &sigs[j]));
            try testing.expect(!std.mem.eql(u8, sigs[i][0..56], sigs[j][0..56]));
        }
    }
}

test "sign secret key boundary rejections and accepted extremes" {
    // Sanity-check hardcoded l - 1 against decaf448.Scalar arithmetic.
    try testing.expectEqual(
        decaf448.Scalar.zero.sub(decaf448.Scalar.one).toBytes(),
        scalar_l_minus_1,
    );

    const digest = testDigest(0x19);
    const aux = testAuxRand(0x77);

    // Invalid secret keys: 0, l, l + 1, 2^446, 0xFF..FF.
    const invalid_sks = [_]decaf448.SecretKey{
        scalar_zero,
        scalar_l,
        scalar_l_plus_1,
        scalar_pow446,
        all_ff,
    };
    for (invalid_sks) |bad_sk| {
        try testing.expectError(error.InvalidSecretKey, sign(bad_sk, digest, null));
        try testing.expectError(error.InvalidSecretKey, sign(bad_sk, digest, aux));
    }

    // Valid secret key extremes: 1 and l - 1 both succeed and verify.
    const sk_one = bytesFromU8(1);
    const pk_one = try decaf448.derivePublicKey(sk_one);
    try verify(pk_one, digest, try sign(sk_one, digest, null));
    try verify(pk_one, digest, try sign(sk_one, digest, aux));

    const pk_lm1 = try decaf448.derivePublicKey(scalar_l_minus_1);
    try verify(pk_lm1, digest, try sign(scalar_l_minus_1, digest, null));
    try verify(pk_lm1, digest, try sign(scalar_l_minus_1, digest, aux));
}

test "verify rejects identity, non-canonical, negative-LSB, and non-square public keys" {
    const sk = deterministicSecretKey(29, 7, 0x24);
    const pk = try decaf448.derivePublicKey(sk);
    const digest = testDigest(0x33);
    const sig = try sign(sk, digest, null);
    try verify(pk, digest, sig);

    // Generator encoding with LSB forced to 1 (strictly < p, negative field element).
    var gen_negative_lsb = decaf448.Element.generator.encode();
    gen_negative_lsb[0] |= 0x01;

    const invalid_pks = [_]decaf448.PublicKey{
        // Identity (00..00).
        @as(decaf448.PublicKey, @splat(0)),
        // Non-canonical field elements (>= p, 0xFF..FF, RFC 9496 B.2).
        field_p,
        field_p_plus_1,
        all_ff,
        invalid_elem_non_canonical,
        // Negative LSB (LSB == 1).
        invalid_elem_negative_lsb,
        gen_negative_lsb,
        // Non-square encodings (RFC 9496 B.2).
        invalid_elem_non_square_1,
        invalid_elem_non_square_2,
    };

    for (invalid_pks) |bad_pk| {
        try testing.expectError(error.InvalidPublicKey, verify(bad_pk, digest, sig));
    }
}

test "verify rejects single-bit flips in pk, digest, R, and s" {
    const sk = deterministicSecretKey(71, 19, 0x2e);
    const pk = try decaf448.derivePublicKey(sk);
    const digest = testDigest(0x5a);
    const sig = try sign(sk, digest, testAuxRand(0x11));
    try verify(pk, digest, sig);

    // Flip a single bit in every byte of pk.
    for (0..56) |i| {
        var bad_pk = pk;
        bad_pk[i] ^= @as(u8, 1) << @as(u3, @truncate(i));
        const expected_err: Error = if (decaf448.validatePublicKey(bad_pk)) |_|
            error.VerificationFailed
        else |_|
            error.InvalidPublicKey;
        try testing.expectError(expected_err, verify(bad_pk, digest, sig));
    }

    // Flip a single bit in every byte of digest.
    for (0..32) |i| {
        var bad_digest = digest;
        bad_digest[i] ^= @as(u8, 1) << @as(u3, @truncate(i));
        try testing.expectError(error.VerificationFailed, verify(pk, bad_digest, sig));
    }

    // Flip a single bit in every byte of R (sig[0..56]).
    for (0..56) |i| {
        var bad_sig = sig;
        bad_sig[i] ^= @as(u8, 1) << @as(u3, @truncate(i));
        const expected_err: Error = if (decaf448.Element.decode(bad_sig[0..56].*)) |_|
            error.VerificationFailed
        else |_|
            error.InvalidSignature;
        try testing.expectError(expected_err, verify(pk, digest, bad_sig));
    }

    // Flip a single bit in every byte of s (sig[56..112]).
    for (0..56) |i| {
        var bad_sig = sig;
        bad_sig[56 + i] ^= @as(u8, 1) << @as(u3, @truncate(i));
        const expected_err: Error = if (decaf448.Scalar.fromBytesCanonical(bad_sig[56..112].*)) |_|
            error.VerificationFailed
        else |_|
            error.InvalidSignature;
        try testing.expectError(expected_err, verify(pk, digest, bad_sig));
    }

    // Explicitly flip MSB of s (bit 447 -> s >= 2^447 > l) to guarantee InvalidSignature.
    var high_bit_sig = sig;
    high_bit_sig[111] ^= 0x80;
    try testing.expectError(error.InvalidSignature, verify(pk, digest, high_bit_sig));
}

test "verify rejects non-canonical R, non-canonical s, negated s, and mismatched pk/digest" {
    const sk = deterministicSecretKey(43, 23, 0x1d);
    const pk = try decaf448.derivePublicKey(sk);
    const digest = testDigest(0x88);
    const sig = try sign(sk, digest, testAuxRand(0x22));
    try verify(pk, digest, sig);

    // Non-canonical R values in sig[0..56] must return error.InvalidSignature.
    var r_neg_lsb = sig[0..56].*;
    r_neg_lsb[0] |= 0x01;
    const invalid_rs = [_][56]u8{
        field_p,
        field_p_plus_1,
        all_ff,
        invalid_elem_non_canonical,
        invalid_elem_negative_lsb,
        r_neg_lsb,
        invalid_elem_non_square_1,
    };
    for (invalid_rs) |bad_r| {
        var bad_sig = sig;
        bad_sig[0..56].* = bad_r;
        try testing.expectError(error.InvalidSignature, verify(pk, digest, bad_sig));
    }

    // Non-canonical s values (l, l + 1, s + l, 2^446, 0xFF..FF) must return error.InvalidSignature.
    const s_plus_l = addBytes56(sig[56..112].*, scalar_l);
    const invalid_ss = [_][56]u8{
        scalar_l,
        scalar_l_plus_1,
        s_plus_l,
        scalar_pow446,
        all_ff,
    };
    for (invalid_ss) |bad_s| {
        var bad_sig = sig;
        bad_sig[56..112].* = bad_s;
        try testing.expectError(error.InvalidSignature, verify(pk, digest, bad_sig));
    }

    // Negating s (-s mod l) is canonical but must fail verification.
    const s_scalar = try decaf448.Scalar.fromBytesCanonical(sig[56..112].*);
    try testing.expect(!s_scalar.isZero());
    var neg_s_sig = sig;
    neg_s_sig[56..112].* = s_scalar.neg().toBytes();
    try testing.expectError(error.VerificationFailed, verify(pk, digest, neg_s_sig));

    // Wrong public key returns error.VerificationFailed.
    const other_sk = deterministicSecretKey(89, 47, 0x2c);
    const other_pk = try decaf448.derivePublicKey(other_sk);
    try testing.expect(!std.mem.eql(u8, &pk, &other_pk));
    try testing.expectError(error.VerificationFailed, verify(other_pk, digest, sig));

    // Wrong digest returns error.VerificationFailed.
    const other_digest = testDigest(0x89);
    try testing.expectError(error.VerificationFailed, verify(pk, other_digest, sig));
}

test "constant-time taint check on sign with timing_safe classify/declassify" {
    const ts = std.crypto.timing_safe;

    var sk = deterministicSecretKey(41, 17, 0x25);
    const pk = try decaf448.derivePublicKey(sk);
    const digest = testDigest(0x73);
    var aux = testAuxRand(0xA5);

    // Reference public outputs computed prior to classifying secret inputs.
    const expected_det = try sign(sk, digest, null);
    const expected_hedged = try sign(sk, digest, aux);

    // Classify secret key and auxiliary randomness (marked undefined under Valgrind memcheck).
    ts.classify(&sk);
    ts.classify(&aux);

    var sig_det = try sign(sk, digest, null);
    var sig_hedged = try sign(sk, digest, aux);

    // Declassify outputs and inputs prior to public assertions and verification.
    ts.declassify(&sig_det);
    ts.declassify(&sig_hedged);
    ts.declassify(&sk);
    ts.declassify(&aux);

    try testing.expectEqual(expected_det, sig_det);
    try testing.expectEqual(expected_hedged, sig_hedged);
    try verify(pk, digest, sig_det);
    try verify(pk, digest, sig_hedged);
}
