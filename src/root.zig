//! Native Zig implementation of **hedged deterministic SHA-256 Schnorr
//! signatures**, **BIP-32-like HMAC-SHA256 hierarchical key derivation**, and
//! **MuSig2*** ($n$-of-$n$ two-round Schnorr multi-signatures modeled on
//! BIP-0327) over the RFC 9496 **Decaf448** prime-order elliptic curve group
//! (`decaf448.zig`).
//!
//! Design properties:
//! - Pure freestanding Zig (no libc, no heap allocator, bounded stack usage,
//!   and mandatory stack zeroization of all secret intermediates).
//! - Delegates all finite-field, scalar, Edwards448, RFC 9496 encoding, key
//!   validation, and homomorphic additive-tweak math to `decaf448.zig`,
//!   isolating SHA-256 transcripts and protocol logic in `hash.zig`,
//!   `schnorr.zig`, `bip32.zig`, and `musig2.zig`.
//! - Pure Zig module entry point with zero C `export fn` symbols so downstream
//!   Zig packages can import this module without symbol collisions against
//!   `libdecaf448.a` or `libschnorr448.a`.

const std = @import("std");
const schnorr = @import("schnorr.zig");
const bip32 = @import("bip32.zig");

/// Underlying RFC 9496 Decaf448 core math module (`decaf448.zig`).
pub const decaf448 = @import("decaf448");
/// Pure-Zig adaptation of the BIP-0327 MuSig2* algorithms to Decaf448.
pub const musig2 = @import("musig2.zig");

/// Canonical 56-byte little-endian private key encoding a scalar in `[1, l - 1]`.
pub const SecretKey = decaf448.SecretKey;
/// Canonical 56-byte RFC 9496 Decaf448 public key encoding a non-identity element.
pub const PublicKey = decaf448.PublicKey;
/// Canonical 56-byte little-endian additive tweak encoding a scalar in `[0, l - 1]`.
pub const Tweak = decaf448.Tweak;

/// Unified error set returned by Schnorr, BIP-32, and MuSig2* operations.
pub const Error = schnorr.Error || bip32.Error || musig2.Error;

/// Canonical 112-byte Schnorr signature encoding `R || s`.
pub const Signature = schnorr.Signature;
/// Fixed 32-byte pre-hashed message digest signed and verified by Schnorr.
pub const Digest = schnorr.Digest;
/// Optional 32-byte auxiliary randomness hedging deterministic Schnorr nonces.
pub const AuxRand = schnorr.AuxRand;
/// 32-byte HMAC-SHA256 chain code bound to a BIP-32 extended key.
pub const ChainCode = bip32.ChainCode;

/// Extended private key pairing a canonical Decaf448 secret key with a chain code.
pub const ExtendedSecretKey = bip32.ExtendedSecretKey;
/// Extended public key pairing a canonical Decaf448 public key with a chain code.
pub const ExtendedPublicKey = bip32.ExtendedPublicKey;
/// Result of non-hardened child public derivation pairing the child `xpub` with
/// its intermediate canonical additive tweak scalar.
pub const DerivedPublicChild = bip32.DerivedPublicChild;
/// Bit 31 mask distinguishing hardened (`>= 0x8000_0000`) from non-hardened indices.
pub const HARDENED_BIT: u32 = bip32.HARDENED_BIT;

/// Produces a 112-byte hedged deterministic Schnorr signature over a 32-byte digest.
pub const sign = schnorr.sign;
/// Strictly verifies a 112-byte Schnorr signature over a 32-byte digest.
pub const verify = schnorr.verify;

/// Derives a master extended secret key from a caller-provided seed (`>= 16` bytes).
pub const masterFromSeed = bip32.masterFromSeed;
/// Extracts the extended public key corresponding to an extended secret key.
pub const toExtendedPublic = bip32.toExtendedPublic;
/// Derives a hardened or non-hardened child extended secret key at `index`.
pub const deriveChildSecret = bip32.deriveChildSecret;
/// Derives a non-hardened child extended public key at `index`.
pub const deriveChildPublic = bip32.deriveChildPublic;
/// Derives a non-hardened child extended public key and its additive tweak scalar at `index`.
pub const deriveChildPublicWithTweak = bip32.deriveChildPublicWithTweak;

/// Caller-supplied 32-byte fresh session randomness for MuSig2* `nonceGen`.
pub const SessionRand = musig2.SessionRand;
/// Single-use MuSig2* secret nonce `(k1, k2, pk)` wiped unconditionally on `partialSign`.
pub const SecNonce = musig2.SecNonce;
/// Individual signer 112-byte MuSig2* public nonce `R1 || R2`.
pub const PubNonce = musig2.PubNonce;
/// Aggregated 112-byte MuSig2* public nonce `R1 || R2` (identity allowed per BIP-0327).
pub const AggNonce = musig2.AggNonce;
/// Canonical 56-byte MuSig2* partial signature scalar `s_i` in `[0, l - 1]`.
pub const PartialSignature = musig2.PartialSignature;
/// Fixed-size 200-byte cached MuSig2* key-aggregation context.
pub const KeyAggContext = musig2.KeyAggContext;
/// Fixed-size 368-byte cached MuSig2* signing session.
pub const Session = musig2.Session;
/// Pair of `(secnonce, pubnonce)` produced by `nonceGen` and `counterNonceGen`.
pub const NoncePair = musig2.NoncePair;
/// Result of stateless `deterministicSign` pairing `pubnonce` and `partial_sig`.
pub const DeterministicSignResult = musig2.DeterministicSignResult;
/// Optional defense-in-depth inputs bound into `nonceGen`'s transcript.
pub const NonceGenOptions = musig2.NonceGenOptions;

/// Sorts public keys in-place in ascending lexicographical byte order.
pub const sortPubkeys = musig2.sortPubkeys;
/// Aggregates participant public keys into a cached `KeyAggContext`.
pub const keyAgg = musig2.keyAgg;
/// Applies a plain additive tweak scalar to a `KeyAggContext`.
pub const applyTweak = musig2.applyTweak;
/// Generates a fresh single-use MuSig2* `(SecNonce, PubNonce)` pair.
pub const nonceGen = musig2.nonceGen;
/// Generates a deterministic counter-mode MuSig2* `(SecNonce, PubNonce)` pair.
pub const counterNonceGen = musig2.counterNonceGen;
/// Aggregates individual signer public nonces into an `AggNonce`.
pub const nonceAgg = musig2.nonceAgg;
/// Initializes a cached MuSig2* signing `Session`.
pub const sessionInit = musig2.sessionInit;
/// Signs a MuSig2* `Session`, unconditionally wiping `secnonce` and self-verifying.
pub const partialSign = musig2.partialSign;
/// Verifies an individual signer's partial signature for identifiable aborts.
pub const partialVerify = musig2.partialVerify;
/// Aggregates partial signatures into this library's 112-byte Decaf448 Schnorr format.
pub const partialSigAgg = musig2.partialSigAgg;
/// Performs stateless last-signer MuSig2* signing without persistent `SecNonce` state.
pub const deterministicSign = musig2.deterministicSign;

// ============================================================================
// Module Test Wiring & End-to-End Integration Tests
// ============================================================================

test {
    std.testing.refAllDecls(@This());
    std.testing.refAllDecls(@import("hash.zig"));
    std.testing.refAllDecls(@import("schnorr.zig"));
    std.testing.refAllDecls(@import("bip32.zig"));
    std.testing.refAllDecls(@import("musig2.zig"));
}

const testing = std.testing;

fn fillPattern(comptime len: usize, mul: u8, bias: u8) [len]u8 {
    var out: [len]u8 = undefined;
    for (0..len) |i| {
        out[i] = @as(u8, @truncate(i)) *% mul +% bias;
    }
    return out;
}

fn zeroizeXprv(xprv: *ExtendedSecretKey) void {
    decaf448.zeroize(&xprv.seckey);
    decaf448.zeroize(&xprv.chain_code);
}

test "end-to-end BIP-32 derivation and Schnorr sign/verify pipeline" {
    var seed = fillPattern(64, 37, 13);
    defer decaf448.zeroize(&seed);

    var master = try masterFromSeed(&seed);
    defer zeroizeXprv(&master);
    try decaf448.validateSecretKey(master.seckey);

    // Multi-level hardened derivation: m / 44' / 0' / 0'.
    var xprv_44 = try deriveChildSecret(master, HARDENED_BIT | 44);
    defer zeroizeXprv(&xprv_44);
    var xprv_44_0 = try deriveChildSecret(xprv_44, HARDENED_BIT | 0);
    defer zeroizeXprv(&xprv_44_0);
    var account_xprv = try deriveChildSecret(xprv_44_0, HARDENED_BIT | 0);
    defer zeroizeXprv(&account_xprv);
    try decaf448.validateSecretKey(account_xprv.seckey);

    const account_xpub = try toExtendedPublic(account_xprv);
    try decaf448.validatePublicKey(account_xpub.pubkey);
    try testing.expectError(
        error.HardenedPublicDerivation,
        deriveChildPublic(account_xpub, HARDENED_BIT | 0),
    );

    // Multi-level non-hardened derivation: / 0 / 1 / 2 with private/public homomorphism.
    var xprv_0 = try deriveChildSecret(account_xprv, 0);
    defer zeroizeXprv(&xprv_0);
    const xpub_0 = try deriveChildPublic(account_xpub, 0);
    const derived_0: DerivedPublicChild = try deriveChildPublicWithTweak(account_xpub, 0);
    try testing.expectEqual(xpub_0, derived_0.xpub);
    try testing.expectEqual(
        xpub_0.pubkey,
        try decaf448.tweakAddPublic(account_xpub.pubkey, derived_0.tweak),
    );
    try testing.expectEqual(try toExtendedPublic(xprv_0), xpub_0);

    var xprv_1 = try deriveChildSecret(xprv_0, 1);
    defer zeroizeXprv(&xprv_1);
    const xpub_1 = try deriveChildPublic(xpub_0, 1);
    try testing.expectEqual(try toExtendedPublic(xprv_1), xpub_1);

    var child_xprv = try deriveChildSecret(xprv_1, 2);
    defer zeroizeXprv(&child_xprv);
    const child_xpub = try deriveChildPublic(xpub_1, 2);
    try testing.expectEqual(try toExtendedPublic(child_xprv), child_xpub);
    try testing.expectEqual(try decaf448.derivePublicKey(child_xprv.seckey), child_xpub.pubkey);

    // Sign a 32-byte digest with child_xprv.seckey (both deterministic and hedged).
    const digest: Digest = fillPattern(32, 29, 7);
    var aux_rand: AuxRand = fillPattern(32, 61, 19);
    defer decaf448.zeroize(&aux_rand);

    const sig_det = try sign(child_xprv.seckey, digest, null);
    const sig_hedged = try sign(child_xprv.seckey, digest, aux_rand);
    try testing.expect(!std.mem.eql(u8, &sig_det, &sig_hedged));

    // Verify both signatures under publicly derived child_xpub.pubkey.
    try verify(child_xpub.pubkey, digest, sig_det);
    try verify(child_xpub.pubkey, digest, sig_hedged);

    // Cross-key verification against ancestor, intermediate, and sibling keys must fail.
    const sibling_xpub = try deriveChildPublic(xpub_1, 3);
    try testing.expectError(error.VerificationFailed, verify(account_xpub.pubkey, digest, sig_det));
    try testing.expectError(error.VerificationFailed, verify(xpub_0.pubkey, digest, sig_det));
    try testing.expectError(error.VerificationFailed, verify(xpub_1.pubkey, digest, sig_hedged));
    try testing.expectError(error.VerificationFailed, verify(sibling_xpub.pubkey, digest, sig_det));
    try testing.expectError(error.VerificationFailed, verify(sibling_xpub.pubkey, digest, sig_hedged));
}

test "end-to-end determinism vs hedging and forgery/malleability smoke check" {
    // Public API contract sanity checks.
    try testing.expectEqual(@as(u32, 0x8000_0000), HARDENED_BIT);
    try testing.expectEqual(@as(usize, 112), @sizeOf(Signature));
    try testing.expectEqual(@as(usize, 32), @sizeOf(Digest));
    try testing.expectEqual(@as(usize, 32), @sizeOf(AuxRand));
    try testing.expectEqual(@as(usize, 32), @sizeOf(ChainCode));

    var seed = fillPattern(32, 53, 11);
    defer decaf448.zeroize(&seed);

    var master = try masterFromSeed(&seed);
    defer zeroizeXprv(&master);
    var derived = try deriveChildSecret(master, HARDENED_BIT | 7);
    defer zeroizeXprv(&derived);
    const xpub = try toExtendedPublic(derived);

    const digest: Digest = fillPattern(32, 71, 3);
    var aux_a: AuxRand = fillPattern(32, 17, 5);
    defer decaf448.zeroize(&aux_a);
    var aux_b: AuxRand = fillPattern(32, 89, 23);
    defer decaf448.zeroize(&aux_b);

    // Determinism: null == 32 zero bytes, and repeated calls match byte-for-byte.
    const sig_det_1 = try sign(derived.seckey, digest, null);
    const sig_det_2 = try sign(derived.seckey, digest, null);
    const zero_aux: AuxRand = @splat(0);
    const sig_zero_aux = try sign(derived.seckey, digest, zero_aux);
    try testing.expectEqual(sig_det_1, sig_det_2);
    try testing.expectEqual(sig_det_1, sig_zero_aux);

    // Hedging: distinct aux_rand values yield distinct valid signatures and nonces.
    const sig_a1 = try sign(derived.seckey, digest, aux_a);
    const sig_a2 = try sign(derived.seckey, digest, aux_a);
    const sig_b = try sign(derived.seckey, digest, aux_b);
    try testing.expectEqual(sig_a1, sig_a2);
    try testing.expect(!std.mem.eql(u8, &sig_det_1, &sig_a1));
    try testing.expect(!std.mem.eql(u8, &sig_det_1, &sig_b));
    try testing.expect(!std.mem.eql(u8, &sig_a1, &sig_b));
    try testing.expect(!std.mem.eql(u8, sig_a1[0..56], sig_b[0..56]));

    try verify(xpub.pubkey, digest, sig_det_1);
    try verify(xpub.pubkey, digest, sig_a1);
    try verify(xpub.pubkey, digest, sig_b);

    // Forgery: single-bit flip in digest fails verification.
    var bad_digest = digest;
    bad_digest[15] ^= 0x04;
    try testing.expectError(error.VerificationFailed, verify(xpub.pubkey, bad_digest, sig_det_1));

    // Forgery: identity public key rejected as InvalidPublicKey.
    const identity_pk: PublicKey = @splat(0);
    try testing.expectError(error.InvalidPublicKey, verify(identity_pk, digest, sig_det_1));

    // Malleability: non-canonical R (LSB forced to 1) rejected as InvalidSignature.
    var bad_r_sig = sig_det_1;
    bad_r_sig[0] |= 0x01;
    try testing.expectError(error.InvalidSignature, verify(xpub.pubkey, digest, bad_r_sig));

    // Forgery: substituting a different valid canonical R fails verification.
    var swapped_r_sig = sig_det_1;
    swapped_r_sig[0..56].* = sig_a1[0..56].*;
    try testing.expectError(error.VerificationFailed, verify(xpub.pubkey, digest, swapped_r_sig));

    // Malleability: non-canonical s (>= 2^447 > l) rejected as InvalidSignature.
    var high_s_sig = sig_det_1;
    high_s_sig[111] |= 0x80;
    try testing.expectError(error.InvalidSignature, verify(xpub.pubkey, digest, high_s_sig));

    // Malleability: s == l (first non-canonical scalar) rejected as InvalidSignature.
    var scalar_l = decaf448.Scalar.zero.sub(decaf448.Scalar.one).toBytes();
    scalar_l[0] += 1; // l - 1 ends in 0xf2, so +1 has no carry
    var l_s_sig = sig_det_1;
    l_s_sig[56..112].* = scalar_l;
    try testing.expectError(error.InvalidSignature, verify(xpub.pubkey, digest, l_s_sig));

    // Malleability: negated s (-s mod l) is canonical but fails verification.
    const s_scalar = try decaf448.Scalar.fromBytesCanonical(sig_det_1[56..112].*);
    var neg_s_sig = sig_det_1;
    neg_s_sig[56..112].* = s_scalar.neg().toBytes();
    try testing.expectError(error.VerificationFailed, verify(xpub.pubkey, digest, neg_s_sig));

    // Root API input boundary error smoke checks.
    try testing.expectError(error.InvalidSeed, masterFromSeed(seed[0..15]));
    const zero_sk: SecretKey = @splat(0);
    try testing.expectError(error.InvalidSecretKey, sign(zero_sk, digest, null));
    try testing.expectError(error.HardenedPublicDerivation, deriveChildPublic(xpub, HARDENED_BIT));
}

test "end-to-end constant-time taint check across BIP-32 and Schnorr" {
    const ts = std.crypto.timing_safe;

    var seed = fillPattern(64, 83, 29);
    defer decaf448.zeroize(&seed);
    var aux: AuxRand = fillPattern(32, 47, 17);
    defer decaf448.zeroize(&aux);
    const digest: Digest = fillPattern(32, 97, 31);

    // Reference public outputs computed before classifying secret inputs.
    var ref_child_xpub: ExtendedPublicKey = undefined;
    var ref_sig_det: Signature = undefined;
    var ref_sig_hedged: Signature = undefined;
    {
        var ref_master = try masterFromSeed(&seed);
        defer decaf448.zeroize(&ref_master.seckey);
        defer decaf448.zeroize(&ref_master.chain_code);

        var ref_hardened = try deriveChildSecret(ref_master, HARDENED_BIT | 44);
        defer decaf448.zeroize(&ref_hardened.seckey);
        defer decaf448.zeroize(&ref_hardened.chain_code);

        var ref_child = try deriveChildSecret(ref_hardened, 7);
        defer decaf448.zeroize(&ref_child.seckey);
        defer decaf448.zeroize(&ref_child.chain_code);

        ref_child_xpub = try toExtendedPublic(ref_child);
        ref_sig_det = try sign(ref_child.seckey, digest, null);
        ref_sig_hedged = try sign(ref_child.seckey, digest, aux);
    }

    // Classify secret seed and auxiliary randomness for Valgrind/ctgrind taint analysis.
    ts.classify(&seed);
    ts.classify(&aux);

    var master = try masterFromSeed(&seed);
    defer decaf448.zeroize(&master.seckey);
    defer decaf448.zeroize(&master.chain_code);

    var hardened = try deriveChildSecret(master, HARDENED_BIT | 44);
    defer decaf448.zeroize(&hardened.seckey);
    defer decaf448.zeroize(&hardened.chain_code);

    var child = try deriveChildSecret(hardened, 7);
    defer decaf448.zeroize(&child.seckey);
    defer decaf448.zeroize(&child.chain_code);

    var hardened_xpub = try toExtendedPublic(hardened);
    var child_xpub = try toExtendedPublic(child);
    var sig_det = try sign(child.seckey, digest, null);
    var sig_hedged = try sign(child.seckey, digest, aux);

    // Declassify outputs and secret buffers before public verification and assertions.
    ts.declassify(&hardened_xpub.pubkey);
    ts.declassify(&hardened_xpub.chain_code);
    ts.declassify(&child_xpub.pubkey);
    ts.declassify(&child_xpub.chain_code);
    ts.declassify(&sig_det);
    ts.declassify(&sig_hedged);
    ts.declassify(&child.seckey);
    ts.declassify(&child.chain_code);
    ts.declassify(&hardened.seckey);
    ts.declassify(&hardened.chain_code);
    ts.declassify(&master.seckey);
    ts.declassify(&master.chain_code);
    ts.declassify(&seed);
    ts.declassify(&aux);

    const pub_child_xpub = try deriveChildPublic(hardened_xpub, 7);
    try testing.expectEqual(ref_child_xpub, child_xpub);
    try testing.expectEqual(child_xpub, pub_child_xpub);
    try testing.expectEqual(ref_sig_det, sig_det);
    try testing.expectEqual(ref_sig_hedged, sig_hedged);

    try verify(pub_child_xpub.pubkey, digest, sig_det);
    try verify(pub_child_xpub.pubkey, digest, sig_hedged);
}

test "end-to-end BIP-32 non-hardened watch-only aggregate derivation + MuSig2 signing" {
    // 3 co-signers derive independent hardened account keys via BIP-32.
    var seeds = [3][32]u8{
        fillPattern(32, 19, 3),
        fillPattern(32, 37, 11),
        fillPattern(32, 59, 23),
    };
    defer for (&seeds) |*s| decaf448.zeroize(s);

    var sks: [3]SecretKey = undefined;
    defer for (&sks) |*sk| decaf448.zeroize(sk);
    var pks: [3]PublicKey = undefined;

    for (0..3) |i| {
        var master = try masterFromSeed(&seeds[i]);
        defer zeroizeXprv(&master);
        var acct = try deriveChildSecret(master, HARDENED_BIT | @as(u32, @intCast(i)));
        defer zeroizeXprv(&acct);
        sks[i] = acct.seckey;
        pks[i] = (try toExtendedPublic(acct)).pubkey;
    }

    // Sort public keys canonically while tracking each signer's matching secret key.
    var sorted_pks = pks;
    try sortPubkeys(&sorted_pks);

    var sorted_sks: [3]SecretKey = undefined;
    defer for (&sorted_sks) |*sk| decaf448.zeroize(sk);
    for (sorted_pks, 0..) |spk, i| {
        for (pks, 0..) |pk, j| {
            if (std.mem.eql(u8, &spk, &pk)) {
                sorted_sks[i] = sks[j];
                break;
            }
        }
    }

    // Aggregate public keys and wrap with a shared BIP-32 watch-only chain code.
    const agg_ctx_0 = try keyAgg(&sorted_pks);
    const shared_cc: ChainCode = fillPattern(32, 83, 17);
    const agg_xpub_0: ExtendedPublicKey = .{
        .pubkey = agg_ctx_0.agg_pubkey,
        .chain_code = shared_cc,
    };

    // Derive multi-level non-hardened child path / 0 / 7 / 42 via deriveChildPublicWithTweak
    // and apply each tweak to KeyAggContext; verify byte-for-byte equality at every level.
    var cur_xpub = agg_xpub_0;
    var cur_ctx = agg_ctx_0;
    var intermediate_xpubs: [3]ExtendedPublicKey = undefined;
    var path_tweaks: [3]Tweak = undefined;
    defer for (&path_tweaks) |*tw| decaf448.zeroize(tw);

    for ([_]u32{ 0, 7, 42 }, 0..) |idx, level| {
        const plain_child = try deriveChildPublic(cur_xpub, idx);
        const derived = try deriveChildPublicWithTweak(cur_xpub, idx);
        try testing.expectEqual(plain_child, derived.xpub);

        path_tweaks[level] = derived.tweak;
        cur_ctx = try applyTweak(cur_ctx, derived.tweak);
        try testing.expectEqual(derived.xpub.pubkey, cur_ctx.agg_pubkey);

        cur_xpub = derived.xpub;
        intermediate_xpubs[level] = cur_xpub;
    }

    const leaf_xpub = intermediate_xpubs[2];
    const sibling_xpub = try deriveChildPublic(intermediate_xpubs[1], 43);
    const digest: Digest = fillPattern(32, 101, 29);

    // Cooperative signing combining nonceGen (signer 0), counterNonceGen (signer 1),
    // and stateless deterministicSign (signer 2, both deterministic and hedged).
    var np0 = try nonceGen(fillPattern(32, 13, 1), sorted_pks[0], .{
        .sk = sorted_sks[0],
        .aggpk = cur_ctx.agg_pubkey,
        .digest = digest,
        .extra_in = "bip32-musig2-leaf",
    });
    defer np0.secnonce.zeroize();

    var np1 = try counterNonceGen(1, sorted_sks[1], sorted_pks[1], cur_ctx.agg_pubkey, digest, "ctr-1");
    defer np1.secnonce.zeroize();

    const agg_other = try nonceAgg(&.{ np0.pubnonce, np1.pubnonce });
    var aux_rand: AuxRand = fillPattern(32, 67, 5);
    defer decaf448.zeroize(&aux_rand);

    const det_res_null = try deterministicSign(sorted_sks[2], agg_other, &sorted_pks, &path_tweaks, digest, null);
    const det_res_hedged = try deterministicSign(sorted_sks[2], agg_other, &sorted_pks, &path_tweaks, digest, aux_rand);
    try testing.expect(!std.mem.eql(u8, &det_res_null.pubnonce, &det_res_hedged.pubnonce));

    for ([_]DeterministicSignResult{ det_res_null, det_res_hedged }) |res2| {
        const aggnonce = try nonceAgg(&.{ np0.pubnonce, np1.pubnonce, res2.pubnonce });
        const session = try sessionInit(cur_ctx, aggnonce, digest);

        var sn0 = np0.secnonce;
        var sn1 = np1.secnonce;
        defer sn0.zeroize();
        defer sn1.zeroize();

        const psig0 = try partialSign(&sn0, sorted_sks[0], session);
        const psig1 = try partialSign(&sn1, sorted_sks[1], session);
        try testing.expectError(error.InvalidNonce, partialSign(&sn0, sorted_sks[0], session));

        try partialVerify(psig0, np0.pubnonce, sorted_pks[0], session);
        try partialVerify(psig1, np1.pubnonce, sorted_pks[1], session);
        try partialVerify(res2.partial_sig, res2.pubnonce, sorted_pks[2], session);

        const sig = try partialSigAgg(&.{ psig0, psig1, res2.partial_sig }, session);

        // Standard single-signer Schnorr verifier accepts the MuSig2 signature under leaf_xpub.pubkey!
        try verify(leaf_xpub.pubkey, digest, sig);

        // Verification against ancestor, intermediate, and sibling keys must fail.
        try testing.expectError(error.VerificationFailed, verify(agg_xpub_0.pubkey, digest, sig));
        try testing.expectError(error.VerificationFailed, verify(intermediate_xpubs[0].pubkey, digest, sig));
        try testing.expectError(error.VerificationFailed, verify(intermediate_xpubs[1].pubkey, digest, sig));
        try testing.expectError(error.VerificationFailed, verify(sibling_xpub.pubkey, digest, sig));
    }
}

test "end-to-end constant-time taint check across BIP-32 and MuSig2" {
    const ts = std.crypto.timing_safe;

    var seed0 = fillPattern(32, 41, 7);
    var seed1 = fillPattern(32, 73, 19);
    defer decaf448.zeroize(&seed0);
    defer decaf448.zeroize(&seed1);

    var rand0: SessionRand = fillPattern(32, 29, 5);
    var aux1: AuxRand = fillPattern(32, 61, 13);
    defer decaf448.zeroize(&rand0);
    defer decaf448.zeroize(&aux1);

    const digest: Digest = fillPattern(32, 89, 31);
    const shared_cc: ChainCode = fillPattern(32, 47, 11);

    // Public reference outputs computed before classifying secrets.
    var ref_pks: [2]PublicKey = undefined;
    var ref_leaf_pk: PublicKey = undefined;
    var ref_sig: Signature = undefined;
    {
        var m0 = try masterFromSeed(&seed0);
        defer zeroizeXprv(&m0);
        var m1 = try masterFromSeed(&seed1);
        defer zeroizeXprv(&m1);

        ref_pks[0] = (try toExtendedPublic(m0)).pubkey;
        ref_pks[1] = (try toExtendedPublic(m1)).pubkey;

        const ctx0 = try keyAgg(&ref_pks);
        const derived = try deriveChildPublicWithTweak(.{ .pubkey = ctx0.agg_pubkey, .chain_code = shared_cc }, 5);
        const ctx1 = try applyTweak(ctx0, derived.tweak);
        ref_leaf_pk = ctx1.agg_pubkey;

        var np0 = try nonceGen(rand0, ref_pks[0], .{ .sk = m0.seckey, .aggpk = ctx1.agg_pubkey, .digest = digest });
        defer np0.secnonce.zeroize();
        const agg_other = try nonceAgg(&.{np0.pubnonce});
        const det1 = try deterministicSign(m1.seckey, agg_other, &ref_pks, &.{derived.tweak}, digest, aux1);
        const aggnonce = try nonceAgg(&.{ np0.pubnonce, det1.pubnonce });
        const session = try sessionInit(ctx1, aggnonce, digest);
        const psig0 = try partialSign(&np0.secnonce, m0.seckey, session);
        ref_sig = try partialSigAgg(&.{ psig0, det1.partial_sig }, session);
    }

    // Classify secret seeds, session randomness, and auxiliary randomness.
    ts.classify(&seed0);
    ts.classify(&seed1);
    ts.classify(&rand0);
    ts.classify(&aux1);

    var m0 = try masterFromSeed(&seed0);
    defer zeroizeXprv(&m0);
    var m1 = try masterFromSeed(&seed1);
    defer zeroizeXprv(&m1);

    var pk0 = (try toExtendedPublic(m0)).pubkey;
    var pk1 = (try toExtendedPublic(m1)).pubkey;
    ts.declassify(&pk0);
    ts.declassify(&pk1);

    const ctx0 = try keyAgg(&.{ pk0, pk1 });
    const derived = try deriveChildPublicWithTweak(.{ .pubkey = ctx0.agg_pubkey, .chain_code = shared_cc }, 5);
    const ctx1 = try applyTweak(ctx0, derived.tweak);

    var np0 = try nonceGen(rand0, pk0, .{ .sk = m0.seckey, .aggpk = ctx1.agg_pubkey, .digest = digest });
    defer np0.secnonce.zeroize();
    ts.declassify(&np0.pubnonce);

    const agg_other = try nonceAgg(&.{np0.pubnonce});
    var det1 = try deterministicSign(m1.seckey, agg_other, &.{ pk0, pk1 }, &.{derived.tweak}, digest, aux1);
    ts.declassify(&det1.pubnonce);
    ts.declassify(&det1.partial_sig);

    const aggnonce = try nonceAgg(&.{ np0.pubnonce, det1.pubnonce });
    const session = try sessionInit(ctx1, aggnonce, digest);
    var psig0 = try partialSign(&np0.secnonce, m0.seckey, session);

    ts.declassify(&psig0);
    ts.declassify(std.mem.asBytes(&np0.secnonce));
    ts.declassify(&m0.seckey);
    ts.declassify(&m0.chain_code);
    ts.declassify(&m1.seckey);
    ts.declassify(&m1.chain_code);
    ts.declassify(&seed0);
    ts.declassify(&seed1);
    ts.declassify(&rand0);
    ts.declassify(&aux1);

    const sig = try partialSigAgg(&.{ psig0, det1.partial_sig }, session);
    try testing.expectEqual(ref_leaf_pk, ctx1.agg_pubkey);
    try testing.expectEqual(ref_sig, sig);
    try verify(ctx1.agg_pubkey, digest, sig);
}
