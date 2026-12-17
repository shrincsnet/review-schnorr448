//! Freestanding **MuSig2*** ($n$-of-$n$ two-round Schnorr multi-signature)
//! protocol modeled on BIP-0327 over the RFC 9496 **Decaf448** prime-order
//! elliptic curve group (`decaf448.zig`) for fixed 32-byte message digests.
//!
//! Compatibility:
//! - Aggregated outputs use this library's 112-byte `(R || s)` Decaf448 Schnorr
//!   format. Verify with `schnorr.verify(agg_pubkey, digest, sig)`.
//! - Build contexts locally from the agreed ordered signer list and tweaks.
//!   Callers check signer membership and the correspondence of keys, nonces
//!   and partials. Cached fields alone cannot establish that correspondence.
//! - Decaf448 is a prime-order group with unique canonical encodings and no
//!   x-only y-parity negation, so all aggregate key tweaks are plain additive
//!   tweaks `Q' = Q + t * G`, `tacc' = (tacc + t) mod l`.
//!
//! Domain-separated transcript layouts (tags centralized in `hash.zig`):
//! - Key aggregation list hash (32 B):
//!   `L = taggedSha256("decaf448/musig2/keyagg-list", pk_1 || ... || pk_u)`
//! - Key aggregation coefficient (112 B -> mod `l`):
//!   `a_i = 1` if `pk_i == second_key`, else
//!   `a_i = expandTaggedToScalar("decaf448/musig2/keyagg-coeff", L || pk_i)`
//! - Auxiliary randomness mask (56 B):
//!   `mask = expandTagged56("decaf448/musig2/aux", rand_32)`
//! - Randomized/counter nonce derivation (112 B -> mod `l`, `idx` in `{0x00, 0x01}`):
//!   `k_{idx+1} = expandTaggedToScalar("decaf448/musig2/nonce",
//!       rand_len (1 B: 56 or 32) || rand_bytes || pk (56 B) ||
//!       aggpk_flag (1 B: 0x00 or 0x01) || aggpk? (0|56 B) ||
//!       digest_flag (1 B: 0x00 or 0x01) || digest? (0|32 B) ||
//!       be32(extra_in.len) (4 B) || extra_in || idx (1 B))`
//!   where `rand_bytes = sk XOR expandTagged56(musig_aux, session_rand)` (56 B)
//!   when `sk` is provided, or `session_rand` (32 B) when `sk` is omitted.
//! - Nonce binding coefficient (112 B -> mod `l`):
//!   `b = expandTaggedToScalar("decaf448/musig2/noncecoef", aggnonce || agg_pubkey || digest)`
//! - Deterministic last-signer nonce derivation (112 B -> mod `l`, `idx` in `{0x00, 0x01}`):
//!   `k_{idx+1} = expandTaggedToScalar("decaf448/musig2/deterministic-nonce",
//!       masked_sk (56 B) || aggothernonce (112 B) || agg_pubkey (56 B) || digest (32 B) || idx (1 B))`
//!   where `masked_sk = sk XOR expandTagged56(musig_aux, aux_rand orelse [32]u8{0...})`.
//! - Schnorr challenge scalar (112 B -> mod `l`, identical to `schnorr.zig`):
//!   `e = expandTaggedToScalar("decaf448/schnorr/challenge", R || agg_pubkey || digest)`
//!
//! Security & implementation invariants:
//! - **Single-use `SecNonce`**: `partialSign` copies `secnonce.*` to a
//!   `defer`-wiped stack local and unconditionally wipes `secnonce` to all
//!   zeros immediately upon invocation (before any fallible check) so any
//!   accidental reuse fails immediately with `error.InvalidNonce`.
//! - **Key binding & fault detection**: `partialSign` verifies
//!   `derivePublicKey(sk) == secnonce.pk` in constant time and self-verifies
//!   `s * G == (k1 * G) + b * (k2 * G) + (e * a) * P` before returning.
//! - **BIP-0327 infinity semantics**: `nonceAgg` and `partialVerify` reject
//!   identity components in individual `PubNonce`s (`InvalidNonce`), while
//!   `AggNonce` and `aggothernonce` permit identity components (`cbytes_ext` /
//!   `cpoint_ext`), and `sessionInit` substitutes `R = G` whenever `R1 + b*R2 == I`.
//! - The freestanding implementation targets bounded stack usage and
//!   constant-time arithmetic for valid secret inputs. Timing assurance
//!   depends on the target, toolchain and build configuration.

const std = @import("std");
const decaf448 = @import("decaf448");
const hash = @import("hash.zig");
const schnorr = @import("schnorr.zig");

/// Error set returned by MuSig2* operations.
pub const Error = error{
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidTweak,
    InvalidSignerCount,
    InvalidNonce,
    InvalidContext,
    InvalidPartialSig,
    InvalidExtraInput,
    VerificationFailed,
    DerivationFailed,
};

/// Caller-supplied 32-byte fresh session randomness for `nonceGen`.
pub const SessionRand = [32]u8;

/// Individual signer public nonce `R1[0..56] || R2[56..112]` (canonical non-identity points).
pub const PubNonce = [112]u8;

/// Aggregated public nonce `R1[0..56] || R2[56..112]` (canonical points; identity permitted per BIP-0327 `cbytes_ext`).
pub const AggNonce = [112]u8;

/// Signer partial signature scalar `s_i` strictly in `[0, l - 1]`.
pub const PartialSignature = [56]u8;

/// Single-use secret nonce holding `(k1, k2)` bound to the signer's public key `pk`.
///
/// MUST never be copied or reused across signing calls; `partialSign` wipes
/// `*SecNonce` unconditionally upon invocation. Callers must call `zeroize()`
/// on unused `SecNonce` instances before dropping them.
pub const SecNonce = extern struct {
    k1: [56]u8,
    k2: [56]u8,
    pk: decaf448.PublicKey,

    /// Securely wipes all 168 bytes (`k1`, `k2`, `pk`) using volatile writes.
    pub fn zeroize(self: *SecNonce) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

/// Fixed-size cached key-aggregation context (200 bytes, align 1).
///
/// Stores the current (possibly tweaked) aggregate public key `agg_pubkey`,
/// accumulated additive tweak `tweak_acc`, key-list digest `keyagg_list_hash`,
/// and the MuSig2* second distinct public key `second_key` (all-zero if all
/// participant public keys are identical).
///
/// Security: always construct `KeyAggContext` locally from the agreed ordered
/// participant `pubkeys` and `tweaks`; never deserialize or accept a cached
/// context from an untrusted party.
pub const KeyAggContext = extern struct {
    agg_pubkey: decaf448.PublicKey,
    tweak_acc: decaf448.Tweak,
    keyagg_list_hash: [32]u8,
    second_key: [56]u8,
};

/// Fixed-size cached MuSig2* signing session (368 bytes, align 1).
///
/// Precomputes `nonce_coeff` (`b`), `final_nonce` (`R`, guaranteed non-identity),
/// and Schnorr `challenge` (`e`) so `partialSign`, `partialVerify`, and
/// `partialSigAgg` execute in `O(1)` curve operations per signer.
pub const Session = extern struct {
    keyagg_ctx: KeyAggContext,
    nonce_coeff: [56]u8,
    final_nonce: decaf448.PublicKey,
    challenge: [56]u8,
};

/// Pair of secret and public nonces returned by `nonceGen` and `counterNonceGen`.
pub const NoncePair = struct {
    secnonce: SecNonce,
    pubnonce: PubNonce,
};

/// Public nonce and partial signature returned by stateless `deterministicSign`.
pub const DeterministicSignResult = struct {
    pubnonce: PubNonce,
    partial_sig: PartialSignature,
};

/// Optional defense-in-depth inputs bound into `nonceGen`'s transcript.
pub const NonceGenOptions = struct {
    sk: ?decaf448.SecretKey = null,
    aggpk: ?decaf448.PublicKey = null,
    digest: ?schnorr.Digest = null,
    extra_in: ?[]const u8 = null,
};

comptime {
    if (@sizeOf(SecNonce) != 168 or @alignOf(SecNonce) != 1 or
        @offsetOf(SecNonce, "k1") != 0 or
        @offsetOf(SecNonce, "k2") != 56 or
        @offsetOf(SecNonce, "pk") != 112)
        @compileError("SecNonce layout mismatch");

    if (@sizeOf(KeyAggContext) != 200 or @alignOf(KeyAggContext) != 1 or
        @offsetOf(KeyAggContext, "agg_pubkey") != 0 or
        @offsetOf(KeyAggContext, "tweak_acc") != 56 or
        @offsetOf(KeyAggContext, "keyagg_list_hash") != 112 or
        @offsetOf(KeyAggContext, "second_key") != 144)
        @compileError("KeyAggContext layout mismatch");

    if (@sizeOf(Session) != 368 or @alignOf(Session) != 1 or
        @offsetOf(Session, "keyagg_ctx") != 0 or
        @offsetOf(Session, "nonce_coeff") != 200 or
        @offsetOf(Session, "final_nonce") != 256 or
        @offsetOf(Session, "challenge") != 312)
        @compileError("Session layout mismatch");
}

// ============================================================================
// Internal Helpers
// ============================================================================

const ParsedSession = struct {
    tacc: decaf448.Scalar,
    b: decaf448.Scalar,
    e: decaf448.Scalar,

    fn zeroize(self: *ParsedSession) void {
        self.tacc.zeroize();
        self.b.zeroize();
        self.e.zeroize();
    }
};

/// Converts `cond` (`0` or `1`) to `0x00` or `0xFF` through a volatile barrier
/// so bitwise selection cannot be lowered into a conditional branch.
inline fn ctMaskU8(cond: u1) u8 {
    const mask: u8 = 0 -% @as(u8, cond);
    if (@inComptime()) return mask;
    const ptr: *const volatile u8 = &mask;
    return ptr.*;
}

fn pubkeyLessThan(_: void, lhs: decaf448.PublicKey, rhs: decaf448.PublicKey) bool {
    return std.mem.order(u8, &lhs, &rhs) == .lt;
}

// ============================================================================
// Compact `noinline` Element Leaf Helpers (Cortex-M4 Stack Discipline)
// ============================================================================
// Each `decaf448.Element` occupies 256 bytes. Isolating single-Element curve
// operations into leaf `noinline` helpers prevents LLVM from allocating
// multiple simultaneous 256-byte sret temporaries inside caller frames.

noinline fn elemValidatePoint(bytes: *const [56]u8, allow_identity: bool) bool {
    const pt = decaf448.Element.decode(bytes.*) catch return false;
    return allow_identity or !pt.isIdentity();
}

noinline fn elemDecodeInto(out: *decaf448.Element, bytes: *const [56]u8, allow_identity: bool) bool {
    const pt = decaf448.Element.decode(bytes.*) catch return false;
    if (!allow_identity and pt.isIdentity()) return false;
    out.* = pt;
    return true;
}

noinline fn elemEncodeInto(out: *[56]u8, pt: *const decaf448.Element) void {
    out.* = pt.encode();
}

noinline fn elemScalarMulBaseInto(out: *decaf448.Element, s: *const decaf448.Scalar) void {
    out.* = decaf448.Element.scalarMulBase(s.*);
}

noinline fn elemScalarMulBaseEncode(out: *[56]u8, s: *const decaf448.Scalar) void {
    const pt = decaf448.Element.scalarMulBase(s.*);
    out.* = pt.encode();
}

noinline fn elemScalarMulInPlace(pt: *decaf448.Element, s: *const decaf448.Scalar) void {
    pt.* = pt.scalarMul(s.*);
}

noinline fn elemAddInPlace(acc: *decaf448.Element, other: *const decaf448.Element) void {
    acc.* = acc.add(other.*);
}

noinline fn elemEql(a: *const decaf448.Element, b: *const decaf448.Element) bool {
    return a.eql(b.*);
}

noinline fn elemCtSelectGenInPlace(pt: *decaf448.Element) void {
    pt.* = decaf448.Element.ctSelect(
        pt.*,
        decaf448.Element.generator,
        @intFromBool(pt.isIdentity()),
    );
}

/// Validates every field of `ctx` and returns its parsed `tweak_acc` scalar:
/// - `agg_pubkey`: canonical non-identity Decaf448 element
/// - `tweak_acc`: canonical scalar in `[0, l - 1]`
/// - `second_key`: either all-zero (identity encoding, when all keys equal) or
///   a canonical non-identity Decaf448 element
noinline fn validateKeyAggContext(ctx: *const KeyAggContext) Error!decaf448.Scalar {
    if (!elemValidatePoint(&ctx.agg_pubkey, false)) return error.InvalidContext;

    const tacc = decaf448.Scalar.fromBytesCanonical(ctx.tweak_acc) catch return error.InvalidContext;

    // `Element.decode` accepts `[0; 56]` (identity) and any canonical non-identity
    // point while rejecting all non-canonical 56-byte encodings.
    if (!elemValidatePoint(&ctx.second_key, true)) return error.InvalidContext;

    return tacc;
}

/// Validates every field of `session` into `out`:
/// - `keyagg_ctx`: valid `KeyAggContext`
/// - `nonce_coeff` (`b`): canonical scalar in `[0, l - 1]`
/// - `final_nonce` (`R`): canonical non-identity Decaf448 element
/// - `challenge` (`e`): canonical scalar in `[0, l - 1]`
noinline fn validateSessionInto(out: *ParsedSession, session: *const Session) Error!void {
    var tacc = try validateKeyAggContext(&session.keyagg_ctx);
    errdefer tacc.zeroize();

    const b = decaf448.Scalar.fromBytesCanonical(session.nonce_coeff) catch return error.InvalidContext;
    if (!elemValidatePoint(&session.final_nonce, false)) return error.InvalidContext;
    const e = decaf448.Scalar.fromBytesCanonical(session.challenge) catch return error.InvalidContext;

    out.tacc = tacc;
    out.b = b;
    out.e = e;
}

/// Computes the MuSig2* key aggregation coefficient `a` for `pk` under `ctx`
/// without secret-dependent branches (selecting `Scalar.one` when
/// `pk == ctx.second_key`, else `expandTaggedToScalar(musig_keyagg_coeff, L || pk)`).
noinline fn keyAggCoeff(ctx: *const KeyAggContext, pk: *const decaf448.PublicKey) decaf448.Scalar {
    const is_second = std.crypto.timing_safe.eql([56]u8, pk.*, ctx.second_key);

    var hashed = hash.expandTaggedToScalar(
        hash.tags.musig_keyagg_coeff,
        &.{ &ctx.keyagg_list_hash, pk },
    );
    defer hashed.zeroize();

    var h_bytes = hashed.toBytes();
    defer std.crypto.secureZero(u8, &h_bytes);

    const one_bytes = decaf448.Scalar.one.toBytes();
    const mask = ctMaskU8(@intFromBool(is_second));
    var selected: [56]u8 = undefined;
    defer std.crypto.secureZero(u8, &selected);
    for (0..56) |i| {
        selected[i] = (h_bytes[i] & ~mask) | (one_bytes[i] & mask);
    }
    return decaf448.Scalar.fromBytesCanonical(selected) catch unreachable;
}

// ============================================================================
// Key Setup & Aggregate Key Tweaking
// ============================================================================

/// Sorts `pubkeys` in-place in ascending lexicographical byte order (BIP-0327 `KeySort`).
///
/// Zero heap allocation (`std.mem.sortUnstable`). Returns
/// `error.InvalidSignerCount` if `pubkeys.len == 0` or `pubkeys.len > maxInt(u32)`.
pub fn sortPubkeys(pubkeys: []decaf448.PublicKey) Error!void {
    if (pubkeys.len == 0 or pubkeys.len > std.math.maxInt(u32)) {
        return error.InvalidSignerCount;
    }
    std.mem.sortUnstable(decaf448.PublicKey, pubkeys, {}, pubkeyLessThan);
}

/// Non-interactively aggregates `pubkeys` into a cached `KeyAggContext` using
/// the MuSig2* second-distinct-key optimization (`a_i = 1` for the second
/// unique public key and all occurrences of it).
///
/// Duplicate public keys are supported per BIP-0327; output depends on input
/// ordering (call `sortPubkeys` beforehand for order-independent aggregation).
/// Returns:
/// - `error.InvalidSignerCount` if `pubkeys.len == 0` or `> maxInt(u32)`.
/// - `error.InvalidPublicKey` if any element is non-canonical or the identity.
/// - `error.DerivationFailed` if the aggregated point cancels to identity.
pub fn keyAgg(pubkeys: []const decaf448.PublicKey) Error!KeyAggContext {
    var out: KeyAggContext = undefined;
    try raw.keyAggInto(&out, pubkeys);
    return out;
}

/// Applies a plain additive tweak `tweak` in `[0, l - 1]` to `ctx`, returning
/// an updated context with `Q' = Q + tweak * G` and `tacc' = (tacc + tweak) mod l`.
///
/// Supports arbitrary-length tweak chains (including multi-level non-hardened
/// BIP-32 tweaks from `bip32.deriveChildPublicWithTweak`).
/// Returns:
/// - `error.InvalidContext` if `ctx` contains non-canonical or identity fields.
/// - `error.InvalidTweak` if `tweak >= l` (`tweak == 0` is a valid no-op).
/// - `error.DerivationFailed` if `Q + tweak * G == I`.
pub fn applyTweak(ctx: KeyAggContext, tweak: decaf448.Tweak) Error!KeyAggContext {
    var out: KeyAggContext = undefined;
    try raw.applyTweakInto(&out, &ctx, &tweak);
    return out;
}

// ============================================================================
// Nonce Generation & Aggregation
// ============================================================================

/// Generates a fresh single-use `(SecNonce, PubNonce)` pair bound to canonical
/// non-identity `pk` from caller-supplied 32-byte `session_rand` and optional
/// defense-in-depth `opts` (`sk`, `aggpk`, `digest`, `extra_in`).
///
/// Transcript:
/// `rand_len (1 B: 56 or 32) || rand_bytes || pk (56 B) || aggpk_flag (1 B) ||`
/// `aggpk? (0|56 B) || digest_flag (1 B) || digest? (0|32 B) ||`
/// `be32(extra_in.len) (4 B) || extra_in || nonce_idx (1 B: 0x00 or 0x01)`
///
/// Passing `opts.extra_in = null` is identical to an empty slice `&.{}`.
/// Wipes all secret temporaries (`rand_buf`, `mask`, `k1`, `k2`) via `defer`
/// on all exit paths.
pub fn nonceGen(
    session_rand: SessionRand,
    pk: decaf448.PublicKey,
    opts: NonceGenOptions,
) Error!NoncePair {
    var out: NoncePair = undefined;
    try raw.nonceGenInto(
        &out.secnonce,
        &out.pubnonce,
        &session_rand,
        &pk,
        if (opts.sk) |*sk| sk else null,
        if (opts.aggpk) |*aggpk| aggpk else null,
        if (opts.digest) |*digest| digest else null,
        opts.extra_in,
    );
    return out;
}

/// Counter-mode nonce generation for RNG-less embedded devices.
///
/// Encodes `counter` as big-endian 32-byte `bytes(32, counter)`
/// (`[0; 24] ++ be64(counter)`) and delegates to `nonceGen` with mandatory `sk`.
/// The caller MUST ensure `counter` is strictly monotonic and never reused
/// with the same `sk`.
pub fn counterNonceGen(
    counter: u64,
    sk: decaf448.SecretKey,
    pk: decaf448.PublicKey,
    aggpk: ?decaf448.PublicKey,
    digest: ?schnorr.Digest,
    extra_in: ?[]const u8,
) Error!NoncePair {
    var out: NoncePair = undefined;
    try raw.counterNonceGenInto(
        &out.secnonce,
        &out.pubnonce,
        counter,
        &sk,
        &pk,
        if (aggpk) |*a| a else null,
        if (digest) |*d| d else null,
        extra_in,
    );
    return out;
}

/// Aggregates individual signer `pubnonces` into a 112-byte `AggNonce`.
///
/// Rejects empty or `> maxInt(u32)` slices (`InvalidSignerCount`), and rejects
/// any individual `PubNonce` with a non-canonical or identity `R1` or `R2`
/// component (`InvalidNonce`). Identity components in the resulting `AggNonce`
/// are permitted and encoded as `[0; 56]` per BIP-0327 `cbytes_ext`.
pub fn nonceAgg(pubnonces: []const PubNonce) Error!AggNonce {
    var out: AggNonce = undefined;
    try raw.nonceAggInto(&out, pubnonces);
    return out;
}

// ============================================================================
// Signing Session, Partial Signing, Verification, Aggregation & Deterministic Sign
// ============================================================================

/// Initializes a cached signing `Session` from `keyagg_ctx`, `aggnonce`, and
/// 32-byte `digest`.
///
/// Decodes `aggnonce` components using BIP-0327 `cpoint_ext` semantics
/// (identity allowed, non-canonical rejected as `InvalidNonce`), computes `b`,
/// computes `R' = R1 + b * R2`, substitutes `R = G` in constant time whenever
/// `R' == I`, and computes the standard Schnorr challenge `e` over
/// `R || keyagg_ctx.agg_pubkey || digest`.
pub fn sessionInit(
    keyagg_ctx: KeyAggContext,
    aggnonce: AggNonce,
    digest: schnorr.Digest,
) Error!Session {
    var out: Session = undefined;
    try raw.sessionInitInto(&out, &keyagg_ctx, &aggnonce, &digest);
    return out;
}

/// Verifies `s * G == (k1 * G) + b * (k2 * G) + ea * (x * G)` using only two
/// 256-byte `Element` stack slots (`acc` and `tmp`) via compact leaf helpers.
noinline fn verifyPartialEquation(
    s: *const decaf448.Scalar,
    k1: *const decaf448.Scalar,
    k2: *const decaf448.Scalar,
    b: *const decaf448.Scalar,
    ea: *const decaf448.Scalar,
    x: *const decaf448.Scalar,
) bool {
    var acc: decaf448.Element = undefined;
    var tmp: decaf448.Element = undefined;

    elemScalarMulBaseInto(&acc, k2);
    elemScalarMulInPlace(&acc, b);

    elemScalarMulBaseInto(&tmp, k1);
    elemAddInPlace(&acc, &tmp);

    elemScalarMulBaseInto(&tmp, x);
    elemScalarMulInPlace(&tmp, ea);
    elemAddInPlace(&acc, &tmp);

    elemScalarMulBaseInto(&tmp, s);
    return elemEql(&tmp, &acc);
}

/// Produces a 56-byte `PartialSignature` for `session` under secret key `sk`
/// and single-use `secnonce`.
///
/// Security guarantees:
/// - **Unconditional zeroization**: copies `secnonce.*` to a `defer`-wiped
///   stack local and immediately zeroes `secnonce` to all zeros before any
///   validation or arithmetic, on both success and error paths.
/// - **Public-key binding**: verifies `derivePublicKey(sk) == secnonce.pk` in
///   constant time (`InvalidNonce` on mismatch).
/// - **Fault detection (BIP-0327 footnote 13)**: self-verifies
///   `s * G == (k1 * G) + b * (k2 * G) + (e * a) * P` before returning
///   (`VerificationFailed` on fault).
pub fn partialSign(
    secnonce: *SecNonce,
    sk: decaf448.SecretKey,
    session: Session,
) Error!PartialSignature {
    var out: PartialSignature = undefined;
    try raw.partialSignConsume(&out, secnonce, &sk, &session);
    return out;
}

/// Verifies `s * G == (R1 + b * R2) + ea * P` using only two 256-byte
/// `Element` stack slots (`rhs` and `tmp`) in a sibling frame that does not
/// overlap `validateSessionInto`.
noinline fn verifyPubNonceEquation(
    s: *const decaf448.Scalar,
    b: *const decaf448.Scalar,
    ea: *const decaf448.Scalar,
    pubnonce: *const PubNonce,
    pk: *const decaf448.PublicKey,
) Error!void {
    var rhs: decaf448.Element = undefined;
    var tmp: decaf448.Element = undefined;
    if (!elemDecodeInto(&rhs, pubnonce[0..56], false)) return error.InvalidNonce;

    if (!elemDecodeInto(&tmp, pubnonce[56..112], false)) return error.InvalidNonce;
    elemScalarMulInPlace(&tmp, b);
    elemAddInPlace(&rhs, &tmp);

    if (!elemDecodeInto(&tmp, pk, false)) return error.InvalidPublicKey;
    elemScalarMulInPlace(&tmp, ea);
    elemAddInPlace(&rhs, &tmp);

    elemScalarMulBaseInto(&tmp, s);
    if (!elemEql(&tmp, &rhs)) return error.VerificationFailed;
}

/// Verifies an individual signer's `psig` against their `pubnonce`, public key
/// `pk`, and cached `session` for identifiable aborts.
///
/// Checks `s * G == (R1 + b * R2) + (e * a) * P` in the Decaf448 group.
/// Rejects corrupted `session` (`InvalidContext`), non-canonical `psig >= l`
/// (`InvalidPartialSig`), non-canonical or identity `pubnonce` components
/// (`InvalidNonce`), non-canonical or identity `pk` (`InvalidPublicKey`), and
/// equation mismatches (`VerificationFailed`).
pub fn partialVerify(
    psig: PartialSignature,
    pubnonce: PubNonce,
    pk: decaf448.PublicKey,
    session: Session,
) Error!void {
    return raw.partialVerifyPtr(&psig, &pubnonce, &pk, &session);
}

/// Aggregates `psigs` for `session` into a 112-byte Schnorr signature
/// `(session.final_nonce || (sum(s_i) + e * tacc) mod l)`.
///
/// Always check the result with `schnorr.verify(session.keyagg_ctx.agg_pubkey, digest, sig)`.
/// Returns `error.InvalidSignerCount` if `psigs.len == 0` or `> maxInt(u32)`,
/// `error.InvalidContext` if `session` is invalid, or `error.InvalidPartialSig`
/// if any partial signature scalar is `>= l`.
pub fn partialSigAgg(
    psigs: []const PartialSignature,
    session: Session,
) Error!schnorr.Signature {
    var out: schnorr.Signature = undefined;
    try raw.partialSigAggInto(&out, psigs, &session);
    return out;
}

noinline fn detExpandNonceScalarInto(
    out_k: *decaf448.Scalar,
    masked_sk: *const [56]u8,
    aggothernonce: *const AggNonce,
    agg_pubkey: *const decaf448.PublicKey,
    digest: *const schnorr.Digest,
    idx: u8,
) Error!void {
    const idx_byte: [1]u8 = .{idx};
    var k = hash.expandTaggedToScalar(hash.tags.musig_det_nonce, &.{
        masked_sk,
        aggothernonce,
        agg_pubkey,
        digest,
        &idx_byte,
    });
    defer k.zeroize();
    if (k.isZero()) return error.DerivationFailed;
    out_k.* = k;
}

/// Derives one deterministic nonce component (`idx = 0` or `1`) and combines it
/// with the corresponding `aggothernonce` half in a compact stack frame.
noinline fn detNonceHalf(
    masked_sk: *const [56]u8,
    aggothernonce: *const AggNonce,
    agg_pubkey: *const decaf448.PublicKey,
    digest: *const schnorr.Digest,
    idx: u8,
    other_part: *const [56]u8,
    out_k: *[56]u8,
    out_pub_part: *[56]u8,
    out_agg_part: *[56]u8,
) Error!void {
    var k: decaf448.Scalar = decaf448.Scalar.zero;
    defer k.zeroize();
    try detExpandNonceScalarInto(&k, masked_sk, aggothernonce, agg_pubkey, digest, idx);

    var r_self: decaf448.Element = undefined;
    var r_other: decaf448.Element = undefined;
    _ = elemDecodeInto(&r_other, other_part, true);
    elemScalarMulBaseInto(&r_self, &k);
    elemEncodeInto(out_pub_part, &r_self);
    elemAddInPlace(&r_self, &r_other);
    elemEncodeInto(out_agg_part, &r_self);
    out_k.* = k.toBytes();
}

/// Checks whether `pk` appears in `pubkeys` without early exit across the list.
noinline fn pubkeyInList(
    pk: *const decaf448.PublicKey,
    pubkeys: []const decaf448.PublicKey,
) bool {
    var found: u8 = 0;
    for (pubkeys) |*entry| {
        found |= @intFromBool(std.crypto.timing_safe.eql([56]u8, pk.*, entry.*));
    }
    return found != 0;
}

/// Aggregates `pubkeys` and sequentially applies `tweaks` into `out` in an
/// isolated stack frame (BIP-0327 `DeterministicSign` internal context setup).
noinline fn buildKeyAggContextInto(
    out: *KeyAggContext,
    pubkeys: []const decaf448.PublicKey,
    tweaks: []const decaf448.Tweak,
) Error!void {
    if (pubkeys.len == 0 or pubkeys.len > std.math.maxInt(u32)) {
        return error.InvalidSignerCount;
    }
    if (tweaks.len > std.math.maxInt(u32)) {
        return error.InvalidTweak;
    }
    try raw.keyAggInto(out, pubkeys);
    errdefer std.crypto.secureZero(u8, &out.tweak_acc);
    for (tweaks) |*tw| {
        try raw.applyTweakInto(out, out, tw);
    }
}

/// Validates `sk`, signer membership in `pubkeys`, and `aggothernonce`, masks
/// `sk` with `aux_rand orelse [0; 32]`, and populates `secnonce`,
/// `out_pubnonce`, and `out_aggnonce` in a sibling frame that pops before
/// `sessionInit`/`partialSign`.
noinline fn detPrepareNonces(
    sk: *const decaf448.SecretKey,
    aggothernonce: *const AggNonce,
    pubkeys: []const decaf448.PublicKey,
    agg_pubkey: *const decaf448.PublicKey,
    digest: *const schnorr.Digest,
    aux_rand: ?*const schnorr.AuxRand,
    out_secnonce: *SecNonce,
    out_pubnonce: *PubNonce,
    out_aggnonce: *AggNonce,
) Error!void {
    {
        var x = decaf448.Scalar.fromBytesCanonical(sk.*) catch return error.InvalidSecretKey;
        defer x.zeroize();
        if (x.isZero()) return error.InvalidSecretKey;
        elemScalarMulBaseEncode(&out_secnonce.pk, &x);
    }

    // BIP-0327 GetSessionKeyAggCoeff: verify signer public key appears in `pubkeys`.
    if (!pubkeyInList(&out_secnonce.pk, pubkeys)) return error.InvalidSecretKey;

    // Validate both halves of `aggothernonce` via `cpoint_ext` (identity allowed).
    if (!elemValidatePoint(aggothernonce[0..56], true)) return error.InvalidNonce;
    if (!elemValidatePoint(aggothernonce[56..112], true)) return error.InvalidNonce;

    var effective_aux: schnorr.AuxRand = if (aux_rand) |ptr| ptr.* else @splat(0);
    defer std.crypto.secureZero(u8, &effective_aux);

    var mask = hash.expandTagged56(hash.tags.musig_aux, &.{&effective_aux});
    defer std.crypto.secureZero(u8, &mask);

    var masked_sk: [56]u8 = undefined;
    defer std.crypto.secureZero(u8, &masked_sk);
    for (0..56) |i| {
        masked_sk[i] = sk[i] ^ mask[i];
    }

    try detNonceHalf(
        &masked_sk,
        aggothernonce,
        agg_pubkey,
        digest,
        0x00,
        aggothernonce[0..56],
        &out_secnonce.k1,
        out_pubnonce[0..56],
        out_aggnonce[0..56],
    );
    try detNonceHalf(
        &masked_sk,
        aggothernonce,
        agg_pubkey,
        digest,
        0x01,
        aggothernonce[56..112],
        &out_secnonce.k2,
        out_pubnonce[56..112],
        out_aggnonce[56..112],
    );
}

/// Stateless last-signer MuSig2* signing (BIP-0327 `DeterministicSign`).
///
/// Recomputes the `KeyAggContext` internally from the ordered `pubkeys` and
/// plain additive `tweaks` (eliminating any untrusted cached-context forgery
/// surface), verifies that `derivePublicKey(sk)` appears in `pubkeys`, derives
/// `(k1, k2)` deterministically (or hedged with optional 32-byte `aux_rand`,
/// where `null` has the same effect on the nonce values as 32 zero bytes) from
/// `sk`, `aggothernonce` (all co-signers' aggregated nonce, decoded via
/// `cpoint_ext` so identity components are accepted), `agg_pubkey`, and
/// `digest`, and returns `(pubnonce, partial_sig)` without persistent
/// `SecNonce` state or RNG.
///
/// Wipes all secret intermediates (`x`, `effective_aux`, `mask`, `masked_sk`,
/// `k1`, `k2`, `tweak_acc`, and temporary `SecNonce`) via `defer` on all exit
/// paths.
pub fn deterministicSign(
    sk: decaf448.SecretKey,
    aggothernonce: AggNonce,
    pubkeys: []const decaf448.PublicKey,
    tweaks: []const decaf448.Tweak,
    digest: schnorr.Digest,
    aux_rand: ?schnorr.AuxRand,
) Error!DeterministicSignResult {
    var out: DeterministicSignResult = undefined;
    try raw.deterministicSignInto(
        &out.pubnonce,
        &out.partial_sig,
        &sk,
        &aggothernonce,
        pubkeys,
        tweaks,
        &digest,
        if (aux_rand) |*a| a else null,
    );
    return out;
}

/// Package-internal pointer-based entry points shared with `c_api.zig` to
/// eliminate redundant large-struct stack copies on embedded targets.
pub const raw = struct {
    pub noinline fn keyAggInto(out: *KeyAggContext, pubkeys: []const decaf448.PublicKey) Error!void {
        if (pubkeys.len == 0 or pubkeys.len > std.math.maxInt(u32)) {
            return error.InvalidSignerCount;
        }

        // Identify the first public key distinct from `pubkeys[0]`.
        // Remains all-zero (`[56]u8{0...}`, disjoint from all valid non-identity keys)
        // when every key in `pubkeys` is identical.
        var second_key: [56]u8 = @splat(0);
        const first_key = pubkeys[0];
        for (pubkeys[1..]) |pk| {
            if (!std.mem.eql(u8, &pk, &first_key)) {
                second_key = pk;
                break;
            }
        }

        const keyagg_list_hash = hash.taggedSha256(
            hash.tags.musig_keyagg_list,
            &.{std.mem.sliceAsBytes(pubkeys)},
        );

        var q = decaf448.Element.identity;
        var p: decaf448.Element = undefined;
        for (pubkeys) |*pk| {
            if (!elemDecodeInto(&p, pk, false)) return error.InvalidPublicKey;

            if (!std.mem.eql(u8, pk, &second_key)) {
                const a = hash.expandTaggedToScalar(
                    hash.tags.musig_keyagg_coeff,
                    &.{ &keyagg_list_hash, pk },
                );
                elemScalarMulInPlace(&p, &a);
            }
            elemAddInPlace(&q, &p);
        }

        if (q.isIdentity()) return error.DerivationFailed;

        elemEncodeInto(&out.agg_pubkey, &q);
        out.tweak_acc = decaf448.Scalar.zero.toBytes();
        out.keyagg_list_hash = keyagg_list_hash;
        out.second_key = second_key;
    }

    pub noinline fn applyTweakInto(
        out: *KeyAggContext,
        ctx: *const KeyAggContext,
        tweak: *const decaf448.Tweak,
    ) Error!void {
        var tacc = try validateKeyAggContext(ctx);
        defer tacc.zeroize();

        var t = decaf448.Scalar.fromBytesCanonical(tweak.*) catch return error.InvalidTweak;
        defer t.zeroize();

        var q: decaf448.Element = undefined;
        var tmp: decaf448.Element = undefined;
        _ = elemDecodeInto(&q, &ctx.agg_pubkey, false);
        elemScalarMulBaseInto(&tmp, &t);
        elemAddInPlace(&q, &tmp);
        if (q.isIdentity()) return error.DerivationFailed;

        var tacc_next = tacc.add(t);
        defer tacc_next.zeroize();

        const list_hash = ctx.keyagg_list_hash;
        const second_key = ctx.second_key;
        elemEncodeInto(&out.agg_pubkey, &q);
        out.tweak_acc = tacc_next.toBytes();
        out.keyagg_list_hash = list_hash;
        out.second_key = second_key;
    }

    pub noinline fn nonceGenInto(
        out_secnonce: *SecNonce,
        out_pubnonce: *PubNonce,
        session_rand: *const SessionRand,
        pk: *const decaf448.PublicKey,
        sk: ?*const decaf448.SecretKey,
        aggpk: ?*const decaf448.PublicKey,
        digest: ?*const schnorr.Digest,
        extra_in: ?[]const u8,
    ) Error!void {
        if (!elemValidatePoint(pk, false)) return error.InvalidPublicKey;
        if (sk) |sk_ptr| {
            var x = decaf448.Scalar.fromBytesCanonical(sk_ptr.*) catch return error.InvalidSecretKey;
            defer x.zeroize();
            if (x.isZero()) return error.InvalidSecretKey;
        }
        if (aggpk) |agg_ptr| {
            if (!elemValidatePoint(agg_ptr, false)) return error.InvalidPublicKey;
        }

        const extra: []const u8 = extra_in orelse &.{};
        if (extra.len > std.math.maxInt(u32)) return error.InvalidExtraInput;

        var rand_buf: [56]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &rand_buf);
        var rand_len_byte: [1]u8 = undefined;
        var rand_slice: []const u8 = undefined;

        if (sk) |sk_ptr| {
            var mask = hash.expandTagged56(hash.tags.musig_aux, &.{session_rand});
            defer std.crypto.secureZero(u8, &mask);
            for (0..56) |i| {
                rand_buf[i] = sk_ptr[i] ^ mask[i];
            }
            rand_len_byte = .{56};
            rand_slice = rand_buf[0..56];
        } else {
            rand_buf[0..32].* = session_rand.*;
            rand_len_byte = .{32};
            rand_slice = rand_buf[0..32];
        }

        const aggpk_flag: [1]u8 = .{if (aggpk != null) 0x01 else 0x00};
        const aggpk_slice: []const u8 = if (aggpk) |ptr| ptr else &.{};

        const digest_flag: [1]u8 = .{if (digest != null) 0x01 else 0x00};
        const digest_slice: []const u8 = if (digest) |ptr| ptr else &.{};

        var extra_len_be: [4]u8 = undefined;
        std.mem.writeInt(u32, &extra_len_be, @intCast(extra.len), .big);

        const idx0: [1]u8 = .{0x00};
        const idx1: [1]u8 = .{0x01};

        var k1 = hash.expandTaggedToScalar(hash.tags.musig_nonce, &.{
            &rand_len_byte,
            rand_slice,
            pk,
            &aggpk_flag,
            aggpk_slice,
            &digest_flag,
            digest_slice,
            &extra_len_be,
            extra,
            &idx0,
        });
        defer k1.zeroize();
        if (k1.isZero()) return error.DerivationFailed;

        var k2 = hash.expandTaggedToScalar(hash.tags.musig_nonce, &.{
            &rand_len_byte,
            rand_slice,
            pk,
            &aggpk_flag,
            aggpk_slice,
            &digest_flag,
            digest_slice,
            &extra_len_be,
            extra,
            &idx1,
        });
        defer k2.zeroize();
        if (k2.isZero()) return error.DerivationFailed;

        elemScalarMulBaseEncode(out_pubnonce[0..56], &k1);
        elemScalarMulBaseEncode(out_pubnonce[56..112], &k2);

        out_secnonce.k1 = k1.toBytes();
        out_secnonce.k2 = k2.toBytes();
        out_secnonce.pk = pk.*;
    }

    pub noinline fn counterNonceGenInto(
        out_secnonce: *SecNonce,
        out_pubnonce: *PubNonce,
        counter: u64,
        sk: *const decaf448.SecretKey,
        pk: *const decaf448.PublicKey,
        aggpk: ?*const decaf448.PublicKey,
        digest: ?*const schnorr.Digest,
        extra_in: ?[]const u8,
    ) Error!void {
        var session_rand: SessionRand = @splat(0);
        defer std.crypto.secureZero(u8, &session_rand);
        std.mem.writeInt(u64, session_rand[24..32], counter, .big);

        return nonceGenInto(
            out_secnonce,
            out_pubnonce,
            &session_rand,
            pk,
            sk,
            aggpk,
            digest,
            extra_in,
        );
    }

    pub noinline fn nonceAggInto(out: *AggNonce, pubnonces: []const PubNonce) Error!void {
        if (pubnonces.len == 0 or pubnonces.len > std.math.maxInt(u32)) {
            return error.InvalidSignerCount;
        }

        // Accumulate R1 then R2 in two sequential passes reusing a single
        // accumulator + temporary Element (512 B instead of 768 B) with zero
        // extra curve operations.
        var acc = decaf448.Element.identity;
        var tmp: decaf448.Element = undefined;
        for (pubnonces) |*pn| {
            if (!elemDecodeInto(&tmp, pn[0..56], false)) return error.InvalidNonce;
            elemAddInPlace(&acc, &tmp);
        }
        var r1_out: [56]u8 = undefined;
        elemEncodeInto(&r1_out, &acc);

        acc = decaf448.Element.identity;
        for (pubnonces) |*pn| {
            if (!elemDecodeInto(&tmp, pn[56..112], false)) return error.InvalidNonce;
            elemAddInPlace(&acc, &tmp);
        }
        out[0..56].* = r1_out;
        elemEncodeInto(out[56..112], &acc);
    }

    pub noinline fn sessionInitInto(
        out: *Session,
        keyagg_ctx: *const KeyAggContext,
        aggnonce: *const AggNonce,
        digest: *const schnorr.Digest,
    ) Error!void {
        {
            var tacc = try validateKeyAggContext(keyagg_ctx);
            tacc.zeroize();
        }

        var r1: decaf448.Element = undefined;
        var r2: decaf448.Element = undefined;
        if (!elemDecodeInto(&r1, aggnonce[0..56], true)) return error.InvalidNonce;
        if (!elemDecodeInto(&r2, aggnonce[56..112], true)) return error.InvalidNonce;

        const b = hash.expandTaggedToScalar(
            hash.tags.musig_noncecoef,
            &.{ aggnonce, &keyagg_ctx.agg_pubkey, digest },
        );

        elemScalarMulInPlace(&r2, &b);
        elemAddInPlace(&r1, &r2);
        elemCtSelectGenInPlace(&r1);

        var final_nonce: decaf448.PublicKey = undefined;
        elemEncodeInto(&final_nonce, &r1);

        const e = hash.expandTaggedToScalar(
            hash.tags.schnorr_challenge,
            &.{ &final_nonce, &keyagg_ctx.agg_pubkey, digest },
        );

        out.keyagg_ctx = keyagg_ctx.*;
        out.nonce_coeff = b.toBytes();
        out.final_nonce = final_nonce;
        out.challenge = e.toBytes();
    }

    pub noinline fn partialSignConsume(
        out_psig: *PartialSignature,
        secnonce: *SecNonce,
        sk: *const decaf448.SecretKey,
        session: *const Session,
    ) Error!void {
        // Copy to a defer-wiped local and immediately wipe the caller's SecNonce
        // so accidental reuse fails deterministically even after an error return.
        var sn = secnonce.*;
        defer sn.zeroize();
        secnonce.zeroize();

        var parsed: ParsedSession = undefined;
        try validateSessionInto(&parsed, session);
        defer parsed.zeroize();

        var k1 = decaf448.Scalar.fromBytesCanonical(sn.k1) catch return error.InvalidNonce;
        defer k1.zeroize();
        if (k1.isZero()) return error.InvalidNonce;

        var k2 = decaf448.Scalar.fromBytesCanonical(sn.k2) catch return error.InvalidNonce;
        defer k2.zeroize();
        if (k2.isZero()) return error.InvalidNonce;

        var x = decaf448.Scalar.fromBytesCanonical(sk.*) catch return error.InvalidSecretKey;
        defer x.zeroize();
        if (x.isZero()) return error.InvalidSecretKey;

        var pk: decaf448.PublicKey = undefined;
        elemScalarMulBaseEncode(&pk, &x);
        if (!std.crypto.timing_safe.eql([56]u8, pk, sn.pk)) {
            return error.InvalidNonce;
        }

        var s = parsed.b.mul(k2);
        defer s.zeroize();
        s = s.add(k1);

        var ea = parsed.e.mul(keyAggCoeff(&session.keyagg_ctx, &sn.pk));
        defer ea.zeroize();
        {
            var eax = ea.mul(x);
            defer eax.zeroize();
            s = s.add(eax);
        }

        // BIP-0327 fault-detection self-verification against independent (k1*G, k2*G, x*G).
        if (!verifyPartialEquation(&s, &k1, &k2, &parsed.b, &ea, &x)) {
            return error.VerificationFailed;
        }

        out_psig.* = s.toBytes();
    }

    pub noinline fn partialVerifyPtr(
        psig: *const PartialSignature,
        pubnonce: *const PubNonce,
        pk: *const decaf448.PublicKey,
        session: *const Session,
    ) Error!void {
        var parsed: ParsedSession = undefined;
        try validateSessionInto(&parsed, session);
        defer parsed.zeroize();

        const s = decaf448.Scalar.fromBytesCanonical(psig.*) catch return error.InvalidPartialSig;
        const ea = parsed.e.mul(keyAggCoeff(&session.keyagg_ctx, pk));
        try verifyPubNonceEquation(&s, &parsed.b, &ea, pubnonce, pk);
    }

    pub noinline fn partialSigAggInto(
        out_sig: *schnorr.Signature,
        psigs: []const PartialSignature,
        session: *const Session,
    ) Error!void {
        if (psigs.len == 0 or psigs.len > std.math.maxInt(u32)) {
            return error.InvalidSignerCount;
        }

        var parsed: ParsedSession = undefined;
        try validateSessionInto(&parsed, session);
        defer parsed.zeroize();

        var s_acc = decaf448.Scalar.zero;
        for (psigs) |psig| {
            const s_i = decaf448.Scalar.fromBytesCanonical(psig) catch return error.InvalidPartialSig;
            s_acc = s_acc.add(s_i);
        }

        const s_final = s_acc.add(parsed.e.mul(parsed.tacc));
        out_sig[0..56].* = session.final_nonce;
        out_sig[56..112].* = s_final.toBytes();
    }

    pub noinline fn deterministicSignInto(
        out_pubnonce: *PubNonce,
        out_psig: *PartialSignature,
        sk: *const decaf448.SecretKey,
        aggothernonce: *const AggNonce,
        pubkeys: []const decaf448.PublicKey,
        tweaks: []const decaf448.Tweak,
        digest: *const schnorr.Digest,
        aux_rand: ?*const schnorr.AuxRand,
    ) Error!void {
        var keyagg_ctx: KeyAggContext = undefined;
        try buildKeyAggContextInto(&keyagg_ctx, pubkeys, tweaks);
        defer std.crypto.secureZero(u8, &keyagg_ctx.tweak_acc);

        var secnonce: SecNonce = .{
            .k1 = @splat(0),
            .k2 = @splat(0),
            .pk = @splat(0),
        };
        defer secnonce.zeroize();

        var aggnonce: AggNonce = undefined;
        try detPrepareNonces(
            sk,
            aggothernonce,
            pubkeys,
            &keyagg_ctx.agg_pubkey,
            digest,
            aux_rand,
            &secnonce,
            out_pubnonce,
            &aggnonce,
        );

        var session: Session = undefined;
        defer std.crypto.secureZero(u8, &session.keyagg_ctx.tweak_acc);
        try sessionInitInto(&session, &keyagg_ctx, &aggnonce, digest);
        try partialSignConsume(out_psig, &secnonce, sk, &session);
    }
};

// ============================================================================
// Unit Tests
// ============================================================================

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

fn testSecretKey(seed: u8) decaf448.SecretKey {
    var out: decaf448.SecretKey = undefined;
    for (0..55) |i| {
        out[i] = @truncate(@as(usize, seed) * 41 + i * 29 + 13);
    }
    out[55] = 0x10 + (seed & 0x1f); // strictly < 0x3f -> strictly in [1, l - 1]
    return out;
}

fn testTweak(seed: u8) decaf448.Tweak {
    var out: decaf448.Tweak = undefined;
    for (0..55) |i| {
        out[i] = @truncate(@as(usize, seed) * 53 + i * 19 + 7);
    }
    out[55] = 0x08 + (seed & 0x1f);
    return out;
}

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

test "MuSig2 struct layouts, sizes, and SecNonce zeroize" {
    try testing.expectEqual(@as(usize, 32), @sizeOf(SessionRand));
    try testing.expectEqual(@as(usize, 112), @sizeOf(PubNonce));
    try testing.expectEqual(@as(usize, 112), @sizeOf(AggNonce));
    try testing.expectEqual(@as(usize, 56), @sizeOf(PartialSignature));

    try testing.expectEqual(@as(usize, 168), @sizeOf(SecNonce));
    try testing.expectEqual(@as(usize, 1), @alignOf(SecNonce));
    try testing.expectEqual(@as(usize, 0), @offsetOf(SecNonce, "k1"));
    try testing.expectEqual(@as(usize, 56), @offsetOf(SecNonce, "k2"));
    try testing.expectEqual(@as(usize, 112), @offsetOf(SecNonce, "pk"));

    try testing.expectEqual(@as(usize, 200), @sizeOf(KeyAggContext));
    try testing.expectEqual(@as(usize, 1), @alignOf(KeyAggContext));
    try testing.expectEqual(@as(usize, 0), @offsetOf(KeyAggContext, "agg_pubkey"));
    try testing.expectEqual(@as(usize, 56), @offsetOf(KeyAggContext, "tweak_acc"));
    try testing.expectEqual(@as(usize, 112), @offsetOf(KeyAggContext, "keyagg_list_hash"));
    try testing.expectEqual(@as(usize, 144), @offsetOf(KeyAggContext, "second_key"));

    try testing.expectEqual(@as(usize, 368), @sizeOf(Session));
    try testing.expectEqual(@as(usize, 1), @alignOf(Session));
    try testing.expectEqual(@as(usize, 0), @offsetOf(Session, "keyagg_ctx"));
    try testing.expectEqual(@as(usize, 200), @offsetOf(Session, "nonce_coeff"));
    try testing.expectEqual(@as(usize, 256), @offsetOf(Session, "final_nonce"));
    try testing.expectEqual(@as(usize, 312), @offsetOf(Session, "challenge"));

    var sn: SecNonce = .{
        .k1 = @splat(0xAA),
        .k2 = @splat(0xBB),
        .pk = @splat(0xCC),
    };
    sn.zeroize();
    try testing.expectEqual(@as([56]u8, @splat(0)), sn.k1);
    try testing.expectEqual(@as([56]u8, @splat(0)), sn.k2);
    try testing.expectEqual(@as([56]u8, @splat(0)), sn.pk);
}

test "sortPubkeys lexicographical ordering, permutation invariance, and empty rejection" {
    var empty: [0]decaf448.PublicKey = .{};
    try testing.expectError(error.InvalidSignerCount, sortPubkeys(&empty));

    const pk1 = try decaf448.derivePublicKey(testSecretKey(1));
    const pk2 = try decaf448.derivePublicKey(testSecretKey(2));
    const pk3 = try decaf448.derivePublicKey(testSecretKey(3));
    const pk4 = try decaf448.derivePublicKey(testSecretKey(4));

    // Single key succeeds unchanged.
    var single = [_]decaf448.PublicKey{pk1};
    try sortPubkeys(&single);
    try testing.expectEqual(pk1, single[0]);

    // Multiple permutations produce identical sorted order and identical KeyAggContext.
    var perm_a = [_]decaf448.PublicKey{ pk4, pk1, pk3, pk2, pk1 };
    var perm_b = [_]decaf448.PublicKey{ pk1, pk2, pk1, pk4, pk3 };
    const ctx_unsorted_a = try keyAgg(&perm_a);
    const ctx_unsorted_b = try keyAgg(&perm_b);
    try testing.expect(!std.mem.eql(u8, &ctx_unsorted_a.agg_pubkey, &ctx_unsorted_b.agg_pubkey));

    try sortPubkeys(&perm_a);
    try sortPubkeys(&perm_b);
    try testing.expectEqualSlices(decaf448.PublicKey, &perm_a, &perm_b);
    for (0..perm_a.len - 1) |i| {
        try testing.expect(std.mem.order(u8, &perm_a[i], &perm_a[i + 1]) != .gt);
    }

    const ctx_sorted_a = try keyAgg(&perm_a);
    const ctx_sorted_b = try keyAgg(&perm_b);
    try testing.expectEqual(ctx_sorted_a, ctx_sorted_b);

    // Unsigned byte ordering (0x7F < 0x80 < 0xFF) and tie-breaking at final byte 55.
    const raw_hi: decaf448.PublicKey = @splat(0x80);
    const raw_lo: decaf448.PublicKey = @splat(0x7F);
    const raw_ff: decaf448.PublicKey = @splat(0xFF);
    var raw_tie_a: decaf448.PublicKey = @splat(0x42);
    var raw_tie_b: decaf448.PublicKey = @splat(0x42);
    raw_tie_a[55] = 0x01;
    raw_tie_b[55] = 0xFE;
    var unsigned_list = [_]decaf448.PublicKey{ raw_ff, raw_tie_b, raw_hi, raw_lo, raw_tie_a };
    try sortPubkeys(&unsigned_list);
    try testing.expectEqual(raw_tie_a, unsigned_list[0]);
    try testing.expectEqual(raw_tie_b, unsigned_list[1]);
    try testing.expectEqual(raw_lo, unsigned_list[2]);
    try testing.expectEqual(raw_hi, unsigned_list[3]);
    try testing.expectEqual(raw_ff, unsigned_list[4]);
}

test "keyAgg transcript cross-check, second-unique optimization, duplicates, and invalid keys" {
    const empty: []const decaf448.PublicKey = &.{};
    try testing.expectError(error.InvalidSignerCount, keyAgg(empty));

    const sk1 = testSecretKey(10);
    const sk2 = testSecretKey(20);
    const sk3 = testSecretKey(30);
    const pk1 = try decaf448.derivePublicKey(sk1);
    const pk2 = try decaf448.derivePublicKey(sk2);
    const pk3 = try decaf448.derivePublicKey(sk3);

    const x1 = try decaf448.Scalar.fromBytesCanonical(sk1);
    const x2 = try decaf448.Scalar.fromBytesCanonical(sk2);
    const x3 = try decaf448.Scalar.fromBytesCanonical(sk3);

    // 1. Distinct keys [pk1, pk2, pk3]: second_key == pk2, a2 == 1.
    {
        const pks = [_]decaf448.PublicKey{ pk1, pk2, pk3 };
        const ctx = try keyAgg(&pks);
        const expected_l = hash.taggedSha256(hash.tags.musig_keyagg_list, &.{ &pk1, &pk2, &pk3 });
        try testing.expectEqual(expected_l, ctx.keyagg_list_hash);
        try testing.expectEqual(pk2, ctx.second_key);
        try testing.expectEqual(scalar_zero, ctx.tweak_acc);

        const a1 = hash.expandTaggedToScalar(hash.tags.musig_keyagg_coeff, &.{ &expected_l, &pk1 });
        const a3 = hash.expandTaggedToScalar(hash.tags.musig_keyagg_coeff, &.{ &expected_l, &pk3 });
        const x_agg = a1.mul(x1).add(x2).add(a3.mul(x3));
        try testing.expectEqual(decaf448.Element.scalarMulBase(x_agg).encode(), ctx.agg_pubkey);

        // Order sensitivity: swapping [pk1, pk2, pk3] -> [pk2, pk1, pk3] changes agg_pubkey.
        const ctx_swapped = try keyAgg(&.{ pk2, pk1, pk3 });
        try testing.expect(!std.mem.eql(u8, &ctx.agg_pubkey, &ctx_swapped.agg_pubkey));
    }

    // 2. Duplicate first key [pk1, pk1, pk2]: second_key == pk2.
    {
        const pks = [_]decaf448.PublicKey{ pk1, pk1, pk2 };
        const ctx = try keyAgg(&pks);
        try testing.expectEqual(pk2, ctx.second_key);
        const a1 = hash.expandTaggedToScalar(hash.tags.musig_keyagg_coeff, &.{ &ctx.keyagg_list_hash, &pk1 });
        const x_agg = a1.mul(x1).add(a1.mul(x1)).add(x2);
        try testing.expectEqual(decaf448.Element.scalarMulBase(x_agg).encode(), ctx.agg_pubkey);
    }

    // 3. Duplicate second key [pk1, pk2, pk2]: second_key == pk2, both pk2 get a == 1.
    {
        const pks = [_]decaf448.PublicKey{ pk1, pk2, pk2 };
        const ctx = try keyAgg(&pks);
        try testing.expectEqual(pk2, ctx.second_key);
        const a1 = hash.expandTaggedToScalar(hash.tags.musig_keyagg_coeff, &.{ &ctx.keyagg_list_hash, &pk1 });
        const x_agg = a1.mul(x1).add(x2).add(x2);
        try testing.expectEqual(decaf448.Element.scalarMulBase(x_agg).encode(), ctx.agg_pubkey);
    }

    // 4. All identical keys [pk1, pk1]: second_key == [0; 56], both get hashed a1.
    {
        const pks = [_]decaf448.PublicKey{ pk1, pk1 };
        const ctx = try keyAgg(&pks);
        try testing.expectEqual(scalar_zero, ctx.second_key);
        const a1 = hash.expandTaggedToScalar(hash.tags.musig_keyagg_coeff, &.{ &ctx.keyagg_list_hash, &pk1 });
        const x_agg = a1.mul(x1).add(a1.mul(x1));
        try testing.expectEqual(decaf448.Element.scalarMulBase(x_agg).encode(), ctx.agg_pubkey);
    }

    // 5. Invalid/identity public keys rejected at any position.
    const bad_pks = [_]decaf448.PublicKey{
        scalar_zero,
        field_p,
        all_ff,
        invalid_elem_non_canonical,
        invalid_elem_negative_lsb,
        invalid_elem_non_square,
    };
    for (bad_pks) |bad_pk| {
        try testing.expectError(error.InvalidPublicKey, keyAgg(&.{bad_pk}));
        try testing.expectError(error.InvalidPublicKey, keyAgg(&.{ bad_pk, pk1 }));
        try testing.expectError(error.InvalidPublicKey, keyAgg(&.{ pk1, bad_pk }));
    }
}

test "applyTweak chaining, commutativity, zero tweak, cancellation, and invalid context" {
    const sk1 = testSecretKey(11);
    const sk2 = testSecretKey(22);
    const pk1 = try decaf448.derivePublicKey(sk1);
    const pk2 = try decaf448.derivePublicKey(sk2);

    const ctx0 = try keyAgg(&.{ pk1, pk2 });
    const a1 = keyAggCoeff(&ctx0, &pk1);
    const x1 = try decaf448.Scalar.fromBytesCanonical(sk1);
    const x2 = try decaf448.Scalar.fromBytesCanonical(sk2);
    const x_agg0 = a1.mul(x1).add(x2);
    try testing.expectEqual(decaf448.Element.scalarMulBase(x_agg0).encode(), ctx0.agg_pubkey);

    // Zero tweak is a valid no-op.
    try testing.expectEqual(ctx0, try applyTweak(ctx0, scalar_zero));

    // Chaining tweaks t1, t2 matches single combined tweak (t1 + t2) mod l and commutes.
    const t1 = testTweak(1);
    const t2 = testTweak(2);
    const s_t1 = try decaf448.Scalar.fromBytesCanonical(t1);
    const s_t2 = try decaf448.Scalar.fromBytesCanonical(t2);
    const s_t12 = s_t1.add(s_t2);

    const ctx1 = try applyTweak(ctx0, t1);
    const ctx2 = try applyTweak(ctx1, t2);
    const ctx2_rev = try applyTweak(try applyTweak(ctx0, t2), t1);
    const ctx2_combined = try applyTweak(ctx0, s_t12.toBytes());

    try testing.expectEqual(ctx2, ctx2_rev);
    try testing.expectEqual(ctx2, ctx2_combined);
    try testing.expectEqual(s_t12.toBytes(), ctx2.tweak_acc);
    try testing.expectEqual(ctx0.keyagg_list_hash, ctx2.keyagg_list_hash);
    try testing.expectEqual(ctx0.second_key, ctx2.second_key);
    try testing.expectEqual(
        try decaf448.tweakAddPublic(try decaf448.tweakAddPublic(ctx0.agg_pubkey, t1), t2),
        ctx2.agg_pubkey,
    );

    // Exact cancellation Q + (-q) * G == I -> DerivationFailed.
    try testing.expectError(error.DerivationFailed, applyTweak(ctx0, x_agg0.neg().toBytes()));
    const x_agg1 = x_agg0.add(s_t1);
    try testing.expectError(error.DerivationFailed, applyTweak(ctx1, x_agg1.neg().toBytes()));

    // Tweak wrap-around modulo l: applying (l - 1) then 2 yields tweak_acc == 1
    // and produces a valid cooperatively signed Schnorr signature.
    const scalar_l_minus_1 = decaf448.Scalar.zero.sub(decaf448.Scalar.one).toBytes();
    var scalar_two: decaf448.Tweak = @splat(0);
    scalar_two[0] = 2;
    const ctx_wrap = try applyTweak(try applyTweak(ctx0, scalar_l_minus_1), scalar_two);
    try testing.expectEqual(decaf448.Scalar.one.toBytes(), ctx_wrap.tweak_acc);
    try testing.expectEqual(
        try applyTweak(ctx0, decaf448.Scalar.one.toBytes()),
        ctx_wrap,
    );
    _ = try runFullSigningRound(
        &.{ sk1, sk2 },
        &.{ pk1, pk2 },
        &.{ scalar_l_minus_1, scalar_two },
        fillPattern(32, 31, 9),
    );

    // Non-canonical tweaks >= l -> InvalidTweak.
    for ([_]decaf448.Tweak{ scalar_l, scalar_l_plus_1, all_ff }) |bad_t| {
        try testing.expectError(error.InvalidTweak, applyTweak(ctx0, bad_t));
    }

    // Corrupted KeyAggContext fields -> InvalidContext.
    var bad_ctx = ctx0;
    bad_ctx.agg_pubkey = scalar_zero;
    try testing.expectError(error.InvalidContext, applyTweak(bad_ctx, t1));

    bad_ctx = ctx0;
    bad_ctx.agg_pubkey = invalid_elem_non_canonical;
    try testing.expectError(error.InvalidContext, applyTweak(bad_ctx, t1));

    bad_ctx = ctx0;
    bad_ctx.tweak_acc = scalar_l;
    try testing.expectError(error.InvalidContext, applyTweak(bad_ctx, t1));

    bad_ctx = ctx0;
    bad_ctx.second_key = invalid_elem_negative_lsb;
    try testing.expectError(error.InvalidContext, applyTweak(bad_ctx, t1));
}

test "nonceGen and counterNonceGen transcripts, option sensitivity, and rejections" {
    const sk = testSecretKey(31);
    const pk = try decaf448.derivePublicKey(sk);
    const aggpk = try decaf448.derivePublicKey(testSecretKey(32));
    const digest: schnorr.Digest = fillPattern(32, 17, 5);
    const rand: SessionRand = fillPattern(32, 23, 9);
    const extra = "session-extra-context-v1";

    // Manual transcript cross-check: full options (sk + aggpk + digest + extra_in).
    {
        var np = try nonceGen(rand, pk, .{
            .sk = sk,
            .aggpk = aggpk,
            .digest = digest,
            .extra_in = extra,
        });
        defer np.secnonce.zeroize();

        const mask = hash.expandTagged56(hash.tags.musig_aux, &.{&rand});
        var masked: [56]u8 = undefined;
        for (0..56) |i| masked[i] = sk[i] ^ mask[i];
        var len_be: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_be, @intCast(extra.len), .big);

        const exp_k1 = hash.expandTaggedToScalar(hash.tags.musig_nonce, &.{
            &.{56}, &masked, &pk, &.{1}, &aggpk, &.{1}, &digest, &len_be, extra, &.{0},
        });
        const exp_k2 = hash.expandTaggedToScalar(hash.tags.musig_nonce, &.{
            &.{56}, &masked, &pk, &.{1}, &aggpk, &.{1}, &digest, &len_be, extra, &.{1},
        });
        try testing.expectEqual(exp_k1.toBytes(), np.secnonce.k1);
        try testing.expectEqual(exp_k2.toBytes(), np.secnonce.k2);
        try testing.expectEqual(pk, np.secnonce.pk);
        try testing.expectEqual(decaf448.Element.scalarMulBase(exp_k1).encode(), np.pubnonce[0..56].*);
        try testing.expectEqual(decaf448.Element.scalarMulBase(exp_k2).encode(), np.pubnonce[56..112].*);
    }

    // Manual transcript cross-check: minimal options (all null) and extra_in = "" equivalence.
    {
        var np_null = try nonceGen(rand, pk, .{});
        defer np_null.secnonce.zeroize();
        var np_empty = try nonceGen(rand, pk, .{ .extra_in = &.{} });
        defer np_empty.secnonce.zeroize();
        try testing.expectEqual(np_null.secnonce, np_empty.secnonce);
        try testing.expectEqual(np_null.pubnonce, np_empty.pubnonce);

        const zero_len: [4]u8 = .{ 0, 0, 0, 0 };
        const exp_k1 = hash.expandTaggedToScalar(hash.tags.musig_nonce, &.{
            &.{32}, &rand, &pk, &.{0}, &.{0}, &zero_len, &.{0},
        });
        const exp_k2 = hash.expandTaggedToScalar(hash.tags.musig_nonce, &.{
            &.{32}, &rand, &pk, &.{0}, &.{0}, &zero_len, &.{1},
        });
        try testing.expectEqual(exp_k1.toBytes(), np_null.secnonce.k1);
        try testing.expectEqual(exp_k2.toBytes(), np_null.secnonce.k2);
    }

    // Every optional field perturbs output distinctly.
    var base = try nonceGen(rand, pk, .{});
    defer base.secnonce.zeroize();
    var with_sk = try nonceGen(rand, pk, .{ .sk = sk });
    defer with_sk.secnonce.zeroize();
    var with_agg = try nonceGen(rand, pk, .{ .aggpk = aggpk });
    defer with_agg.secnonce.zeroize();
    var with_dig = try nonceGen(rand, pk, .{ .digest = digest });
    defer with_dig.secnonce.zeroize();
    var with_ext = try nonceGen(rand, pk, .{ .extra_in = extra });
    defer with_ext.secnonce.zeroize();

    const pubnonces = [_]PubNonce{ base.pubnonce, with_sk.pubnonce, with_agg.pubnonce, with_dig.pubnonce, with_ext.pubnonce };
    for (0..pubnonces.len) |i| {
        for (i + 1..pubnonces.len) |j| {
            try testing.expect(!std.mem.eql(u8, &pubnonces[i], &pubnonces[j]));
        }
    }

    // counterNonceGen matches nonceGen([0; 24] || be64(counter), pk, .{ .sk = sk, ... }) byte-for-byte.
    const counters = [_]u64{ 0, 1, 42, 0x0123_4567_89AB_CDEF, std.math.maxInt(u64) };
    var prev_pn: ?PubNonce = null;
    for (counters) |ctr| {
        var ctr_rand: SessionRand = @splat(0);
        std.mem.writeInt(u64, ctr_rand[24..32], ctr, .big);

        var np_ctr = try counterNonceGen(ctr, sk, pk, aggpk, digest, extra);
        defer np_ctr.secnonce.zeroize();
        var np_ref = try nonceGen(ctr_rand, pk, .{
            .sk = sk,
            .aggpk = aggpk,
            .digest = digest,
            .extra_in = extra,
        });
        defer np_ref.secnonce.zeroize();

        try testing.expectEqual(np_ref.secnonce, np_ctr.secnonce);
        try testing.expectEqual(np_ref.pubnonce, np_ctr.pubnonce);
        if (prev_pn) |prev| {
            try testing.expect(!std.mem.eql(u8, &prev, &np_ctr.pubnonce));
        }
        prev_pn = np_ctr.pubnonce;
    }

    // Input validation rejections.
    try testing.expectError(error.InvalidPublicKey, nonceGen(rand, scalar_zero, .{}));
    try testing.expectError(error.InvalidPublicKey, nonceGen(rand, invalid_elem_non_square, .{}));
    try testing.expectError(error.InvalidSecretKey, nonceGen(rand, pk, .{ .sk = scalar_zero }));
    try testing.expectError(error.InvalidSecretKey, nonceGen(rand, pk, .{ .sk = scalar_l }));
    try testing.expectError(error.InvalidPublicKey, nonceGen(rand, pk, .{ .aggpk = scalar_zero }));
    try testing.expectError(error.InvalidPublicKey, nonceGen(rand, pk, .{ .aggpk = invalid_elem_non_canonical }));
    try testing.expectError(error.InvalidSecretKey, counterNonceGen(0, scalar_zero, pk, null, null, null));
    try testing.expectError(error.InvalidPublicKey, counterNonceGen(0, sk, scalar_zero, null, null, null));
}

fn runFullSigningRound(
    sks: []const decaf448.SecretKey,
    pks: []const decaf448.PublicKey,
    tweaks: []const decaf448.Tweak,
    digest: schnorr.Digest,
) !schnorr.Signature {
    std.debug.assert(sks.len == pks.len);
    std.debug.assert(sks.len <= 8);

    var ctx = try keyAgg(pks);
    for (tweaks) |t| {
        ctx = try applyTweak(ctx, t);
    }

    var secnonces: [8]SecNonce = undefined;
    var pubnonces: [8]PubNonce = undefined;
    for (0..sks.len) |i| {
        const rand: SessionRand = fillPattern(32, @intCast(13 + i * 7), @intCast(5 + i * 11));
        const np = try nonceGen(rand, pks[i], .{
            .sk = sks[i],
            .aggpk = ctx.agg_pubkey,
            .digest = digest,
            .extra_in = &.{@intCast(i)},
        });
        secnonces[i] = np.secnonce;
        pubnonces[i] = np.pubnonce;
    }
    defer for (0..sks.len) |i| secnonces[i].zeroize();

    const aggnonce = try nonceAgg(pubnonces[0..sks.len]);
    const session = try sessionInit(ctx, aggnonce, digest);

    var psigs: [8]PartialSignature = undefined;
    for (0..sks.len) |i| {
        psigs[i] = try partialSign(&secnonces[i], sks[i], session);
        // SecNonce must be zeroized immediately after partialSign.
        try testing.expectEqual(@as([56]u8, @splat(0)), secnonces[i].k1);
        try testing.expectEqual(@as([56]u8, @splat(0)), secnonces[i].k2);
        try testing.expectEqual(@as([56]u8, @splat(0)), secnonces[i].pk);
        // Individual partial signature must verify.
        try partialVerify(psigs[i], pubnonces[i], pks[i], session);
    }

    const sig = try partialSigAgg(psigs[0..sks.len], session);
    try schnorr.verify(ctx.agg_pubkey, digest, sig);
    return sig;
}

test "end-to-end n-of-n MuSig2 signing (n = 1, 2, 3, 5) untweaked and multi-tweaked" {
    var all_sks: [5]decaf448.SecretKey = undefined;
    var all_pks: [5]decaf448.PublicKey = undefined;
    for (0..5) |i| {
        all_sks[i] = testSecretKey(@intCast(40 + i));
        all_pks[i] = try decaf448.derivePublicKey(all_sks[i]);
    }

    const digest: schnorr.Digest = fillPattern(32, 37, 19);
    const tweaks = [_]decaf448.Tweak{ testTweak(10), testTweak(20), scalar_zero, testTweak(30) };

    inline for ([_]usize{ 1, 2, 3, 5 }) |n| {
        const sig_untweaked = try runFullSigningRound(all_sks[0..n], all_pks[0..n], &.{}, digest);
        const sig_tweaked = try runFullSigningRound(all_sks[0..n], all_pks[0..n], &tweaks, digest);
        try testing.expect(!std.mem.eql(u8, &sig_untweaked, &sig_tweaked));
    }
}

test "end-to-end duplicate public key signing ([P1,P1,P2], [P1,P2,P2], [P1,P1])" {
    const sk1 = testSecretKey(51);
    const sk2 = testSecretKey(52);
    const pk1 = try decaf448.derivePublicKey(sk1);
    const pk2 = try decaf448.derivePublicKey(sk2);
    const digest: schnorr.Digest = fillPattern(32, 43, 11);
    const tweaks = [_]decaf448.Tweak{ testTweak(7), testTweak(8) };

    // [P1, P1, P2]
    _ = try runFullSigningRound(&.{ sk1, sk1, sk2 }, &.{ pk1, pk1, pk2 }, &.{}, digest);
    _ = try runFullSigningRound(&.{ sk1, sk1, sk2 }, &.{ pk1, pk1, pk2 }, &tweaks, digest);

    // [P1, P2, P2]
    _ = try runFullSigningRound(&.{ sk1, sk2, sk2 }, &.{ pk1, pk2, pk2 }, &.{}, digest);
    _ = try runFullSigningRound(&.{ sk1, sk2, sk2 }, &.{ pk1, pk2, pk2 }, &tweaks, digest);

    // [P1, P1]
    _ = try runFullSigningRound(&.{ sk1, sk1 }, &.{ pk1, pk1 }, &.{}, digest);
    _ = try runFullSigningRound(&.{ sk1, sk1 }, &.{ pk1, pk1 }, &tweaks, digest);
}

test "SecNonce unconditional zeroization, reuse rejection, and public-key binding" {
    const sk1 = testSecretKey(61);
    const sk2 = testSecretKey(62);
    const pk1 = try decaf448.derivePublicKey(sk1);
    const pk2 = try decaf448.derivePublicKey(sk2);
    const digest: schnorr.Digest = fillPattern(32, 59, 3);

    const ctx = try keyAgg(&.{ pk1, pk2 });
    const np1 = try nonceGen(fillPattern(32, 11, 1), pk1, .{ .sk = sk1 });
    var sn2 = (try nonceGen(fillPattern(32, 13, 2), pk2, .{ .sk = sk2 })).secnonce;
    defer sn2.zeroize();
    const pn2 = (try nonceGen(fillPattern(32, 13, 2), pk2, .{ .sk = sk2 })).pubnonce;
    const aggnonce = try nonceAgg(&.{ np1.pubnonce, pn2 });
    const session = try sessionInit(ctx, aggnonce, digest);

    // 1. Success path wipes secnonce; second call fails immediately with InvalidNonce.
    var sn_reuse = np1.secnonce;
    _ = try partialSign(&sn_reuse, sk1, session);
    try testing.expectEqual(@as([56]u8, @splat(0)), sn_reuse.k1);
    try testing.expectEqual(@as([56]u8, @splat(0)), sn_reuse.k2);
    try testing.expectEqual(@as([56]u8, @splat(0)), sn_reuse.pk);
    try testing.expectError(error.InvalidNonce, partialSign(&sn_reuse, sk1, session));

    // 2. Wrong sk (secnonce.pk mismatch) fails with InvalidNonce AND wipes secnonce.
    var sn_wrong_sk = np1.secnonce;
    try testing.expectError(error.InvalidNonce, partialSign(&sn_wrong_sk, sk2, session));
    try testing.expectEqual(@as([56]u8, @splat(0)), sn_wrong_sk.k1);
    try testing.expectEqual(@as([56]u8, @splat(0)), sn_wrong_sk.k2);
    try testing.expectEqual(@as([56]u8, @splat(0)), sn_wrong_sk.pk);

    // 3. Invalid sk fails with InvalidSecretKey AND wipes secnonce.
    var sn_bad_sk = np1.secnonce;
    try testing.expectError(error.InvalidSecretKey, partialSign(&sn_bad_sk, scalar_zero, session));
    try testing.expectEqual(@as([56]u8, @splat(0)), sn_bad_sk.k1);
    try testing.expectEqual(@as([56]u8, @splat(0)), sn_bad_sk.k2);

    // 4. Invalid session fails with InvalidContext AND wipes secnonce.
    var bad_session = session;
    bad_session.challenge = scalar_l;
    var sn_bad_sess = np1.secnonce;
    try testing.expectError(error.InvalidContext, partialSign(&sn_bad_sess, sk1, bad_session));
    try testing.expectEqual(@as([56]u8, @splat(0)), sn_bad_sess.k1);
    try testing.expectEqual(@as([56]u8, @splat(0)), sn_bad_sess.k2);

    // 5. Non-canonical or zero k1/k2 fails with InvalidNonce AND wipes secnonce.
    var sn_bad_k1 = np1.secnonce;
    sn_bad_k1.k1 = scalar_l;
    try testing.expectError(error.InvalidNonce, partialSign(&sn_bad_k1, sk1, session));
    try testing.expectEqual(@as([56]u8, @splat(0)), sn_bad_k1.k2);

    var sn_bad_k2 = np1.secnonce;
    sn_bad_k2.k2 = scalar_zero;
    try testing.expectError(error.InvalidNonce, partialSign(&sn_bad_k2, sk1, session));
    try testing.expectEqual(@as([56]u8, @splat(0)), sn_bad_k2.k1);

    // 6. Identity or non-canonical secnonce.pk fails with InvalidNonce AND wipes secnonce.
    for ([_]decaf448.PublicKey{ scalar_zero, invalid_elem_non_canonical }) |bad_sn_pk| {
        var sn_bad_pk = np1.secnonce;
        sn_bad_pk.pk = bad_sn_pk;
        try testing.expectError(error.InvalidNonce, partialSign(&sn_bad_pk, sk1, session));
        try testing.expectEqual(@as([56]u8, @splat(0)), sn_bad_pk.k1);
        try testing.expectEqual(@as([56]u8, @splat(0)), sn_bad_pk.k2);
        try testing.expectEqual(@as([56]u8, @splat(0)), sn_bad_pk.pk);
    }
}

test "infinity nonce handling: PubNonce rejections, AggNonce cancellation, R = G fallback" {
    const sk1 = testSecretKey(71);
    const sk2 = testSecretKey(72);
    const pk1 = try decaf448.derivePublicKey(sk1);
    const pk2 = try decaf448.derivePublicKey(sk2);
    const digest: schnorr.Digest = fillPattern(32, 67, 13);
    const ctx = try keyAgg(&.{ pk1, pk2 });

    var np1 = try nonceGen(fillPattern(32, 31, 7), pk1, .{ .sk = sk1 });
    defer np1.secnonce.zeroize();

    // 1. nonceAgg rejects empty slices and identity/non-canonical PubNonce components.
    try testing.expectError(error.InvalidSignerCount, nonceAgg(&.{}));

    var id_r1_pn = np1.pubnonce;
    id_r1_pn[0..56].* = scalar_zero;
    try testing.expectError(error.InvalidNonce, nonceAgg(&.{id_r1_pn}));
    try testing.expectError(error.InvalidNonce, nonceAgg(&.{ np1.pubnonce, id_r1_pn }));

    var id_r2_pn = np1.pubnonce;
    id_r2_pn[56..112].* = scalar_zero;
    try testing.expectError(error.InvalidNonce, nonceAgg(&.{id_r2_pn}));

    var bad_r1_pn = np1.pubnonce;
    bad_r1_pn[0..56].* = invalid_elem_non_canonical;
    try testing.expectError(error.InvalidNonce, nonceAgg(&.{bad_r1_pn}));

    var bad_r2_pn = np1.pubnonce;
    bad_r2_pn[56..112].* = invalid_elem_negative_lsb;
    try testing.expectError(error.InvalidNonce, nonceAgg(&.{bad_r2_pn}));

    // Construct exact negated scalars (-k1, -k2) for Signer 2.
    const k1_s = try decaf448.Scalar.fromBytesCanonical(np1.secnonce.k1);
    const k2_s = try decaf448.Scalar.fromBytesCanonical(np1.secnonce.k2);
    const neg_k1 = k1_s.neg();
    const neg_k2 = k2_s.neg();

    var opp_pn: PubNonce = undefined;
    opp_pn[0..56].* = decaf448.Element.scalarMulBase(neg_k1).encode();
    opp_pn[56..112].* = decaf448.Element.scalarMulBase(neg_k2).encode();

    // 2. Full cancellation: (R1, R2) + (-R1, -R2) -> AggNonce == [0; 112], sessionInit sets R = G.
    const zero_aggnonce = try nonceAgg(&.{ np1.pubnonce, opp_pn });
    try testing.expectEqual(@as(AggNonce, @splat(0)), zero_aggnonce);

    const inf_session = try sessionInit(ctx, zero_aggnonce, digest);
    try testing.expectEqual(decaf448.Element.generator.encode(), inf_session.final_nonce);

    // Individual partial signing and partial verification still succeed under R = G fallback.
    var sn1_inf = np1.secnonce;
    var sn2_inf: SecNonce = .{ .k1 = neg_k1.toBytes(), .k2 = neg_k2.toBytes(), .pk = pk2 };
    defer sn1_inf.zeroize();
    defer sn2_inf.zeroize();
    const psig1_inf = try partialSign(&sn1_inf, sk1, inf_session);
    const psig2_inf = try partialSign(&sn2_inf, sk2, inf_session);
    try partialVerify(psig1_inf, np1.pubnonce, pk1, inf_session);
    try partialVerify(psig2_inf, opp_pn, pk2, inf_session);

    // 3. Partial cancellation: R1_agg == I, R2_agg != I -> full signature verifies!
    {
        const k2_other = try decaf448.Scalar.fromBytesCanonical(testTweak(91));
        var pn2_r1_cancel: PubNonce = undefined;
        pn2_r1_cancel[0..56].* = decaf448.Element.scalarMulBase(neg_k1).encode();
        pn2_r1_cancel[56..112].* = decaf448.Element.scalarMulBase(k2_other).encode();

        const agg_r1_zero = try nonceAgg(&.{ np1.pubnonce, pn2_r1_cancel });
        try testing.expectEqual(scalar_zero, agg_r1_zero[0..56].*);
        try testing.expect(!std.mem.eql(u8, &scalar_zero, agg_r1_zero[56..112]));

        const sess = try sessionInit(ctx, agg_r1_zero, digest);
        var s1 = np1.secnonce;
        var s2: SecNonce = .{ .k1 = neg_k1.toBytes(), .k2 = k2_other.toBytes(), .pk = pk2 };
        defer s1.zeroize();
        defer s2.zeroize();
        const ps1 = try partialSign(&s1, sk1, sess);
        const ps2 = try partialSign(&s2, sk2, sess);
        try partialVerify(ps1, np1.pubnonce, pk1, sess);
        try partialVerify(ps2, pn2_r1_cancel, pk2, sess);
        const sig = try partialSigAgg(&.{ ps1, ps2 }, sess);
        try schnorr.verify(ctx.agg_pubkey, digest, sig);
    }

    // 4. Partial cancellation: R1_agg != I, R2_agg == I -> full signature verifies!
    {
        const k1_other = try decaf448.Scalar.fromBytesCanonical(testTweak(92));
        var pn2_r2_cancel: PubNonce = undefined;
        pn2_r2_cancel[0..56].* = decaf448.Element.scalarMulBase(k1_other).encode();
        pn2_r2_cancel[56..112].* = decaf448.Element.scalarMulBase(neg_k2).encode();

        const agg_r2_zero = try nonceAgg(&.{ np1.pubnonce, pn2_r2_cancel });
        try testing.expect(!std.mem.eql(u8, &scalar_zero, agg_r2_zero[0..56]));
        try testing.expectEqual(scalar_zero, agg_r2_zero[56..112].*);

        const sess = try sessionInit(ctx, agg_r2_zero, digest);
        var s1 = np1.secnonce;
        var s2: SecNonce = .{ .k1 = k1_other.toBytes(), .k2 = neg_k2.toBytes(), .pk = pk2 };
        defer s1.zeroize();
        defer s2.zeroize();
        const ps1 = try partialSign(&s1, sk1, sess);
        const ps2 = try partialSign(&s2, sk2, sess);
        try partialVerify(ps1, np1.pubnonce, pk1, sess);
        try partialVerify(ps2, pn2_r2_cancel, pk2, sess);
        const sig = try partialSigAgg(&.{ ps1, ps2 }, sess);
        try schnorr.verify(ctx.agg_pubkey, digest, sig);
    }

    // 5. sessionInit rejects non-canonical aggnonce and invalid KeyAggContext.
    var bad_agg = zero_aggnonce;
    bad_agg[0..56].* = field_p;
    try testing.expectError(error.InvalidNonce, sessionInit(ctx, bad_agg, digest));

    bad_agg = zero_aggnonce;
    bad_agg[56..112].* = invalid_elem_non_square;
    try testing.expectError(error.InvalidNonce, sessionInit(ctx, bad_agg, digest));

    var bad_ctx = ctx;
    bad_ctx.agg_pubkey = scalar_zero;
    try testing.expectError(error.InvalidContext, sessionInit(bad_ctx, zero_aggnonce, digest));
}

test "partialVerify identifiable aborts and partialSigAgg error boundaries" {
    const sk1 = testSecretKey(81);
    const sk2 = testSecretKey(82);
    const pk1 = try decaf448.derivePublicKey(sk1);
    const pk2 = try decaf448.derivePublicKey(sk2);
    const digest: schnorr.Digest = fillPattern(32, 73, 17);

    const ctx = try keyAgg(&.{ pk1, pk2 });
    var np1 = try nonceGen(fillPattern(32, 19, 1), pk1, .{ .sk = sk1 });
    var np2 = try nonceGen(fillPattern(32, 23, 2), pk2, .{ .sk = sk2 });
    defer np1.secnonce.zeroize();
    defer np2.secnonce.zeroize();

    const aggnonce = try nonceAgg(&.{ np1.pubnonce, np2.pubnonce });
    const session = try sessionInit(ctx, aggnonce, digest);
    const psig1 = try partialSign(&np1.secnonce, sk1, session);
    const psig2 = try partialSign(&np2.secnonce, sk2, session);

    try partialVerify(psig1, np1.pubnonce, pk1, session);
    try partialVerify(psig2, np2.pubnonce, pk2, session);

    // Corrupted canonical psig -> VerificationFailed (identifies blame cleanly).
    var flipped_psig1 = psig1;
    flipped_psig1[0] ^= 0x01;
    try testing.expectError(error.VerificationFailed, partialVerify(flipped_psig1, np1.pubnonce, pk1, session));
    try partialVerify(psig2, np2.pubnonce, pk2, session);

    // Non-canonical psig >= l -> InvalidPartialSig.
    for ([_]PartialSignature{ scalar_l, scalar_l_plus_1, all_ff }) |bad_psig| {
        try testing.expectError(error.InvalidPartialSig, partialVerify(bad_psig, np1.pubnonce, pk1, session));
        try testing.expectError(error.InvalidPartialSig, partialSigAgg(&.{ psig1, bad_psig }, session));
    }

    // Swapped pubnonce or wrong pk -> VerificationFailed.
    try testing.expectError(error.VerificationFailed, partialVerify(psig1, np2.pubnonce, pk1, session));
    try testing.expectError(error.VerificationFailed, partialVerify(psig1, np1.pubnonce, pk2, session));

    // Identity or non-canonical pubnonce / pk -> InvalidNonce / InvalidPublicKey.
    var zero_r1_pn = np1.pubnonce;
    zero_r1_pn[0..56].* = scalar_zero;
    try testing.expectError(error.InvalidNonce, partialVerify(psig1, zero_r1_pn, pk1, session));
    var zero_r2_pn = np1.pubnonce;
    zero_r2_pn[56..112].* = scalar_zero;
    try testing.expectError(error.InvalidNonce, partialVerify(psig1, zero_r2_pn, pk1, session));
    try testing.expectError(error.InvalidPublicKey, partialVerify(psig1, np1.pubnonce, scalar_zero, session));
    try testing.expectError(error.InvalidPublicKey, partialVerify(psig1, np1.pubnonce, invalid_elem_non_square, session));

    // Tampered session: canonical bit flip -> VerificationFailed; non-canonical -> InvalidContext.
    var bad_sess_canon = session;
    bad_sess_canon.challenge[0] ^= 0x01;
    try testing.expectError(error.VerificationFailed, partialVerify(psig1, np1.pubnonce, pk1, bad_sess_canon));

    var bad_sess_nc = session;
    bad_sess_nc.nonce_coeff = scalar_l;
    try testing.expectError(error.InvalidContext, partialVerify(psig1, np1.pubnonce, pk1, bad_sess_nc));
    try testing.expectError(error.InvalidContext, partialSigAgg(&.{ psig1, psig2 }, bad_sess_nc));

    var bad_sess_r = session;
    bad_sess_r.final_nonce = scalar_zero;
    try testing.expectError(error.InvalidContext, partialVerify(psig1, np1.pubnonce, pk1, bad_sess_r));
    try testing.expectError(error.InvalidContext, partialSigAgg(&.{ psig1, psig2 }, bad_sess_r));

    // Empty psigs -> InvalidSignerCount.
    try testing.expectError(error.InvalidSignerCount, partialSigAgg(&.{}, session));
}

test "deterministicSign transcript, null == zero aux_rand, multi-signer, and identity aggothernonce" {
    const sk1 = testSecretKey(91);
    const sk2 = testSecretKey(92);
    const sk3 = testSecretKey(93);
    const pk1 = try decaf448.derivePublicKey(sk1);
    const pk2 = try decaf448.derivePublicKey(sk2);
    const pk3 = try decaf448.derivePublicKey(sk3);
    const digest: schnorr.Digest = fillPattern(32, 83, 21);

    const pks = [_]decaf448.PublicKey{ pk1, pk2, pk3 };
    const tw55 = testTweak(55);
    const tweaks = [_]decaf448.Tweak{tw55};
    const ctx0 = try keyAgg(&pks);
    const ctx = try applyTweak(ctx0, tw55);

    // Signers 1 & 2 generate normal nonces and aggregate aggothernonce.
    var np1 = try nonceGen(fillPattern(32, 29, 3), pk1, .{ .sk = sk1 });
    var np2 = try nonceGen(fillPattern(32, 31, 5), pk2, .{ .sk = sk2 });
    defer np1.secnonce.zeroize();
    defer np2.secnonce.zeroize();
    const agg_other = try nonceAgg(&.{ np1.pubnonce, np2.pubnonce });

    // Signer 3 runs deterministicSign with null vs zero aux_rand vs non-zero aux_rand.
    const zero_aux: schnorr.AuxRand = @splat(0);
    const non_zero_aux: schnorr.AuxRand = fillPattern(32, 47, 13);
    const res_null = try deterministicSign(sk3, agg_other, &pks, &tweaks, digest, null);
    const res_zero = try deterministicSign(sk3, agg_other, &pks, &tweaks, digest, zero_aux);
    const res_hedged = try deterministicSign(sk3, agg_other, &pks, &tweaks, digest, non_zero_aux);

    try testing.expectEqual(res_null, res_zero);
    try testing.expect(!std.mem.eql(u8, &res_null.pubnonce, &res_hedged.pubnonce));
    try testing.expect(!std.mem.eql(u8, &res_null.partial_sig, &res_hedged.partial_sig));

    // Cross-check deterministicSign manual transcript against hash primitives.
    {
        const mask = hash.expandTagged56(hash.tags.musig_aux, &.{&non_zero_aux});
        var masked_sk: [56]u8 = undefined;
        for (0..56) |i| masked_sk[i] = sk3[i] ^ mask[i];
        const exp_k1 = hash.expandTaggedToScalar(
            hash.tags.musig_det_nonce,
            &.{ &masked_sk, &agg_other, &ctx.agg_pubkey, &digest, &.{0} },
        );
        const exp_k2 = hash.expandTaggedToScalar(
            hash.tags.musig_det_nonce,
            &.{ &masked_sk, &agg_other, &ctx.agg_pubkey, &digest, &.{1} },
        );
        try testing.expectEqual(decaf448.Element.scalarMulBase(exp_k1).encode(), res_hedged.pubnonce[0..56].*);
        try testing.expectEqual(decaf448.Element.scalarMulBase(exp_k2).encode(), res_hedged.pubnonce[56..112].*);
    }

    // Complete 3-of-3 signing session with both deterministic and hedged last signer.
    for ([_]DeterministicSignResult{ res_null, res_hedged }) |res3| {
        const aggnonce = try nonceAgg(&.{ np1.pubnonce, np2.pubnonce, res3.pubnonce });
        const session = try sessionInit(ctx, aggnonce, digest);

        var sn1 = np1.secnonce;
        var sn2 = np2.secnonce;
        defer sn1.zeroize();
        defer sn2.zeroize();
        const psig1 = try partialSign(&sn1, sk1, session);
        const psig2 = try partialSign(&sn2, sk2, session);

        try partialVerify(psig1, np1.pubnonce, pk1, session);
        try partialVerify(psig2, np2.pubnonce, pk2, session);
        try partialVerify(res3.partial_sig, res3.pubnonce, pk3, session);

        const sig = try partialSigAgg(&.{ psig1, psig2, res3.partial_sig }, session);
        try schnorr.verify(ctx.agg_pubkey, digest, sig);
    }

    // All-zero identity aggothernonce (opposite nonces from Signers 1 & 2) succeeds end-to-end!
    {
        const k1_s = try decaf448.Scalar.fromBytesCanonical(np1.secnonce.k1);
        const k2_s = try decaf448.Scalar.fromBytesCanonical(np1.secnonce.k2);
        var sn2_opp: SecNonce = .{ .k1 = k1_s.neg().toBytes(), .k2 = k2_s.neg().toBytes(), .pk = pk2 };
        defer sn2_opp.zeroize();
        var pn2_opp: PubNonce = undefined;
        pn2_opp[0..56].* = decaf448.Element.scalarMulBase(k1_s.neg()).encode();
        pn2_opp[56..112].* = decaf448.Element.scalarMulBase(k2_s.neg()).encode();

        const id_agg_other = try nonceAgg(&.{ np1.pubnonce, pn2_opp });
        try testing.expectEqual(@as(AggNonce, @splat(0)), id_agg_other);

        const res3 = try deterministicSign(sk3, id_agg_other, &pks, &tweaks, digest, null);
        const aggnonce = try nonceAgg(&.{ np1.pubnonce, pn2_opp, res3.pubnonce });
        try testing.expectEqual(res3.pubnonce, aggnonce);
        const session = try sessionInit(ctx, aggnonce, digest);

        var sn1 = np1.secnonce;
        defer sn1.zeroize();
        const psig1 = try partialSign(&sn1, sk1, session);
        const psig2 = try partialSign(&sn2_opp, sk2, session);

        try partialVerify(psig1, np1.pubnonce, pk1, session);
        try partialVerify(psig2, pn2_opp, pk2, session);
        try partialVerify(res3.partial_sig, res3.pubnonce, pk3, session);

        const sig = try partialSigAgg(&.{ psig1, psig2, res3.partial_sig }, session);
        try schnorr.verify(ctx.agg_pubkey, digest, sig);
    }

    // Single-signer (u = 1) deterministicSign with all-zero aggothernonce (tweaked & untweaked).
    {
        const tw66 = testTweak(66);
        const ctx_single = try applyTweak(try keyAgg(&.{pk1}), tw66);
        const res1 = try deterministicSign(sk1, @splat(0), &.{pk1}, &.{tw66}, digest, null);
        const sess1 = try sessionInit(ctx_single, res1.pubnonce, digest);
        try partialVerify(res1.partial_sig, res1.pubnonce, pk1, sess1);
        const sig1 = try partialSigAgg(&.{res1.partial_sig}, sess1);
        try schnorr.verify(ctx_single.agg_pubkey, digest, sig1);

        const ctx_untweaked = try keyAgg(&.{pk1});
        const res_untweaked = try deterministicSign(sk1, @splat(0), &.{pk1}, &.{}, digest, null);
        const sess_untweaked = try sessionInit(ctx_untweaked, res_untweaked.pubnonce, digest);
        try partialVerify(res_untweaked.partial_sig, res_untweaked.pubnonce, pk1, sess_untweaked);
        const sig_untweaked = try partialSigAgg(&.{res_untweaked.partial_sig}, sess_untweaked);
        try schnorr.verify(ctx_untweaked.agg_pubkey, digest, sig_untweaked);
    }

    // Distinct pubkey orderings or tweaks produce distinct deterministic nonces (no context-forgery surface).
    {
        const pks_reordered = [_]decaf448.PublicKey{ pk2, pk1, pk3 };
        const res_reordered = try deterministicSign(sk3, agg_other, &pks_reordered, &tweaks, digest, null);
        try testing.expect(!std.mem.eql(u8, &res_null.pubnonce, &res_reordered.pubnonce));
        try testing.expect(!std.mem.eql(u8, &res_null.partial_sig, &res_reordered.partial_sig));

        const res_untweaked = try deterministicSign(sk3, agg_other, &pks, &.{}, digest, null);
        try testing.expect(!std.mem.eql(u8, &res_null.pubnonce, &res_untweaked.pubnonce));
    }

    // Error rejections in deterministicSign (invalid sk, non-member sk, empty/invalid pubkeys, invalid/cancelling tweaks, invalid aggothernonce).
    try testing.expectError(error.InvalidSecretKey, deterministicSign(scalar_zero, agg_other, &pks, &tweaks, digest, null));
    try testing.expectError(error.InvalidSecretKey, deterministicSign(scalar_l, agg_other, &pks, &tweaks, digest, null));
    try testing.expectError(error.InvalidSecretKey, deterministicSign(sk3, agg_other, &.{ pk1, pk2 }, &tweaks, digest, null));
    try testing.expectError(error.InvalidSignerCount, deterministicSign(sk3, agg_other, &.{}, &tweaks, digest, null));
    try testing.expectError(error.InvalidPublicKey, deterministicSign(sk3, agg_other, &.{ scalar_zero, pk3 }, &tweaks, digest, null));
    try testing.expectError(error.InvalidPublicKey, deterministicSign(sk3, agg_other, &.{ invalid_elem_non_square, pk3 }, &tweaks, digest, null));
    try testing.expectError(error.InvalidTweak, deterministicSign(sk3, agg_other, &pks, &.{scalar_l}, digest, null));
    {
        const single_ctx = try keyAgg(&.{pk1});
        const a1 = keyAggCoeff(&single_ctx, &pk1);
        const s1 = try decaf448.Scalar.fromBytesCanonical(sk1);
        const cancel_tweak = a1.mul(s1).neg().toBytes();
        try testing.expectError(error.DerivationFailed, deterministicSign(sk1, @splat(0), &.{pk1}, &.{cancel_tweak}, digest, null));
    }
    var bad_other = agg_other;
    bad_other[0..56].* = invalid_elem_non_canonical;
    try testing.expectError(error.InvalidNonce, deterministicSign(sk3, bad_other, &pks, &tweaks, digest, null));
    bad_other = agg_other;
    bad_other[56..112].* = invalid_elem_negative_lsb;
    try testing.expectError(error.InvalidNonce, deterministicSign(sk3, bad_other, &pks, &tweaks, digest, null));
}

test "64-bit upper length guards reject > maxInt(u32) slices before dereferencing" {
    if (@sizeOf(usize) <= 4) return;

    const over_u32: usize = @as(usize, std.math.maxInt(u32)) + 1;
    const sk = testSecretKey(120);
    const pk = try decaf448.derivePublicKey(sk);
    const rand: SessionRand = fillPattern(32, 17, 3);

    var dummy_pk: [1]decaf448.PublicKey = .{pk};
    const huge_pks_mut: []decaf448.PublicKey = dummy_pk[0..1].ptr[0..over_u32];
    const huge_pks: []const decaf448.PublicKey = huge_pks_mut;
    try testing.expectError(error.InvalidSignerCount, sortPubkeys(huge_pks_mut));
    try testing.expectError(error.InvalidSignerCount, keyAgg(huge_pks));

    const dummy_pn: [1]PubNonce = .{@splat(0)};
    const huge_pns: []const PubNonce = dummy_pn[0..1].ptr[0..over_u32];
    try testing.expectError(error.InvalidSignerCount, nonceAgg(huge_pns));

    const ctx = try keyAgg(&.{pk});
    const sess = try sessionInit(ctx, @splat(0), fillPattern(32, 23, 5));
    const dummy_psig: [1]PartialSignature = .{@splat(0)};
    const huge_psigs: []const PartialSignature = dummy_psig[0..1].ptr[0..over_u32];
    try testing.expectError(error.InvalidSignerCount, partialSigAgg(huge_psigs, sess));

    const dummy_extra: [1]u8 = .{0};
    const huge_extra: []const u8 = dummy_extra[0..1].ptr[0..over_u32];
    try testing.expectError(error.InvalidExtraInput, nonceGen(rand, pk, .{ .extra_in = huge_extra }));
    try testing.expectError(error.InvalidExtraInput, counterNonceGen(0, sk, pk, null, null, huge_extra));

    const dummy_tw: [1]decaf448.Tweak = .{@splat(0)};
    const huge_tweaks: []const decaf448.Tweak = dummy_tw[0..1].ptr[0..over_u32];
    try testing.expectError(error.InvalidSignerCount, deterministicSign(sk, @splat(0), huge_pks, &.{}, fillPattern(32, 23, 5), null));
    try testing.expectError(error.InvalidTweak, deterministicSign(sk, @splat(0), &.{pk}, huge_tweaks, fillPattern(32, 23, 5), null));
}

test "constant-time taint check across nonceGen, counterNonceGen, partialSign, and deterministicSign" {
    const ts = std.crypto.timing_safe;

    var sk1 = testSecretKey(101);
    var sk2 = testSecretKey(102);
    var sk3 = testSecretKey(103);
    const pk1 = try decaf448.derivePublicKey(sk1);
    const pk2 = try decaf448.derivePublicKey(sk2);
    const pk3 = try decaf448.derivePublicKey(sk3);
    const digest: schnorr.Digest = fillPattern(32, 97, 29);
    const pks = [_]decaf448.PublicKey{ pk1, pk2, pk3 };
    const tw77 = testTweak(77);
    const tweaks = [_]decaf448.Tweak{tw77};
    const ctx = try applyTweak(try keyAgg(&pks), tw77);

    var rand1: SessionRand = fillPattern(32, 53, 11);
    var aux3: schnorr.AuxRand = fillPattern(32, 71, 17);

    // Reference outputs computed prior to classifying secret inputs.
    var ref_np1 = try nonceGen(rand1, pk1, .{ .sk = sk1, .aggpk = ctx.agg_pubkey, .digest = digest });
    var ref_np2 = try counterNonceGen(7, sk2, pk2, ctx.agg_pubkey, digest, "ctr");
    const ref_agg_other = try nonceAgg(&.{ ref_np1.pubnonce, ref_np2.pubnonce });
    const ref_det3 = try deterministicSign(sk3, ref_agg_other, &pks, &tweaks, digest, aux3);
    const ref_aggnonce = try nonceAgg(&.{ ref_np1.pubnonce, ref_np2.pubnonce, ref_det3.pubnonce });
    const ref_session = try sessionInit(ctx, ref_aggnonce, digest);
    const ref_psig1 = try partialSign(&ref_np1.secnonce, sk1, ref_session);
    const ref_psig2 = try partialSign(&ref_np2.secnonce, sk2, ref_session);
    const ref_sig = try partialSigAgg(&.{ ref_psig1, ref_psig2, ref_det3.partial_sig }, ref_session);
    try schnorr.verify(ctx.agg_pubkey, digest, ref_sig);

    // Classify secret keys, session randomness, and auxiliary randomness.
    ts.classify(&sk1);
    ts.classify(&sk2);
    ts.classify(&sk3);
    ts.classify(&rand1);
    ts.classify(&aux3);

    var np1 = try nonceGen(rand1, pk1, .{ .sk = sk1, .aggpk = ctx.agg_pubkey, .digest = digest });
    defer np1.secnonce.zeroize();
    var np2 = try counterNonceGen(7, sk2, pk2, ctx.agg_pubkey, digest, "ctr");
    defer np2.secnonce.zeroize();

    // Declassify public nonces (public network messages) before public aggregation.
    ts.declassify(&np1.pubnonce);
    ts.declassify(&np2.pubnonce);

    const agg_other = try nonceAgg(&.{ np1.pubnonce, np2.pubnonce });
    var det3 = try deterministicSign(sk3, agg_other, &pks, &tweaks, digest, aux3);
    ts.declassify(&det3.pubnonce);
    ts.declassify(&det3.partial_sig);

    const aggnonce = try nonceAgg(&.{ np1.pubnonce, np2.pubnonce, det3.pubnonce });
    const session = try sessionInit(ctx, aggnonce, digest);

    // Keep secnonce k1/k2 classified during partialSign.
    ts.classify(&np1.secnonce.k1);
    ts.classify(&np1.secnonce.k2);
    ts.classify(&np2.secnonce.k1);
    ts.classify(&np2.secnonce.k2);

    var psig1 = try partialSign(&np1.secnonce, sk1, session);
    var psig2 = try partialSign(&np2.secnonce, sk2, session);

    // Declassify outputs and inputs prior to assertions and verification.
    ts.declassify(&psig1);
    ts.declassify(&psig2);
    ts.declassify(&sk1);
    ts.declassify(&sk2);
    ts.declassify(&sk3);
    ts.declassify(&rand1);
    ts.declassify(&aux3);
    ts.declassify(std.mem.asBytes(&np1.secnonce));
    ts.declassify(std.mem.asBytes(&np2.secnonce));

    try testing.expectEqual(ref_psig1, psig1);
    try testing.expectEqual(ref_psig2, psig2);
    try testing.expectEqual(ref_det3, det3);

    const sig = try partialSigAgg(&.{ psig1, psig2, det3.partial_sig }, session);
    try testing.expectEqual(ref_sig, sig);
    try schnorr.verify(ctx.agg_pubkey, digest, sig);
}
