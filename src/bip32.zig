//! HMAC-SHA256 BIP-32-like hierarchical deterministic key derivation over
//! RFC 9496 Decaf448 (`decaf448.zig`).
//!
//! Protocol transcripts (all domain tags defined in `hash.zig`):
//! - Master derivation from `seed` (`seed.len >= MIN_SEED_LEN`):
//!   - `PRK = HMAC-SHA256("decaf448/bip32/master", seed)`
//!   - `sk  = expandHmacToScalar(PRK, "decaf448/bip32/tweak")` (112-byte
//!     counter-mode expansion reduced mod `l`; zero rejected as `DerivationFailed`)
//!   - `cc  = HMAC-SHA256(PRK, "decaf448/bip32/chain" || 0x01)`
//! - Child derivation at 32-bit big-endian `index`:
//!   - Hardened (`index >= HARDENED_BIT`):
//!     `PRK = HMAC-SHA256(parent.chain_code, 0x00 || parent.seckey || be32(index))`
//!   - Non-hardened (`index < HARDENED_BIT`):
//!     `PRK = HMAC-SHA256(parent.chain_code, 0x01 || pk || be32(index))`
//!   - `tweak    = expandHmacToScalar(PRK, "decaf448/bip32/tweak")`
//!   - `child_cc = HMAC-SHA256(PRK, "decaf448/bip32/chain" || 0x01)`
//!   - `child_sk = (parent.seckey + tweak) mod l` (`decaf448.tweakAddSecret`)
//!   - `child_pk = parent.pubkey + tweak * G` (`decaf448.tweakAddPublic`)
//!
//! Homomorphism & security invariants:
//! - For every valid `xprv` and non-hardened `index < HARDENED_BIT`,
//!   `toExtendedPublic(deriveChildSecret(xprv, index))` equals
//!   `deriveChildPublic(toExtendedPublic(xprv), index)` byte-for-byte
//!   (both `pubkey` and `chain_code`).
//! - Zero-key or identity-point cancellation maps cleanly to `error.DerivationFailed`.
//! - Pure freestanding Zig (no libc, no allocator); every stack temporary holding
//!   secret material (`PRK`, `sk_scalar`, `tweak`, `tweak_bytes`) is wiped via
//!   `defer` (`std.crypto.secureZero` / `Scalar.zeroize`) on all exit paths.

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

/// 32-byte BIP-32 chain code entropy bound to an extended key.
pub const ChainCode = [32]u8;

/// Extended private key pairing a canonical Decaf448 secret key with a chain code.
pub const ExtendedSecretKey = struct {
    seckey: decaf448.SecretKey,
    chain_code: ChainCode,
};

/// Extended public key pairing a canonical Decaf448 public key with a chain code.
pub const ExtendedPublicKey = struct {
    pubkey: decaf448.PublicKey,
    chain_code: ChainCode,
};

/// Result of non-hardened child public derivation pairing the derived extended
/// public key (`xpub`) with its intermediate canonical additive `tweak` scalar.
///
/// The returned `tweak` satisfies `decaf448.tweakAddPublic(parent.pubkey, tweak) == xpub.pubkey`
/// and can be supplied directly to MuSig2 aggregate key tweaking (`applyTweak`).
pub const DerivedPublicChild = struct {
    xpub: ExtendedPublicKey,
    tweak: decaf448.Tweak,
};

/// Bit 31 mask distinguishing hardened child indices (`>= 0x8000_0000`) from
/// non-hardened child indices (`< 0x8000_0000`).
pub const HARDENED_BIT: u32 = 0x8000_0000;

/// Minimum permitted master seed length in bytes. Callers supply the entropy.
pub const MIN_SEED_LEN: usize = 16;

const HARDENED_PREFIX: [1]u8 = .{0x00};
const NORMAL_PREFIX: [1]u8 = .{0x01};
const CHAIN_COUNTER: [1]u8 = .{0x01};

/// Derives a master extended secret key (`xprv`) from a caller-provided `seed`.
///
/// Transcript:
/// - `PRK = HMAC-SHA256(tags.bip32_master, seed)`
/// - `seckey = expandHmacToScalar(PRK, tags.bip32_tweak)`
/// - `chain_code = HMAC-SHA256(PRK, tags.bip32_chain || 0x01)`
///
/// Returns `error.InvalidSeed` if `seed.len < MIN_SEED_LEN` (16 bytes), or
/// `error.DerivationFailed` if the derived scalar reduces to zero. Wipes `PRK`
/// and intermediate scalar limbs on all exit paths.
pub fn masterFromSeed(seed: []const u8) Error!ExtendedSecretKey {
    if (seed.len < MIN_SEED_LEN) return error.InvalidSeed;

    var prk = hash.hmacSha256(hash.tags.bip32_master, &.{seed});
    defer std.crypto.secureZero(u8, &prk);

    var sk_scalar = hash.expandHmacToScalar(prk, hash.tags.bip32_tweak);
    defer sk_scalar.zeroize();
    if (sk_scalar.isZero()) return error.DerivationFailed;

    const cc = hash.hmacSha256(&prk, &.{ hash.tags.bip32_chain, &CHAIN_COUNTER });
    return .{
        .seckey = sk_scalar.toBytes(),
        .chain_code = cc,
    };
}

/// Extracts the extended public key (`xpub`) corresponding to `xprv`, preserving
/// `xprv.chain_code` unchanged.
///
/// Returns `error.InvalidSecretKey` if `xprv.seckey` is zero or `>= l`.
pub fn toExtendedPublic(xprv: ExtendedSecretKey) Error!ExtendedPublicKey {
    const pk = decaf448.derivePublicKey(xprv.seckey) catch return error.InvalidSecretKey;
    return .{
        .pubkey = pk,
        .chain_code = xprv.chain_code,
    };
}

/// Derives a child extended secret key from `parent` at `index`.
///
/// Supports both hardened (`index >= HARDENED_BIT`, hashing `0x00 || sk || be32(index)`)
/// and non-hardened (`index < HARDENED_BIT`, hashing `0x01 || pk || be32(index)`)
/// derivation. Returns `error.InvalidSecretKey` if `parent.seckey` is invalid, or
/// `error.DerivationFailed` if `(parent.seckey + tweak) mod l == 0`.
/// Wipes `PRK`, `tweak`, and serialized tweak bytes via `defer` on all exit paths.
pub fn deriveChildSecret(parent: ExtendedSecretKey, index: u32) Error!ExtendedSecretKey {
    var idx_be: [4]u8 = undefined;
    std.mem.writeInt(u32, &idx_be, index, .big);

    var prk: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &prk);

    if (index >= HARDENED_BIT) {
        decaf448.validateSecretKey(parent.seckey) catch return error.InvalidSecretKey;
        prk = hash.hmacSha256(&parent.chain_code, &.{ &HARDENED_PREFIX, &parent.seckey, &idx_be });
    } else {
        const pk = decaf448.derivePublicKey(parent.seckey) catch return error.InvalidSecretKey;
        prk = hash.hmacSha256(&parent.chain_code, &.{ &NORMAL_PREFIX, &pk, &idx_be });
    }

    var tweak = hash.expandHmacToScalar(prk, hash.tags.bip32_tweak);
    defer tweak.zeroize();

    const child_sk = try applyTweakSecret(parent.seckey, tweak);
    const child_cc = hash.hmacSha256(&prk, &.{ hash.tags.bip32_chain, &CHAIN_COUNTER });
    return .{
        .seckey = child_sk,
        .chain_code = child_cc,
    };
}

/// Derives a non-hardened child extended public key together with its additive
/// tweak scalar from `parent` at `index`.
///
/// Uses the identical non-hardened transcript (`0x01 || parent.pubkey || be32(index)`)
/// as `deriveChildSecret`, preserving byte-for-byte homomorphism with private
/// derivation. Returns `error.HardenedPublicDerivation` if `index >= HARDENED_BIT`,
/// `error.InvalidPublicKey` if `parent.pubkey` is non-canonical or the identity
/// element, or `error.DerivationFailed` if `parent.pubkey + tweak * G == I`.
/// Wipes `PRK`, `tweak`, and internal tweak scratch bytes via `defer` on all exit paths.
pub fn deriveChildPublicWithTweak(parent: ExtendedPublicKey, index: u32) Error!DerivedPublicChild {
    if (index >= HARDENED_BIT) return error.HardenedPublicDerivation;
    decaf448.validatePublicKey(parent.pubkey) catch return error.InvalidPublicKey;

    var idx_be: [4]u8 = undefined;
    std.mem.writeInt(u32, &idx_be, index, .big);

    var prk = hash.hmacSha256(&parent.chain_code, &.{ &NORMAL_PREFIX, &parent.pubkey, &idx_be });
    defer std.crypto.secureZero(u8, &prk);

    var tweak = hash.expandHmacToScalar(prk, hash.tags.bip32_tweak);
    defer tweak.zeroize();

    const child_pk = try applyTweakPublic(parent.pubkey, tweak);
    const child_cc = hash.hmacSha256(&prk, &.{ hash.tags.bip32_chain, &CHAIN_COUNTER });
    return .{
        .xpub = .{
            .pubkey = child_pk,
            .chain_code = child_cc,
        },
        .tweak = tweak.toBytes(),
    };
}

/// Derives a non-hardened child extended public key from `parent` at `index`.
///
/// Delegates to `deriveChildPublicWithTweak` and wipes the discarded tweak scalar
/// via `defer std.crypto.secureZero` before returning `xpub`.
pub fn deriveChildPublic(parent: ExtendedPublicKey, index: u32) Error!ExtendedPublicKey {
    var derived = try deriveChildPublicWithTweak(parent, index);
    defer std.crypto.secureZero(u8, &derived.tweak);
    return derived.xpub;
}

/// Adds canonical `tweak` to an already-validated secret key `sk` modulo `l`.
/// Because both `sk` and `tweak` are canonical, any failure from `tweakAddSecret`
/// is strictly zero cancellation, mapped to `error.DerivationFailed`.
fn applyTweakSecret(sk: decaf448.SecretKey, tweak: decaf448.Scalar) Error!decaf448.SecretKey {
    var tweak_bytes: decaf448.Tweak = tweak.toBytes();
    defer std.crypto.secureZero(u8, &tweak_bytes);
    return decaf448.tweakAddSecret(sk, tweak_bytes) catch return error.DerivationFailed;
}

/// Adds `tweak * G` to an already-validated public key `pk`.
/// Because both `pk` and `tweak` are canonical, any failure from `tweakAddPublic`
/// is strictly identity cancellation, mapped to `error.DerivationFailed`.
fn applyTweakPublic(pk: decaf448.PublicKey, tweak: decaf448.Scalar) Error!decaf448.PublicKey {
    var tweak_bytes: decaf448.Tweak = tweak.toBytes();
    defer std.crypto.secureZero(u8, &tweak_bytes);
    return decaf448.tweakAddPublic(pk, tweak_bytes) catch return error.DerivationFailed;
}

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

// Boundary scalar constants (little-endian 56 bytes):
// l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885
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

// Invalid public key encodings (identity, >= p, LSB == 1, non-square x^2 from RFC 9496 B.2).
const field_p = hex56(
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff" ++
        "feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);
const field_p_plus_1 = hex56(
    "00000000 00000000 00000000 00000000 00000000 00000000 00000000" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);
const invalid_pk_non_canonical = hex56(
    "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);
const invalid_pk_negative_lsb1 = hex56(
    "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f" ++
        "d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
);
const invalid_pk_non_square = hex56(
    "58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f" ++
        "d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0",
);

test "masterFromSeed enforces minimum seed length boundaries" {
    const buf = fillPattern(128, 37, 11);

    // Seeds shorter than MIN_SEED_LEN (16) must fail with error.InvalidSeed.
    try testing.expectError(error.InvalidSeed, masterFromSeed(buf[0..0]));
    try testing.expectError(error.InvalidSeed, masterFromSeed(buf[0..1]));
    try testing.expectError(error.InvalidSeed, masterFromSeed(buf[0..15]));

    // Seeds of length 16, 32, 64, and 128 must succeed and yield distinct valid keys.
    const x16 = try masterFromSeed(buf[0..16]);
    const x32 = try masterFromSeed(buf[0..32]);
    const x64 = try masterFromSeed(buf[0..64]);
    const x128 = try masterFromSeed(buf[0..128]);

    const masters = [_]ExtendedSecretKey{ x16, x32, x64, x128 };
    for (masters, 0..) |m, i| {
        try decaf448.validateSecretKey(m.seckey);
        const pub_k = try toExtendedPublic(m);
        try decaf448.validatePublicKey(pub_k.pubkey);
        try testing.expectEqual(m.chain_code, pub_k.chain_code);

        for (masters[i + 1 ..]) |other| {
            try testing.expect(!std.mem.eql(u8, &m.seckey, &other.seckey));
            try testing.expect(!std.mem.eql(u8, &m.chain_code, &other.chain_code));
        }
    }
}

test "determinism, sensitivity, and transcript layout" {
    const seed_a = fillPattern(32, 29, 7);
    var seed_b = seed_a;
    seed_b[31] ^= 0x01;

    // Master derivation is strictly deterministic and sensitive to single-bit changes.
    const m_a1 = try masterFromSeed(&seed_a);
    const m_a2 = try masterFromSeed(&seed_a);
    const m_b = try masterFromSeed(&seed_b);
    try testing.expectEqual(m_a1, m_a2);
    try testing.expect(!std.mem.eql(u8, &m_a1.seckey, &m_b.seckey));
    try testing.expect(!std.mem.eql(u8, &m_a1.chain_code, &m_b.chain_code));

    // Verify exact master transcript against hash primitives.
    const ref_prk = hash.hmacSha256(hash.tags.bip32_master, &.{&seed_a});
    const ref_sk = hash.expandHmacToScalar(ref_prk, hash.tags.bip32_tweak).toBytes();
    const ref_cc = hash.hmacSha256(&ref_prk, &.{ hash.tags.bip32_chain, &.{0x01} });
    try testing.expectEqual(ref_sk, m_a1.seckey);
    try testing.expectEqual(ref_cc, m_a1.chain_code);

    // Child derivation determinism and sensitivity across indices and hardened/non-hardened domains.
    const c_norm_0 = try deriveChildSecret(m_a1, 0);
    const c_norm_0_repeat = try deriveChildSecret(m_a1, 0);
    const c_norm_1 = try deriveChildSecret(m_a1, 1);
    const c_norm_endian = try deriveChildSecret(m_a1, 0x0100_0000);
    const c_hard_0 = try deriveChildSecret(m_a1, HARDENED_BIT);
    const c_hard_1 = try deriveChildSecret(m_a1, HARDENED_BIT | 1);

    try testing.expectEqual(c_norm_0, c_norm_0_repeat);
    const children = [_]ExtendedSecretKey{ m_a1, c_norm_0, c_norm_1, c_norm_endian, c_hard_0, c_hard_1 };
    for (children, 0..) |a, i| {
        for (children[i + 1 ..]) |b| {
            try testing.expect(!std.mem.eql(u8, &a.seckey, &b.seckey));
            try testing.expect(!std.mem.eql(u8, &a.chain_code, &b.chain_code));
        }
    }

    // Flipping a single bit in parent chain_code changes both child key and child chain code.
    var m_cc_flipped = m_a1;
    m_cc_flipped.chain_code[0] ^= 0x80;
    const c_norm_flipped = try deriveChildSecret(m_cc_flipped, 0);
    const c_hard_flipped = try deriveChildSecret(m_cc_flipped, HARDENED_BIT);
    try testing.expect(!std.mem.eql(u8, &c_norm_0.seckey, &c_norm_flipped.seckey));
    try testing.expect(!std.mem.eql(u8, &c_norm_0.chain_code, &c_norm_flipped.chain_code));
    try testing.expect(!std.mem.eql(u8, &c_hard_0.seckey, &c_hard_flipped.seckey));
    try testing.expect(!std.mem.eql(u8, &c_hard_0.chain_code, &c_hard_flipped.chain_code));

    // Verify exact child transcripts (0x00 || sk || be32 vs 0x01 || pk || be32).
    const idx_be_1: [4]u8 = .{ 0x00, 0x00, 0x00, 0x01 };
    const parent_pk = try decaf448.derivePublicKey(m_a1.seckey);
    const norm_prk = hash.hmacSha256(&m_a1.chain_code, &.{ &.{0x01}, &parent_pk, &idx_be_1 });
    const norm_tweak = hash.expandHmacToScalar(norm_prk, hash.tags.bip32_tweak).toBytes();
    const norm_cc = hash.hmacSha256(&norm_prk, &.{ hash.tags.bip32_chain, &.{0x01} });
    try testing.expectEqual(try decaf448.tweakAddSecret(m_a1.seckey, norm_tweak), c_norm_1.seckey);
    try testing.expectEqual(norm_cc, c_norm_1.chain_code);

    const idx_be_h1: [4]u8 = .{ 0x80, 0x00, 0x00, 0x01 };
    const hard_prk = hash.hmacSha256(&m_a1.chain_code, &.{ &.{0x00}, &m_a1.seckey, &idx_be_h1 });
    const hard_tweak = hash.expandHmacToScalar(hard_prk, hash.tags.bip32_tweak).toBytes();
    const hard_cc = hash.hmacSha256(&hard_prk, &.{ hash.tags.bip32_chain, &.{0x01} });
    try testing.expectEqual(try decaf448.tweakAddSecret(m_a1.seckey, hard_tweak), c_hard_1.seckey);
    try testing.expectEqual(hard_cc, c_hard_1.chain_code);
}

test "hardened indices succeed in deriveChildSecret and fail in deriveChildPublic" {
    const seed = fillPattern(32, 53, 19);
    const master = try masterFromSeed(&seed);
    const master_pub = try toExtendedPublic(master);

    const hardened_indices = [_]u32{
        0x8000_0000,
        0x8000_0001,
        0xFFFF_FFFF,
    };

    var derived: [hardened_indices.len]ExtendedSecretKey = undefined;
    for (hardened_indices, 0..) |idx, i| {
        const child = try deriveChildSecret(master, idx);
        try decaf448.validateSecretKey(child.seckey);
        const child_pub = try toExtendedPublic(child);
        try decaf448.validatePublicKey(child_pub.pubkey);
        try testing.expectEqual(child.chain_code, child_pub.chain_code);
        derived[i] = child;

        try testing.expectError(
            error.HardenedPublicDerivation,
            deriveChildPublic(master_pub, idx),
        );
    }

    for (derived, 0..) |a, i| {
        for (derived[i + 1 ..]) |b| {
            try testing.expect(!std.mem.eql(u8, &a.seckey, &b.seckey));
            try testing.expect(!std.mem.eql(u8, &a.chain_code, &b.chain_code));
        }
    }

    // Highest non-hardened index (0x7FFF_FFFF) succeeds on both private and public paths.
    const max_normal: u32 = HARDENED_BIT - 1;
    const priv_max = try deriveChildSecret(master, max_normal);
    const pub_max = try deriveChildPublic(master_pub, max_normal);
    try testing.expectEqual(try toExtendedPublic(priv_max), pub_max);
}

test "multi-level BIP-32 path homomorphism m / 44' / 0' / 0' / 0 / 7 / 42" {
    const seed = fillPattern(64, 71, 3);
    const master = try masterFromSeed(&seed);

    // Hardened prefix: m / 44' / 0' / 0'.
    const hardened_path = [_]u32{
        HARDENED_BIT | 44,
        HARDENED_BIT | 0,
        HARDENED_BIT | 0,
    };
    var xprv = master;
    for (hardened_path) |idx| {
        xprv = try deriveChildSecret(xprv, idx);
        try decaf448.validateSecretKey(xprv.seckey);
    }

    // Non-hardened suffix: / 0 / 7 / 42 checked byte-for-byte at every step.
    var xpub = try toExtendedPublic(xprv);
    const normal_path = [_]u32{ 0, 7, 42 };
    for (normal_path) |idx| {
        const next_xprv = try deriveChildSecret(xprv, idx);
        const next_xpub_from_prv = try toExtendedPublic(next_xprv);
        const next_xpub_direct = try deriveChildPublic(xpub, idx);

        try testing.expectEqual(next_xpub_from_prv.pubkey, next_xpub_direct.pubkey);
        try testing.expectEqual(next_xpub_from_prv.chain_code, next_xpub_direct.chain_code);
        try testing.expectEqual(next_xpub_from_prv, next_xpub_direct);
        try decaf448.validateSecretKey(next_xprv.seckey);
        try decaf448.validatePublicKey(next_xpub_direct.pubkey);

        xprv = next_xprv;
        xpub = next_xpub_direct;
    }
}

test "invalid parent secret keys rejected across toExtendedPublic and deriveChildSecret" {
    const cc = fillPattern(32, 13, 5);
    const invalid_sks = [_]decaf448.SecretKey{
        scalar_zero,
        scalar_l,
        scalar_l_plus_1,
        all_ff,
    };

    for (invalid_sks) |bad_sk| {
        const bad_xprv: ExtendedSecretKey = .{
            .seckey = bad_sk,
            .chain_code = cc,
        };
        try testing.expectError(error.InvalidSecretKey, toExtendedPublic(bad_xprv));
        try testing.expectError(error.InvalidSecretKey, deriveChildSecret(bad_xprv, 0));
        try testing.expectError(error.InvalidSecretKey, deriveChildSecret(bad_xprv, 42));
        try testing.expectError(error.InvalidSecretKey, deriveChildSecret(bad_xprv, HARDENED_BIT));
        try testing.expectError(error.InvalidSecretKey, deriveChildSecret(bad_xprv, 0xFFFF_FFFF));
    }
}

test "invalid parent public keys rejected in deriveChildPublic" {
    const cc = fillPattern(32, 17, 9);

    // Derive a valid public key and flip LSB to 1 (non-canonical negative encoding).
    const seed = fillPattern(32, 41, 23);
    var flipped_lsb_pk = (try toExtendedPublic(try masterFromSeed(&seed))).pubkey;
    flipped_lsb_pk[0] |= 1;

    const invalid_pks = [_]decaf448.PublicKey{
        scalar_zero, // identity element (00..00)
        field_p, // == p (>= p)
        field_p_plus_1, // == p + 1 (>= p)
        all_ff, // 2^448 - 1 (>= p)
        invalid_pk_non_canonical, // RFC 9496 B.2 non-canonical (> p)
        invalid_pk_negative_lsb1, // RFC 9496 B.2 negative (LSB == 1)
        flipped_lsb_pk, // valid pk with LSB forced to 1
        invalid_pk_non_square, // RFC 9496 B.2 non-square x^2
    };

    for (invalid_pks) |bad_pk| {
        const bad_xpub: ExtendedPublicKey = .{
            .pubkey = bad_pk,
            .chain_code = cc,
        };
        try testing.expectError(error.InvalidPublicKey, deriveChildPublic(bad_xpub, 0));
        try testing.expectError(error.InvalidPublicKey, deriveChildPublic(bad_xpub, 7));
        try testing.expectError(error.InvalidPublicKey, deriveChildPublicWithTweak(bad_xpub, 0));
        try testing.expectError(error.InvalidPublicKey, deriveChildPublicWithTweak(bad_xpub, 7));
        // Hardened index check takes precedence over public key validation.
        try testing.expectError(error.HardenedPublicDerivation, deriveChildPublic(bad_xpub, HARDENED_BIT));
        try testing.expectError(error.HardenedPublicDerivation, deriveChildPublicWithTweak(bad_xpub, HARDENED_BIT));
    }
}

test "deriveChildPublicWithTweak matches deriveChildPublic and satisfies tweak homomorphism" {
    const seed = fillPattern(64, 97, 13);
    const master = try masterFromSeed(&seed);

    // Derive a hardened account parent: m / 44' / 0' / 0'.
    var account_xprv = master;
    for ([_]u32{ HARDENED_BIT | 44, HARDENED_BIT | 0, HARDENED_BIT | 0 }) |idx| {
        account_xprv = try deriveChildSecret(account_xprv, idx);
    }
    const account_xpub = try toExtendedPublic(account_xprv);

    // Single-level checks across boundary and varied non-hardened indices.
    const single_indices = [_]u32{ 0, 1, 7, 42, 0x0100_0000, HARDENED_BIT - 1 };
    for (single_indices) |idx| {
        const child_xpub = try deriveChildPublic(account_xpub, idx);
        const derived = try deriveChildPublicWithTweak(account_xpub, idx);
        const child_xprv = try deriveChildSecret(account_xprv, idx);

        // Byte-for-byte identity with deriveChildPublic and private derivation.
        try testing.expectEqual(child_xpub, derived.xpub);
        try testing.expectEqual(try toExtendedPublic(child_xprv), derived.xpub);

        // Returned tweak is canonical and matches exact BIP-32 non-hardened transcript.
        const tweak_scalar = try decaf448.Scalar.fromBytesCanonical(derived.tweak);
        var idx_be: [4]u8 = undefined;
        std.mem.writeInt(u32, &idx_be, idx, .big);
        const expected_prk = hash.hmacSha256(&account_xpub.chain_code, &.{ &.{0x01}, &account_xpub.pubkey, &idx_be });
        const expected_tweak = hash.expandHmacToScalar(expected_prk, hash.tags.bip32_tweak);
        try testing.expect(tweak_scalar.ctEql(expected_tweak));
        try testing.expectEqual(expected_tweak.toBytes(), derived.tweak);

        // Public and secret additive tweak homomorphism.
        try testing.expectEqual(
            derived.xpub.pubkey,
            try decaf448.tweakAddPublic(account_xpub.pubkey, derived.tweak),
        );
        try testing.expectEqual(
            child_xprv.seckey,
            try decaf448.tweakAddSecret(account_xprv.seckey, derived.tweak),
        );
    }

    // Multi-level non-hardened path: step-by-step and accumulated tweak homomorphism.
    var cur_xprv = account_xprv;
    var cur_xpub = account_xpub;
    var stepped_pk = account_xpub.pubkey;
    var acc_tweak = decaf448.Scalar.zero;

    for ([_]u32{ 0, 7, 42, 1234 }) |idx| {
        const next_xprv = try deriveChildSecret(cur_xprv, idx);
        const next_xpub_plain = try deriveChildPublic(cur_xpub, idx);
        const derived = try deriveChildPublicWithTweak(cur_xpub, idx);

        try testing.expectEqual(next_xpub_plain, derived.xpub);
        try testing.expectEqual(try toExtendedPublic(next_xprv), derived.xpub);

        stepped_pk = try decaf448.tweakAddPublic(stepped_pk, derived.tweak);
        try testing.expectEqual(derived.xpub.pubkey, stepped_pk);

        const step_tweak = try decaf448.Scalar.fromBytesCanonical(derived.tweak);
        acc_tweak = acc_tweak.add(step_tweak);
        try testing.expectEqual(
            derived.xpub.pubkey,
            try decaf448.tweakAddPublic(account_xpub.pubkey, acc_tweak.toBytes()),
        );
        try testing.expectEqual(
            next_xprv.seckey,
            try decaf448.tweakAddSecret(account_xprv.seckey, acc_tweak.toBytes()),
        );

        cur_xprv = next_xprv;
        cur_xpub = derived.xpub;
    }

    // Hardened indices must fail identically to deriveChildPublic.
    for ([_]u32{ HARDENED_BIT, HARDENED_BIT | 1, 0xFFFF_FFFF }) |idx| {
        try testing.expectError(
            error.HardenedPublicDerivation,
            deriveChildPublicWithTweak(account_xpub, idx),
        );
    }
}

test "tweak cancellation maps deterministically to DerivationFailed" {
    const seed = fillPattern(32, 61, 2);
    const derived = try masterFromSeed(&seed);

    const test_sks = [_]decaf448.SecretKey{
        derived.seckey,
        decaf448.Scalar.one.toBytes(),
        decaf448.Scalar.zero.sub(decaf448.Scalar.one).toBytes(),
    };

    for (test_sks) |sk| {
        const pk = try decaf448.derivePublicKey(sk);
        const x = try decaf448.Scalar.fromBytesCanonical(sk);
        const cancel_tweak = x.neg(); // tweak = -sk (mod l)

        try testing.expectError(error.DerivationFailed, applyTweakSecret(sk, cancel_tweak));
        try testing.expectError(error.DerivationFailed, applyTweakPublic(pk, cancel_tweak));

        // Zero tweak is a valid no-op preserving both secret and public keys.
        try testing.expectEqual(sk, try applyTweakSecret(sk, decaf448.Scalar.zero));
        try testing.expectEqual(pk, try applyTweakPublic(pk, decaf448.Scalar.zero));
    }
}

test "constant-time taint check with timing_safe classify/declassify" {
    const ts = std.crypto.timing_safe;

    // 1. Classified seed in masterFromSeed.
    var seed = fillPattern(32, 83, 29);
    const expected_master = try masterFromSeed(&seed);

    ts.classify(&seed);
    var actual_master = try masterFromSeed(&seed);
    ts.declassify(&actual_master.seckey);
    ts.declassify(&actual_master.chain_code);
    ts.declassify(&seed);

    try testing.expectEqual(expected_master, actual_master);

    // 2. Classified parent.seckey and parent.chain_code in deriveChildSecret
    //    for both hardened and non-hardened indices (and toExtendedPublic).
    var parent = expected_master;
    const expected_hard = try deriveChildSecret(parent, HARDENED_BIT | 44);
    const expected_norm = try deriveChildSecret(parent, 7);
    const expected_pub = try toExtendedPublic(parent);

    ts.classify(&parent.seckey);
    ts.classify(&parent.chain_code);

    var actual_hard = try deriveChildSecret(parent, HARDENED_BIT | 44);
    var actual_norm = try deriveChildSecret(parent, 7);
    var actual_pub = try toExtendedPublic(parent);

    ts.declassify(&actual_hard.seckey);
    ts.declassify(&actual_hard.chain_code);
    ts.declassify(&actual_norm.seckey);
    ts.declassify(&actual_norm.chain_code);
    ts.declassify(&actual_pub.pubkey);
    ts.declassify(&actual_pub.chain_code);
    ts.declassify(&parent.seckey);
    ts.declassify(&parent.chain_code);

    try testing.expectEqual(expected_hard, actual_hard);
    try testing.expectEqual(expected_norm, actual_norm);
    try testing.expectEqual(expected_pub, actual_pub);
}
