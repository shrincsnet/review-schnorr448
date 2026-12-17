//! Domain-separated SHA-256 transcript hashing, 112-byte wide scalar
//! expansion, and explicitly zeroizing HMAC-SHA256 primitives for Decaf448
//! Schnorr signatures, BIP-32 hierarchical key derivation, and MuSig2
//! multi-signatures.
//!
//! Invariants:
//! - Freestanding Zig: no libc, no heap allocator, bounded stack usage.
//! - All domain-separation tags live in `tags`; tagged hashes precompute the
//!   64-byte BIP-340 prefix `SHA256(tag) || SHA256(tag)` at `comptime`.
//! - Scalar expansions take 112 bytes from four counter blocks. For uniform
//!   input to the reduction alone, the statistical distance is below 2^-452.
//! - Every secret stack temporary is wiped via `defer std.crypto.secureZero`.

const std = @import("std");
const decaf448 = @import("decaf448");
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Centralized table of all Schnorr, BIP-32, and MuSig2 domain-separation tags.
pub const tags = struct {
    pub const schnorr_aux = "decaf448/schnorr/aux";
    pub const schnorr_nonce = "decaf448/schnorr/nonce";
    pub const schnorr_challenge = "decaf448/schnorr/challenge";
    pub const bip32_master = "decaf448/bip32/master";
    pub const bip32_tweak = "decaf448/bip32/tweak";
    pub const bip32_chain = "decaf448/bip32/chain";
    pub const musig_keyagg_list = "decaf448/musig2/keyagg-list";
    pub const musig_keyagg_coeff = "decaf448/musig2/keyagg-coeff";
    pub const musig_aux = "decaf448/musig2/aux";
    pub const musig_nonce = "decaf448/musig2/nonce";
    pub const musig_noncecoef = "decaf448/musig2/noncecoef";
    pub const musig_det_nonce = "decaf448/musig2/deterministic-nonce";
};

/// Evaluates `SHA-256(tag)` at `comptime`.
pub fn tagHash(comptime tag: []const u8) [32]u8 {
    return comptime blk: {
        @setEvalBranchQuota(100_000);
        var out: [32]u8 = undefined;
        Sha256.hash(tag, &out, .{});
        break :blk out;
    };
}

/// Returns a `Sha256` state pre-initialized at `comptime` with the 64-byte
/// BIP-340 prefix `SHA256(tag) || SHA256(tag)`.
fn taggedInit(comptime tag: []const u8) Sha256 {
    return comptime blk: {
        @setEvalBranchQuota(100_000);
        const th = tagHash(tag);
        var h = Sha256.init(.{});
        h.update(&th);
        h.update(&th);
        break :blk h;
    };
}

/// Computes BIP-340-style `SHA-256(SHA256(tag) || SHA256(tag) || chunks...)`,
/// wiping the internal `Sha256` state before returning.
pub fn taggedSha256(comptime tag: []const u8, chunks: []const []const u8) [32]u8 {
    var h = taggedInit(tag);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&h));
    for (chunks) |chunk| h.update(chunk);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

/// Evaluates `blocks` counter-mode blocks (`counter = 0..blocks-1`) of
/// `taggedSha256(tag, chunks || counter)` into `out`, wiping all hash states.
fn expandTaggedBlocks(comptime tag: []const u8, chunks: []const []const u8, comptime blocks: usize, out: *[blocks * 32]u8) void {
    var base = taggedInit(tag);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&base));
    for (chunks) |chunk| base.update(chunk);
    for (0..blocks) |i| {
        var h = base;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&h));
        const counter: u8 = @intCast(i);
        h.update(&.{counter});
        h.final(out[i * 32 ..][0..32]);
    }
}

/// Expands `chunks` under `tag` via `counter = 0..3` (112 B) to a
/// canonical `decaf448.Scalar`, wiping all hash states and scratch buffers.
pub fn expandTaggedToScalar(comptime tag: []const u8, chunks: []const []const u8) decaf448.Scalar {
    var buf: [128]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    expandTaggedBlocks(tag, chunks, 4, &buf);
    return decaf448.Scalar.fromBytesWide(buf[0..112].*);
}

/// Expands `chunks` under `tag` via `counter = 0..1` into 56 bytes
/// (used for hedged nonce masking), wiping all hash states and scratch buffers.
pub fn expandTagged56(comptime tag: []const u8, chunks: []const []const u8) [56]u8 {
    var buf: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    expandTaggedBlocks(tag, chunks, 2, &buf);
    return buf[0..56].*;
}

/// Computes RFC 2104 `HMAC-SHA256(key, chunks...)` directly over `Sha256` so
/// every secret temporary (`key_block`, `key_hash`, `i_key_pad`, `o_key_pad`,
/// `inner_hash`, `inner_digest`, `outer_hash`) is wiped via `secureZero`.
/// Branches only on public `key.len > 64`, never on secret key bytes.
pub fn hmacSha256(key: []const u8, chunks: []const []const u8) [32]u8 {
    var key_block: [Sha256.block_length]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key_block);
    if (key.len > Sha256.block_length) {
        var key_hash = Sha256.init(.{});
        defer std.crypto.secureZero(u8, std.mem.asBytes(&key_hash));
        key_hash.update(key);
        key_hash.final(key_block[0..Sha256.digest_length]);
    } else {
        @memcpy(key_block[0..key.len], key);
    }

    var i_key_pad: [Sha256.block_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &i_key_pad);
    var o_key_pad: [Sha256.block_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &o_key_pad);
    for (0..Sha256.block_length) |i| {
        i_key_pad[i] = key_block[i] ^ 0x36;
        o_key_pad[i] = key_block[i] ^ 0x5c;
    }

    var inner_hash = Sha256.init(.{});
    defer std.crypto.secureZero(u8, std.mem.asBytes(&inner_hash));
    inner_hash.update(&i_key_pad);
    for (chunks) |chunk| inner_hash.update(chunk);
    var inner_digest: [Sha256.digest_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &inner_digest);
    inner_hash.final(&inner_digest);

    var outer_hash = Sha256.init(.{});
    defer std.crypto.secureZero(u8, std.mem.asBytes(&outer_hash));
    outer_hash.update(&o_key_pad);
    outer_hash.update(&inner_digest);
    var out: [Sha256.digest_length]u8 = undefined;
    outer_hash.final(&out);
    return out;
}

/// Expands `prk` under `domain` via `HMAC-SHA256(prk, domain || counter)` for
/// `counter = 1..4` (112 B) to a canonical `decaf448.Scalar`, wiping
/// all intermediate buffers and HMAC states.
pub fn expandHmacToScalar(prk: [32]u8, comptime domain: []const u8) decaf448.Scalar {
    var buf: [128]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    for (0..4) |i| {
        const counter: u8 = @intCast(i + 1);
        buf[i * 32 ..][0..32].* = hmacSha256(&prk, &.{ domain, &.{counter} });
    }
    return decaf448.Scalar.fromBytesWide(buf[0..112].*);
}

// ============================================================================
// Unit Tests
// ============================================================================

const testing = std.testing;
const StdHmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

const all_tags = .{
    tags.schnorr_aux,
    tags.schnorr_nonce,
    tags.schnorr_challenge,
    tags.bip32_master,
    tags.bip32_tweak,
    tags.bip32_chain,
    tags.musig_keyagg_list,
    tags.musig_keyagg_coeff,
    tags.musig_aux,
    tags.musig_nonce,
    tags.musig_noncecoef,
    tags.musig_det_nonce,
};

test "all 12 domain tags are pairwise distinct and yield distinct hashes and scalars" {
    try testing.expectEqual(@as(usize, 12), @typeInfo(tags).@"struct".decl_names.len);
    try testing.expectEqual(@typeInfo(tags).@"struct".decl_names.len, all_tags.len);

    const payload: []const []const u8 = &.{ "shared-input-chunk-0", "shared-input-chunk-1" };
    const prk: [32]u8 = @splat(0x42);

    inline for (all_tags, 0..) |tag_i, i| {
        inline for (all_tags, 0..) |tag_j, j| {
            if (i < j) {
                try testing.expect(!std.mem.eql(u8, tag_i, tag_j));

                const th_i = tagHash(tag_i);
                const th_j = tagHash(tag_j);
                try testing.expect(!std.mem.eql(u8, &th_i, &th_j));

                const d_i = taggedSha256(tag_i, payload);
                const d_j = taggedSha256(tag_j, payload);
                try testing.expect(!std.mem.eql(u8, &d_i, &d_j));

                const empty_i = taggedSha256(tag_i, &.{});
                const empty_j = taggedSha256(tag_j, &.{});
                try testing.expect(!std.mem.eql(u8, &empty_i, &empty_j));

                const m_i = expandTagged56(tag_i, payload);
                const m_j = expandTagged56(tag_j, payload);
                try testing.expect(!std.mem.eql(u8, &m_i, &m_j));

                const s_i = expandTaggedToScalar(tag_i, payload);
                const s_j = expandTaggedToScalar(tag_j, payload);
                try testing.expect(!s_i.ctEql(s_j));
                try testing.expect(!std.mem.eql(u8, &s_i.toBytes(), &s_j.toBytes()));

                const hs_i = expandHmacToScalar(prk, tag_i);
                const hs_j = expandHmacToScalar(prk, tag_j);
                try testing.expect(!hs_i.ctEql(hs_j));
                try testing.expect(!std.mem.eql(u8, &hs_i.toBytes(), &hs_j.toBytes()));
            }
        }
    }
}

test "tagHash and taggedSha256 match manual SHA256(SHA256(tag) || SHA256(tag) || payload)" {
    // Verify comptime tagHash against known BIP-340 tag digest.
    var expected_bip340: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &expected_bip340,
        "7bb52d7a9fef58323eb1bf7a407db382d2f3f2d81bb1224f49fe518f6d48d37c",
    );
    try testing.expectEqualSlices(u8, &expected_bip340, &tagHash("BIP0340/challenge"));

    const long_payload = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; // 80 bytes (> 1 SHA-256 block)
    const test_cases: []const []const []const u8 = &.{
        &.{},
        &.{""},
        &.{"single-chunk"},
        &.{ "part-a", "", "part-b", long_payload },
    };

    inline for (all_tags) |tag| {
        var rt_tag_hash: [32]u8 = undefined;
        Sha256.hash(tag, &rt_tag_hash, .{});
        try testing.expectEqualSlices(u8, &rt_tag_hash, &tagHash(tag));

        for (test_cases) |chunks| {
            var manual = Sha256.init(.{});
            manual.update(&rt_tag_hash);
            manual.update(&rt_tag_hash);
            for (chunks) |chunk| manual.update(chunk);
            var expected: [32]u8 = undefined;
            manual.final(&expected);

            const actual = taggedSha256(tag, chunks);
            try testing.expectEqualSlices(u8, &expected, &actual);
        }
    }

    // Chunk boundary invariance.
    const a = taggedSha256(tags.schnorr_challenge, &.{"decaf448-transcript"});
    const b = taggedSha256(tags.schnorr_challenge, &.{ "", "decaf", "448-", "transcript", "" });
    try testing.expectEqualSlices(u8, &a, &b);
}

test "BIP 340 vector 0 challenge transcript, tagged hash only" {
    // R.x, P.x and m from bitcoin/bips bip-0340/test-vectors.csv.
    // Expected hash computed separately with Python hashlib.sha256.
    var r: [32]u8 = undefined;
    var pk: [32]u8 = undefined;
    const message: [32]u8 = @splat(0);
    var expected: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&r, "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215");
    _ = try std.fmt.hexToBytes(&pk, "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");
    _ = try std.fmt.hexToBytes(&expected, "6bb6b93a91f2ecc0cd924f4f9baabb5e6eb21745bb00f2cebdaac908bb5d86ce");
    try testing.expectEqual(expected, taggedSha256("BIP0340/challenge", &.{ &r, &pk, &message }));
}

test "expandTaggedToScalar matches manual counter-mode 0..3 taggedSha256 + fromBytesWide" {
    const long_chunk: [73]u8 = @splat('A');
    const chunk_sets: []const []const []const u8 = &.{
        &.{},
        &.{"nonce-input"},
        &.{ "masked-sk", "pk-bytes", &long_chunk },
    };

    inline for (.{
        tags.schnorr_nonce,
        tags.schnorr_challenge,
        tags.musig_keyagg_coeff,
        tags.musig_nonce,
        tags.musig_noncecoef,
        tags.musig_det_nonce,
    }) |tag| {
        for (chunk_sets) |chunks| {
            var expected_buf: [128]u8 = undefined;
            for (0..4) |i| {
                const counter: u8 = @intCast(i);
                var manual_chunks: [4][]const u8 = undefined;
                for (chunks, 0..) |c, idx| manual_chunks[idx] = c;
                manual_chunks[chunks.len] = &.{counter};
                expected_buf[i * 32 ..][0..32].* = taggedSha256(tag, manual_chunks[0 .. chunks.len + 1]);
            }
            const expected = decaf448.Scalar.fromBytesWide(expected_buf[0..112].*);
            const actual = expandTaggedToScalar(tag, chunks);
            try testing.expect(actual.ctEql(expected));
            try testing.expectEqualSlices(u8, &expected.toBytes(), &actual.toBytes());
        }
    }
}

test "expandTagged56 matches manual counter-mode 0..1 taggedSha256" {
    const zero32: [32]u8 = @splat(0);
    const aux32: [32]u8 = @splat(0xA5);
    const long_chunk: [70]u8 = @splat('B');
    const chunk_sets: []const []const []const u8 = &.{
        &.{},
        &.{&zero32},
        &.{&aux32},
        &.{ &aux32, &long_chunk },
    };

    inline for (.{ tags.schnorr_aux, tags.musig_aux }) |tag| {
        for (chunk_sets) |chunks| {
            var expected_buf: [64]u8 = undefined;
            for (0..2) |i| {
                const counter: u8 = @intCast(i);
                var manual_chunks: [3][]const u8 = undefined;
                for (chunks, 0..) |c, idx| manual_chunks[idx] = c;
                manual_chunks[chunks.len] = &.{counter};
                expected_buf[i * 32 ..][0..32].* = taggedSha256(
                    tag,
                    manual_chunks[0 .. chunks.len + 1],
                );
            }
            const actual = expandTagged56(tag, chunks);
            try testing.expectEqualSlices(u8, expected_buf[0..56], &actual);
        }
    }
}

fn expectHmacVector(key: []const u8, data: []const u8, comptime hex: []const u8) !void {
    var expected: [hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, hex);
    const mac = hmacSha256(key, &.{data});
    try testing.expectEqualSlices(u8, &expected, mac[0..expected.len]);
}

test "RFC 4231 sections 4.2 through 4.8, all seven HMAC-SHA256 cases" {
    const key1: [20]u8 = @splat(0x0b);
    try expectHmacVector(&key1, "Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    try expectHmacVector("Jefe", "what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    const key3: [20]u8 = @splat(0xaa);
    const data3: [50]u8 = @splat(0xdd);
    try expectHmacVector(&key3, &data3, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");

    var key4: [25]u8 = undefined;
    for (&key4, 1..) |*byte, i| byte.* = @intCast(i);
    const data4: [50]u8 = @splat(0xcd);
    try expectHmacVector(&key4, &data4, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");

    // Case 5 publishes only the first 128 bits.
    const key5: [20]u8 = @splat(0x0c);
    try expectHmacVector(&key5, "Test With Truncation", "a3b6167473100ee06e0c796c2955552b");

    const long_key: [131]u8 = @splat(0xaa);
    try expectHmacVector(
        &long_key,
        "Test Using Larger Than Block-Size Key - Hash Key First",
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    );
    try expectHmacVector(
        &long_key,
        "This is a test using a larger than block-size key and a larger than block-size data. " ++
            "The key needs to be hashed before being used by the HMAC algorithm.",
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
    );
}

test "hmacSha256 matches std.crypto HmacSha256 across key sizes and chunk layouts" {
    var key_storage: [131]u8 = undefined;
    for (0..key_storage.len) |i| key_storage[i] = @truncate(i * 37 + 11);

    const key_lengths = [_]usize{ 0, 1, 16, 32, 63, 64, 65, 96, 131 };
    const long_msg = "hmac-payload-hmac-payload-hmac-payload-hmac-payload-hmac-payload-hmac-payload-hmac-payload-"; // 91 bytes
    const msg_chunks: []const []const []const u8 = &.{
        &.{},
        &.{"short"},
        &.{ "", "chunk-1", "chunk-2", long_msg },
    };

    for (key_lengths) |klen| {
        const key = key_storage[0..klen];
        for (msg_chunks) |chunks| {
            var ref = StdHmacSha256.init(key);
            for (chunks) |chunk| ref.update(chunk);
            var expected: [32]u8 = undefined;
            ref.final(&expected);

            const actual = hmacSha256(key, chunks);
            try testing.expectEqualSlices(u8, &expected, &actual);
        }
    }
}

test "expandHmacToScalar matches manual HmacSha256(prk, domain || 1..4) + fromBytesWide" {
    var prk1: [32]u8 = undefined;
    var prk2: [32]u8 = undefined;
    for (0..32) |i| {
        prk1[i] = @truncate(i * 19 + 3);
        prk2[i] = @truncate(0xff - i * 7);
    }

    inline for (.{ tags.bip32_tweak, tags.bip32_master }) |domain| {
        for ([_][32]u8{ prk1, prk2 }) |prk| {
            var expected_buf: [128]u8 = undefined;
            for (0..4) |i| {
                const counter: u8 = @intCast(i + 1);
                var ref = StdHmacSha256.init(&prk);
                ref.update(domain);
                ref.update(&.{counter});
                ref.final(expected_buf[i * 32 ..][0..32]);
            }
            const expected = decaf448.Scalar.fromBytesWide(expected_buf[0..112].*);
            const actual = expandHmacToScalar(prk, domain);
            try testing.expect(actual.ctEql(expected));
            try testing.expectEqualSlices(u8, &expected.toBytes(), &actual.toBytes());
        }
    }
}

test "determinism and canonical scalar output" {
    const key: [32]u8 = @splat(0x7e);
    const input: []const []const u8 = &.{ "deterministic", "transcript" };

    // Determinism across repeated calls.
    try testing.expectEqualSlices(
        u8,
        &taggedSha256(tags.schnorr_challenge, input),
        &taggedSha256(tags.schnorr_challenge, input),
    );
    try testing.expectEqualSlices(
        u8,
        &expandTagged56(tags.schnorr_aux, input),
        &expandTagged56(tags.schnorr_aux, input),
    );
    try testing.expectEqualSlices(
        u8,
        &hmacSha256(&key, input),
        &hmacSha256(&key, input),
    );
    try testing.expect(
        expandTaggedToScalar(tags.schnorr_nonce, input).ctEql(
            expandTaggedToScalar(tags.schnorr_nonce, input),
        ),
    );
    try testing.expect(
        expandHmacToScalar(key, tags.bip32_tweak).ctEql(
            expandHmacToScalar(key, tags.bip32_tweak),
        ),
    );

    // Every expanded scalar is strictly canonical (< l).
    for (0..32) |i| {
        var seed: [32]u8 = undefined;
        for (0..32) |j| seed[j] = @truncate(i * 53 + j * 17 + 1);

        const s_tagged = expandTaggedToScalar(tags.schnorr_nonce, &.{&seed});
        const decoded_tagged = try decaf448.Scalar.fromBytesCanonical(s_tagged.toBytes());
        try testing.expect(decoded_tagged.ctEql(s_tagged));

        const s_hmac = expandHmacToScalar(seed, tags.bip32_tweak);
        const decoded_hmac = try decaf448.Scalar.fromBytesCanonical(s_hmac.toBytes());
        try testing.expect(decoded_hmac.ctEql(s_hmac));
    }
}
