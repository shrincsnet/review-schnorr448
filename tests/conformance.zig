//! Public API conformance. Only synthetic, public test data is used here.
//! See reference.py for the derivation of the project-specific answers.

const std = @import("std");
const testing = std.testing;
const s = @import("schnorr448");
const c = @import("c_header");
const d = s.decaf448;

// RFC 9496 section 5. Use Zig's arbitrary precision compile-time integers
// for the expected residues, independently of decaf448's limb arithmetic.
const order = (1 << 446) - 13818066809895115352007386748515426880336692474882178609894547503885;

fn le(comptime n: comptime_int) [56]u8 {
    var buf: [56]u8 = undefined;
    std.mem.writeInt(u448, &buf, n, .little);
    return buf;
}

fn sequence(comptime len: usize, start: u8) [len]u8 {
    var bytes: [len]u8 = undefined;
    for (&bytes, 0..) |*b, i| b.* = start +% @as(u8, @truncate(i));
    return bytes;
}

fn fixture(comptime len: usize, comptime name: []const u8) [len]u8 {
    return comptime blk: {
        @setEvalBranchQuota(100_000);
        const prefix = name ++ " ";
        var lines = std.mem.tokenizeScalar(u8, @embedFile("profile.txt"), '\n');
        while (lines.next()) |line| {
            if (!std.mem.startsWith(u8, line, prefix)) continue;
            const hex = line[prefix.len..];
            if (hex.len != len * 2) @compileError("wrong fixture length for " ++ name);
            var result: [len]u8 = undefined;
            _ = std.fmt.hexToBytes(&result, hex) catch @compileError("bad hex in " ++ name);
            break :blk result;
        }
        @compileError("missing fixture " ++ name);
    };
}

test "RFC 9496 scalar order and little-endian reduction at every input bit" {
    const residues = comptime blk: {
        @setEvalBranchQuota(500_000);
        var table: [896][56]u8 = undefined;
        for (&table, 0..) |*r, i| r.* = le((1 << i) % order);
        break :blk table;
    };
    for (residues, 0..) |expected, i| {
        var wide: [112]u8 = @splat(0);
        wide[i / 8] = @as(u8, 1) << @intCast(i % 8);
        const x = d.Scalar.fromBytesWide(wide);
        try testing.expectEqual(expected, x.toBytes());
        try testing.expect(x.ctEql(try d.Scalar.fromBytesCanonical(expected)));
        if (i < 446) {
            try testing.expect(!x.ctEql(d.Scalar.zero));
            for (0..448) |j| {
                try testing.expectEqual(@intFromBool(i == j), x.bit(@intCast(j)));
            }
        }
    }
    // Section 5.4 describes 64 bytes. Zero extension preserves its LE integer.
    const short: [64]u8 = @splat(0xff);
    const padding: [48]u8 = @splat(0);
    try testing.expectEqual(le(((1 << 512) - 1) % order), d.Scalar.fromBytesWide(short ++ padding).toBytes());
    try testing.expectEqual(le(((1 << 896) - 1) % order), d.Scalar.fromBytesWide(@splat(0xff)).toBytes());
}

test "scalar arithmetic across all 446 positions with carries and borrows" {
    const cases = comptime blk: {
        @setEvalBranchQuota(500_000);
        const Bytes = [56]u8;
        var rows: [446]struct { a: Bytes, b: Bytes, sum: Bytes, diff: Bytes, product: Bytes } = undefined;
        for (&rows, 0..) |*row, i| {
            const a = order - (1 << i);
            // 37 is coprime to 446. Permute the second position so the
            // products exercise different folds across the scalar order.
            const b = order - 1 - (1 << ((37 * i + 17) % 446));
            row.* = .{
                .a = le(a),
                .b = le(b),
                .sum = le((a + b) % order),
                .diff = le((a + order - b) % order),
                .product = le((a * b) % order),
            };
        }
        break :blk rows;
    };
    for (cases) |row| {
        var a = try d.Scalar.fromBytesCanonical(row.a);
        const b = try d.Scalar.fromBytesCanonical(row.b);
        try testing.expectEqual(row.sum, a.add(b).toBytes());
        try testing.expectEqual(row.diff, a.sub(b).toBytes());
        try testing.expectEqual(row.product, a.mul(b).toBytes());
        a.zeroize();
        try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&a), 0));
    }
}

test "RFC 9496 canonical scalars, secret keys and tweaks use distinct ranges" {
    const last = try d.Scalar.fromBytesCanonical(le(order - 1));
    try testing.expect(last.mul(last).ctEql(d.Scalar.one));
    try testing.expect(last.add(d.Scalar.one).isZero());
    try testing.expect(d.Element.scalarMulBase(last).add(d.Element.generator).isIdentity());
    try testing.expect((try d.Scalar.fromBytesCanonical(le(0))).isZero());
    try testing.expectError(error.InvalidSecretKey, d.validateSecretKey(le(0)));
    try testing.expectEqual(le(1), try d.tweakAddSecret(le(1), le(0)));
    for ([_][56]u8{ le(order), le(order + 1), le(1 << 446), @splat(0xff) }) |bytes| {
        try testing.expectError(error.InvalidScalar, d.Scalar.fromBytesCanonical(bytes));
        try testing.expectError(error.InvalidSecretKey, d.validateSecretKey(bytes));
        try testing.expectError(error.InvalidTweak, d.tweakAddSecret(le(1), bytes));
        try testing.expectError(error.InvalidTweak, d.tweakAddPublic(d.Element.generator.encode(), bytes));
    }
}

test "RFC 9496 group equality and selection across the full scalar width" {
    // Functional semantics of the constant-time primitives. No timing inference.
    var p = d.Element.generator;
    for (0..446) |i| {
        const neg = p.neg();
        const a = d.Element.ctSelect(p, neg, 0);
        const b = d.Element.ctSelect(p, neg, 1);
        try testing.expect(a.eql(p) and b.eql(neg) and !a.eql(b));
        try testing.expect(a.add(b).isIdentity());
        if (i % 32 == 0 or i == 445) {
            const enc = p.encode();
            try testing.expectEqual(0, enc[0] & 1);
            try testing.expect(p.eql(try d.Element.decode(enc)));
            var bit: [56]u8 = @splat(0);
            bit[i / 8] = @as(u8, 1) << @intCast(i % 8);
            try testing.expectEqual(enc, try d.derivePublicKey(bit));
        }
        p = p.dbl();
    }
}

fn expectNode(node: s.ExtendedSecretKey, comptime name: []const u8) !void {
    const bytes = fixture(88, name);
    try testing.expectEqualSlices(u8, bytes[0..56], &node.seckey);
    try testing.expectEqualSlices(u8, bytes[56..], &node.chain_code);
}

test "profile master and both endpoints of each child index range" {
    var node = try s.masterFromSeed(&sequence(16, 0));
    try expectNode(node, "master");
    const path = [_]u32{ 0x80000000, 0xffffffff, 0, 0x7fffffff };
    inline for (path, 0..) |index, i| {
        const parent = try s.toExtendedPublic(node);
        node = try s.deriveChildSecret(node, index);
        try expectNode(node, std.fmt.comptimePrint("child{d}", .{i}));
        if (index < s.HARDENED_BIT) {
            const child = try s.deriveChildPublic(parent, index);
            try testing.expectEqualDeep(try s.toExtendedPublic(node), child);
        } else {
            try testing.expectError(error.HardenedPublicDerivation, s.deriveChildPublic(parent, index));
        }
    }
    try testing.expectEqual(fixture(56, "derived_pk"), (try s.toExtendedPublic(node)).pubkey);
}

fn expectSignature(comptime name: []const u8, sk: s.SecretKey, digest: s.Digest, aux: ?s.AuxRand) !void {
    const pk = fixture(56, name ++ "_pk");
    const expected = fixture(112, name ++ "_sig");
    try testing.expectEqual(pk, try d.derivePublicKey(sk));
    try testing.expectEqual(expected, try s.sign(sk, digest, aux));
    try s.verify(pk, digest, expected);

    const c_sk: c.decaf448_seckey_t = .{ .bytes = sk };
    const c_pk: c.decaf448_pubkey_t = .{ .bytes = pk };
    const c_digest: c.schnorr448_digest_t = .{ .bytes = digest };
    const c_aux: c.schnorr448_aux_rand_t = .{ .bytes = aux orelse @splat(0) };
    var sig: c.schnorr448_sig_t = undefined;
    try testing.expectEqual(c.SCHNORR448_OK, c.schnorr448_sign(&sig, &c_sk, &c_digest, if (aux != null) &c_aux else null));
    try testing.expectEqual(expected, sig.bytes);
    try testing.expectEqual(c.SCHNORR448_OK, c.schnorr448_verify(&c_pk, &c_digest, &sig));
}

test "Schnorr profile known answers through Zig and the linked C archives" {
    try expectSignature("one", le(1), @splat(0), null);
    try expectSignature("one", le(1), @splat(0), @splat(0));
    try expectSignature("maximum", le(order - 1), sequence(32, 0), sequence(32, 32));
    try expectSignature("derived", fixture(88, "child3")[0..56].*, @splat(0xa5), @splat(0x5a));
}

const signer_keys = [_]s.SecretKey{ le(3), le(3), le(1 << 445), le(11) };

fn publicKeys() ![4]s.PublicKey {
    var keys: [4]s.PublicKey = undefined;
    for (&keys, signer_keys) |*pk, sk| pk.* = try d.derivePublicKey(sk);
    return keys;
}

test "MuSig2 profile second distinct key, repeated second key and all equal keys" {
    const keys = try publicKeys();
    const all_equal = try s.keyAgg(&.{ keys[0], keys[0], keys[0] });
    try testing.expectEqual(le(0), all_equal.second_key);
    try testing.expectEqual(fixture(56, "equal_keys"), all_equal.agg_pubkey);
    const repeated = try s.keyAgg(&.{ keys[0], keys[3], keys[3] });
    try testing.expectEqual(keys[3], repeated.second_key);
    try testing.expectEqual(fixture(56, "repeated_second"), repeated.agg_pubkey);
    const ctx = try s.keyAgg(&keys);
    try testing.expectEqual(keys[2], ctx.second_key);
    try testing.expectEqual(fixture(32, "keys_hash"), ctx.keyagg_list_hash);
    try testing.expectEqual(fixture(56, "untweaked"), ctx.agg_pubkey);
}

fn tweaked(keys: []const s.PublicKey) !s.KeyAggContext {
    var ctx = try s.keyAgg(keys);
    ctx = try s.applyTweak(ctx, le(order - 1));
    ctx = try s.applyTweak(ctx, le(8));
    try testing.expectEqual(le(7), ctx.tweak_acc);
    const child = try s.deriveChildPublicWithTweak(.{
        .pubkey = ctx.agg_pubkey,
        .chain_code = @splat(0x5a),
    }, 0x01020304);
    try testing.expectEqual(fixture(56, "child_tweak"), child.tweak);
    try testing.expectEqual(fixture(32, "child_chain"), child.xpub.chain_code);
    ctx = try s.applyTweak(ctx, child.tweak);
    try testing.expectEqual(fixture(56, "tweak_sum"), ctx.tweak_acc);
    try testing.expectEqual(fixture(56, "aggregate"), ctx.agg_pubkey);
    try testing.expectEqual(child.xpub.pubkey, ctx.agg_pubkey);
    return ctx;
}

const expected_nonces = [_]s.PubNonce{
    fixture(112, "pubnonce0"), fixture(112, "pubnonce1"), fixture(112, "pubnonce2"), fixture(112, "pubnonce3"),
};
const expected_parts = [_]s.PartialSignature{
    fixture(56, "partial0"), fixture(56, "partial1"), fixture(56, "partial2"), fixture(56, "partial3"),
};

test "MuSig2 profile four signers, three tweaks and all nonce modes" {
    const keys = try publicKeys();
    const ctx = try tweaked(&keys);
    const digest = sequence(32, 0);
    // The 257-byte extra input includes NULs and uses the length 00 00 01 01.
    const extra = sequence(257, 0);
    var pairs = [_]s.NoncePair{
        try s.nonceGen(sequence(32, 0), keys[0], .{}),
        try s.nonceGen(sequence(32, 32), keys[1], .{
            .sk = signer_keys[1],
            .aggpk = ctx.agg_pubkey,
            .digest = digest,
            .extra_in = &extra,
        }),
        try s.counterNonceGen(0x0102030405060708, signer_keys[2], keys[2], ctx.agg_pubkey, digest, "ctx\x00"),
    };
    defer for (&pairs) |*pair| pair.secnonce.zeroize();

    var nonces: [4]s.PubNonce = undefined;
    for (&pairs, 0..) |*pair, i| nonces[i] = pair.pubnonce;
    const others = try s.nonceAgg(nonces[0..3]);
    try testing.expectEqual(fixture(112, "others"), others);
    const tweaks = [_]s.Tweak{ le(order - 1), le(8), fixture(56, "child_tweak") };
    const last = try s.deterministicSign(signer_keys[3], others, &keys, &tweaks, digest, null);
    nonces[3] = last.pubnonce;
    try testing.expectEqual(expected_nonces, nonces);
    const agg = try s.nonceAgg(&nonces);
    try testing.expectEqual(fixture(112, "aggnonce"), agg);

    const session = try s.sessionInit(ctx, agg, digest);
    try testing.expectEqual(fixture(56, "nonce_coeff"), session.nonce_coeff);
    try testing.expectEqual(fixture(56, "final_nonce"), session.final_nonce);
    try testing.expectEqual(fixture(56, "challenge"), session.challenge);
    var parts: [4]s.PartialSignature = undefined;
    for (&pairs, 0..) |*pair, i| {
        parts[i] = try s.partialSign(&pair.secnonce, signer_keys[i], session);
        try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&pair.secnonce), 0));
    }
    parts[3] = last.partial_sig;
    try testing.expectEqual(expected_parts, parts);
    for (parts, nonces, keys) |part, nonce, key| try s.partialVerify(part, nonce, key, session);
    const sig = try s.partialSigAgg(&parts, session);
    try testing.expectEqual(fixture(112, "aggregate_sig"), sig);
    try s.verify(ctx.agg_pubkey, digest, sig);
}

test "C archives verify the independent MuSig2 partials and aggregate signature" {
    var keys: [4]c.decaf448_pubkey_t = undefined;
    var nonces: [4]c.schnorr448_musig2_pubnonce_t = undefined;
    var parts: [4]c.schnorr448_musig2_psig_t = undefined;
    for (signer_keys, 0..) |sk, i| {
        try testing.expectEqual(c.DECAF448_OK, c.decaf448_pubkey_from_seckey(&keys[i], &.{ .bytes = sk }));
        nonces[i] = .{ .bytes = expected_nonces[i] };
        parts[i] = .{ .bytes = expected_parts[i] };
    }
    const ok = c.SCHNORR448_OK;
    var ctx: c.schnorr448_musig2_keyagg_ctx_t = undefined;
    try testing.expectEqual(ok, c.schnorr448_musig2_key_agg(&ctx, &keys, keys.len));
    const total: c.decaf448_tweak_t = .{ .bytes = fixture(56, "tweak_sum") };
    try testing.expectEqual(ok, c.schnorr448_musig2_apply_tweak(&ctx, &ctx, &total));
    try testing.expectEqual(fixture(56, "aggregate"), ctx.agg_pubkey.bytes);
    var agg: c.schnorr448_musig2_aggnonce_t = undefined;
    try testing.expectEqual(ok, c.schnorr448_musig2_nonce_agg(&agg, &nonces, nonces.len));
    const digest: c.schnorr448_digest_t = .{ .bytes = sequence(32, 0) };
    const c_tweaks = [_]c.decaf448_tweak_t{
        .{ .bytes = le(order - 1) },
        .{ .bytes = le(8) },
        .{ .bytes = fixture(56, "child_tweak") },
    };
    const c_others: c.schnorr448_musig2_aggnonce_t = .{ .bytes = fixture(112, "others") };
    var c_det_pn: c.schnorr448_musig2_pubnonce_t = undefined;
    var c_det_psig: c.schnorr448_musig2_psig_t = undefined;
    try testing.expectEqual(ok, c.schnorr448_musig2_deterministic_sign(&c_det_pn, &c_det_psig, &.{ .bytes = signer_keys[3] }, &c_others, &keys, keys.len, &c_tweaks, c_tweaks.len, &digest, null));
    try testing.expectEqual(expected_nonces[3], c_det_pn.bytes);
    try testing.expectEqual(expected_parts[3], c_det_psig.bytes);
    var session: c.schnorr448_musig2_session_t = undefined;
    try testing.expectEqual(ok, c.schnorr448_musig2_session_init(&session, &ctx, &agg, &digest));
    try testing.expectEqual(fixture(56, "nonce_coeff"), session.nonce_coeff.bytes);
    try testing.expectEqual(fixture(56, "challenge"), session.challenge.bytes);
    for (0..parts.len) |i| {
        try testing.expectEqual(ok, c.schnorr448_musig2_partial_verify(&parts[i], &nonces[i], &keys[i], &session));
    }
    var sig: c.schnorr448_sig_t = undefined;
    try testing.expectEqual(ok, c.schnorr448_musig2_partial_sig_agg(&sig, &parts, parts.len, &session));
    try testing.expectEqual(fixture(112, "aggregate_sig"), sig.bytes);
    try testing.expectEqual(ok, c.schnorr448_verify(&ctx.agg_pubkey, &digest, &sig));
}
