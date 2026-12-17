//! Independent results use arbitrary-precision integers evaluated at compile
//! time. The RFC 9496 section 2 tests check functional results only.

const std = @import("std");
const testing = std.testing;
const Fe = @import("field").Fe;
const p = (1 << 448) - (1 << 224) - 1;

fn le(comptime n: comptime_int) [56]u8 {
    var buf: [56]u8 = undefined;
    std.mem.writeInt(u448, &buf, n, .little);
    return buf;
}

test "RFC 7748 section 4.2 edwards448 equation and field modulus" {
    const x = try Fe.fromBytesCanonical(le(224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710));
    const y = try Fe.fromBytesCanonical(le(298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660));
    const lhs = x.sq().add(y.sq());
    const rhs = Fe.one.sub(x.mul(y).sq().mulSmall(39081));
    try testing.expect(lhs.ctEql(rhs));

    const last = try Fe.fromBytesCanonical(le(p - 1));
    try testing.expect(last.add(Fe.one).isZero());
    try testing.expectEqual(le(1), last.sq().toBytes());
    for ([_][56]u8{ le(p), le(p + 1), @splat(0xff) }) |bytes| {
        try testing.expectError(error.InvalidFieldElement, Fe.fromBytesCanonical(bytes));
    }
}

test "RFC 9496 sections 2.1 and 2.2 IS_NEGATIVE, CT_EQ, CT_SELECT and CT_ABS" {
    try testing.expect(!Fe.zero.isNegative());
    try testing.expect(Fe.zero.ctAbs().isZero());
    for (0..448) |i| {
        var bytes: [56]u8 = @splat(0);
        bytes[i / 8] = @as(u8, 1) << @intCast(i % 8);
        const x = try Fe.fromBytesCanonical(bytes);
        const neg = x.neg();
        try testing.expectEqual(i == 0, x.isNegative());
        try testing.expectEqual(i != 0, neg.isNegative());
        try testing.expect(x.ctEql(x) and !x.ctEql(Fe.zero) and !x.ctEql(neg));
        try testing.expectEqual(bytes, Fe.ctSelect(x, neg, 0).toBytes());
        try testing.expectEqual(neg.toBytes(), Fe.ctSelect(x, neg, 1).toBytes());
        const even = if (i == 0) le(p - 1) else bytes;
        try testing.expectEqual(even, x.ctAbs().toBytes());
        try testing.expectEqual(even, neg.ctAbs().toBytes());
    }
}

test "Goldilocks field carry and reduction across all 448 bit positions" {
    const cases = comptime blk: {
        @setEvalBranchQuota(500_000);
        var rows: [448]struct { a: [56]u8, square: [56]u8, product: [56]u8 } = undefined;
        for (&rows, 0..) |*row, i| {
            const a = p - (1 << i);
            row.* = .{
                .a = le(a),
                .square = le((a * a) % p),
                .product = le((a * (4 * 39081)) % p),
            };
        }
        break :blk rows;
    };
    for (cases) |row| {
        var a = try Fe.fromBytesCanonical(row.a);
        try testing.expectEqual(row.square, a.sq().toBytes());
        try testing.expectEqual(row.square, a.mul(a).toBytes());
        try testing.expectEqual(row.product, a.mulSmall(4 * 39081).toBytes());
        a.zeroize();
        try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&a), 0));
    }
}
