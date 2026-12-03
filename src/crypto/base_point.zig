//! Multiplication of Edwards25519's base point by a secret scalar, with a
//! table that leaves out nearly every doubling.
//!
//! std's `Edwards25519.mul` (std/crypto/25519/edwards25519.zig) keeps the
//! first fifteen multiples of the base point and doubles 252 times, and
//! says that it keeps its tables small on purpose. Each key this library
//! makes and each signature it writes multiplies the base point, so this
//! keeps a bigger table, as ed25519-dalek does for vodozemac: for each of
//! 32 rows i, the multiples 1 to 8 of 16^(2i)·B, in affine form. A scalar
//! in 64 signed digits of radix 16 then costs 64 additions and 4
//! doublings: the odd digits from their rows, times 16, then the even.
//!
//! Every lookup reads each entry of its row and keeps one with `cMov`, as
//! std's `pcSelect` does, so no address and no branch depends on the
//! scalar. The table is 30 KiB, computed when the library compiles.

const std = @import("std");
const Edwards25519 = std.crypto.ecc.Edwards25519;
const Fe = Edwards25519.Fe;

/// A point in affine form as an addition reads it: y + x, y − x, and
/// 2d·x·y.
const Precomputed = struct {
    y_plus_x: Fe,
    y_minus_x: Fe,
    xy2d: Fe,

    const identity: Precomputed = .{ .y_plus_x = .one, .y_minus_x = .one, .xy2d = .zero };

    fn neg(p: Precomputed) Precomputed {
        return .{ .y_plus_x = p.y_minus_x, .y_minus_x = p.y_plus_x, .xy2d = p.xy2d.neg() };
    }

    fn cMov(p: *Precomputed, a: Precomputed, c: u64) void {
        p.y_plus_x.cMov(a.y_plus_x, c);
        p.y_minus_x.cMov(a.y_minus_x, c);
        p.xy2d.cMov(a.xy2d, c);
    }
};

/// `p + q`, as std's `Edwards25519.add` computes it with q's z one.
fn add(p: Edwards25519, q: Precomputed) Edwards25519 {
    const a = p.y.sub(p.x).mul(q.y_minus_x);
    const b = p.y.add(p.x).mul(q.y_plus_x);
    const c = p.t.mul(q.xy2d);
    const d = p.z.add(p.z);
    const x = b.sub(a);
    const y = b.add(a);
    const z = d.add(c);
    const t = d.sub(c);
    return .{ .x = x.mul(t), .y = y.mul(z), .z = z.mul(t), .t = x.mul(y) };
}

const rows = 32;
const row_length = 8;

const table: [rows][row_length]Precomputed = compute: {
    @setEvalBranchQuota(100_000_000);
    // The points in extended form first, so that one inversion serves all,
    // by Montgomery's trick.
    var points: [rows * row_length]Edwards25519 = undefined;
    var row_base = Edwards25519.basePoint;
    for (0..rows) |i| {
        var p = row_base;
        for (0..row_length) |j| {
            points[i * row_length + j] = p;
            p = p.add(row_base);
        }
        for (0..8) |_| row_base = row_base.dbl();
    }
    var products: [points.len]Fe = undefined;
    var product = Fe.one;
    for (points, &products) |p, *out| {
        out.* = product;
        product = product.mul(p.z);
    }
    var inverse = product.invert();
    var result: [rows][row_length]Precomputed = undefined;
    var k = points.len;
    while (k > 0) {
        k -= 1;
        const p = points[k];
        const z_inverse = inverse.mul(products[k]);
        inverse = inverse.mul(p.z);
        const x = p.x.mul(z_inverse);
        const y = p.y.mul(z_inverse);
        result[k / row_length][k % row_length] = .{
            .y_plus_x = y.add(x),
            .y_minus_x = y.sub(x),
            .xy2d = x.mul(y).mul(Fe.edwards25519d2),
        };
    }
    break :compute result;
};

/// `digit`·16^(2i)·B from row i, for `digit` from −8 to 8, reading every
/// entry of the row.
fn select(row: *const [row_length]Precomputed, digit: i8) Precomputed {
    const bits: u8 = @bitCast(digit);
    const negative: u8 = bits >> 7;
    const magnitude: u8 = (bits ^ (0 -% negative)) +% negative;
    var t: Precomputed = .identity;
    inline for (row, 1..) |entry, j| {
        t.cMov(entry, ((@as(u64, magnitude ^ j) -% 1) >> 8) & 1);
    }
    t.cMov(t.neg(), negative);
    return t;
}

/// The digits of `s` in radix 16, each from −8 to 8, as std's private
/// `slide` writes them; `s` must be below 2^255.
fn radix16(s: [32]u8) [64]i8 {
    var e: [64]i8 = undefined;
    for (s, 0..) |x, i| {
        e[2 * i] = @as(u4, @truncate(x));
        e[2 * i + 1] = @as(u4, @truncate(x >> 4));
    }
    var carry: i8 = 0;
    for (e[0..63]) |*x| {
        x.* += carry;
        carry = (x.* + 8) >> 4;
        x.* -= carry * 16;
    }
    e[63] += carry;
    return e;
}

/// `s`·B in constant time, for a scalar below 2^255: a clamped one, or one
/// reduced modulo the group's order.
pub fn mul(s: [32]u8) Edwards25519 {
    std.debug.assert(s[31] & 0x80 == 0);
    var e = radix16(s);
    defer std.crypto.secureZero(i8, &e);
    var q = Edwards25519.identityElement;
    var i: usize = 1;
    while (i < 64) : (i += 2) q = add(q, select(&table[i / 2], e[i]));
    q = q.dbl().dbl().dbl().dbl();
    i = 0;
    while (i < 64) : (i += 2) q = add(q, select(&table[i / 2], e[i]));
    return q;
}

/// The X25519 public key of `secret_key`, as std's
/// `X25519.recoverPublicKey` makes it, by way of Edwards25519: the clamped
/// scalar times B, mapped to its Montgomery u = (1 + y) / (1 − y).
pub fn x25519PublicKey(secret_key: [32]u8) [32]u8 {
    var s = secret_key;
    defer std.crypto.secureZero(u8, &s);
    Edwards25519.scalar.clamp(&s);
    const p = mul(s);
    // A clamped scalar is never zero modulo the order, so y is never one.
    return p.z.add(p.y).mul(p.z.sub(p.y).invert()).toBytes();
}

const testing = std.testing;

test "mul gives std's products of the base point" {
    var prng: std.Random.DefaultPrng = .init(0x01ab);
    const random = prng.random();
    for (0..64) |_| {
        var s: [32]u8 = undefined;
        random.bytes(&s);
        s[31] &= 0x7f;
        const expected = try Edwards25519.basePoint.mul(s);
        try testing.expectEqualSlices(u8, &expected.toBytes(), &mul(s).toBytes());
    }
    // The extremes of each digit: all nibbles 8, which carry, and all 15.
    for ([_][32]u8{ @splat(0x88), @splat(0xff), @splat(0x01) }) |pattern| {
        var s = pattern;
        s[31] &= 0x7f;
        const expected = try Edwards25519.basePoint.mul(s);
        try testing.expectEqualSlices(u8, &expected.toBytes(), &mul(s).toBytes());
    }
}

test "x25519PublicKey gives std's X25519 public keys" {
    var prng: std.Random.DefaultPrng = .init(0x02cd);
    const random = prng.random();
    for (0..64) |_| {
        var secret: [32]u8 = undefined;
        random.bytes(&secret);
        try testing.expectEqualSlices(u8, &std.crypto.dh.X25519.recoverPublicKey(secret), &x25519PublicKey(secret));
    }
    // RFC 7748, section 6.1: Alice's key pair.
    var alice_secret: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&alice_secret, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    var alice_public: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&alice_public, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    try testing.expectEqualSlices(u8, &alice_public, &x25519PublicKey(alice_secret));
}
