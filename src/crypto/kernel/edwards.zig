//! Edwards25519's group, on `field.zig`'s arithmetic.
//!
//! std's `Edwards25519` (std/crypto/25519/edwards25519.zig) keeps every
//! point in extended coordinates, so each doubling computes a T that the
//! next doubling throws away, and its verification doubles 252 times with
//! a window of 4 bits on both scalars. This file has the point forms that
//! curve25519-dalek uses for vodozemac, after Hisil, Wong, Carter and
//! Dawson: a doubling reads a projective point and leaves a completed one,
//! which becomes projective in 3 multiplications, or extended, for an
//! addition, in 4. Additions read their second point cached, as Y + X,
//! Y − X, Z and 2d·T, or, for a point of a table, in affine form, with Z
//! one.
//!
//! `mulBase` multiplies the base point by a secret in constant time, with
//! a table of its multiples. `mulDoubleBaseVartime` computes [a]A + [b]B
//! for a signature's public scalars in variable time, with a scalar in
//! non-adjacent form of width 5 against a table of A's odd multiples and
//! one of width 8 against the base point's, computed when the library
//! compiles.

const std = @import("std");
const Fe = @import("field.zig").Fe;
const StdEdwards25519 = std.crypto.ecc.Edwards25519;
const EncodingError = std.crypto.errors.EncodingError;

/// A point in extended coordinates: x = X/Z, y = Y/Z and xy = T/Z.
pub const Edwards25519 = extern struct {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,

    // zlinter-disable-next-line declaration_naming - std's name, in std/crypto/25519/edwards25519.zig
    pub const identityElement: Edwards25519 = .{ .x = .zero, .y = .one, .z = .one, .t = .zero };

    /// The edwards25519 base point.
    // zlinter-disable-next-line declaration_naming - std's name, in std/crypto/25519/edwards25519.zig
    pub const basePoint: Edwards25519 = .{
        .x = .fromBytes(StdEdwards25519.basePoint.x.toBytes()),
        .y = .fromBytes(StdEdwards25519.basePoint.y.toBytes()),
        .z = .one,
        .t = .fromBytes(StdEdwards25519.basePoint.t.toBytes()),
    };

    /// Decode an Edwards25519 point from its compressed (Y+sign)
    /// coordinates, as std's `Edwards25519.fromBytes` does.
    pub fn fromBytes(s: [32]u8) EncodingError!Edwards25519 {
        const z = Fe.one;
        const y = Fe.fromBytes(s);
        var u = y.sq();
        var v = u.mul(Fe.edwards25519d);
        u = u.sub(z);
        v = v.add(z);
        var x = u.mul(v).pow2523().mul(u);
        const vxx = x.sq().mul(v);
        const has_m_root = vxx.sub(u).isZero();
        const has_p_root = vxx.add(u).isZero();
        if ((@intFromBool(has_m_root) | @intFromBool(has_p_root)) == 0) {
            return error.InvalidEncoding;
        }
        x.cMov(x.mul(Fe.sqrtm1), 1 - @intFromBool(has_m_root));
        if (x.isZero() and (s[31] >> 7) != 0) {
            return error.InvalidEncoding;
        }
        x.cMov(x.neg(), @intFromBool(x.isNegative()) ^ (s[31] >> 7));
        return .{ .x = x, .y = y, .z = z, .t = x.mul(y) };
    }

    /// Encode an Edwards25519 point.
    pub fn toBytes(p: Edwards25519) [32]u8 {
        return p.toProjective().toBytes();
    }

    /// Flip the sign of the X coordinate.
    pub fn neg(p: Edwards25519) Edwards25519 {
        return .{ .x = p.x.neg(), .y = p.y, .z = p.z, .t = p.t.neg() };
    }

    /// Double an Edwards25519 point.
    pub fn dbl(p: Edwards25519) Edwards25519 {
        return p.toProjective().dbl().toExtended();
    }

    pub fn toProjective(p: Edwards25519) Projective {
        return .{ .x = p.x, .y = p.y, .z = p.z };
    }

    pub fn toCached(p: Edwards25519) Cached {
        return .{ .y_plus_x = p.y.add(p.x), .y_minus_x = p.y.sub(p.x), .z = p.z, .t2d = p.t.mul(Fe.edwards25519d2) };
    }

    /// `p + q`.
    pub fn addCached(p: Edwards25519, q: Cached) Completed {
        const pp = p.y.add(p.x).mul(q.y_plus_x);
        const mm = p.y.sub(p.x).mul(q.y_minus_x);
        const tt2d = p.t.mul(q.t2d);
        const zz = p.z.mul(q.z);
        const zz2 = zz.add(zz);
        return .{ .x = pp.sub(mm), .y = pp.add(mm), .z = zz2.add(tt2d), .t = zz2.sub(tt2d) };
    }

    /// `p − q`.
    pub fn subCached(p: Edwards25519, q: Cached) Completed {
        const pp = p.y.add(p.x).mul(q.y_minus_x);
        const mm = p.y.sub(p.x).mul(q.y_plus_x);
        const tt2d = p.t.mul(q.t2d);
        const zz = p.z.mul(q.z);
        const zz2 = zz.add(zz);
        return .{ .x = pp.sub(mm), .y = pp.add(mm), .z = zz2.sub(tt2d), .t = zz2.add(tt2d) };
    }

    /// `p + q`.
    pub fn addPrecomputed(p: Edwards25519, q: Precomputed) Completed {
        const pp = p.y.add(p.x).mul(q.y_plus_x);
        const mm = p.y.sub(p.x).mul(q.y_minus_x);
        const txy2d = p.t.mul(q.xy2d);
        const z2 = p.z.add(p.z);
        return .{ .x = pp.sub(mm), .y = pp.add(mm), .z = z2.add(txy2d), .t = z2.sub(txy2d) };
    }

    /// `p − q`.
    pub fn subPrecomputed(p: Edwards25519, q: Precomputed) Completed {
        const pp = p.y.add(p.x).mul(q.y_minus_x);
        const mm = p.y.sub(p.x).mul(q.y_plus_x);
        const txy2d = p.t.mul(q.xy2d);
        const z2 = p.z.add(p.z);
        return .{ .x = pp.sub(mm), .y = pp.add(mm), .z = z2.sub(txy2d), .t = z2.add(txy2d) };
    }
};

/// A point in projective coordinates: x = X/Z and y = Y/Z.
pub const Projective = struct {
    x: Fe,
    y: Fe,
    z: Fe,

    // zlinter-disable-next-line declaration_naming - std's name, in std/crypto/25519/edwards25519.zig
    pub const identityElement: Projective = .{ .x = .zero, .y = .one, .z = .one };

    /// `2p`, by the doubling of Hisil, Wong, Carter and Dawson, which reads
    /// no T.
    pub fn dbl(p: Projective) Completed {
        const xx = p.x.sq();
        const yy = p.y.sq();
        const zz2 = p.z.sq2();
        const x_plus_y_sq = p.x.add(p.y).sq();
        const yy_plus_xx = yy.add(xx);
        const yy_minus_xx = yy.sub(xx);
        return .{ .x = x_plus_y_sq.sub(yy_plus_xx), .y = yy_plus_xx, .z = yy_minus_xx, .t = zz2.sub(yy_minus_xx) };
    }

    /// Encode the point, as std's `Edwards25519.toBytes` does, in
    /// constant time: for a point a secret made, whose coordinates tell of
    /// the secret though its encoding is public.
    pub fn toBytes(p: Projective) [32]u8 {
        return p.encode(p.z.invert());
    }

    /// `toBytes` *IN VARIABLE TIME*, for a point that public values made,
    /// as a verification computes from a signature and a public key.
    pub fn toBytesPublic(p: Projective) [32]u8 {
        return p.encode(p.z.invertPublic());
    }

    fn encode(p: Projective, zi: Fe) [32]u8 {
        var s = p.y.mul(zi).toBytes();
        s[31] ^= @as(u8, @intFromBool(p.x.mul(zi).isNegative())) << 7;
        return s;
    }
};

/// A point as an addition or a doubling leaves it: x = X/Z and y = Y/T.
pub const Completed = struct {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,

    pub fn toProjective(p: Completed) Projective {
        return .{ .x = p.x.mul(p.t), .y = p.y.mul(p.z), .z = p.z.mul(p.t) };
    }

    pub fn toExtended(p: Completed) Edwards25519 {
        return .{ .x = p.x.mul(p.t), .y = p.y.mul(p.z), .z = p.z.mul(p.t), .t = p.x.mul(p.y) };
    }
};

/// A point as an addition reads it: Y + X, Y − X, Z and 2d·T.
pub const Cached = struct {
    y_plus_x: Fe,
    y_minus_x: Fe,
    z: Fe,
    t2d: Fe,
};

/// A point in affine form as an addition reads it: y + x, y − x and
/// 2d·x·y. Its layout is fixed, so that a `Comb` crosses between the
/// kernel's builds as bytes.
pub const Precomputed = extern struct {
    y_plus_x: Fe,
    y_minus_x: Fe,
    xy2d: Fe,

    // zlinter-disable-next-line declaration_naming - std's name, in std/crypto/25519/edwards25519.zig
    pub const identityElement: Precomputed = .{ .y_plus_x = .one, .y_minus_x = .one, .xy2d = .zero };

    pub fn neg(p: Precomputed) Precomputed {
        return .{ .y_plus_x = p.y_minus_x, .y_minus_x = p.y_plus_x, .xy2d = p.xy2d.neg() };
    }

    fn cMov(p: *Precomputed, a: Precomputed, c: u64) void {
        p.y_plus_x.cMov(a.y_plus_x, c);
        p.y_minus_x.cMov(a.y_minus_x, c);
        p.xy2d.cMov(a.xy2d, c);
    }

    /// The affine forms of `points`, with one inversion for all of them, by
    /// Montgomery's trick.
    fn fromPoints(comptime n: usize, points: *const [n]Edwards25519) [n]Precomputed {
        var products: [n]Fe = undefined;
        var product = Fe.one;
        for (points, &products) |p, *out| {
            out.* = product;
            product = product.mul(p.z);
        }
        var inverse = product.invert();
        var result: [n]Precomputed = undefined;
        var k = n;
        while (k > 0) {
            k -= 1;
            const p = points[k];
            const z_inverse = inverse.mul(products[k]);
            inverse = inverse.mul(p.z);
            const x = p.x.mul(z_inverse);
            const y = p.y.mul(z_inverse);
            result[k] = .{ .y_plus_x = y.add(x), .y_minus_x = y.sub(x), .xy2d = x.mul(y).mul(Fe.edwards25519d2) };
        }
        return result;
    }

    /// `fromPoints` for public points at run time: the affine forms of
    /// `points` into `out`, with `products` as scratch, and one inversion
    /// *IN VARIABLE TIME* for all of them. `out` may be the memory of
    /// `points`: each point is read before its affine form is written,
    /// and no point after it is read again.
    fn fromPublicPoints(points: []const Projective, products: []Fe, out: []Precomputed) void {
        std.lang.assert(points.len == out.len);
        std.lang.assert(points.len == products.len);
        var product = Fe.one;
        for (points, products) |p, *partial| {
            partial.* = product;
            product = product.mul(p.z);
        }
        var inverse = product.invertPublic();
        var k = points.len;
        while (k > 0) {
            k -= 1;
            const p = points[k];
            const z_inverse = inverse.mul(products[k]);
            inverse = inverse.mul(p.z);
            const x = p.x.mul(z_inverse);
            const y = p.y.mul(z_inverse);
            out[k] = .{ .y_plus_x = y.add(x), .y_minus_x = y.sub(x), .xy2d = x.mul(y).mul(Fe.edwards25519d2) };
        }
    }
};

const rows = 32;
const row_length = 8;

/// For each of 32 rows i, the multiples 1 to 8 of 16^(2i)·B.
const base_table: [rows][row_length]Precomputed = compute: {
    @setEvalBranchQuota(100_000_000);
    var points: [rows * row_length]Edwards25519 = undefined;
    var row_base = Edwards25519.basePoint;
    for (0..rows) |i| {
        var p = row_base;
        for (0..row_length) |j| {
            points[i * row_length + j] = p;
            p = p.addCached(row_base.toCached()).toExtended();
        }
        for (0..8) |_| row_base = row_base.dbl();
    }
    const flat = Precomputed.fromPoints(points.len, &points);
    var result: [rows][row_length]Precomputed = undefined;
    for (&result, 0..) |*row, i| row.* = flat[i * row_length ..][0..row_length].*;
    break :compute result;
};

/// `digit`·16^(2i)·B from row i, for `digit` from −8 to 8, reading every
/// entry of the row.
fn select(row: *const [row_length]Precomputed, digit: i8) Precomputed {
    const bits: u8 = @bitCast(digit);
    const negative: u8 = bits >> 7;
    const magnitude: u8 = (bits ^ (0 -% negative)) +% negative;
    var t: Precomputed = .identityElement;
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
/// reduced modulo the group's order. The odd digits are added from their
/// rows, the sum is multiplied by 16, and the even digits are added: 64
/// additions and 4 doublings.
pub fn mulBase(s: [32]u8) Edwards25519 {
    std.lang.assert(s[31] & 0x80 == 0);
    var e = radix16(s);
    defer std.crypto.secureZero(i8, &e);
    var q = Edwards25519.identityElement;
    var i: usize = 1;
    while (i < 64) : (i += 2) q = q.addPrecomputed(select(&base_table[i / 2], e[i])).toExtended();
    q = q.toProjective().dbl().toProjective().dbl().toProjective().dbl().toProjective().dbl().toExtended();
    i = 0;
    while (i < 64) : (i += 2) q = q.addPrecomputed(select(&base_table[i / 2], e[i])).toExtended();
    return q;
}

/// The odd multiples of the base point, B to 127B, for digits of width 8.
const base_odd_multiples: [64]Precomputed = compute: {
    @setEvalBranchQuota(100_000_000);
    var points: [64]Edwards25519 = undefined;
    const b2 = Edwards25519.basePoint.dbl().toCached();
    points[0] = Edwards25519.basePoint;
    for (points[1..], points[0 .. points.len - 1]) |*p, previous| p.* = previous.addCached(b2).toExtended();
    break :compute Precomputed.fromPoints(points.len, &points);
};

/// The odd multiples of `p`, p to 15p, for digits of width 5.
fn oddMultiples(p: Edwards25519) [8]Cached {
    var table: [8]Cached = undefined;
    const p2 = p.dbl();
    table[0] = p.toCached();
    for (table[1..], table[0 .. table.len - 1]) |*t, previous| t.* = p2.addCached(previous).toExtended().toCached();
    return table;
}

/// The digits of `s` in non-adjacent form of width `w`, least significant
/// first: each odd and below 2^(w−1) in magnitude, or zero, with at least
/// w − 1 zeros after each that is not. `s` must be below 2^255. This is
/// curve25519-dalek's `Scalar::non_adjacent_form`.
fn nonAdjacentForm(s: [32]u8, comptime w: u4) [256]i8 {
    const width: u64 = 1 << w;
    const window_mask = width - 1;
    var x: [5]u64 = undefined;
    for (x[0..4], 0..) |*limb, i| limb.* = std.mem.readInt(u64, s[i * 8 ..][0..8], .little);
    x[4] = 0;
    var naf: [256]i8 = @splat(0);
    var pos: usize = 0;
    var carry: u64 = 0;
    while (pos < 256) {
        const index = pos / 64;
        const bit: u6 = @intCast(pos % 64);
        const bits = if (bit < 64 - @as(u7, w))
            x[index] >> bit
        else
            (x[index] >> bit) | (x[index + 1] << @intCast(64 - @as(u7, bit)));
        const window = carry + (bits & window_mask);
        if (window & 1 == 0) {
            pos += 1;
            continue;
        }
        if (window < width / 2) {
            carry = 0;
            naf[pos] = @intCast(window);
        } else {
            carry = 1;
            naf[pos] = @intCast(@as(i64, @intCast(window)) - @as(i64, @intCast(width)));
        }
        pos += w;
    }
    return naf;
}

/// [a]A + [b]B *IN VARIABLE TIME*, for public scalars below 2^255, as a
/// signature's verification needs it. This is curve25519-dalek's
/// `vartime_double_base::mul`.
pub fn mulDoubleBaseVartime(a: [32]u8, big_a: Edwards25519, b: [32]u8) Projective {
    const a_naf = nonAdjacentForm(a, 5);
    const b_naf = nonAdjacentForm(b, 8);
    var i: usize = 255;
    while (i > 0 and a_naf[i] == 0 and b_naf[i] == 0) i -= 1;
    const table = oddMultiples(big_a);
    var r: Projective = .identityElement;
    while (true) : (i -= 1) {
        var t = r.dbl();
        const digit_a = a_naf[i];
        if (digit_a > 0) {
            t = t.toExtended().addCached(table[@intCast(digit_a >> 1)]);
        } else if (digit_a < 0) {
            t = t.toExtended().subCached(table[@intCast((-digit_a) >> 1)]);
        }
        const digit_b = b_naf[i];
        if (digit_b > 0) {
            t = t.toExtended().addPrecomputed(base_odd_multiples[@intCast(digit_b >> 1)]);
        } else if (digit_b < 0) {
            t = t.toExtended().subPrecomputed(base_odd_multiples[@intCast((-digit_b) >> 1)]);
        }
        r = t.toProjective();
        if (i == 0) break;
    }
    return r;
}

/// The table that `mulBase` keeps for the base point, kept for any public
/// point P: for each of 32 rows i, the multiples 1 to 8 of 16^(2i)·P in
/// affine form. With it, a multiple of P costs 64 additions and 4
/// doublings where a window over the scalar's bits costs 253 doublings.
/// Its layout is fixed, so that it crosses between the kernel's builds as
/// bytes.
pub const Comb = extern struct {
    entries: [rows * row_length]Precomputed,

    /// Row i, the multiples of 16^(2i)·P.
    pub fn row(comb: *const Comb, i: usize) *const [row_length]Precomputed {
        return comb.entries[i * row_length ..][0..row_length];
    }

    /// Fills `comb` with the comb of `p` *IN VARIABLE TIME*, for a public
    /// point: per row a doubling, six additions and five doublings to the
    /// next, and one inversion for the 256 points. It works in place, as
    /// the comb is 24 KiB: each multiple is written in projective form
    /// where its affine form then goes, which is as big.
    pub fn init(comb: *Comb, p: Edwards25519) void {
        const points = std.mem.bytesAsValue([rows * row_length]Projective, std.mem.asBytes(&comb.entries));
        var row_base = p;
        for (0..rows) |i| {
            const multiples = points[i * row_length ..][0..row_length];
            const cached = row_base.toCached();
            multiples[0] = row_base.toProjective();
            var multiple = row_base.dbl();
            multiples[1] = multiple.toProjective();
            for (multiples[2..]) |*out| {
                multiple = multiple.addCached(cached).toExtended();
                out.* = multiple.toProjective();
            }
            // The next row's point is 2^8 times this one's, 2^5 times its
            // eighth multiple.
            var next = multiple.toProjective();
            for (0..4) |_| next = next.dbl().toProjective();
            row_base = next.dbl().toExtended();
        }
        var products: [rows * row_length]Fe = undefined;
        Precomputed.fromPublicPoints(points, &products, &comb.entries);
    }
};

/// `q` plus `digit` times the point whose multiples `row` holds, for a
/// public `digit` from −8 to 8.
fn addDigit(q: Edwards25519, row: *const [row_length]Precomputed, digit: i8) Edwards25519 {
    if (digit > 0) return q.addPrecomputed(row[@intCast(digit - 1)]).toExtended();
    if (digit < 0) return q.subPrecomputed(row[@intCast(-digit - 1)]).toExtended();
    return q;
}

/// [a]A + [b]B *IN VARIABLE TIME*, for public scalars below 2^255, with
/// A's comb and the base point's table: the digits of both in radix 16,
/// the odd ones added first, then four doublings, then the even ones, as
/// `mulBase` adds them. A batch of signatures under one key computes the
/// comb once, and each signature then costs 128 additions and 4
/// doublings, where `mulDoubleBaseVartime` costs 253 doublings and about
/// 70 additions.
pub fn mulDoubleBaseComb(a: [32]u8, comb: *const Comb, b: [32]u8) Edwards25519 {
    const a_digits = radix16(a);
    const b_digits = radix16(b);
    var q: Edwards25519 = .identityElement;
    var i: usize = 1;
    while (i < 64) : (i += 2) {
        q = addDigit(q, comb.row(i / 2), a_digits[i]);
        q = addDigit(q, &base_table[i / 2], b_digits[i]);
    }
    q = q.toProjective().dbl().toProjective().dbl().toProjective().dbl().toProjective().dbl().toExtended();
    i = 0;
    while (i < 64) : (i += 2) {
        q = addDigit(q, comb.row(i / 2), a_digits[i]);
        q = addDigit(q, &base_table[i / 2], b_digits[i]);
    }
    return q;
}

const testing = std.testing;

fn equal(p: Edwards25519, q: StdEdwards25519) !void {
    try testing.expectEqualSlices(u8, &q.toBytes(), &p.toBytes());
}

test "doubling and both additions agree with std's" {
    var prng: std.Random.DefaultPrng = .init(0xed25);
    const random = prng.random();
    for (0..32) |_| {
        var s: [32]u8 = undefined;
        random.bytes(&s);
        s[31] &= 0x1f;
        const theirs = try StdEdwards25519.basePoint.mul(s);
        const ours = try Edwards25519.fromBytes(theirs.toBytes());
        try equal(ours, theirs);
        try equal(ours.dbl(), theirs.dbl());
        try equal(ours.neg(), theirs.neg());
        const q = ours.dbl().dbl();
        try equal(ours.addCached(q.toCached()).toExtended(), theirs.add(theirs.dbl().dbl()));
        try equal(ours.subCached(q.toCached()).toExtended(), theirs.sub(theirs.dbl().dbl()));
        const affine = Precomputed.fromPoints(1, &.{q});
        try equal(ours.addPrecomputed(affine[0]).toExtended(), theirs.add(theirs.dbl().dbl()));
        try equal(ours.subPrecomputed(affine[0]).toExtended(), theirs.sub(theirs.dbl().dbl()));
    }
}

test "mulBase gives std's products of the base point" {
    var prng: std.Random.DefaultPrng = .init(0x01ab);
    const random = prng.random();
    for (0..64) |_| {
        var s: [32]u8 = undefined;
        random.bytes(&s);
        s[31] &= 0x7f;
        try equal(mulBase(s), try StdEdwards25519.basePoint.mul(s));
    }
    // The extremes of each digit: all nibbles 8, which carry, and all 15.
    for ([_][32]u8{ @splat(0x88), @splat(0xff), @splat(0x01) }) |pattern| {
        var s = pattern;
        s[31] &= 0x7f;
        try equal(mulBase(s), try StdEdwards25519.basePoint.mul(s));
    }
}

test "mulDoubleBaseVartime gives std's double-base products" {
    var prng: std.Random.DefaultPrng = .init(0xd0b1);
    const random = prng.random();
    for (0..64) |round| {
        var a: [32]u8 = undefined;
        var b: [32]u8 = undefined;
        var k: [32]u8 = undefined;
        random.bytes(&a);
        random.bytes(&b);
        random.bytes(&k);
        // Reduced scalars, as a signature has, and now and then the
        // largest digits and the top bits.
        a = StdEdwards25519.scalar.reduce(a);
        b = StdEdwards25519.scalar.reduce(b);
        if (round == 0) a = @splat(0);
        if (round == 1) b = @splat(0);
        if (round == 2) a = StdEdwards25519.scalar.reduce(@splat(0xff));
        k[31] &= 0x1f;
        const big_a = try StdEdwards25519.basePoint.mul(k);
        const theirs = try StdEdwards25519.basePoint.mulDoubleBasePublic(b, big_a, a);
        const ours = mulDoubleBaseVartime(a, try Edwards25519.fromBytes(big_a.toBytes()), b);
        try testing.expectEqualSlices(u8, &theirs.toBytes(), &ours.toBytes());
    }
}

test "mulDoubleBaseComb gives mulDoubleBaseVartime's products, and the comb of B is B's table" {
    var prng: std.Random.DefaultPrng = .init(0xc0b);
    const random = prng.random();
    for (0..16) |round| {
        var k: [32]u8 = undefined;
        random.bytes(&k);
        k[31] &= 0x1f;
        const big_a = mulBase(k);
        var comb: Comb = undefined;
        comb.init(big_a);
        for (0..8) |i| {
            var a: [32]u8 = undefined;
            var b: [32]u8 = undefined;
            random.bytes(&a);
            random.bytes(&b);
            a = StdEdwards25519.scalar.reduce(a);
            b = StdEdwards25519.scalar.reduce(b);
            // Zero, and the largest reduced scalar, whose digits carry.
            if (i == 0) a = @splat(0);
            if (i == 1) b = @splat(0);
            if (i == 2) a = StdEdwards25519.scalar.reduce(@splat(0xff));
            if (i == 3) b = @splat(0x88);
            b[31] &= 0x7f;
            const expected = mulDoubleBaseVartime(a, big_a, b);
            const ours = mulDoubleBaseComb(a, &comb, b);
            try testing.expectEqualSlices(u8, &expected.toBytes(), &ours.toBytes());
            try testing.expectEqualSlices(u8, &expected.toBytesPublic(), &ours.toProjective().toBytesPublic());
        }
        if (round == 0) {
            var of_base: Comb = undefined;
            of_base.init(Edwards25519.basePoint);
            for (0..rows) |i| for (of_base.row(i), &base_table[i]) |ours, theirs| {
                try testing.expectEqualSlices(u8, &theirs.y_plus_x.toBytes(), &ours.y_plus_x.toBytes());
                try testing.expectEqualSlices(u8, &theirs.y_minus_x.toBytes(), &ours.y_minus_x.toBytes());
                try testing.expectEqualSlices(u8, &theirs.xy2d.toBytes(), &ours.xy2d.toBytes());
            };
        }
    }
}

test "nonAdjacentForm writes digits that sum to the scalar" {
    var prng: std.Random.DefaultPrng = .init(0x0af);
    const random = prng.random();
    for (0..64) |_| {
        var s: [32]u8 = undefined;
        random.bytes(&s);
        s[31] &= 0x7f;
        const expected = std.mem.readInt(u256, &s, .little);
        inline for (.{ 5, 8 }) |w| {
            const naf = nonAdjacentForm(s, w);
            var sum: i512 = 0;
            var last: ?usize = null;
            for (naf, 0..) |digit, i| {
                if (digit == 0) continue;
                try testing.expect(@rem(digit, 2) != 0 and @abs(digit) < 1 << (w - 1));
                if (last) |l| try testing.expect(i - l >= w);
                last = i;
                sum += @as(i512, digit) << @intCast(i);
            }
            try testing.expectEqual(@as(i512, expected), sum);
        }
    }
}
