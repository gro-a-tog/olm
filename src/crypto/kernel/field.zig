//! The field of Curve25519, the integers modulo p = 2^255 − 19, in four
//! limbs of 64 bits.
//!
//! The API is std's `Fe` (std/crypto/25519/field.zig): the same names, the
//! same constants and the same results. The representation is not. std
//! keeps five limbs of 51 bits and multiplies them as 128-bit values, which
//! compiles to 230 instructions a product on x86-64; four saturated limbs,
//! each product a 64 × 64 → 128-bit multiplication and each carry an
//! addition with carry, compile to 102 with BMI2's `mulx` and 150 without.
//! A value is any 256-bit integer, congruent modulo p to the element it
//! stands for; `toBytes` reduces it fully.
//!
//! Nothing here branches on a value or indexes a table with one. Carries
//! and selections are arithmetic on masks, so the instructions and the
//! addresses are the same for every value.

const std = @import("std");
const StdFe = std.crypto.ecc.Edwards25519.Fe;

pub const Fe = extern struct {
    limbs: [4]u64,

    /// 0
    pub const zero: Fe = .{ .limbs = .{ 0, 0, 0, 0 } };
    /// 1
    pub const one: Fe = .{ .limbs = .{ 1, 0, 0, 0 } };
    /// sqrt(-1)
    pub const sqrtm1: Fe = fromStd(StdFe.sqrtm1);
    /// Edwards25519 d
    pub const edwards25519d: Fe = fromStd(StdFe.edwards25519d);
    /// Edwards25519 2d
    pub const edwards25519d2: Fe = fromStd(StdFe.edwards25519d2);

    /// The same element as std's, for its constants.
    fn fromStd(fe: StdFe) Fe {
        @setEvalBranchQuota(10_000);
        return fromBytes(fe.toBytes());
    }

    /// Unpacks 32 little-endian bytes, ignoring the top bit, as std does.
    pub fn fromBytes(s: [32]u8) Fe {
        var fe: Fe = undefined;
        inline for (&fe.limbs, 0..) |*limb, i| limb.* = std.mem.readInt(u64, s[i * 8 ..][0..8], .little);
        fe.limbs[3] &= std.math.maxInt(u63);
        return fe;
    }

    /// Packs the element, fully reduced, into 32 little-endian bytes.
    pub fn toBytes(fe: Fe) [32]u8 {
        const reduced = fe.reduce();
        var s: [32]u8 = undefined;
        inline for (reduced.limbs, 0..) |limb, i| std.mem.writeInt(u64, s[i * 8 ..][0..8], limb, .little);
        return s;
    }

    /// The representative below p.
    fn reduce(fe: Fe) Fe {
        // Fold bit 255 in as 19, which leaves a value below 2^255 + 19.
        var r = fe.limbs;
        const top = r[3] >> 63;
        r[3] &= std.math.maxInt(u63);
        r, _ = addSmall(r, 19 * top);
        // Subtract p when the value reaches it: when adding 19 sets bit 255.
        var w, _ = addSmall(r, 19);
        const mask = 0 -% (w[3] >> 63);
        w[3] &= std.math.maxInt(u63);
        inline for (&r, w) |*limb, x| limb.* ^= (limb.* ^ x) & mask;
        return .{ .limbs = r };
    }

    /// Return true if the field element is zero. The limbs meet behind
    /// `std.crypto.timing_safe.isZero`'s barrier, so that a caller that
    /// branches on the answer, as X25519 does once it has declassified
    /// it, branches once on the whole value. Compared plainly, the limbs
    /// are compared one at a time in a release-fast build, a branch for
    /// each, so that the time told which limbs of a secret were zero.
    pub fn isZero(fe: Fe) bool {
        return std.crypto.timing_safe.isZero([4]u64, fe.reduce().limbs);
    }

    /// Return true if both field elements are equivalent
    pub fn equivalent(a: Fe, b: Fe) bool {
        return a.sub(b).isZero();
    }

    /// Return true if a field element is negative: odd, once reduced.
    pub fn isNegative(fe: Fe) bool {
        return fe.reduce().limbs[0] & 1 != 0;
    }

    /// Add a field element
    pub fn add(a: Fe, b: Fe) Fe {
        var r: [4]u64 = undefined;
        var carry: u1 = 0;
        inline for (&r, a.limbs, b.limbs) |*out, x, y| out.*, carry = addCarry(x, y, carry);
        return fold(r, 38 & (0 -% @as(u64, carry)));
    }

    /// Subtract a field element
    pub fn sub(a: Fe, b: Fe) Fe {
        var r: [4]u64 = undefined;
        var borrow: u1 = 0;
        inline for (&r, a.limbs, b.limbs) |*out, x, y| out.*, borrow = subBorrow(x, y, borrow);
        // A borrow added 2^256, which is 38 more than p's multiple 2p.
        const k = 38 & (0 -% @as(u64, borrow));
        r[0], borrow = subBorrow(r[0], k, 0);
        inline for (r[1..]) |*limb| limb.*, borrow = subBorrow(limb.*, 0, borrow);
        // Only a value below 38 borrows again, and then not a third time.
        r[0] -%= 38 & (0 -% @as(u64, borrow));
        return .{ .limbs = r };
    }

    /// Negate a field element
    pub fn neg(a: Fe) Fe {
        return zero.sub(a);
    }

    /// Conditonally replace a field element with `a` if `c` is 1
    pub fn cMov(fe: *Fe, a: Fe, c: u64) void {
        const mask: u64 = 0 -% c;
        inline for (&fe.limbs, a.limbs) |*limb, x| limb.* ^= (limb.* ^ x) & mask;
    }

    /// Conditionally swap two pairs of field elements if `c` is 1
    pub fn cSwap2(a0: *Fe, b0: *Fe, a1: *Fe, b1: *Fe, c: u64) void {
        const mask: u64 = 0 -% c;
        inline for (0..4) |i| {
            const x0 = (a0.limbs[i] ^ b0.limbs[i]) & mask;
            const x1 = (a1.limbs[i] ^ b1.limbs[i]) & mask;
            a0.limbs[i] ^= x0;
            b0.limbs[i] ^= x0;
            a1.limbs[i] ^= x1;
            b1.limbs[i] ^= x1;
        }
    }

    /// Multiply two field elements
    pub inline fn mul(a: Fe, b: Fe) Fe {
        // Row by row, each row's low and high halves in a chain of their
        // own, high first, so that the carry between rows needs no flag.
        var t: [8]u64 = undefined;
        {
            const lo, const hi = mulRow(a.limbs[0], b.limbs);
            t[0] = lo[0];
            var c: u1 = 0;
            inline for (1..4) |j| t[j], c = addCarry(lo[j], hi[j - 1], c);
            t[4] = hi[3] + c;
        }
        inline for (1..4) |i| {
            const lo, const hi = mulRow(a.limbs[i], b.limbs);
            var c: u1 = 0;
            inline for (0..3) |j| t[i + 1 + j], c = addCarry(t[i + 1 + j], hi[j], c);
            t[i + 4] = hi[3] + c;
            c = 0;
            inline for (0..4) |j| t[i + j], c = addCarry(t[i + j], lo[j], c);
            t[i + 4] += c;
        }
        return reduceWide(t);
    }

    /// Square a field element
    pub inline fn sq(a: Fe) Fe {
        const x = a.limbs;
        var t: [8]u64 = undefined;
        // The products of distinct limbs, once each.
        {
            const lo, const hi = mulRow(x[0], .{ x[1], x[2], x[3], 0 });
            t[1] = lo[0];
            var c: u1 = 0;
            t[2], c = addCarry(lo[1], hi[0], 0);
            t[3], c = addCarry(lo[2], hi[1], c);
            t[4] = hi[2] + c;
        }
        {
            const lo, const hi = mulRow(x[1], .{ x[2], x[3], 0, 0 });
            var c: u1 = 0;
            t[4], c = addCarry(t[4], hi[0], 0);
            t[5] = hi[1] + c;
            c = 0;
            t[3], c = addCarry(t[3], lo[0], 0);
            t[4], c = addCarry(t[4], lo[1], c);
            t[5] += c;
            const p23 = @as(u128, x[2]) * x[3];
            t[5], c = addCarry(t[5], @truncate(p23), 0);
            t[6] = @as(u64, @truncate(p23 >> 64)) + c;
        }
        // Twice them.
        t[7] = t[6] >> 63;
        inline for (0..5) |k| {
            const i = 6 - k;
            t[i] = (t[i] << 1) | (t[i - 1] >> 63);
        }
        t[1] <<= 1;
        // And the squares of the limbs.
        var squares: [8]u64 = undefined;
        inline for (0..4) |i| {
            const square = @as(u128, x[i]) * x[i];
            squares[2 * i] = @truncate(square);
            squares[2 * i + 1] = @truncate(square >> 64);
        }
        t[0] = squares[0];
        var c: u1 = 0;
        inline for (1..8) |i| t[i], c = addCarry(t[i], squares[i], c);
        return reduceWide(t);
    }

    /// Square and double a field element
    pub fn sq2(a: Fe) Fe {
        const s = a.sq();
        return s.add(s);
    }

    /// Multiply a field element with a small (32-bit) integer
    pub fn mul32(a: Fe, comptime n: u32) Fe {
        var r: [4]u64 = undefined;
        var carry: u64 = 0;
        inline for (&r, a.limbs) |*out, x| out.*, carry = mulAdd(x, n, 0, carry);
        // carry < n, so carry · 38 fits in a limb.
        return fold(r, carry * 38);
    }

    /// Square a field element `n` times
    fn sqn(a: Fe, n: usize) Fe {
        var fe = a;
        for (0..n) |_| fe = fe.sq();
        return fe;
    }

    /// Return the inverse of a field element, or 0 if a=0, in constant
    /// time: an exponentiation by p − 2, whose steps are the same for every
    /// value. Use it wherever the value, or the point it belongs to, is
    /// secret or comes from a secret's computation: a public key's
    /// projective coordinates depend on the secret scalar that made them,
    /// though the key they encode is public.
    pub fn invert(a: Fe) Fe {
        // Each inlined product unrolls its loops while this is analysed.
        @setEvalBranchQuota(10_000);
        var t0 = a.sq();
        var t1 = t0.sqn(2).mul(a);
        t0 = t0.mul(t1);
        t1 = t1.mul(t0.sq());
        t1 = t1.mul(t1.sqn(5));
        var t2 = t1.sqn(10).mul(t1);
        t2 = t2.mul(t2.sqn(20)).sqn(10);
        t1 = t1.mul(t2);
        t2 = t1.sqn(50).mul(t1);
        return t1.mul(t2.mul(t2.sqn(100)).sqn(50)).sqn(5).mul(t0);
    }

    /// Return the inverse of a field element, or 0 if a=0, *IN VARIABLE
    /// TIME*: its branches and its count of steps follow the value. Use it
    /// only where every input is public, as the coordinates of a point
    /// that a signature's verification computed from the signature, the
    /// message and the public key. Elsewhere use `invert`.
    pub fn invertPublic(a: Fe) Fe {
        return safegcd.invert(a);
    }

    /// Return a^((p-5)/8) = a^(2^252-3)
    /// Used to compute square roots since we have p=5 (mod 8); see Cohen and Frey.
    pub fn pow2523(a: Fe) Fe {
        @setEvalBranchQuota(10_000);
        var t0 = a.mul(a.sq());
        var t1 = t0.mul(t0.sqn(2)).sq().mul(a);
        t0 = t1.sqn(5).mul(t1);
        var t2 = t0.sqn(5).mul(t1);
        t1 = t2.sqn(15).mul(t2);
        t2 = t1.sqn(30).mul(t1);
        t1 = t2.sqn(60).mul(t2);
        return t1.sqn(120).mul(t1).sqn(10).mul(t0).sqn(2).mul(a);
    }

    /// `r + k`, below 2^256, for `k` below 2^63. A carry out of the top
    /// limb is 2^256, which is 38 modulo p; it leaves a value below `k`,
    /// so adding the 38 carries no further.
    inline fn fold(r: [4]u64, k: u64) Fe {
        var out, const carry = addSmall(r, k);
        out[0] +%= 38 & (0 -% @as(u64, carry));
        return .{ .limbs = out };
    }

    /// The 512-bit `t` modulo p, below 2^256: its high half times 38,
    /// since 2^256 is 38 modulo p, added to its low half.
    inline fn reduceWide(t: [8]u64) Fe {
        const lo, const hi = mulRow(38, t[4..8].*);
        var r: [4]u64 = undefined;
        r[0] = t[0];
        var c: u1 = 0;
        inline for (1..4) |j| r[j], c = addCarry(t[j], hi[j - 1], c);
        var top = hi[3] + c;
        c = 0;
        inline for (&r, lo) |*limb, y| limb.*, c = addCarry(limb.*, y, c);
        top += c;
        // top is at most 38, so top · 38 is all that is left over.
        return fold(r, top * 38);
    }
};

/// The products of `x` with each limb of `y`, their low halves and their
/// high halves.
inline fn mulRow(x: u64, y: [4]u64) struct { [4]u64, [4]u64 } {
    var lo: [4]u64 = undefined;
    var hi: [4]u64 = undefined;
    inline for (y, &lo, &hi) |limb, *l, *h| {
        const product = @as(u128, x) * limb;
        l.* = @truncate(product);
        h.* = @truncate(product >> 64);
    }
    return .{ lo, hi };
}

/// `a + b + carry`, and the carry out. Carries are `u1`, as std's
/// `@addWithOverflow` gives them, which compiles to a chain of `adc`.
inline fn addCarry(a: u64, b: u64, carry: u1) struct { u64, u1 } {
    const s1 = @addWithOverflow(a, b);
    const s2 = @addWithOverflow(s1[0], carry);
    return .{ s2[0], s1[1] | s2[1] };
}

/// `a − b − borrow`, and the borrow out.
inline fn subBorrow(a: u64, b: u64, borrow: u1) struct { u64, u1 } {
    const d1 = @subWithOverflow(a, b);
    const d2 = @subWithOverflow(d1[0], borrow);
    return .{ d2[0], d1[1] | d2[1] };
}

/// `r + k`, and the carry out of the top limb.
inline fn addSmall(r: [4]u64, k: u64) struct { [4]u64, u1 } {
    var out = r;
    var carry: u1 = 0;
    out[0], carry = addCarry(out[0], k, 0);
    inline for (out[1..]) |*limb| limb.*, carry = addCarry(limb.*, 0, carry);
    return .{ out, carry };
}

/// `a · b + c + d`, which never overflows 128 bits, as a low and a high
/// limb.
inline fn mulAdd(a: u64, b: u64, c: u64, d: u64) struct { u64, u64 } {
    const product = @as(u128, a) * b + c + d;
    return .{ @truncate(product), @truncate(product >> 64) };
}

/// Inversion modulo p *IN VARIABLE TIME*, by the "safegcd" divsteps of
/// Bernstein and Yang (2019), in the variable-time form that Pieter
/// Wuille wrote for libsecp256k1 (`src/modinv64_impl.h`,
/// `secp256k1_modinv64_var`), whose steps and comments this follows. std
/// inverts only by exponentiation, in constant time, so this is our own.
///
/// f starts as p and g as x, and the coefficients d and e as 0 and 1,
/// which follow them so that f ≡ d·x and g ≡ e·x modulo p, up to a power
/// of 2^62 that the updates remove. Values are in five signed limbs of 62
/// bits. Each round runs 62 divsteps on the bottom 64 bits of f and g
/// alone, which yields a 2×2 matrix scaled by 2^62, then applies the
/// matrix to the whole of f and g and, modulo p, to d and e. When g
/// reaches 0, f is ±1 and d is ±x⁻¹. About ten rounds suffice; each takes
/// a run of zeros at the bottom of g at once, which is where the time
/// depends on the value.
const safegcd = struct {
    const Signed62 = [5]i64;
    const m62: u64 = std.math.maxInt(u64) >> 2;

    /// p = 2^255 − 19 in five limbs of 62 bits.
    const modulus: Signed62 = .{ @as(i64, 1 << 62) - 19, (1 << 62) - 1, (1 << 62) - 1, (1 << 62) - 1, 127 };

    /// p⁻¹ modulo 2^62, by Newton's iteration, each step doubling the
    /// bits that are right.
    const modulus_inv62: u64 = compute: {
        const m: u64 = @bitCast(modulus[0]);
        var inv: u64 = m; // right to 3 bits, as for every odd m
        for (0..5) |_| inv *%= 2 -% m *% inv;
        break :compute inv & m62;
    };

    /// The matrix that 62 divsteps leave, scaled by 2^62.
    const Transition = struct { u: i64, v: i64, q: i64, r: i64 };

    fn invert(a: Fe) Fe {
        const reduced = a.reduce().limbs;
        var d: Signed62 = .{ 0, 0, 0, 0, 0 };
        var e: Signed62 = .{ 1, 0, 0, 0, 0 };
        var f = modulus;
        var g: Signed62 = .{
            @intCast(reduced[0] & m62),
            @intCast(((reduced[0] >> 62) | (reduced[1] << 2)) & m62),
            @intCast(((reduced[1] >> 60) | (reduced[2] << 4)) & m62),
            @intCast(((reduced[2] >> 58) | (reduced[3] << 6)) & m62),
            @intCast(reduced[3] >> 56),
        };
        var len: usize = 5;
        // eta = −delta, and delta starts at 1.
        var eta: i64 = -1;
        while (true) {
            const t, eta = divsteps62(eta, @bitCast(f[0]), @bitCast(g[0]));
            updateDe(&d, &e, t);
            updateFg(len, &f, &g, t);
            // When the bottom limb of g is zero, g may be.
            if (g[0] == 0) {
                var any: i64 = 0;
                for (g[1..len]) |limb| any |= limb;
                if (any == 0) break;
            }
            // When len > 1 and limb len − 1 of both f and g is 0 or −1,
            // drop it, carrying its sign into the limb below.
            const f_top = f[len - 1];
            const g_top = g[len - 1];
            var cond: i64 = (@as(i64, @intCast(len)) - 2) >> 63;
            cond |= f_top ^ (f_top >> 63);
            cond |= g_top ^ (g_top >> 63);
            if (cond == 0) {
                f[len - 2] |= @bitCast(@as(u64, @bitCast(f_top)) << 62);
                g[len - 2] |= @bitCast(@as(u64, @bitCast(g_top)) << 62);
                len -= 1;
            }
        }
        // g is 0, so f is ±1, the greatest common divisor of p and a when
        // a is not 0. d takes f's sign, then lies in [0, p).
        normalize(&d, f[len - 1]);
        const v: [5]u64 = .{ @bitCast(d[0]), @bitCast(d[1]), @bitCast(d[2]), @bitCast(d[3]), @bitCast(d[4]) };
        return .{ .limbs = .{
            v[0] | (v[1] << 62),
            (v[1] >> 2) | (v[2] << 60),
            (v[2] >> 4) | (v[3] << 58),
            (v[3] >> 6) | (v[4] << 56),
        } };
    }

    /// 62 divsteps on the bottom 64 bits of f and g, from `eta`; returns
    /// their matrix and the new eta. Runs of zeros at the bottom of g are
    /// taken at once, and each other step cancels up to six bits of g.
    fn divsteps62(eta_in: i64, f0: u64, g0: u64) struct { Transition, i64 } {
        var eta = eta_in;
        var u: u64 = 1;
        var v: u64 = 0;
        var q: u64 = 0;
        var r: u64 = 1;
        var f = f0;
        var g = g0;
        var i: i64 = 62;
        while (true) {
            // A sentinel bit counts the zeros only up to i.
            const zeros: u6 = @intCast(@ctz(g | (@as(u64, std.math.maxInt(u64)) << @intCast(i))));
            g >>= zeros;
            u <<= zeros;
            v <<= zeros;
            eta -= zeros;
            i -= zeros;
            if (i == 0) break;
            var m: u64 = undefined;
            var w: u64 = undefined;
            if (eta < 0) {
                // Negate eta, and replace f and g with g and −f.
                eta = -eta;
                const old_f = f;
                f = g;
                g = 0 -% old_f;
                const old_u = u;
                u = q;
                q = 0 -% old_u;
                const old_v = v;
                v = r;
                r = 0 -% old_v;
                // Cancel up to six bits of g, but no more than i, and no
                // more than eta + 1, after which eta's sign flips again.
                const limit = @min(eta + 1, i);
                m = (@as(u64, std.math.maxInt(u64)) >> @intCast(64 - limit)) & 63;
                w = (f *% g *% (f *% f -% 2)) & m;
            } else {
                // Here eta tends to be smaller, so a simpler formula that
                // cancels up to four bits serves.
                const limit = @min(eta + 1, i);
                m = (@as(u64, std.math.maxInt(u64)) >> @intCast(64 - limit)) & 15;
                w = f +% (((f +% 1) & 4) << 1);
                w = ((0 -% w) *% g) & m;
            }
            g +%= f *% w;
            q +%= u *% w;
            r +%= v *% w;
            std.lang.assert(g & m == 0);
        }
        return .{ .{ .u = @bitCast(u), .v = @bitCast(v), .q = @bitCast(q), .r = @bitCast(r) }, eta };
    }

    fn low62(x: i128) i64 {
        return @intCast(@as(u64, @truncate(@as(u128, @bitCast(x)))) & m62);
    }

    /// (t·[d, e] + p·[md, me]) / 2^62, with md and me chosen to make the
    /// division exact, keeping d and e in (−2p, p).
    fn updateDe(d: *Signed62, e: *Signed62, t: Transition) void {
        // md and me start as zero, plus [u, q] when d is negative, plus
        // [v, r] when e is negative.
        const sd = d[4] >> 63;
        const se = e[4] >> 63;
        var md = (t.u & sd) + (t.v & se);
        var me = (t.q & sd) + (t.r & se);
        var cd: i128 = @as(i128, t.u) * d[0] + @as(i128, t.v) * e[0];
        var ce: i128 = @as(i128, t.q) * d[0] + @as(i128, t.r) * e[0];
        // Correct md and me so that the bottom 62 bits come out zero.
        md -= @intCast((modulus_inv62 *% @as(u64, @truncate(@as(u128, @bitCast(cd)))) +% @as(u64, @bitCast(md))) & m62);
        me -= @intCast((modulus_inv62 *% @as(u64, @truncate(@as(u128, @bitCast(ce)))) +% @as(u64, @bitCast(me))) & m62);
        cd += @as(i128, modulus[0]) * md;
        ce += @as(i128, modulus[0]) * me;
        std.lang.assert(low62(cd) == 0);
        std.lang.assert(low62(ce) == 0);
        cd >>= 62;
        ce >>= 62;
        inline for (1..5) |i| {
            cd += @as(i128, t.u) * d[i] + @as(i128, t.v) * e[i] + @as(i128, modulus[i]) * md;
            ce += @as(i128, t.q) * d[i] + @as(i128, t.r) * e[i] + @as(i128, modulus[i]) * me;
            d[i - 1] = low62(cd);
            e[i - 1] = low62(ce);
            cd >>= 62;
            ce >>= 62;
        }
        d[4] = @intCast(cd);
        e[4] = @intCast(ce);
    }

    /// t·[f, g] / 2^62 over the first `len` limbs, which divides exactly.
    fn updateFg(len: usize, f: *Signed62, g: *Signed62, t: Transition) void {
        var cf: i128 = @as(i128, t.u) * f[0] + @as(i128, t.v) * g[0];
        var cg: i128 = @as(i128, t.q) * f[0] + @as(i128, t.r) * g[0];
        std.lang.assert(low62(cf) == 0);
        std.lang.assert(low62(cg) == 0);
        cf >>= 62;
        cg >>= 62;
        for (1..len) |i| {
            cf += @as(i128, t.u) * f[i] + @as(i128, t.v) * g[i];
            cg += @as(i128, t.q) * f[i] + @as(i128, t.r) * g[i];
            f[i - 1] = low62(cf);
            g[i - 1] = low62(cg);
            cf >>= 62;
            cg >>= 62;
        }
        f[len - 1] = @intCast(cf);
        g[len - 1] = @intCast(cg);
    }

    /// Brings `r` from (−2p, p) to [0, p), negated first when `sign` is
    /// negative.
    fn normalize(r: *Signed62, sign: i64) void {
        const add_first = r[4] >> 63;
        for (r, modulus) |*limb, m| limb.* += m & add_first;
        const negate = sign >> 63;
        for (r) |*limb| limb.* = (limb.* ^ negate) - negate;
        carry(r);
        const add_again = r[4] >> 63;
        for (r, modulus) |*limb, m| limb.* += m & add_again;
        carry(r);
    }

    /// Brings limbs 0 to 3 back to [0, 2^62), carrying into the next.
    fn carry(r: *Signed62) void {
        inline for (0..4) |i| {
            r[i + 1] += r[i] >> 62;
            r[i] &= @intCast(m62);
        }
    }
};

const testing = std.testing;
const p: u512 = (1 << 255) - 19;

fn toInt(fe: Fe) u512 {
    var x: u512 = 0;
    inline for (fe.limbs, 0..) |limb, i| x |= @as(u512, limb) << (64 * i);
    return x;
}

fn fromInt(x: u512) Fe {
    var fe: Fe = undefined;
    inline for (&fe.limbs, 0..) |*limb, i| limb.* = @truncate(x >> (64 * i));
    return fe;
}

/// Values at the edges of the representation: zero, p and its
/// neighbours, 2p, 2^255 and 2^256 − 1.
const edges = [_]u512{ 0, 1, 19, 37, 38, p - 1, p, p + 1, p + 18, p + 19, 2 * p - 1, 2 * p, (1 << 255) - 1, 1 << 255, (1 << 256) - 39, (1 << 256) - 38, (1 << 256) - 1 };

test "arithmetic agrees with the integers modulo p, at the edges and at random" {
    var prng: std.Random.DefaultPrng = .init(0x0f1e1d);
    const random = prng.random();
    var values: [edges.len + 200]u512 = undefined;
    @memcpy(values[0..edges.len], &edges);
    for (values[edges.len..]) |*v| v.* = random.int(u256);
    for (values) |x| {
        const a = fromInt(x);
        try testing.expectEqual((x * x) % p, toInt(a.sq()) % p);
        try testing.expectEqual((x * 121666) % p, toInt(a.mul32(121666)) % p);
        try testing.expectEqual((2 * p - x % p) % p, toInt(a.neg()) % p);
        var bytes: [32]u8 = undefined;
        std.mem.writeInt(u256, &bytes, @intCast(x % p), .little);
        try testing.expectEqualSlices(u8, &bytes, &a.toBytes());
        try testing.expectEqual(x % p == 0, a.isZero());
        try testing.expectEqual((x % p) & 1 == 1, a.isNegative());
        for (values[0..40]) |y| {
            const b = fromInt(y);
            try testing.expectEqual((x * y) % p, toInt(a.mul(b)) % p);
            try testing.expectEqual((x + y) % p, toInt(a.add(b)) % p);
            try testing.expectEqual((x + 4 * p - y) % p, toInt(a.sub(b)) % p);
        }
    }
}

test "invert, pow2523 and the constants agree with std's" {
    var prng: std.Random.DefaultPrng = .init(0x2523);
    const random = prng.random();
    var zero = Fe.zero;
    _ = &zero;
    try testing.expect(zero.invert().isZero());
    for (0..50) |_| {
        var bytes: [32]u8 = undefined;
        random.bytes(&bytes);
        const ours = Fe.fromBytes(bytes);
        const theirs = StdFe.fromBytes(bytes);
        try testing.expectEqualSlices(u8, &theirs.invert().toBytes(), &ours.invert().toBytes());
        try testing.expectEqualSlices(u8, &theirs.pow2523().toBytes(), &ours.pow2523().toBytes());
        try testing.expect(ours.mul(ours.invert()).equivalent(Fe.one));
        try testing.expectEqualSlices(u8, &theirs.sq2().toBytes(), &ours.sq2().toBytes());
    }
    try testing.expect(Fe.sqrtm1.sq().equivalent(Fe.one.neg()));
    try testing.expect(Fe.edwards25519d.add(Fe.edwards25519d).equivalent(Fe.edwards25519d2));
}

test "invertPublic gives invert's inverse, at the edges and at random" {
    var prng: std.Random.DefaultPrng = .init(0x5afe9cd);
    const random = prng.random();
    var values: [edges.len + 2000]u512 = undefined;
    @memcpy(values[0..edges.len], &edges);
    for (values[edges.len..], 0..) |*v, i| {
        v.* = random.int(u256);
        // Short values and values just under p, where rounds end early or
        // limbs drop, now and then.
        if (i % 7 == 0) v.* >>= random.uintLessThan(u9, 256);
        if (i % 11 == 0) v.* = p - (v.* >> 200);
    }
    for (values) |x| {
        const a = fromInt(x);
        const inverse = a.invertPublic();
        try testing.expectEqualSlices(u8, &a.invert().toBytes(), &inverse.toBytes());
        // Fully reduced, as `invert`'s need not be.
        try testing.expect(toInt(inverse) < p);
    }
}

test "fromBytes ignores the top bit, as std's does" {
    var bytes: [32]u8 = @splat(0xff);
    try testing.expectEqualSlices(u8, &StdFe.fromBytes(bytes).toBytes(), &Fe.fromBytes(bytes).toBytes());
    bytes = @splat(0);
    bytes[31] = 0x80;
    try testing.expect(Fe.fromBytes(bytes).isZero());
}

test "cMov and cSwap2 move only when asked" {
    const a = fromInt(5);
    const b = fromInt(7);
    var x = a;
    x.cMov(b, 0);
    try testing.expectEqual(a, x);
    x.cMov(b, 1);
    try testing.expectEqual(b, x);
    var c = a;
    var d = b;
    var e = b;
    var f = a;
    Fe.cSwap2(&c, &d, &e, &f, 1);
    try testing.expectEqual(b, c);
    try testing.expectEqual(a, d);
    try testing.expectEqual(a, e);
    try testing.expectEqual(b, f);
}
