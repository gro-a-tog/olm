//! X25519's scalar multiplication (RFC 7748), the Montgomery ladder of
//! std's `Curve25519` (std/crypto/25519/curve25519.zig) on `field.zig`'s
//! arithmetic, where it costs half as many instructions.
//!
//! The ladder takes the same steps and swaps for every scalar, and swaps
//! with masks, so neither the secret's bits nor the point steer a branch
//! or an address.

const std = @import("std");
const builtin = @import("builtin");
const Fe = @import("field.zig").Fe;
const edwards = @import("edwards.zig");
const stack = @import("stack.zig");
const IdentityElementError = std.crypto.errors.IdentityElementError;

/// How many bytes of stack below their caller `scalarmultInner` and
/// `recoverPublicKeyInner` may write, which `scalarmult` and
/// `recoverPublicKey` overwrite after them (`stack.zig`), so that the
/// ladder's last values, which give the shared secret, and the multiples
/// of B that the scalar's digits selected do not outlive the call. The
/// test "X25519 burns the stack its calls reach" measures the depth in each
/// optimize mode and on each build of the kernel. On 2026-12-15, on each
/// build for x86-64 and for the native processor, the deepest was
/// `scalarmultInner`'s in Debug, 243,633 bytes, and `recoverPublicKeyInner`'s
/// in the others: 2,416 in ReleaseSafe, 2,328 in ReleaseFast and 2,720 in
/// ReleaseSmall.
const burn_length = switch (builtin.mode) {
    .debug => 288 * 1024,
    .safe => 3072,
    .fast => 3072,
    .small => 4096,
};

/// Multiplies the point whose u coordinate `public_key` encodes by the
/// clamped `secret_key`, as std's `X25519.scalarmult` does, top bit of
/// the point ignored and all.
pub fn scalarmult(secret_key: [32]u8, public_key: [32]u8) IdentityElementError![32]u8 {
    // A copy that this frame zeroes, since the inner call needs the key in
    // memory, and a parameter's place in this frame, above the burn, would
    // keep it after the call.
    var s = secret_key;
    defer std.crypto.secureZero(u8, &s);
    return stack.callThenBurn(burn_length, scalarmultInner, .{ &s, public_key });
}

fn scalarmultInner(secret_key: *const [32]u8, public_key: [32]u8) IdentityElementError![32]u8 {
    return ladder(Fe.fromBytes(public_key), secret_key, 255);
}

/// Takes the secret key by pointer, as std's `scalar.clamp` takes the
/// scalar, and clamps it into its own frame, which it zeroes on return, so
/// that no copy of the scalar outlives the call. The loop reads the scalar
/// from that frame: read through a pointer instead, it cost 8 instructions
/// a step more in a release-fast build for a baseline processor.
fn ladder(x1: Fe, secret_key: *const [32]u8, comptime bits: usize) IdentityElementError![32]u8 {
    var s = secret_key.*;
    defer std.crypto.secureZero(u8, &s);
    std.crypto.ecc.Curve25519.scalar.clamp(&s);
    var x2 = Fe.one;
    var z2 = Fe.zero;
    var x3 = x1;
    var z3 = Fe.one;
    var swap: u8 = 0;
    var pos: usize = bits - 1;
    while (true) : (pos -= 1) {
        const bit = (s[pos >> 3] >> @as(u3, @truncate(pos))) & 1;
        swap ^= bit;
        Fe.cSwap2(&x2, &x3, &z2, &z3, swap);
        swap = bit;
        const a = x2.add(z2);
        const b = x2.sub(z2);
        const aa = a.sq();
        const bb = b.sq();
        x2 = aa.mul(bb);
        const e = aa.sub(bb);
        const da = x3.sub(z3).mul(a);
        const cb = x3.add(z3).mul(b);
        x3 = da.add(cb).sq();
        z3 = x1.mul(da.sub(cb).sq());
        z2 = e.mul(bb.add(e.mul32(121666)));
        if (pos == 0) break;
    }
    Fe.cSwap2(&x2, &x3, &z2, &z3, swap);
    const x = x2.mul(z2.invert());
    // Whether the result is the identity depends on the point alone, which
    // then has a small order, and the caller learns it from the error.
    var is_identity = x.isZero();
    std.crypto.timing_safe.declassify(&is_identity);
    if (is_identity) return error.IdentityElement;
    return x.toBytes();
}

/// The X25519 public key of `secret_key`, as std's
/// `X25519.recoverPublicKey` makes it, by way of Edwards25519: the clamped
/// scalar times B from `edwards.mulBase`'s table, mapped to its Montgomery
/// u = (1 + y) / (1 − y).
pub fn recoverPublicKey(secret_key: [32]u8) [32]u8 {
    // As in `scalarmult`.
    var s = secret_key;
    defer std.crypto.secureZero(u8, &s);
    return stack.callThenBurn(burn_length, recoverPublicKeyInner, .{&s});
}

fn recoverPublicKeyInner(secret_key: *const [32]u8) [32]u8 {
    var s = secret_key.*;
    defer std.crypto.secureZero(u8, &s);
    std.crypto.ecc.Curve25519.scalar.clamp(&s);
    const p = edwards.mulBase(s);
    // A clamped scalar is never zero modulo the order, so y is never one.
    return p.z.add(p.y).mul(p.z.sub(p.y).invert()).toBytes();
}

const testing = std.testing;
const X25519 = std.crypto.dh.X25519;

test "scalarmult gives std's shared secrets, for keys off the curve too" {
    var prng: std.Random.DefaultPrng = .init(0x7748);
    const random = prng.random();
    for (0..48) |round| {
        var secret: [32]u8 = undefined;
        var public: [32]u8 = undefined;
        random.bytes(&secret);
        random.bytes(&public);
        // A u of p or more, and a set top bit, now and then.
        if (round % 8 == 1) public[31] |= 0x80;
        if (round % 8 == 2) public = @splat(0xff);
        const theirs = X25519.scalarmult(secret, public);
        const ours = scalarmult(secret, public);
        if (theirs) |shared| {
            try testing.expectEqualSlices(u8, &shared, &(try ours));
        } else |err| {
            try testing.expectError(err, ours);
        }
    }
    // A point of small order gives the identity: u = 0 and u = 1.
    var zero: [32]u8 = @splat(0);
    try testing.expectError(error.IdentityElement, scalarmult(@splat(0x42), zero));
    zero[0] = 1;
    try testing.expectError(error.IdentityElement, scalarmult(@splat(0x42), zero));
}

test "RFC 7748, section 6.1: both shared secrets" {
    var alice_secret: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&alice_secret, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    var bob_secret: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bob_secret, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    var alice_public: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&alice_public, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    var shared: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&shared, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    try testing.expectEqualSlices(u8, &alice_public, &recoverPublicKey(alice_secret));
    try testing.expectEqualSlices(u8, &shared, &try scalarmult(alice_secret, recoverPublicKey(bob_secret)));
    try testing.expectEqualSlices(u8, &shared, &try scalarmult(bob_secret, alice_public));
}

test "RFC 7748, section 5.2: both vectors, the second with u's top bit set, and one iteration" {
    // std/crypto/25519/x25519.zig tests the same three.
    const vectors = [_][3][]const u8{
        .{
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        },
        .{
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
        },
        .{
            "0900000000000000000000000000000000000000000000000000000000000000",
            "0900000000000000000000000000000000000000000000000000000000000000",
            "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079",
        },
    };
    for (vectors) |vector| {
        var secret: [32]u8 = undefined;
        var public: [32]u8 = undefined;
        var shared: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&secret, vector[0]);
        _ = try std.fmt.hexToBytes(&public, vector[1]);
        _ = try std.fmt.hexToBytes(&shared, vector[2]);
        try testing.expectEqualSlices(u8, &shared, &try scalarmult(secret, public));
    }
}

test "recoverPublicKey gives std's X25519 public keys" {
    var prng: std.Random.DefaultPrng = .init(0x02cd);
    const random = prng.random();
    for (0..64) |_| {
        var secret: [32]u8 = undefined;
        random.bytes(&secret);
        try testing.expectEqualSlices(u8, &X25519.recoverPublicKey(secret), &recoverPublicKey(secret));
    }
}

test "X25519 burns the stack its calls reach" {
    const secret: [32]u8 = @splat(0x77);
    const public = recoverPublicKey(@splat(0x42));
    try stack.expectWithin(burn_length, scalarmultInner, .{ &secret, public });
    try stack.expectWithin(burn_length, recoverPublicKeyInner, .{&secret});
}
