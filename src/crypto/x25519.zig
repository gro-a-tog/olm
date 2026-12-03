//! X25519 (RFC 7748) as std's `X25519` (std/crypto/25519/x25519.zig) has
//! it, with its key pairs, on the kernel's arithmetic (`kernel/montgomery.zig`
//! by way of `dispatch.zig`): public keys from a table of the base point's
//! multiples, four times faster than std's Montgomery ladder, and shared
//! secrets from the same ladder on faster field arithmetic. Every
//! account, one-time key and ratchet key makes a public key, and every
//! session three shared secrets.

const std = @import("std");
const X25519 = std.crypto.dh.X25519;
const dispatch = @import("dispatch.zig");

pub const secret_length = X25519.secret_length;
pub const public_length = X25519.public_length;
pub const shared_length = X25519.shared_length;
pub const seed_length = X25519.seed_length;
pub const KeyPair = X25519.KeyPair;

/// The shared secret of `secret_key` and `public_key`, as std's
/// `X25519.scalarmult` computes it.
pub fn scalarmult(secret_key: [secret_length]u8, public_key: [public_length]u8) std.crypto.errors.IdentityElementError![shared_length]u8 {
    return dispatch.x25519(secret_key, public_key);
}

/// The key pair whose secret key is `seed`, as std's
/// `X25519.KeyPair.generateDeterministic` makes it.
pub fn generateDeterministic(seed: [seed_length]u8) KeyPair {
    return .{ .public_key = recoverPublicKey(seed), .secret_key = seed };
}

/// The public key of `secret_key`, as std's `X25519.recoverPublicKey`
/// computes it.
pub fn recoverPublicKey(secret_key: [secret_length]u8) [public_length]u8 {
    return dispatch.x25519PublicKey(secret_key);
}

test "scalarmult gives std's shared secrets" {
    for ([_]u8{ 0, 1, 6, 0x80, 0xff }) |byte| {
        const secret: [secret_length]u8 = @splat(byte);
        const public = recoverPublicKey(@splat(byte +% 1));
        try std.testing.expectEqual(try X25519.scalarmult(secret, public), try scalarmult(secret, public));
    }
}

test "generateDeterministic gives std's key pairs" {
    for ([_]u8{ 0, 1, 6, 0x80, 0xff }) |byte| {
        const seed: [seed_length]u8 = @splat(byte);
        const expected = X25519.KeyPair.generateDeterministic(seed);
        const actual = generateDeterministic(seed);
        try std.testing.expectEqualSlices(u8, &expected.public_key, &actual.public_key);
        try std.testing.expectEqualSlices(u8, &expected.secret_key, &actual.secret_key);
    }
}
