//! X25519 (RFC 7748) as std's `X25519` (std/crypto/25519/x25519.zig) has
//! it, with its key pairs and its scalar multiplication, but with public
//! keys made from `base_point`'s table, four times faster than std's
//! Montgomery ladder. Every account, one-time key and ratchet key makes one.

const std = @import("std");
const X25519 = std.crypto.dh.X25519;
const base_point = @import("base_point.zig");

pub const secret_length = X25519.secret_length;
pub const public_length = X25519.public_length;
pub const shared_length = X25519.shared_length;
pub const seed_length = X25519.seed_length;
pub const KeyPair = X25519.KeyPair;
pub const scalarmult = X25519.scalarmult;

/// The key pair whose secret key is `seed`, as std's
/// `X25519.KeyPair.generateDeterministic` makes it.
pub fn generateDeterministic(seed: [seed_length]u8) KeyPair {
    return .{ .public_key = recoverPublicKey(seed), .secret_key = seed };
}

/// The public key of `secret_key`, as std's `X25519.recoverPublicKey`
/// computes it.
pub fn recoverPublicKey(secret_key: [secret_length]u8) [public_length]u8 {
    return base_point.x25519PublicKey(secret_key);
}

test {
    _ = base_point;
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
