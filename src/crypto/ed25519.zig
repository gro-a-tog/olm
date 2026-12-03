//! Ed25519 signatures (RFC 8032) with the 64-byte expanded secret keys that
//! libolm stores.
//!
//! std's `Ed25519.KeyPair` (std/crypto/25519/ed25519.zig) keeps the 32-byte
//! seed and expands it at each signature. libolm keeps, and pickles, the
//! expansion itself: the clamped scalar and the nonce prefix, each 32 bytes.
//! A pickle from libolm holds no seed, so this type keeps the expansion and
//! signs from it with std's curve and scalar arithmetic, in the steps std's
//! private `Signer` takes. Verification is std's, strict as vodozemac's is.

const std = @import("std");
const Sha512 = std.crypto.hash.sha2.Sha512;
const Ed25519 = std.crypto.sign.Ed25519;
const Curve = Ed25519.Curve;

pub const public_length = 32;
pub const secret_length = 64;
pub const signature_length = 64;
pub const seed_length = 32;

/// A key pair with the secret in libolm's expanded form.
pub const KeyPair = struct {
    public_key: [public_length]u8,
    /// The clamped scalar, then the prefix that seeds each nonce.
    secret_key: [secret_length]u8,

    /// Expands `seed` as RFC 8032 does, as libolm's `ed25519_create_keypair`
    /// does with its 32 random bytes.
    pub fn generateDeterministic(seed: [seed_length]u8) KeyPair {
        var kp: KeyPair = undefined;
        Sha512.hash(&seed, &kp.secret_key, .{});
        Curve.scalar.clamp(kp.secret_key[0..32]);
        kp.public_key = publicKey(kp.secret_key[0..32].*);
        return kp;
    }

    pub fn generate(io: std.Io) KeyPair {
        var seed: [seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        io.random(&seed);
        return generateDeterministic(seed);
    }

    /// Signs `msg` deterministically, as RFC 8032 and libolm do.
    pub fn sign(kp: *const KeyPair, msg: []const u8) [signature_length]u8 {
        var h = Sha512.init(.{});
        h.update(kp.secret_key[32..64]);
        h.update(msg);
        var nonce64: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &nonce64);
        h.final(&nonce64);
        var nonce = Curve.scalar.reduce64(nonce64);
        defer std.crypto.secureZero(u8, &nonce);

        // The nonce is zero with probability 2^-252, and the product is the
        // identity only then.
        const r = (Curve.basePoint.mul(nonce) catch unreachable).toBytes();

        h = Sha512.init(.{});
        h.update(&r);
        h.update(&kp.public_key);
        h.update(msg);
        var hram64: [64]u8 = undefined;
        h.final(&hram64);
        const hram = Curve.scalar.reduce64(hram64);

        const s = Curve.scalar.mulAdd(hram, kp.secret_key[0..32].*, nonce);
        return r ++ s;
    }

    /// Overwrites the secret.
    pub fn deinit(kp: *KeyPair) void {
        std.crypto.secureZero(u8, std.mem.asBytes(kp));
    }
};

/// The public key of a clamped scalar.
fn publicKey(scalar: [32]u8) [public_length]u8 {
    // A clamped scalar is a multiple of 8 below 2^255 and never zero modulo
    // the group order, so the product is never the identity.
    return (Curve.basePoint.mul(scalar) catch unreachable).toBytes();
}

pub const VerifyError = error{SignatureVerificationFailed};

/// Checks `signature` over `msg` under `public_key`, rejecting
/// non-canonical encodings and small-order keys, as ed25519-dalek's
/// `verify_strict` does for vodozemac.
pub fn verify(public_key: [public_length]u8, msg: []const u8, signature: [signature_length]u8) VerifyError!void {
    const pk = Ed25519.PublicKey.fromBytes(public_key) catch return error.SignatureVerificationFailed;
    Ed25519.Signature.fromBytes(signature).verifyStrict(msg, pk) catch return error.SignatureVerificationFailed;
}

const testing = std.testing;

fn hexToBytes(comptime hex: []const u8) [hex.len / 2]u8 {
    var bytes: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, hex) catch unreachable;
    return bytes;
}

test "keys and signatures match RFC 8032, test 1 and test 3" {
    const kp1 = KeyPair.generateDeterministic(hexToBytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
    try testing.expectEqualSlices(u8, &hexToBytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), &kp1.public_key);
    const sig1 = kp1.sign("");
    try testing.expectEqualSlices(u8, &hexToBytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"), &sig1);
    try verify(kp1.public_key, "", sig1);

    const kp3 = KeyPair.generateDeterministic(hexToBytes("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"));
    const msg3 = hexToBytes("af82");
    const sig3 = kp3.sign(&msg3);
    try testing.expectEqualSlices(u8, &hexToBytes("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"), &sig3);
    try verify(kp3.public_key, &msg3, sig3);
    try testing.expectError(error.SignatureVerificationFailed, verify(kp3.public_key, "af83", sig3));
}

test "signatures agree with std's Ed25519 for the same seed" {
    const seed: [32]u8 = @splat(0x5a);
    const ours = KeyPair.generateDeterministic(seed);
    const theirs = try Ed25519.KeyPair.generateDeterministic(seed);
    try testing.expectEqualSlices(u8, &theirs.public_key.toBytes(), &ours.public_key);
    const msg = "It's a secret to everybody";
    try testing.expectEqualSlices(u8, &(try theirs.sign(msg, null)).toBytes(), &ours.sign(msg));
}
