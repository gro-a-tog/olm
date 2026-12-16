//! Ed25519 signatures (RFC 8032) with the 64-byte expanded secret keys that
//! libolm stores.
//!
//! std's `Ed25519.KeyPair` (std/crypto/25519/ed25519.zig) keeps the 32-byte
//! seed and expands it at each signature. libolm keeps, and pickles, the
//! expansion itself: the clamped scalar and the nonce prefix, each 32 bytes.
//! A pickle from libolm holds no seed, so this type keeps the expansion and
//! signs from it in the steps std's private `Signer` takes. The kernel
//! (`kernel/ed25519.zig`, by way of `dispatch.zig`) does the arithmetic:
//! the base point from a table of its multiples, and a verification that
//! accepts what vodozemac's accepts, ed25519-dalek's `verify_strict`, in
//! under half the instructions of std's `verifyStrict`.
//!
//! The calls that use the secret key are generic over who overwrites the
//! stack after them (`stack.Clearing`): olm exports `With(.callee)`, and
//! its own code calls `With(.caller)`, which leaves that to the public
//! call that makes them. Both share one `KeyPair`, whose own calls
//! overwrite the stack, as `With(.callee)`'s do. Verifying uses only
//! public keys, and leaves the stack as it is.

const std = @import("std");
const Sha512 = std.crypto.hash.sha2.Sha512;
const Ed25519 = std.crypto.sign.Ed25519;
const Curve = Ed25519.Curve;
const dispatch = @import("dispatch.zig");
const stack = @import("stack.zig");

// zlinter-disable-next-line declaration_naming - a namespace naming itself, as std/mem.zig does with `const mem = @This();`
const ed25519 = @This();

/// Ed25519 with `clearing`. The calls are inline, so that with `.callee`
/// no frame of theirs holds a key above the stack they clear. Each
/// function of a key pair here is the call of `KeyPair` of its name.
pub fn With(comptime clearing: stack.Clearing) type {
    return struct {
        pub const public_length = ed25519.public_length;
        pub const secret_length = ed25519.secret_length;
        pub const signature_length = ed25519.signature_length;
        pub const seed_length = ed25519.seed_length;
        pub const KeyPair = ed25519.KeyPair;
        pub const VerifyError = ed25519.VerifyError;
        pub const verify = ed25519.verify;
        pub const VerifyingKey = ed25519.VerifyingKey;
        pub const BatchVerifier = ed25519.BatchVerifier;

        pub inline fn generateDeterministic(seed: [ed25519.seed_length]u8) ed25519.KeyPair {
            return stack.call(clearing, .curve, generateDeterministicInner, .{seed});
        }

        pub inline fn fromSecretKey(secret_key: [ed25519.secret_length]u8) ed25519.KeyPair {
            return stack.call(clearing, .curve, fromSecretKeyInner, .{secret_key});
        }

        pub inline fn generate(io: std.Io) ed25519.KeyPair {
            return stack.call(clearing, .curve, generateInner, .{io});
        }

        pub inline fn sign(kp: *const ed25519.KeyPair, msg: []const u8) [ed25519.signature_length]u8 {
            return stack.call(clearing, .curve, dispatch.ed25519Sign, .{ &kp.secret_key, kp.public_key, msg });
        }
    };
}

const public_length = 32;
const secret_length = 64;
const signature_length = 64;
const seed_length = 32;

/// A key pair with the secret in libolm's expanded form.
const KeyPair = struct {
    public_key: [public_length]u8,
    /// The clamped scalar, then the prefix that seeds each nonce.
    secret_key: [secret_length]u8,
    /// The seed the secret was expanded from, which vodozemac's pickles and
    /// dehydrated devices hold. A key pair from a libolm pickle has none,
    /// since libolm keeps only the expansion.
    seed: ?[seed_length]u8,

    /// Expands `seed` as RFC 8032 does, as libolm's `ed25519_create_keypair`
    /// does with its 32 random bytes.
    pub inline fn generateDeterministic(seed: [seed_length]u8) KeyPair {
        return With(.callee).generateDeterministic(seed);
    }

    /// The key pair of an expanded secret with no seed, as vodozemac's
    /// pickles hold a key that came from libolm. The scalar is clamped, as
    /// ed25519-dalek's `ExpandedSecretKey::from_bytes` clamps it for
    /// vodozemac, and the public key is computed from it, so that the key
    /// and every signature are vodozemac's whatever the 64 bytes hold. A
    /// pickle written again holds the clamped scalar where vodozemac's
    /// holds the bytes it read; the two differ only for a scalar that
    /// neither libolm nor vodozemac makes, and both read back as the same
    /// key.
    pub inline fn fromSecretKey(secret_key: [secret_length]u8) KeyPair {
        return With(.callee).fromSecretKey(secret_key);
    }

    /// `generateDeterministic` with random bytes from `io`.
    pub inline fn generate(io: std.Io) KeyPair {
        return With(.callee).generate(io);
    }

    /// Signs `msg` deterministically, as RFC 8032 and libolm do.
    pub inline fn sign(kp: *const KeyPair, msg: []const u8) [signature_length]u8 {
        return With(.callee).sign(kp, msg);
    }

    /// Overwrites the secret.
    pub fn deinit(kp: *KeyPair) void {
        std.crypto.secureZero(u8, std.mem.asBytes(kp));
    }
};

fn generateDeterministicInner(seed: [seed_length]u8) KeyPair {
    var kp: KeyPair = undefined;
    kp.seed = seed;
    Sha512.hash(&seed, &kp.secret_key, .{});
    Curve.scalar.clamp(kp.secret_key[0..32]);
    kp.public_key = publicKey(kp.secret_key[0..32]);
    return kp;
}

fn fromSecretKeyInner(secret_key: [secret_length]u8) KeyPair {
    var kp: KeyPair = .{ .public_key = undefined, .secret_key = secret_key, .seed = null };
    Curve.scalar.clamp(kp.secret_key[0..32]);
    kp.public_key = publicKey(kp.secret_key[0..32]);
    return kp;
}

fn generateInner(io: std.Io) KeyPair {
    var seed: [seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    io.random(&seed);
    return generateDeterministicInner(seed);
}

/// The public key of a clamped scalar.
fn publicKey(scalar: *const [32]u8) [public_length]u8 {
    return dispatch.ed25519PublicKey(scalar);
}

const VerifyError = error{SignatureVerificationFailed};

/// Checks `signature` over `msg` under `public_key`, rejecting
/// non-canonical encodings, a key of small order and an R of small order,
/// as ed25519-dalek's `verify_strict` does for vodozemac. std's
/// `verifyStrict` refuses an R of small order only when its x is zero.
fn verify(public_key: [public_length]u8, msg: []const u8, signature: [signature_length]u8) VerifyError!void {
    return dispatch.ed25519Verify(public_key, msg, signature);
}

/// A public key decoded for verification, which costs about a square
/// root to make: a party that checks many signatures under one key, as a
/// Megolm session does, keeps it, as vodozemac's `Ed25519PublicKey` keeps
/// ed25519-dalek's decoded point.
const VerifyingKey = struct {
    decoded: [dispatch.decoded_key_length]u8,

    /// Fails for a key that `verify` refuses whatever the signature.
    pub fn fromBytes(public_key: [public_length]u8) VerifyError!VerifyingKey {
        return .{ .decoded = try dispatch.ed25519Decode(public_key) };
    }

    /// `verify` under this key.
    pub fn verify(key: *const VerifyingKey, msg: []const u8, signature: [signature_length]u8) VerifyError!void {
        return dispatch.ed25519VerifyDecoded(&key.decoded, msg, signature);
    }
};

/// A public key prepared for checking a batch of signatures: the comb of
/// its multiples (`kernel/edwards.zig`), 24 KiB, with which each
/// signature costs 128 additions and 4 doublings where
/// `VerifyingKey.verify` doubles 253 times, so a little under half as
/// much. Making it costs about as much as checking two signatures, so a
/// batch pays from `min_batch` signatures on. It holds nothing secret.
const BatchVerifier = struct {
    key: [dispatch.batch_key_length]u8 align(dispatch.batch_key_alignment),

    /// The fewest signatures under one key for which a batch costs less
    /// than checking each.
    pub const min_batch = 4;

    /// Prepares `key` in place, as std's `Io.File.MultiReader.init`
    /// fills its reader, since the comb is too big to return.
    pub fn init(verifier: *BatchVerifier, key: *const VerifyingKey) void {
        dispatch.ed25519PrepareBatch(&verifier.key, &key.decoded);
    }

    /// Sets `valid[i]` to whether `signatures[i]` over `msgs[i]` holds.
    /// Each verdict is the one `VerifyingKey.verify` gives, on every
    /// input: the batch computes the same point for each signature and
    /// compares its encoding with R, where std's `Ed25519.verifyBatch`
    /// checks one random combination of them all, which can neither say
    /// which failed nor refuse every signature that a strict check does.
    pub fn verify(
        verifier: *const BatchVerifier,
        msgs: []const []const u8,
        signatures: []const *const [signature_length]u8,
        valid: []bool,
    ) void {
        dispatch.ed25519VerifyBatch(&verifier.key, msgs, signatures, valid);
    }
};

const testing = std.testing;

fn hexToBytes(comptime hex: []const u8) [hex.len / 2]u8 {
    var bytes: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, hex) catch unreachable;
    return bytes;
}

test {
    _ = dispatch;
}

test "each call with the secret key stays within the stack it overwrites" {
    const seed: [seed_length]u8 = @splat(6);
    try stack.expectWithin(.curve, generateDeterministicInner, .{seed});
    try stack.expectWithin(.curve, generateInner, .{testing.io});
    const kp: KeyPair = .generateDeterministic(seed);
    try stack.expectWithin(.curve, fromSecretKeyInner, .{kp.secret_key});
    try stack.expectWithin(.curve, dispatch.ed25519Sign, .{ &kp.secret_key, kp.public_key, "a message to sign" });
}

/// Signs through the call that olm exports, in a frame of its own, as a
/// caller of olm's does.
fn signExported(kp: *const KeyPair, msg: []const u8) [signature_length]u8 {
    return With(.callee).sign(kp, msg);
}

test "signing leaves no copy of the key or the nonce below its caller" {
    var expanded: [secret_length]u8 = undefined;
    Sha512.hash("a key whose nonce must not outlive its signature", &expanded, .{});
    const kp: KeyPair = .fromSecretKey(expanded);
    const msg = "a message to sign";
    var nonce64: [64]u8 = undefined;
    var h = Sha512.init(.{});
    h.update(kp.secret_key[32..64]);
    h.update(msg);
    h.final(&nonce64);
    // The nonce as SHA-512's state holds it, in words of the machine's
    // order, and reduced: with the signature, any copy of it gives the
    // secret scalar.
    var nonce_state: [64]u8 = undefined;
    for (0..8) |i| std.mem.writeInt(u64, nonce_state[8 * i ..][0..8], std.mem.readInt(u64, nonce64[8 * i ..][0..8], .big), .native);
    const nonce = Curve.scalar.reduce64(nonce64);
    try stack.expectNoCopyLeft(&.{ &kp.secret_key, &nonce64, &nonce_state, &nonce }, signExported, .{ &kp, msg });
}

test "a signature with any one bit changed is refused" {
    const kp = KeyPair.generateDeterministic(@splat(0x42));
    const msg = "It's a secret to everybody";
    const signature = kp.sign(msg);
    try verify(kp.public_key, msg, signature);
    const key: VerifyingKey = try .fromBytes(kp.public_key);
    try key.verify(msg, signature);
    for (0..signature_length * 8) |bit| {
        var changed = signature;
        changed[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        try testing.expectError(error.SignatureVerificationFailed, verify(kp.public_key, msg, changed));
        try testing.expectError(error.SignatureVerificationFailed, key.verify(msg, changed));
    }
}

test "a batch gives each signature the verdict VerifyingKey.verify gives it" {
    const kp = KeyPair.generateDeterministic(@splat(0x17));
    const key: VerifyingKey = try .fromBytes(kp.public_key);
    var verifier: BatchVerifier = undefined;
    verifier.init(&key);
    var texts: [70][3]u8 = undefined;
    var msgs: [70][]const u8 = undefined;
    var signatures: [70][signature_length]u8 = undefined;
    var pointers: [70]*const [signature_length]u8 = undefined;
    var valid: [70]bool = undefined;
    for (&texts, &msgs, &signatures, &pointers, 0..) |*text, *msg, *signature, *pointer, i| {
        text.* = .{ @truncate(i), 'a', 'b' };
        msg.* = text;
        signature.* = kp.sign(msg.*);
        // Every third signature with one bit changed, in a place that
        // moves through all 512.
        if (i % 3 == 1) signature[(i * 37) % 64] ^= @as(u8, 1) << @intCast(i % 8);
        pointer.* = signature;
    }
    verifier.verify(&msgs, &pointers, &valid);
    for (msgs, signatures, valid, 0..) |msg, signature, ok, i| {
        try testing.expectEqual(i % 3 != 1, ok);
        try testing.expectEqual(if (key.verify(msg, signature)) |_| true else |_| false, ok);
    }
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

/// The public key and the signature of "message" that vodozemac 0.12.0
/// gives for each expanded key in the two tests below: its
/// `Ed25519Keypair::from_expanded_key` reads a key from a pickle through
/// ed25519-dalek's `ExpandedSecretKey::from_bytes`, which clamps the
/// scalar, so a scalar that differs only in the bits clamping sets is the
/// same key to it.
const vodozemac_expanded_public_key = "55c9c434f99e057c7b3e2ed9c3ea3f4591f293c23c068b0d581209f3fa860a3d";
const vodozemac_expanded_signature = "6f90ceb872b9d19d26af8558c5bca3175331b99967f7228e461f5f854c85912917ec06545a759fd144bbe89c326cc00054b592a883f51ec47e88ee89a7e74d07";

fn expectVodozemacExpanded(secret_key: [secret_length]u8) !void {
    const kp: KeyPair = .fromSecretKey(secret_key);
    try testing.expectEqualSlices(u8, &hexToBytes(vodozemac_expanded_public_key), &kp.public_key);
    const signature = kp.sign("message");
    try testing.expectEqualSlices(u8, &hexToBytes(vodozemac_expanded_signature), &signature);
    try verify(kp.public_key, "message", signature);
}

test "an expanded key from a pickle signs as vodozemac does, which clamps its scalar" {
    // The scalar clamped, then with its three low bits set, then with
    // bit 254 clear; the prefix the same in each.
    try expectVodozemacExpanded(hexToBytes("78f2e5730cdea22f7c2f6e8fb926ff738464b20ec61a5b8a1c83f4facecdae706f29a2b768522d5cf0f367747f30ce39c74863278fae6c27e17ce9e30b6ccbd9"));
    try expectVodozemacExpanded(hexToBytes("7ff2e5730cdea22f7c2f6e8fb926ff738464b20ec61a5b8a1c83f4facecdae706f29a2b768522d5cf0f367747f30ce39c74863278fae6c27e17ce9e30b6ccbd9"));
    try expectVodozemacExpanded(hexToBytes("78f2e5730cdea22f7c2f6e8fb926ff738464b20ec61a5b8a1c83f4facecdae306f29a2b768522d5cf0f367747f30ce39c74863278fae6c27e17ce9e30b6ccbd9"));
}

test "an expanded key whose scalar has its top bit set signs as vodozemac does" {
    try expectVodozemacExpanded(hexToBytes("78f2e5730cdea22f7c2f6e8fb926ff738464b20ec61a5b8a1c83f4facecdaef06f29a2b768522d5cf0f367747f30ce39c74863278fae6c27e17ce9e30b6ccbd9"));
}

test "signatures agree with std's Ed25519 for the same seed" {
    const seed: [32]u8 = @splat(0x5a);
    const ours = KeyPair.generateDeterministic(seed);
    const theirs = try Ed25519.KeyPair.generateDeterministic(seed);
    try testing.expectEqualSlices(u8, &theirs.public_key.toBytes(), &ours.public_key);
    const msg = "It's a secret to everybody";
    try testing.expectEqualSlices(u8, &(try theirs.sign(msg, null)).toBytes(), &ours.sign(msg));
}
