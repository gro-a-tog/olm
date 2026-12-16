//! libolm's PK encryption and PK signing, which Matrix builds on: server-side
//! key backup, `m.megolm_backup.v1.curve25519-aes-sha2`, encrypts each room
//! key with `Encryption` to the public key of a `Decryption`, and
//! cross-signing signs with the Ed25519 key of a `Signing` made from a
//! seed.
//!
//! A message is encrypted to a fresh ephemeral X25519 key: HKDF-SHA-256 of
//! the shared secret, with an empty salt and empty info, gives the AES-256
//! key, the IV and the MAC key of the cipher in `cipher.zig`. The MAC is
//! libolm's, and it authenticates nothing: libolm computes HMAC-SHA-256
//! over an empty message rather than the ciphertext, and keeps its first
//! eight bytes. vodozemac reproduces the flaw for libolm's sake, and so does
//! this library, since every backup already stored carries such a MAC; the
//! ciphertext's integrity rests only on its padding. A `Decryption`'s
//! pickle is libolm's, version 1.
//!
//! Every type has a fixed size and allocates nothing. Each one that holds
//! a secret overwrites it in `deinit`. It refuses an ephemeral or a
//! recipient key of small order, as vodozemac does; libolm accepts one.
//!
//! Each call that handles a secret overwrites the stack after it
//! (`crypto/stack.zig`): it is inline, and does its work in a function of
//! the same name ending in `Inner`, which the other calls here call.
//! `Signing`'s calls are `ed25519.KeyPair`'s, which overwrite it
//! themselves. The C functions call the forms in each type's
//! `With(.caller)`, which leave that to them.

const std = @import("std");
const stack = @import("crypto/stack.zig");
const cipher = @import("cipher.zig").With(.caller);
const ed25519 = @import("crypto/ed25519.zig").With(.caller);
const x25519 = @import("crypto/x25519.zig").With(.caller);
const pickling = @import("pickle.zig").With(.caller);

pub const public_length = x25519.public_length;
pub const secret_length = x25519.secret_length;
/// The random bytes an encryption takes: the ephemeral secret key.
pub const seed_length = x25519.seed_length;
/// The length of a message's MAC, which libolm truncates to eight bytes.
pub const mac_length = cipher.mac_length;

/// The HKDF info of the PK cipher, which is empty.
const kdf_info = "";

pub const IdentityElementError = std.crypto.errors.IdentityElementError;

/// A message for a `Decryption`, as the three fields Matrix sends.
pub const Message = struct {
    ciphertext: []const u8,
    mac: [mac_length]u8,
    ephemeral_key: [public_length]u8,
};

/// The length of the ciphertext of `plaintext_length` bytes.
pub fn ciphertextLength(plaintext_length: usize) usize {
    return cipher.ciphertextLength(plaintext_length);
}

/// The most bytes of plaintext a ciphertext of this length can hold.
pub fn maxPlaintextLength(ciphertext_length: usize) usize {
    return cipher.maxPlaintextLength(ciphertext_length);
}

/// The keys of the cipher for one message, and its MAC, which covers the
/// empty message, as libolm computes it.
fn messageKeys(shared: *const [x25519.shared_length]u8) cipher.Keys {
    return .derive(shared, kdf_info);
}

/// Encrypts messages to one public key.
pub const Encryption = struct {
    recipient_key: [public_length]u8,

    pub fn init(recipient_key: [public_length]u8) Encryption {
        return .{ .recipient_key = recipient_key };
    }

    pub const EncryptError = IdentityElementError || error{NoSpaceLeft};

    /// Encrypts `plaintext` into `ciphertext`, which holds
    /// `ciphertextLength(plaintext.len)` bytes, under a fresh ephemeral key.
    pub inline fn encrypt(encryption: *const Encryption, io: std.Io, plaintext: []const u8, ciphertext: []u8) EncryptError!Message {
        return stack.callThenBurn(.curve, encryptInner, .{ encryption, io, plaintext, ciphertext });
    }

    fn encryptInner(encryption: *const Encryption, io: std.Io, plaintext: []const u8, ciphertext: []u8) EncryptError!Message {
        var seed: [seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        io.random(&seed);
        return encryption.encryptDeterministicInner(plaintext, seed, ciphertext);
    }

    /// `encrypt` with the ephemeral secret key given, as libolm's
    /// `olm_pk_encrypt` takes it from its random bytes. Fails for a
    /// recipient key of small order.
    pub inline fn encryptDeterministic(encryption: *const Encryption, plaintext: []const u8, seed: [seed_length]u8, ciphertext: []u8) EncryptError!Message {
        return With(.callee).encryptDeterministic(encryption, plaintext, seed, ciphertext);
    }

    fn encryptDeterministicInner(encryption: *const Encryption, plaintext: []const u8, seed: [seed_length]u8, ciphertext: []u8) EncryptError!Message {
        const length = ciphertextLength(plaintext.len);
        if (ciphertext.len < length) return error.NoSpaceLeft;
        var ephemeral = x25519.generateDeterministic(seed);
        defer std.crypto.secureZero(u8, &ephemeral.secret_key);
        var shared = try x25519.scalarmult(ephemeral.secret_key, encryption.recipient_key);
        defer std.crypto.secureZero(u8, &shared);
        var keys = messageKeys(&shared);
        defer keys.deinit();
        keys.encrypt(ciphertext[0..length], plaintext);
        return .{
            .ciphertext = ciphertext[0..length],
            .mac = keys.authenticate(""),
            .ephemeral_key = ephemeral.public_key,
        };
    }

    /// The calls of an encryption that libolm's C functions make, with
    /// `clearing` (`stack.Clearing`). `With(.callee)`'s are the calls here
    /// of the same names. A C function that holds random bytes in its own
    /// frame (`c.zig`) calls `With(.caller)`'s, which leave the stack to it,
    /// and overwrites the stack once, below its own frame and theirs.
    pub fn With(comptime clearing: stack.Clearing) type {
        return struct {
            pub inline fn encryptDeterministic(encryption: *const Encryption, plaintext: []const u8, seed: [seed_length]u8, ciphertext: []u8) EncryptError!Message {
                return stack.call(clearing, .curve, encryptDeterministicInner, .{ encryption, plaintext, seed, ciphertext });
            }
        };
    }
};

/// The key pair that messages are encrypted to: in a key backup, the
/// backup's recovery key.
pub const Decryption = struct {
    key_pair: x25519.KeyPair,

    /// A decryption that has no key yet, as `olm_pk_decryption` makes one.
    pub const empty: Decryption = std.mem.zeroes(Decryption);

    /// The decryption whose secret key is `secret_key`, as libolm's
    /// `olm_pk_key_from_private` makes it from a key that
    /// `olm_pk_get_private_key` gave.
    pub inline fn fromSecretKey(secret_key: [secret_length]u8) Decryption {
        return With(.callee).fromSecretKey(secret_key);
    }

    fn fromSecretKeyInner(secret_key: [secret_length]u8) Decryption {
        return .{ .key_pair = x25519.generateDeterministic(secret_key) };
    }

    pub inline fn generate(io: std.Io) Decryption {
        return stack.callThenBurn(.curve, generateInner, .{io});
    }

    fn generateInner(io: std.Io) Decryption {
        var secret_key: [secret_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret_key);
        io.random(&secret_key);
        return fromSecretKeyInner(secret_key);
    }

    /// Overwrites the secret key.
    pub fn deinit(decryption: *Decryption) void {
        std.crypto.secureZero(u8, std.mem.asBytes(decryption));
    }

    /// The calls of a decryption that libolm's C functions make, with
    /// `clearing` (`stack.Clearing`). `With(.callee)`'s are the calls here
    /// of the same names. A C function that holds a secret key in its own
    /// frame (`c.zig`) calls `With(.caller)`'s, which leave the stack to it,
    /// and overwrites the stack once, below its own frame and theirs.
    pub fn With(comptime clearing: stack.Clearing) type {
        return struct {
            pub inline fn fromSecretKey(secret_key: [secret_length]u8) Decryption {
                return stack.call(clearing, .curve, fromSecretKeyInner, .{secret_key});
            }

            pub inline fn unpickleMode(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!Decryption {
                return stack.call(clearing, .symmetric, unpickleModeInner, .{ key, pickled, mode });
            }
        };
    }

    pub const DecryptError = IdentityElementError || error{
        /// The MAC is wrong, or the plaintext's padding is: since the MAC
        /// covers nothing, a changed ciphertext shows only in its padding.
        AuthenticationFailed,
        NoSpaceLeft,
    };

    /// Decrypts `msg` into `out`, which holds at least
    /// `maxPlaintextLength(msg.ciphertext.len)` bytes, and returns the
    /// plaintext. The MAC is compared in constant time and the padding is
    /// checked without a branch on its bytes. Fails for an ephemeral key of
    /// small order.
    pub inline fn decrypt(decryption: *const Decryption, msg: Message, out: []u8) DecryptError![]u8 {
        return stack.callThenBurn(.curve, decryptInner, .{ decryption, msg, out });
    }

    fn decryptInner(decryption: *const Decryption, msg: Message, out: []u8) DecryptError![]u8 {
        if (out.len < maxPlaintextLength(msg.ciphertext.len)) return error.NoSpaceLeft;
        var shared = try x25519.scalarmult(decryption.key_pair.secret_key, msg.ephemeral_key);
        defer std.crypto.secureZero(u8, &shared);
        var keys = messageKeys(&shared);
        defer keys.deinit();
        var is_authentic = keys.isAuthentic("", &msg.mac);
        // The caller learns whether the MAC matched, so it is no secret.
        std.crypto.timing_safe.declassify(&is_authentic);
        if (!is_authentic) return error.AuthenticationFailed;
        const n = keys.decrypt(out, msg.ciphertext) catch return error.AuthenticationFailed;
        return out[0..n];
    }

    // Pickling, in libolm's format.

    const pickle_version = 1;

    pub const raw_pickle_length = 4 + public_length + secret_length;

    pub inline fn writePickle(decryption: *const Decryption, w: *pickling.Writer) void {
        return stack.callThenBurn(.shallow, writePickleInner, .{ decryption, w });
    }

    fn writePickleInner(decryption: *const Decryption, w: *pickling.Writer) void {
        w.writeU32(pickle_version);
        w.writeBytes(&decryption.key_pair.public_key);
        w.writeBytes(&decryption.key_pair.secret_key);
    }

    /// Reads the key pair as libolm stores it, the public key beside the
    /// secret one, as libolm also reads it back.
    pub inline fn readPickle(r: *pickling.Reader) pickling.Error!Decryption {
        return stack.callThenBurn(.shallow, readPickleInner, .{r});
    }

    fn readPickleInner(r: *pickling.Reader) pickling.Error!Decryption {
        var decryption: Decryption = .empty;
        errdefer decryption.deinit();
        if (try r.readU32() != pickle_version) return error.UnknownPickleVersion;
        decryption.key_pair.public_key = try r.readArray(public_length);
        decryption.key_pair.secret_key = try r.readArray(secret_length);
        return decryption;
    }

    pub const pickled_length = pickling.encodedLength(raw_pickle_length);

    pub inline fn pickle(decryption: *const Decryption, key: []const u8, out: []u8) error{NoSpaceLeft}![]u8 {
        return stack.callThenBurn(.symmetric, pickleInner, .{ decryption, key, out });
    }

    fn pickleInner(decryption: *const Decryption, key: []const u8, out: []u8) error{NoSpaceLeft}![]u8 {
        if (out.len < pickled_length) return error.NoSpaceLeft;
        var w: pickling.Writer = .fixed(out[pickling.rawOffset(raw_pickle_length)..][0..raw_pickle_length]);
        decryption.writePickleInner(&w);
        return pickling.seal(key, out, raw_pickle_length);
    }

    pub const UnpickleError = pickling.Error || pickling.DecryptError;

    /// Reads a decryption from a pickle encrypted under `key`, decrypting
    /// `pickled` in place.
    pub inline fn unpickle(key: []const u8, pickled: []u8) UnpickleError!Decryption {
        return With(.callee).unpickleMode(key, pickled, .strict);
    }

    pub inline fn unpickleMode(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!Decryption {
        return With(.callee).unpickleMode(key, pickled, mode);
    }

    fn unpickleModeInner(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!Decryption {
        const raw = try pickling.open(key, pickled, mode);
        defer std.crypto.secureZero(u8, raw);
        var r: pickling.Reader = .fixed(raw);
        var decryption = try readPickleInner(&r);
        errdefer decryption.deinit();
        try r.finish();
        return decryption;
    }
};

/// An Ed25519 key made from a seed, as cross-signing keeps its keys. libolm
/// keeps only the seed's expansion. This keeps the seed beside it, in
/// `key_pair.seed`, and `deinit` overwrites both.
pub const Signing = struct {
    key_pair: ed25519.KeyPair,

    pub const seed_length = ed25519.seed_length;
    pub const public_length = ed25519.public_length;
    pub const signature_length = ed25519.signature_length;

    /// A signing key that has none yet, as `olm_pk_signing` makes one.
    pub const empty: Signing = std.mem.zeroes(Signing);

    /// The key of `seed`, as RFC 8032 and libolm's
    /// `olm_pk_signing_key_from_seed` expand it.
    pub inline fn fromSeed(seed: [Signing.seed_length]u8) Signing {
        return With(.callee).fromSeed(seed);
    }

    pub fn publicKey(signing: *const Signing) [Signing.public_length]u8 {
        return signing.key_pair.public_key;
    }

    /// Signs `msg` deterministically, as RFC 8032 and libolm do.
    pub inline fn sign(signing: *const Signing, msg: []const u8) [signature_length]u8 {
        return signing.key_pair.sign(msg);
    }

    /// Overwrites the secret key.
    pub fn deinit(signing: *Signing) void {
        signing.key_pair.deinit();
    }

    /// The calls of a signing key that libolm's C functions make, with
    /// `clearing` (`stack.Clearing`). `With(.callee)`'s are the calls here
    /// of the same names. A C function that holds a seed in its own
    /// frame (`c.zig`) calls `With(.caller)`'s, which leave the stack to it,
    /// and overwrites the stack once, below its own frame and theirs.
    pub fn With(comptime clearing: stack.Clearing) type {
        return struct {
            pub inline fn fromSeed(seed: [Signing.seed_length]u8) Signing {
                return .{ .key_pair = @import("crypto/ed25519.zig").With(clearing).generateDeterministic(seed) };
            }
        };
    }
};

const testing = std.testing;
const base64 = @import("base64.zig").With(.caller);

fn hexToBytes(comptime hex: []const u8) [hex.len / 2]u8 {
    var bytes: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, hex) catch unreachable;
    return bytes;
}

/// The private keys of libolm's own PK tests.
const alice_private = hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
const bob_private = hexToBytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");

test "each call that handles a secret stays within the stack it overwrites" {
    const secret: [secret_length]u8 = @splat(3);
    try stack.expectWithin(.curve, Decryption.fromSecretKeyInner, .{secret});
    try stack.expectWithin(.curve, Decryption.generateInner, .{testing.io});
    var decryption: Decryption = .fromSecretKey(secret);
    defer decryption.deinit();

    const encryption: Encryption = .init(decryption.key_pair.public_key);
    const plaintext = "a plaintext of a few blocks, so that AES encrypts it in a group";
    var ciphertext: [ciphertextLength(plaintext.len)]u8 = undefined;
    const seed: [seed_length]u8 = @splat(4);
    try stack.expectWithin(.curve, Encryption.encryptDeterministicInner, .{ &encryption, plaintext, seed, &ciphertext });
    try stack.expectWithin(.curve, Encryption.encryptInner, .{ &encryption, testing.io, plaintext, &ciphertext });
    const msg = try encryption.encryptDeterministic(plaintext, seed, &ciphertext);
    var out: [maxPlaintextLength(ciphertext.len)]u8 = undefined;
    try stack.expectWithin(.curve, Decryption.decryptInner, .{ &decryption, msg, &out });

    var raw: [Decryption.raw_pickle_length]u8 = undefined;
    var w: pickling.Writer = .fixed(&raw);
    try stack.expectWithinRestoring(.shallow, Decryption.writePickleInner, .{ &decryption, &w }, &w);
    decryption.writePickle(&w);
    var r: pickling.Reader = .fixed(&raw);
    try stack.expectWithinRestoring(.shallow, Decryption.readPickleInner, .{&r}, &r);
    var pickled: [Decryption.pickled_length]u8 = undefined;
    try stack.expectWithin(.symmetric, Decryption.pickleInner, .{ &decryption, "key", &pickled });
    _ = try decryption.pickle("key", &pickled);
    try stack.expectWithinRestoring(.symmetric, Decryption.unpickleModeInner, .{ "key", &pickled, .strict }, &pickled);
}

test "a message encrypts and decrypts as libolm's own test has it" {
    var decryption: Decryption = .fromSecretKey(alice_private);
    defer decryption.deinit();
    var encoded: [64]u8 = undefined;
    try testing.expectEqualStrings("hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo", base64.encode(&encoded, &decryption.key_pair.public_key));
    const encryption: Encryption = .init(decryption.key_pair.public_key);
    var ciphertext: [ciphertextLength(14)]u8 = undefined;
    const msg = try encryption.encryptDeterministic("This is a test", bob_private, &ciphertext);
    try testing.expectEqualStrings("3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08", base64.encode(&encoded, &msg.ephemeral_key));
    // libolm's pickling test decrypts this ciphertext and MAC for the same
    // keys, so they are what libolm writes.
    try testing.expectEqualStrings("ntk49j/KozVFtSqJXhCejg", base64.encode(&encoded, msg.ciphertext));
    try testing.expectEqualStrings("zpzU6BkZcNI", base64.encode(&encoded, &msg.mac));
    var out: [16]u8 = undefined;
    try testing.expectEqualStrings("This is a test", try decryption.decrypt(msg, &out));
    try testing.expectError(error.NoSpaceLeft, decryption.decrypt(msg, out[0..15]));
    try testing.expectError(error.NoSpaceLeft, encryption.encryptDeterministic("This is a test", bob_private, ciphertext[0..15]));
}

test "a wrong MAC is refused, and the MAC does not cover the ciphertext, as libolm's does not" {
    const decryption: Decryption = .fromSecretKey(alice_private);
    const encryption: Encryption = .init(decryption.key_pair.public_key);
    const plaintext = "a room key, longer than one block of AES";
    var ciphertext: [ciphertextLength(plaintext.len)]u8 = undefined;
    const msg = try encryption.encryptDeterministic(plaintext, bob_private, &ciphertext);
    var out: [ciphertext.len]u8 = undefined;
    for (0..mac_length * 8) |bit| {
        var changed = msg;
        changed.mac[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        try testing.expectError(error.AuthenticationFailed, decryption.decrypt(changed, &out));
    }
    // A change in the first block garbles the plaintext but passes, since
    // the padding in the last block stays good; one in the last block
    // breaks the padding.
    var tampered = ciphertext;
    tampered[0] ^= 1;
    var changed = msg;
    changed.ciphertext = &tampered;
    const garbled = try decryption.decrypt(changed, &out);
    try testing.expect(!std.mem.eql(u8, plaintext, garbled));
    tampered = ciphertext;
    tampered[tampered.len - 1] ^= 1;
    try testing.expectError(error.AuthenticationFailed, decryption.decrypt(changed, &out));
    changed.ciphertext = ciphertext[0..15];
    try testing.expectError(error.AuthenticationFailed, decryption.decrypt(changed, &out));
    changed.ciphertext = ciphertext[0..0];
    try testing.expectError(error.AuthenticationFailed, decryption.decrypt(changed, &out));
}

test "a key of small order is refused on either side" {
    const decryption: Decryption = .fromSecretKey(alice_private);
    var ciphertext: [16]u8 = undefined;
    const small_order: [32]u8 = @splat(0);
    try testing.expectError(error.IdentityElement, Encryption.init(small_order).encryptDeterministic("x", bob_private, &ciphertext));
    var out: [16]u8 = undefined;
    try testing.expectError(error.IdentityElement, decryption.decrypt(.{ .ciphertext = &ciphertext, .mac = @splat(0), .ephemeral_key = small_order }, &out));
}

test "a decryption pickles as libolm's own test has it, and reads back" {
    var decryption: Decryption = .fromSecretKey(alice_private);
    defer decryption.deinit();
    var buffer: [Decryption.pickled_length]u8 = undefined;
    const pickled = try decryption.pickle("secret_key", &buffer);
    try testing.expectEqualStrings(
        "qx37WTQrjZLz5tId/uBX9B3/okqAbV1ofl9UnHKno1eipByCpXleAAlAZoJgYnCDOQZDQWzo3luTSfkF9pU1mOILCbbouubs6TVeDyPfgGD9i86J8irHjA",
        pickled,
    );
    var copy = buffer;
    var restored: Decryption = try .unpickle("secret_key", &copy);
    defer restored.deinit();
    try testing.expectEqualSlices(u8, std.mem.asBytes(&decryption), std.mem.asBytes(&restored));
    copy = buffer;
    try testing.expectError(error.AuthenticationFailed, Decryption.unpickle("wrong", &copy));
    try testing.expectError(error.NoSpaceLeft, decryption.pickle("k", buffer[0 .. buffer.len - 1]));
}

test "a pickle of another version or with bytes over is refused" {
    for ([_]struct { u32, usize, anyerror }{
        .{ 2, 0, error.UnknownPickleVersion },
        .{ 1, 1, error.PickleExtraData },
    }) |case| {
        const version, const extra, const expected = case;
        var raw: [Decryption.raw_pickle_length + 1]u8 = @splat(7);
        std.mem.writeInt(u32, raw[0..4], version, .big);
        const raw_length = Decryption.raw_pickle_length + extra;
        var buffer: [pickling.encodedLength(Decryption.raw_pickle_length + 1)]u8 = undefined;
        @memcpy(buffer[pickling.rawOffset(raw_length)..][0..raw_length], raw[0..raw_length]);
        const pickled = pickling.seal("k", &buffer, raw_length);
        try testing.expectError(expected, Decryption.unpickle("k", pickled));
    }
}

test "a signature from a seed is RFC 8032's, and verifies" {
    var signing: Signing = .fromSeed(hexToBytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
    defer signing.deinit();
    try testing.expectEqualSlices(u8, &hexToBytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), &signing.publicKey());
    const signature = signing.sign("");
    try testing.expectEqualSlices(u8, &hexToBytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"), &signature);
    try ed25519.verify(signing.publicKey(), "", signature);
}
