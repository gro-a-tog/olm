//! ECIES, the integrated encryption scheme on which the first version of
//! MSC4108, logging in with a QR code, builds its secure channel: X25519,
//! HKDF-SHA-512 and ChaCha20-Poly1305, byte for byte as vodozemac's `ecies`
//! module has it.
//!
//! The device that shows the QR code, device G, generates a `KeyPair` and
//! shows its public key. The device that scans it, device S, opens a
//! `Channel` to that key with `Channel.initOutbound`, which makes an
//! ephemeral key for the one channel, and sends the channel's `publicKey`
//! with its first ciphertext in an `InitialMessage`. Device G opens its
//! side with `Channel.initInbound`, which uses its key pair up, and
//! decrypts that ciphertext. If it does not decrypt, G discards the
//! channel.
//!
//! HKDF-SHA-512 of the X25519 shared secret, with an empty salt, gives each
//! direction its key, under the info "{prefix}_ENCKEY_S|{Gp}|{Sp}" for what
//! S sends and "..._ENCKEY_G|..." for what G sends, with both public keys in
//! base64, and the two bytes of the `CheckCode` under
//! "{prefix}_CHECKCODE|{Gp}|{Sp}", which the user compares out of band. The
//! `CheckCode` and `DigitMode` are `hpke`'s.
//!
//! Each direction counts its messages from 0, and a message's nonce is the
//! first 12 bytes of its count in little-endian. `decrypt` takes the next
//! nonce before it opens the message, as vodozemac's does, so that a
//! message that fails to decrypt uses its nonce up, and the one sent after
//! it is the one that decrypts.
//!
//! The shapes are std's. `KeyPair` is std's X25519 key pair
//! (std/crypto/25519/x25519.zig) with its secret key optional, taken out
//! once as `std.Io.Future` (std/Io.zig) takes out its future, so that a
//! second channel from it fails. `initOutbound` and
//! `initOutboundDeterministic` draw or take the ephemeral key as std's KEMs
//! draw or take theirs in `encaps` and `encapsDeterministic`
//! (std/crypto/hybrid_kem.zig), and zero it before they return. The cipher
//! is std's ChaCha20-Poly1305 (std/crypto/chacha20.zig), and the
//! derivations std's HKDF (std/crypto/hkdf.zig), whose expansion here
//! takes its info in parts. Nothing allocates: ciphertexts and plaintexts
//! go into the caller's buffers, and the messages are plain values that the
//! caller fills from the channel and encodes.
//!
//! Each call that handles a secret overwrites the stack after it
//! (`crypto/stack.zig`), std's AEAD and HKDF frames with olm's own: it is
//! inline, and does its work in a function of the same name ending in
//! `Inner`, which the other calls here call.

const std = @import("std");
const stack = @import("crypto/stack.zig");
const base64 = @import("base64.zig").With(.caller);
const hpke = @import("hpke.zig");
const x25519 = @import("crypto/x25519.zig").With(.caller);
const Aead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const HkdfSha512 = std.crypto.kdf.hkdf.HkdfSha512;
const HmacSha512 = std.crypto.auth.hmac.sha2.HmacSha512;

pub const CheckCode = hpke.CheckCode;
pub const DigitMode = hpke.DigitMode;

pub const public_length = x25519.public_length;
pub const secret_length = x25519.secret_length;
pub const seed_length = x25519.seed_length;
pub const tag_length = Aead.tag_length;
/// The length of a public key in base64, as it goes in an `InitialMessage`
/// and in the info of each derivation.
pub const public_base64_length = base64.encodedLength(public_length);

/// The application info of vodozemac's `Ecies::new`, for MSC4108.
pub const default_info_prefix = "MATRIX_QR_CODE_LOGIN";

pub const Options = struct {
    /// The application's info, which starts the info of each derivation
    /// and so separates its secrets from those of any other use, as
    /// vodozemac's `Ecies::with_info` takes it. Read only while the channel
    /// is opened.
    info_prefix: []const u8 = default_info_prefix,
};

pub const IdentityElementError = std.crypto.errors.IdentityElementError;
pub const AuthenticationError = std.crypto.errors.AuthenticationError;

/// The length of the ciphertext of `plaintext_length` bytes.
pub fn ciphertextLength(plaintext_length: usize) usize {
    return plaintext_length + tag_length;
}

/// The length of the plaintext of a ciphertext of `ciphertext_length`
/// bytes, or 0 for one too short to hold a tag.
pub fn plaintextLength(ciphertext_length: usize) usize {
    return ciphertext_length -| tag_length;
}

pub const DecodeError = base64.DecodeError || base64.PaddingError || error{
    /// An `InitialMessage` lacks the '|' between its ciphertext and key.
    MissingSeparator,
    /// An `InitialMessage`'s key is not 32 bytes.
    InvalidKeyLength,
    NoSpaceLeft,
};

/// Device G's key pair, whose public key the QR code shows, for one
/// channel.
pub const KeyPair = struct {
    public_key: [public_length]u8,
    /// The secret key, until `Channel.initInbound` takes it out, and null
    /// after, as `std.Io.Future`'s future is null once awaited.
    secret_key: ?[secret_length]u8,

    /// The key pair whose secret key is `seed`, as vodozemac's
    /// `EphemeralSecret` is its random bytes.
    ///
    /// Except in tests, applications should generally call `generate()`
    /// instead.
    pub inline fn generateDeterministic(seed: [seed_length]u8) KeyPair {
        return stack.callThenBurn(.curve, generateDeterministicInner, .{seed});
    }

    fn generateDeterministicInner(seed: [seed_length]u8) KeyPair {
        const pair = x25519.generateDeterministic(seed);
        return .{ .public_key = pair.public_key, .secret_key = pair.secret_key };
    }

    pub inline fn generate(io: std.Io) KeyPair {
        return stack.callThenBurn(.curve, generateInner, .{io});
    }

    fn generateInner(io: std.Io) KeyPair {
        var seed: [seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        io.random(&seed);
        return generateDeterministicInner(seed);
    }

    /// The secret key, which the key pair then no longer holds. The caller
    /// zeroes it.
    fn takeSecretKey(pair: *KeyPair) error{KeyPairAlreadyUsed}![secret_length]u8 {
        const secret_key = if (pair.secret_key) |*held| held else return error.KeyPairAlreadyUsed;
        const taken = secret_key.*;
        std.crypto.secureZero(u8, secret_key);
        pair.secret_key = null;
        return taken;
    }

    /// Overwrites the secret key, if no channel has taken it, and leaves
    /// the key pair used, so that a channel from it fails.
    pub fn deinit(pair: *KeyPair) void {
        if (pair.secret_key) |*secret_key| std.crypto.secureZero(u8, secret_key);
        pair.secret_key = null;
    }
};

/// Which end of the channel a device is: the initiator, device S, which
/// knew the other's public key, or the recipient, device G.
const Role = enum { initiator, recipient };

/// A channel both ways, with a key and a count of nonces for each
/// direction.
pub const Channel = struct {
    our_public_key: [public_length]u8,
    /// The key of the messages this side sends.
    encryption_key: [Aead.key_length]u8,
    /// The key of the messages the other side sends.
    decryption_key: [Aead.key_length]u8,
    /// The count of the next message this side sends.
    encryption_counter: u128 = 0,
    /// The count of the next message the other side sends.
    decryption_counter: u128 = 0,
    check_code: CheckCode,

    /// Opens device S's side of a channel to device G, whose public key is
    /// `their_public_key`, with an ephemeral key made for this channel from
    /// `io`'s random bytes. Its first `encrypt` is the ciphertext of the
    /// `InitialMessage`, which carries its `publicKey`. Fails for a key of
    /// small order, which would make the shared secret known to anyone.
    pub inline fn initOutbound(io: std.Io, their_public_key: [public_length]u8, options: Options) IdentityElementError!Channel {
        return stack.callThenBurn(.curve, initOutboundInner, .{ io, their_public_key, options });
    }

    fn initOutboundInner(io: std.Io, their_public_key: [public_length]u8, options: Options) IdentityElementError!Channel {
        var seed: [seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        io.random(&seed);
        return initOutboundDeterministicInner(seed, their_public_key, options);
    }

    /// `initOutbound` with the ephemeral secret key given.
    ///
    /// Except in tests, applications should generally call
    /// `initOutbound()` instead.
    pub inline fn initOutboundDeterministic(seed: [seed_length]u8, their_public_key: [public_length]u8, options: Options) IdentityElementError!Channel {
        return stack.callThenBurn(.curve, initOutboundDeterministicInner, .{ seed, their_public_key, options });
    }

    fn initOutboundDeterministicInner(seed: [seed_length]u8, their_public_key: [public_length]u8, options: Options) IdentityElementError!Channel {
        var ephemeral = x25519.generateDeterministic(seed);
        defer std.crypto.secureZero(u8, &ephemeral.secret_key);
        return init(&ephemeral.secret_key, ephemeral.public_key, their_public_key, .initiator, options);
    }

    pub const InitInboundError = IdentityElementError || error{
        /// A channel has taken the key pair's secret key already.
        KeyPairAlreadyUsed,
    };

    /// Opens device G's side of the channel that device S opened to
    /// `pair`'s public key, from the public key in S's `InitialMessage`.
    /// It takes `pair`'s secret key out, whether or not the channel opens,
    /// so that the key pair makes no second channel. Decrypt the
    /// `InitialMessage`'s ciphertext next, and discard the channel if that
    /// fails.
    pub inline fn initInbound(pair: *KeyPair, their_public_key: [public_length]u8, options: Options) InitInboundError!Channel {
        return stack.callThenBurn(.curve, initInboundInner, .{ pair, their_public_key, options });
    }

    fn initInboundInner(pair: *KeyPair, their_public_key: [public_length]u8, options: Options) InitInboundError!Channel {
        var secret_key = try pair.takeSecretKey();
        defer std.crypto.secureZero(u8, &secret_key);
        return init(&secret_key, pair.public_key, their_public_key, .recipient, options);
    }

    fn init(
        secret_key: *const [secret_length]u8,
        our_public_key: [public_length]u8,
        their_public_key: [public_length]u8,
        role: Role,
        options: Options,
    ) IdentityElementError!Channel {
        var shared = try x25519.scalarmult(secret_key.*, their_public_key);
        defer std.crypto.secureZero(u8, &shared);
        var prk = HkdfSha512.extract("", &shared);
        defer std.crypto.secureZero(u8, &prk);
        // Device G is the recipient, and device S the initiator.
        const g_public_key, const s_public_key = switch (role) {
            .initiator => .{ their_public_key, our_public_key },
            .recipient => .{ our_public_key, their_public_key },
        };
        var g_base64: [public_base64_length]u8 = undefined;
        var s_base64: [public_base64_length]u8 = undefined;
        _ = base64.encode(&g_base64, &g_public_key);
        _ = base64.encode(&s_base64, &s_public_key);
        const info: Info = .{ .prefix = options.info_prefix, .g_public_key = &g_base64, .s_public_key = &s_base64 };
        const ours, const theirs = switch (role) {
            .initiator => .{ "_ENCKEY_S", "_ENCKEY_G" },
            .recipient => .{ "_ENCKEY_G", "_ENCKEY_S" },
        };
        return .{
            .our_public_key = our_public_key,
            .encryption_key = info.derive(Aead.key_length, ours, &prk),
            .decryption_key = info.derive(Aead.key_length, theirs, &prk),
            .check_code = .{ .bytes = info.derive(2, "_CHECKCODE", &prk) },
        };
    }

    /// This side's public key: at device S the ephemeral key, which the
    /// `InitialMessage` carries, and at device G the key pair's.
    pub fn publicKey(channel: *const Channel) [public_length]u8 {
        return channel.our_public_key;
    }

    /// The code both sides show the user, the same on each when no one
    /// stands between them.
    pub fn checkCode(channel: *const Channel) CheckCode {
        return channel.check_code;
    }

    /// Encrypts `plaintext` for the other side into `ciphertext`, which
    /// holds `ciphertextLength(plaintext.len)` bytes, and returns the
    /// ciphertext.
    pub inline fn encrypt(channel: *Channel, plaintext: []const u8, ciphertext: []u8) error{NoSpaceLeft}![]u8 {
        return stack.callThenBurn(.symmetric, encryptInner, .{ channel, plaintext, ciphertext });
    }

    fn encryptInner(channel: *Channel, plaintext: []const u8, ciphertext: []u8) error{NoSpaceLeft}![]u8 {
        const length = ciphertextLength(plaintext.len);
        if (ciphertext.len < length) return error.NoSpaceLeft;
        const nonce = takeNonce(&channel.encryption_counter);
        Aead.encrypt(ciphertext[0..plaintext.len], ciphertext[plaintext.len..][0..tag_length], plaintext, "", nonce, channel.encryption_key);
        return ciphertext[0..length];
    }

    pub const DecryptError = AuthenticationError || error{NoSpaceLeft};

    /// Decrypts the other side's next ciphertext into `out`, which holds
    /// `plaintextLength(ciphertext.len)` bytes, and returns the plaintext.
    /// Once it has checked `out`, it takes the next nonce, whether or not
    /// the ciphertext decrypts, as vodozemac's does.
    pub inline fn decrypt(channel: *Channel, ciphertext: []const u8, out: []u8) DecryptError![]u8 {
        return stack.callThenBurn(.symmetric, decryptInner, .{ channel, ciphertext, out });
    }

    fn decryptInner(channel: *Channel, ciphertext: []const u8, out: []u8) DecryptError![]u8 {
        const length = plaintextLength(ciphertext.len);
        if (out.len < length) return error.NoSpaceLeft;
        const nonce = takeNonce(&channel.decryption_counter);
        if (ciphertext.len < tag_length) return error.AuthenticationFailed;
        try Aead.decrypt(out[0..length], ciphertext[0..length], ciphertext[length..][0..tag_length].*, "", nonce, channel.decryption_key);
        return out[0..length];
    }

    /// Overwrites the keys.
    pub fn deinit(channel: *Channel) void {
        std.crypto.secureZero(u8, std.mem.asBytes(channel));
    }
};

/// The nonce of the message of count `counter`: the count's first 12 bytes
/// in little-endian, as vodozemac's `EciesNonce` takes them.
fn nonceAt(counter: u128) [Aead.nonce_length]u8 {
    var bytes: [16]u8 = undefined;
    std.mem.writeInt(u128, &bytes, counter, .little);
    return bytes[0..Aead.nonce_length].*;
}

/// The nonce of `counter`'s count, which then counts on, wrapping as
/// vodozemac's does.
fn takeNonce(counter: *u128) [Aead.nonce_length]u8 {
    const nonce = nonceAt(counter.*);
    counter.* +%= 1;
    return nonce;
}

/// The info of a derivation, as vodozemac builds it:
/// "{prefix}{label}|{Gp}|{Sp}", with the public keys in base64.
const Info = struct {
    prefix: []const u8,
    g_public_key: *const [public_base64_length]u8,
    s_public_key: *const [public_base64_length]u8,

    /// HKDF-SHA-512's expansion of `prk` under the info of `label`, of at
    /// most one block: std's `Hkdf.expand`, with the info fed to the MAC in
    /// its parts, as std's `Hkdf.extractInit` takes the keying material, so
    /// that the caller's prefix needs no buffer.
    fn derive(info: Info, comptime length: usize, label: []const u8, prk: *const [HkdfSha512.prk_length]u8) [length]u8 {
        comptime std.lang.assert(length <= HmacSha512.mac_length);
        var state: HmacSha512 = .init(prk);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&state));
        for ([_][]const u8{ info.prefix, label, "|", info.g_public_key, "|", info.s_public_key, &.{1} }) |part| state.update(part);
        var block = state.finalResult();
        defer std.crypto.secureZero(u8, &block);
        return block[0..length].*;
    }
};

// The messages, as vodozemac encodes them: standard base64 without
// padding, which they decode padded or not.

/// Device S's first message: the channel's public key, unauthenticated
/// until the check codes are compared, and its first ciphertext. Encoded,
/// the ciphertext and the key in base64, with a '|' between them.
pub const InitialMessage = struct {
    public_key: [public_length]u8,
    ciphertext: []const u8,

    /// The length of the message in base64, with a ciphertext of
    /// `ciphertext_length` bytes.
    pub fn encodedLength(ciphertext_length: usize) usize {
        return base64.encodedLength(ciphertext_length) + 1 + public_base64_length;
    }

    pub fn encode(msg: InitialMessage, out: []u8) error{NoSpaceLeft}![]u8 {
        const ciphertext_length = base64.encodedLength(msg.ciphertext.len);
        const length = encodedLength(msg.ciphertext.len);
        if (out.len < length) return error.NoSpaceLeft;
        _ = base64.encode(out[0..ciphertext_length], msg.ciphertext);
        out[ciphertext_length] = '|';
        _ = base64.encode(out[ciphertext_length + 1 .. length], &msg.public_key);
        return out[0..length];
    }

    /// Decodes a message, padded or not, as vodozemac does: the ciphertext
    /// before the first '|' into `out`, and the key after it. `out` may be
    /// `encoded`'s own buffer.
    pub fn decode(encoded: []const u8, out: []u8) DecodeError!InitialMessage {
        const ciphertext, const key = std.mem.cutScalar(u8, encoded, '|') orelse return error.MissingSeparator;
        const unpadded_key = try base64.trimPadding(key);
        if (unpadded_key.len != public_base64_length) return error.InvalidKeyLength;
        var public_key: [public_length]u8 = undefined;
        _ = try base64.decode(&public_key, unpadded_key);
        return .{ .public_key = public_key, .ciphertext = try decodeBase64(out, ciphertext) };
    }
};

/// A message of a `Channel`: its ciphertext.
pub const Message = struct {
    ciphertext: []const u8,

    pub fn encodedLength(ciphertext_length: usize) usize {
        return base64.encodedLength(ciphertext_length);
    }

    pub fn encode(msg: Message, out: []u8) error{NoSpaceLeft}![]u8 {
        const length = encodedLength(msg.ciphertext.len);
        if (out.len < length) return error.NoSpaceLeft;
        return base64.encode(out[0..length], msg.ciphertext);
    }

    /// Decodes a message, padded or not, into `out`.
    pub fn decode(encoded: []const u8, out: []u8) DecodeError!Message {
        return .{ .ciphertext = try decodeBase64(out, encoded) };
    }
};

/// Decodes `encoded`, padded or not, as vodozemac's decoder takes it, into
/// the start of `out`.
fn decodeBase64(out: []u8, encoded: []const u8) (base64.DecodeError || base64.PaddingError || error{NoSpaceLeft})![]u8 {
    const unpadded = try base64.trimPadding(encoded);
    if (out.len < try base64.decodedLength(unpadded.len)) return error.NoSpaceLeft;
    return base64.decode(out, unpadded);
}

const testing = std.testing;

/// vodozemac's own test messages (src/ecies/messages.rs).
const vodozemac_messages = struct {
    const initial_message = "3On7QFJyLQMAErua9K/yIOcJALvuMYax1AW0iWgf64AwtSMZXwAA012Q|9yA/CX8pJKF02Prd75ZyBQHg3fGTVVGDNl86q1z17Us";
    const message = "ZmtSLdzMcyjC5eV6L8xBI6amsq7gDNbCjz1W5OjX4Z8W";
    const public_key = "9yA/CX8pJKF02Prd75ZyBQHg3fGTVVGDNl86q1z17Us";
};

test "each call that handles a secret stays within the stack it overwrites" {
    const seed: [seed_length]u8 = @splat(0xa0);
    try stack.expectWithin(.curve, KeyPair.generateDeterministicInner, .{seed});
    try stack.expectWithin(.curve, KeyPair.generateInner, .{testing.io});
    var bob: KeyPair = .generateDeterministic(@splat(0xb0));
    defer bob.deinit();
    const options: Options = .{};
    try stack.expectWithin(.curve, Channel.initOutboundDeterministicInner, .{ seed, bob.public_key, options });
    try stack.expectWithin(.curve, Channel.initOutboundInner, .{ testing.io, bob.public_key, options });
    var initiator: Channel = try .initOutboundDeterministic(seed, bob.public_key, options);
    defer initiator.deinit();
    try stack.expectWithinRestoring(.curve, Channel.initInboundInner, .{ &bob, initiator.publicKey(), options }, &bob);
    var recipient: Channel = try .initInbound(&bob, initiator.publicKey(), options);
    defer recipient.deinit();

    const plaintext = "a plaintext of a few blocks, so that ChaCha20 encrypts it in a group";
    var ciphertext: [ciphertextLength(plaintext.len)]u8 = undefined;
    try stack.expectWithinRestoring(.symmetric, Channel.encryptInner, .{ &initiator, plaintext, &ciphertext }, &initiator);
    const sent = try initiator.encrypt(plaintext, &ciphertext);
    var out: [plaintext.len]u8 = undefined;
    try stack.expectWithinRestoring(.symmetric, Channel.decryptInner, .{ &recipient, sent, &out }, &recipient);
}

test "messages decode and encode again as vodozemac's own tests have them" {
    var buffer: [128]u8 = undefined;
    var encoded: [128]u8 = undefined;
    var key: [public_base64_length]u8 = undefined;

    const initial_message = try InitialMessage.decode(vodozemac_messages.initial_message, &buffer);
    try testing.expectEqualStrings(vodozemac_messages.public_key, base64.encode(&key, &initial_message.public_key));
    try testing.expectEqual(vodozemac_messages.initial_message.len, InitialMessage.encodedLength(initial_message.ciphertext.len));
    try testing.expectEqualStrings(vodozemac_messages.initial_message, try initial_message.encode(&encoded));
    try testing.expectError(error.NoSpaceLeft, initial_message.encode(encoded[0 .. vodozemac_messages.initial_message.len - 1]));

    const message = try Message.decode(vodozemac_messages.message, &buffer);
    try testing.expectEqualStrings(vodozemac_messages.message, try message.encode(&encoded));
    try testing.expectError(error.NoSpaceLeft, message.encode(encoded[0 .. vodozemac_messages.message.len - 1]));
    try testing.expectEqual(0, (try Message.decode("", &buffer)).ciphertext.len);
}

test "an initial message decodes as vodozemac's does: split at the first '|', a key of 32 bytes, padded or not" {
    var buffer: [128]u8 = undefined;
    const expected = try InitialMessage.decode(vodozemac_messages.initial_message, &buffer);
    const expected_key = expected.public_key;
    var other: [128]u8 = undefined;
    const padded = try InitialMessage.decode("3On7QFJyLQMAErua9K/yIOcJALvuMYax1AW0iWgf64AwtSMZXwAA012Q|" ++ vodozemac_messages.public_key ++ "=", &other);
    try testing.expectEqualSlices(u8, &expected_key, &padded.public_key);
    try testing.expectEqualSlices(u8, expected.ciphertext, padded.ciphertext);
    const empty = try InitialMessage.decode("|" ++ vodozemac_messages.public_key, &other);
    try testing.expectEqual(0, empty.ciphertext.len);

    try testing.expectError(error.MissingSeparator, InitialMessage.decode(vodozemac_messages.message, &buffer));
    try testing.expectError(error.InvalidKeyLength, InitialMessage.decode("AAAA|" ++ vodozemac_messages.public_key[0..42], &buffer));
    try testing.expectError(error.InvalidKeyLength, InitialMessage.decode("AAAA|" ++ vodozemac_messages.public_key ++ "A", &buffer));
    try testing.expectError(error.InvalidKeyLength, InitialMessage.decode("AAAA|" ++ vodozemac_messages.public_key[0..42] ++ "==", &buffer));
    // A second '|' belongs to the key, which then is no key.
    try testing.expectError(error.InvalidKeyLength, InitialMessage.decode("AAAA|" ++ vodozemac_messages.public_key ++ "|", &buffer));
    try testing.expectError(error.InvalidCharacter, InitialMessage.decode("AA*A|" ++ vodozemac_messages.public_key, &buffer));
    try testing.expectError(error.NoSpaceLeft, InitialMessage.decode(vodozemac_messages.initial_message, buffer[0..10]));
}

test "nonces count from zero, as vodozemac's EciesNonce does" {
    var counter: u128 = 0;
    try testing.expectEqual(@as([12]u8, @splat(0)), takeNonce(&counter));
    try testing.expectEqual(1, counter);
    try testing.expectEqual([_]u8{ 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, takeNonce(&counter));
    try testing.expectEqual(2, counter);
    try testing.expectEqual([_]u8{ 0x01, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, nonceAt(0x0201));
    // The top four bytes of the count are not in the nonce, and the count
    // wraps.
    try testing.expectEqual(@as([12]u8, @splat(0xff)), nonceAt(std.math.maxInt(u128)));
    counter = std.math.maxInt(u128);
    _ = takeNonce(&counter);
    try testing.expectEqual(0, counter);
}

test "check codes give vodozemac's digits" {
    try testing.expectEqual(0, (CheckCode{ .bytes = .{ 0x00, 0x00 } }).toDigit(.allow_leading_zero));
    try testing.expectEqual(99, (CheckCode{ .bytes = .{ 0x09, 0x09 } }).toDigit(.allow_leading_zero));
    try testing.expectEqual(55, (CheckCode{ .bytes = .{ 0xff, 0xff } }).toDigit(.allow_leading_zero));
}

test "the keys and the check code are HKDF-SHA-512 of the info strings vodozemac builds" {
    const prefix = "foobar";
    const alice_seed: [seed_length]u8 = @splat(0xa1);
    var bob: KeyPair = .generateDeterministic(@splat(0xb0));
    defer bob.deinit();
    // Alice opens the channel to Bob: she is device S and he device G.
    var initiator: Channel = try .initOutboundDeterministic(alice_seed, bob.public_key, .{ .info_prefix = prefix });
    defer initiator.deinit();
    var recipient: Channel = try .initInbound(&bob, initiator.publicKey(), .{ .info_prefix = prefix });
    defer recipient.deinit();

    const shared = try std.crypto.dh.X25519.scalarmult(alice_seed, bob.public_key);
    const prk = HkdfSha512.extract("", &shared);
    var g: [public_base64_length]u8 = undefined;
    var s: [public_base64_length]u8 = undefined;
    _ = base64.encode(&g, &bob.public_key);
    _ = base64.encode(&s, &initiator.publicKey());
    var info_buffer: [128]u8 = undefined;

    var key: [32]u8 = undefined;
    HkdfSha512.expand(&key, try std.mem.print(&info_buffer, "foobar_ENCKEY_S|{s}|{s}", .{ g, s }), prk);
    try testing.expectEqualSlices(u8, &key, &initiator.encryption_key);
    try testing.expectEqualSlices(u8, &key, &recipient.decryption_key);
    HkdfSha512.expand(&key, try std.mem.print(&info_buffer, "foobar_ENCKEY_G|{s}|{s}", .{ g, s }), prk);
    try testing.expectEqualSlices(u8, &key, &initiator.decryption_key);
    try testing.expectEqualSlices(u8, &key, &recipient.encryption_key);
    var code: [2]u8 = undefined;
    HkdfSha512.expand(&code, try std.mem.print(&info_buffer, "foobar_CHECKCODE|{s}|{s}", .{ g, s }), prk);
    try testing.expectEqualSlices(u8, &code, &initiator.checkCode().bytes);
    try testing.expectEqualSlices(u8, &code, &recipient.checkCode().bytes);
}

test "a channel round trips both ways and agrees its check code" {
    const io = testing.io;
    const plaintext = "It's a secret to everybody";
    var bob: KeyPair = .generate(io);
    defer bob.deinit();

    var alice: Channel = try .initOutbound(io, bob.public_key, .{});
    defer alice.deinit();
    var ciphertext: [ciphertextLength(plaintext.len)]u8 = undefined;
    const sent: InitialMessage = .{ .public_key = alice.publicKey(), .ciphertext = try alice.encrypt(plaintext, &ciphertext) };
    try testing.expect(!std.mem.eql(u8, plaintext, sent.ciphertext[0..plaintext.len]));
    var encoded: [InitialMessage.encodedLength(ciphertext.len)]u8 = undefined;
    var raw: [ciphertext.len]u8 = undefined;
    const received: InitialMessage = try .decode(try sent.encode(&encoded), &raw);

    var bob_channel: Channel = try .initInbound(&bob, received.public_key, .{});
    defer bob_channel.deinit();
    var out: [plaintext.len]u8 = undefined;
    try testing.expectEqualStrings(plaintext, try bob_channel.decrypt(received.ciphertext, &out));

    try testing.expectEqual(alice.checkCode(), bob_channel.checkCode());
    try testing.expectEqualSlices(u8, &bob.public_key, &bob_channel.publicKey());

    var reply: [ciphertextLength(17)]u8 = undefined;
    try testing.expectEqualStrings("Another plaintext", try alice.decrypt(try bob_channel.encrypt("Another plaintext", &reply), &out));
    try testing.expectEqualStrings("Another plaintext", try bob_channel.decrypt(try alice.encrypt("Another plaintext", &reply), &out));
}

test "a key pair opens one channel, and a second from it fails" {
    const io = testing.io;
    var bob: KeyPair = .generate(io);
    defer bob.deinit();
    var alice: Channel = try .initOutbound(io, bob.public_key, .{});
    defer alice.deinit();

    var first: Channel = try .initInbound(&bob, alice.publicKey(), .{});
    defer first.deinit();
    try testing.expectEqual(null, bob.secret_key);
    try testing.expectError(error.KeyPairAlreadyUsed, Channel.initInbound(&bob, alice.publicKey(), .{}));

    // A key pair whose channel failed to open is used up too, and so is one
    // that is deinitialized.
    var carol: KeyPair = .generate(io);
    defer carol.deinit();
    try testing.expectError(error.IdentityElement, Channel.initInbound(&carol, @splat(0), .{}));
    try testing.expectError(error.KeyPairAlreadyUsed, Channel.initInbound(&carol, alice.publicKey(), .{}));
    var dave: KeyPair = .generate(io);
    dave.deinit();
    try testing.expectError(error.KeyPairAlreadyUsed, Channel.initInbound(&dave, alice.publicKey(), .{}));
}

test "a key put in the initial message by someone between is refused" {
    const io = testing.io;
    var bob: KeyPair = .generate(io);
    defer bob.deinit();
    var malory: KeyPair = .generate(io);
    defer malory.deinit();
    var alice: Channel = try .initOutbound(io, bob.public_key, .{});
    defer alice.deinit();
    var ciphertext: [ciphertextLength(4)]u8 = undefined;
    const sent = try alice.encrypt("ping", &ciphertext);

    var bob_channel: Channel = try .initInbound(&bob, malory.public_key, .{});
    defer bob_channel.deinit();
    var out: [4]u8 = undefined;
    try testing.expectError(error.AuthenticationFailed, bob_channel.decrypt(sent, &out));
}

test "the same plaintext encrypted twice differs, and a message that fails uses its nonce up" {
    var bob: KeyPair = .generateDeterministic(@splat(2));
    defer bob.deinit();
    var alice: Channel = try .initOutboundDeterministic(@splat(1), bob.public_key, .{});
    defer alice.deinit();
    var bob_channel: Channel = try .initInbound(&bob, alice.publicKey(), .{});
    defer bob_channel.deinit();
    var out: [5]u8 = undefined;

    var first: [ciphertextLength(5)]u8 = undefined;
    var second: [ciphertextLength(5)]u8 = undefined;
    const one = try alice.encrypt("hello", &first);
    const two = try alice.encrypt("hello", &second);
    try testing.expect(!std.mem.eql(u8, one, two));

    for (0..first.len * 8) |bit| {
        var changed = first;
        changed[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        var copy = bob_channel;
        try testing.expectError(error.AuthenticationFailed, copy.decrypt(&changed, &out));
    }
    var changed = first;
    changed[0] ^= 1;
    try testing.expectError(error.AuthenticationFailed, bob_channel.decrypt(&changed, &out));
    // The failed message took the first nonce, so the second message is
    // the one that decrypts, and the first no longer does.
    try testing.expectEqualStrings("hello", try bob_channel.decrypt(two, &out));
    try testing.expectError(error.AuthenticationFailed, bob_channel.decrypt(one, &out));
    try testing.expectError(error.AuthenticationFailed, bob_channel.decrypt(first[0 .. tag_length - 1], &out));
}

test "a key of small order is refused on either side" {
    var one: [32]u8 = @splat(0);
    one[0] = 1;
    for ([_][32]u8{ @splat(0), one }) |small_order| {
        try testing.expectError(error.IdentityElement, Channel.initOutboundDeterministic(@splat(3), small_order, .{}));
        var bob: KeyPair = .generateDeterministic(@splat(4));
        defer bob.deinit();
        try testing.expectError(error.IdentityElement, Channel.initInbound(&bob, small_order, .{}));
    }
}

test "a short buffer is refused before a nonce is taken" {
    var bob: KeyPair = .generateDeterministic(@splat(6));
    defer bob.deinit();
    var alice: Channel = try .initOutboundDeterministic(@splat(5), bob.public_key, .{});
    defer alice.deinit();
    var bob_channel: Channel = try .initInbound(&bob, alice.publicKey(), .{});
    defer bob_channel.deinit();

    var ciphertext: [ciphertextLength(4)]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, alice.encrypt("ping", ciphertext[0 .. ciphertext.len - 1]));
    try testing.expectEqual(0, alice.encryption_counter);
    const sent = try alice.encrypt("ping", &ciphertext);
    var out: [4]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, bob_channel.decrypt(sent, out[0..3]));
    try testing.expectEqual(0, bob_channel.decryption_counter);
    try testing.expectEqualStrings("ping", try bob_channel.decrypt(sent, &out));
}

test "both sides must use the same info prefix" {
    var bob: KeyPair = .generateDeterministic(@splat(8));
    defer bob.deinit();
    var alice: Channel = try .initOutboundDeterministic(@splat(7), bob.public_key, .{ .info_prefix = "one" });
    defer alice.deinit();
    var ciphertext: [ciphertextLength(2)]u8 = undefined;
    const sent = try alice.encrypt("hi", &ciphertext);
    var bob_channel: Channel = try .initInbound(&bob, alice.publicKey(), .{ .info_prefix = "another" });
    defer bob_channel.deinit();
    var out: [2]u8 = undefined;
    try testing.expectError(error.AuthenticationFailed, bob_channel.decrypt(sent, &out));
}

/// An exchange with vodozemac 0.12.0, captured from a run of a program on
/// it against a program on this library, each the other's peer: what
/// vodozemac sent, and what this library sent with these seeds, each of
/// which vodozemac decrypted to the plaintext the test names, with the
/// check codes vodozemac showed. Each side is replayed here.
const vodozemac_exchange = struct {
    /// vodozemac's initiator to this library's recipient.
    const to_us = struct {
        const our_seed: [32]u8 = @splat(0x11);
        const our_public_key = "e06Qm75//kTEZaIgA31gjuNYl9Me+XLwf3SJLLD3PxM";
        const initial_message = "Ix/hT4ci2uEySE3IJpvrRS1KW+XTe0AHQ2eZZjXrMP4T0BZ2XOoMBrvGyvj8TMbT|HPHJzUfPW1UiRnMI34oZ/OoT4Rapuc1QzP3TqlqWmB8";
        const message = "TM8Lt46gM92W81yYI1sBWgD3Zej9Jr+ag9hFxbMwx+Ry84zZq3Rmi8ZyLN4bk9s";
        const check_code: CheckCode = .{ .bytes = .{ 0xce, 0x87 } };
        const our_reply = "esv6qRWQ4Qun9bEX3lmhxODhsESlnHM3W44hBTl7t9B/TV0fxyu6lJlmry+91w";
    };
    /// This library's initiator to vodozemac's recipient.
    const from_us = struct {
        const their_public_key = "S5BZuwmDj0Xtk/Tq495uBJZuGU3BNjIheKpIXDH2xyM";
        const our_seed: [32]u8 = @splat(0x22);
        const our_initial_message = "xxSPFtP/SeCYOvm0K6veHerQirKyw1kZlCs2tgqmDVo5GnlYrZfxMmn3Km3XzvQ7|D6poTtKIZ7l/Smot7l34zpdOdrcBjj8iocTPJnhXDyA";
        const our_message = "MHYCJ5PfD4EzOz+sBS4IhwFSpYP8Sk52RuuCmdOimzGCvRzLxKGwUl4VAGrHYLQ";
        const check_code: CheckCode = .{ .bytes = .{ 0xd8, 0x30 } };
        const reply = "77sO/QI15DzLsyXG7rW58ollNplGkfCjM06KCH+rM23tlo1J/L4yvgxoxMzqUg";
    };
};

test "a channel with vodozemac's initiator: its messages decrypt, ours are what it decrypted, and the check codes agree" {
    const exchange = vodozemac_exchange.to_us;
    var bob: KeyPair = .generateDeterministic(exchange.our_seed);
    defer bob.deinit();
    var key: [public_base64_length]u8 = undefined;
    try testing.expectEqualStrings(exchange.our_public_key, base64.encode(&key, &bob.public_key));

    var raw: [128]u8 = undefined;
    var out: [128]u8 = undefined;
    const initial: InitialMessage = try .decode(exchange.initial_message, &raw);
    var channel: Channel = try .initInbound(&bob, initial.public_key, .{});
    defer channel.deinit();
    try testing.expectEqualStrings("ecies: vodozemac to zig, initial", try channel.decrypt(initial.ciphertext, &out));
    const second: Message = try .decode(exchange.message, &raw);
    try testing.expectEqualStrings("ecies: vodozemac to zig, second", try channel.decrypt(second.ciphertext, &out));
    try testing.expectEqual(exchange.check_code, channel.checkCode());
    try testing.expectEqual(65, exchange.check_code.toDigit(.allow_leading_zero));
    try testing.expectEqual(95, exchange.check_code.toDigit(.no_leading_zero));

    var ciphertext: [128]u8 = undefined;
    var encoded: [256]u8 = undefined;
    const reply: Message = .{ .ciphertext = try channel.encrypt("ecies: zig to vodozemac, reply", &ciphertext) };
    try testing.expectEqualStrings(exchange.our_reply, try reply.encode(&encoded));
}

test "a channel to vodozemac's recipient: ours are what it decrypted, its reply decrypts, and the check codes agree" {
    const exchange = vodozemac_exchange.from_us;
    var their_public_key: [public_length]u8 = undefined;
    _ = try base64.decode(&their_public_key, exchange.their_public_key);

    var channel: Channel = try .initOutboundDeterministic(exchange.our_seed, their_public_key, .{});
    defer channel.deinit();
    var ciphertext: [128]u8 = undefined;
    var encoded: [256]u8 = undefined;
    const initial: InitialMessage = .{
        .public_key = channel.publicKey(),
        .ciphertext = try channel.encrypt("ecies: zig to vodozemac, initial", &ciphertext),
    };
    try testing.expectEqualStrings(exchange.our_initial_message, try initial.encode(&encoded));
    const second: Message = .{ .ciphertext = try channel.encrypt("ecies: zig to vodozemac, second", &ciphertext) };
    try testing.expectEqualStrings(exchange.our_message, try second.encode(&encoded));
    try testing.expectEqual(exchange.check_code, channel.checkCode());
    try testing.expectEqual(68, exchange.check_code.toDigit(.allow_leading_zero));
    try testing.expectEqual(18, exchange.check_code.toDigit(.no_leading_zero));

    var raw: [128]u8 = undefined;
    var out: [128]u8 = undefined;
    const reply: Message = try .decode(exchange.reply, &raw);
    try testing.expectEqualStrings("ecies: vodozemac to zig, reply", try channel.decrypt(reply.ciphertext, &out));
}
