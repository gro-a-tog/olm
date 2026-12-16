//! HPKE, RFC 9180's hybrid public key encryption, with which MSC4108,
//! logging in with a QR code, builds its secure channel as MSC4388 has it,
//! byte for byte as vodozemac's `hpke` module does: base mode with
//! DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305, and a
//! context for the answers.
//!
//! The device that shows the QR code, device G, is RFC 9180's recipient: it
//! generates a `KeyPair`, whose public key the code holds. The device that
//! scans it, device S, is the sender: `Channel.initSender` encapsulates a
//! fresh ephemeral key to G's key, and the channel's first `seal` goes with
//! its `encapsulated_key` in an `InitialMessage`. `Channel.initRecipient`
//! decapsulates it with G's key pair, which it uses up, and G opens that
//! first ciphertext, discarding the channel if it does not open.
//!
//! RFC 9180's context seals one way only, from S to G. The other way has a
//! context of its own, which both derive as RFC 9458 §4.4 derives Oblivious
//! HTTP's response keys: 32 bytes exported under "{prefix}_RESPONSE",
//! HKDF-SHA256 salted with the encapsulated key and a random 32-byte
//! response nonce, and its expansions "key" and "nonce". G draws the nonce
//! when it opens its channel, which seals to S at once, and its first
//! `seal` goes with its `response_nonce` in an `InitialResponse`. S's
//! channel opens nothing until `acceptResponse` mixes that nonce in. Both
//! export the two bytes of a `CheckCode` under "{prefix}_CHECKCODE"
//! followed by G's public key and S's, which the user compares out of band.
//!
//! std has X25519, HKDF and ChaCha20-Poly1305 but no HPKE, so this file
//! builds RFC 9180's labeled KDF, its DHKEM, its key schedule and its
//! encryption context on them. The KEM is shaped as std's KEMs are
//! (`encapsDeterministic`, `decaps` and `EncapsulatedSecret`,
//! std/crypto/hybrid_kem.zig), and `initSender` and `initSenderDeterministic`
//! draw or take the ephemeral key's random bytes as their `encaps` and
//! `encapsDeterministic` do. The labeled expansion is std's
//! `hkdfExpandLabel` (std/crypto/tls.zig). `KeyPair` is std's X25519 key
//! pair (std/crypto/25519/x25519.zig) with its secret key optional, taken
//! out once as `std.Io.Future` (std/Io.zig) takes out its future, so that
//! a second channel from it fails. A context's nonce is its base nonce XOR
//! its big-endian sequence number, a u64 as the `hpke` crate under
//! vodozemac counts it: once the message of the last number has gone,
//! sealing and opening fail.
//!
//! Nothing allocates: ciphertexts and plaintexts go into the caller's
//! buffers, and the messages are plain values that the caller fills from
//! the channel and encodes. The application's info prefix is read only
//! while a channel is opened.
//!
//! Each call that handles a secret overwrites the stack after it
//! (`crypto/stack.zig`), std's AEAD and HKDF frames with olm's own: it is
//! inline, and does its work in a function of the same name ending in
//! `Inner`, which the other calls here call.

const std = @import("std");
const stack = @import("crypto/stack.zig");
const base64 = @import("base64.zig").With(.caller);
const x25519 = @import("crypto/x25519.zig").With(.caller);
const hmac = @import("crypto/hmac.zig");
const HmacSha256 = hmac.Hmac(.caller);
const HkdfSha256 = hmac.Hkdf(.caller);
const Aead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

pub const public_length = x25519.public_length;
pub const secret_length = x25519.secret_length;
/// The random bytes a key pair is derived from, as RFC 9180's
/// `DeriveKeyPair` takes them and the `hpke` crate draws them.
pub const seed_length = 32;
/// The length of an `InitialResponse`'s random nonce: the longer of the
/// AEAD's key and nonce, as RFC 9458 §4.4 sets it.
pub const response_nonce_length = @max(Aead.key_length, Aead.nonce_length);
pub const tag_length = Aead.tag_length;

/// The application info of vodozemac's `new`, for MSC4108.
pub const default_info_prefix = "MATRIX_QR_CODE_LOGIN";

pub const Options = struct {
    /// The application's info, which separates its secrets from those of
    /// any other use: HPKE's `info`, and the start of the info under which
    /// the response's secret and the check code are exported, as
    /// vodozemac's `with_info` takes it. Read only while the channel is
    /// opened.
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
    /// The message is shorter than the 32 bytes it starts with, or, for a
    /// `Message`, empty.
    MessageIncomplete,
    NoSpaceLeft,
};

/// A check code, which both sides of a channel derive and the user
/// compares out of band, as MSC4108 and MSC4388 confirm a channel.
pub const CheckCode = struct {
    bytes: [2]u8,

    /// The code as a number from 0 to 99, shown with two digits.
    pub fn toDigit(code: CheckCode, mode: DigitMode) u8 {
        const first: u8 = switch (mode) {
            .allow_leading_zero => (code.bytes[0] % 10) * 10,
            .no_leading_zero => ((code.bytes[0] % 9) + 1) * 10,
        };
        return first + (code.bytes[1] % 10);
    }
};

/// How `CheckCode.toDigit` makes its first digit.
pub const DigitMode = enum {
    /// From 0 to 9, as the first version of MSC4108 has it.
    allow_leading_zero,
    /// From 1 to 9, as MSC4388 has it.
    no_leading_zero,
};

// RFC 9180's labeled KDF (§4), over HKDF-SHA256.

const version_label = "HPKE-v1";
/// "KEM" and the KEM's ID, 0x0020 for DHKEM(X25519, HKDF-SHA256).
const kem_suite_id = "KEM\x00\x20";
/// "HPKE" and the IDs of the KEM, the KDF (0x0001, HKDF-SHA256) and the
/// AEAD (0x0003, ChaCha20-Poly1305).
const suite_id = "HPKE\x00\x20\x00\x01\x00\x03";
/// The mode without a PSK or a sender's key.
const mode_base = 0x00;

const prk_length = HkdfSha256.prk_length;

/// RFC 9180's `LabeledExtract`: HKDF-SHA256's extraction from the version,
/// `suite`, `label` and `ikm` in turn, fed to the MAC as std's
/// `Hkdf.extractInit` lets them come.
fn labeledExtract(salt: []const u8, suite: []const u8, label: []const u8, ikm: []const u8) [prk_length]u8 {
    var state: HmacSha256 = .init(salt);
    defer state.deinit();
    state.update(version_label);
    state.update(suite);
    state.update(label);
    state.update(ikm);
    return state.finalResult();
}

/// RFC 9180's `LabeledExpand` of one block, which is all this suite
/// expands: HKDF-SHA256's expansion of `prk` under the length, the version,
/// `suite`, `label` and the parts of `info` in turn, as std's
/// `hkdfExpandLabel` labels its expansion, with the parts fed to the MAC
/// one by one rather than copied into a buffer, so that the caller's info
/// prefix has no bound.
fn labeledExpand(comptime length: usize, prk: *const [prk_length]u8, suite: []const u8, label: []const u8, info: []const []const u8) [length]u8 {
    comptime std.lang.assert(length <= HmacSha256.mac_length);
    var state: HmacSha256 = .init(prk);
    defer state.deinit();
    var length_bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &length_bytes, length, .big);
    state.update(&length_bytes);
    state.update(version_label);
    state.update(suite);
    state.update(label);
    for (info) |part| state.update(part);
    state.update(&.{1});
    var block = state.finalResult();
    defer std.crypto.secureZero(u8, &block);
    return block[0..length].*;
}

// RFC 9180's DHKEM(X25519, HKDF-SHA256) (§4.1).

/// RFC 9180's `DeriveKeyPair` for X25519 (§7.1.3), by which the `hpke`
/// crate makes every key pair from random bytes. The secret key is kept as
/// derived; X25519 clamps it when it multiplies.
fn deriveKeyPair(seed: *const [seed_length]u8) x25519.KeyPair {
    var prk = labeledExtract("", kem_suite_id, "dkp_prk", seed);
    defer std.crypto.secureZero(u8, &prk);
    var secret_key = labeledExpand(secret_length, &prk, kem_suite_id, "sk", &.{});
    defer std.crypto.secureZero(u8, &secret_key);
    return x25519.generateDeterministic(secret_key);
}

/// RFC 9180's `ExtractAndExpand`: the KEM's shared secret, from the
/// Diffie-Hellman result and both public keys.
fn extractAndExpand(dh: *const [x25519.shared_length]u8, encapsulated_key: *const [public_length]u8, recipient_public_key: *const [public_length]u8) [prk_length]u8 {
    var prk = labeledExtract("", kem_suite_id, "eae_prk", dh);
    defer std.crypto.secureZero(u8, &prk);
    return labeledExpand(prk_length, &prk, kem_suite_id, "shared_secret", &.{ encapsulated_key, recipient_public_key });
}

/// The KEM's shared secret and the key that encapsulates it, as std's KEMs
/// name them.
const EncapsulatedSecret = struct {
    shared_secret: [prk_length]u8,
    /// The ephemeral public key, RFC 9180's `enc`.
    encapsulated_key: [public_length]u8,
};

/// RFC 9180's `Encap`, with the ephemeral key pair derived from `seed`.
/// Fails for a recipient key of small order, which makes the
/// Diffie-Hellman result zero.
fn encapsDeterministic(seed: *const [seed_length]u8, recipient_public_key: *const [public_length]u8) IdentityElementError!EncapsulatedSecret {
    var ephemeral = deriveKeyPair(seed);
    defer std.crypto.secureZero(u8, &ephemeral.secret_key);
    var dh = try x25519.scalarmult(ephemeral.secret_key, recipient_public_key.*);
    defer std.crypto.secureZero(u8, &dh);
    return .{
        .shared_secret = extractAndExpand(&dh, &ephemeral.public_key, recipient_public_key),
        .encapsulated_key = ephemeral.public_key,
    };
}

/// RFC 9180's `Decap`. Fails for an ephemeral key of small order.
fn decaps(secret_key: *const [secret_length]u8, public_key: *const [public_length]u8, encapsulated_key: *const [public_length]u8) IdentityElementError![prk_length]u8 {
    var dh = try x25519.scalarmult(secret_key.*, encapsulated_key.*);
    defer std.crypto.secureZero(u8, &dh);
    return extractAndExpand(&dh, encapsulated_key, public_key);
}

// RFC 9180's key schedule (§5.1) and encryption context (§5.2).

/// RFC 9180's encryption context in one direction, which seals or opens:
/// the AEAD's key, the base nonce, and the sequence number of the next
/// message.
const Context = struct {
    key: [Aead.key_length]u8,
    base_nonce: [Aead.nonce_length]u8,
    sequence: u64 = 0,
    /// Whether the message of the last sequence number has gone.
    is_exhausted: bool = false,

    /// RFC 9180's `ComputeNonce`: the base nonce XOR the sequence number,
    /// big-endian, in its last eight bytes.
    fn computeNonce(context: *const Context) [Aead.nonce_length]u8 {
        var nonce = context.base_nonce;
        var sequence: [8]u8 = undefined;
        std.mem.writeInt(u64, &sequence, context.sequence, .big);
        for (nonce[nonce.len - sequence.len ..], sequence) |*n, s| n.* ^= s;
        return nonce;
    }

    /// RFC 9180's `IncrementSeq`, which ends the context after the last
    /// number, as the `hpke` crate's does.
    fn incrementSequence(context: *Context) void {
        const next, const overflow = @addWithOverflow(context.sequence, 1);
        context.sequence = next;
        context.is_exhausted = overflow != 0;
    }

    /// Seals `plaintext` into `ciphertext`, which holds
    /// `ciphertextLength(plaintext.len)` bytes.
    fn seal(context: *Context, ciphertext: []u8, plaintext: []const u8, aad: []const u8) error{MessageLimitReached}!void {
        std.lang.assert(ciphertext.len == ciphertextLength(plaintext.len));
        if (context.is_exhausted) return error.MessageLimitReached;
        Aead.encrypt(ciphertext[0..plaintext.len], ciphertext[plaintext.len..][0..tag_length], plaintext, aad, context.computeNonce(), context.key);
        context.incrementSequence();
    }

    /// Opens `ciphertext` into `plaintext`, which holds
    /// `plaintextLength(ciphertext.len)` bytes. A message that fails leaves
    /// the sequence number where it was, as RFC 9180's `Open` does.
    fn open(context: *Context, plaintext: []u8, ciphertext: []const u8, aad: []const u8) (AuthenticationError || error{MessageLimitReached})!void {
        if (context.is_exhausted) return error.MessageLimitReached;
        if (ciphertext.len < tag_length) return error.AuthenticationFailed;
        const n = ciphertext.len - tag_length;
        std.lang.assert(plaintext.len == n);
        try Aead.decrypt(plaintext, ciphertext[0..n], ciphertext[n..][0..tag_length].*, aad, context.computeNonce(), context.key);
        context.incrementSequence();
    }
};

/// What RFC 9180's key schedule derives in base mode, with no PSK: the
/// context and the exporter's secret.
const KeySchedule = struct {
    context: Context,
    exporter_secret: [prk_length]u8,

    fn derive(shared_secret: *const [prk_length]u8, info: []const u8) KeySchedule {
        const psk_id_hash = labeledExtract("", suite_id, "psk_id_hash", "");
        const info_hash = labeledExtract("", suite_id, "info_hash", info);
        const key_schedule_context: []const []const u8 = &.{ &.{mode_base}, &psk_id_hash, &info_hash };
        var secret = labeledExtract(shared_secret, suite_id, "secret", "");
        defer std.crypto.secureZero(u8, &secret);
        return .{
            .context = .{
                .key = labeledExpand(Aead.key_length, &secret, suite_id, "key", key_schedule_context),
                .base_nonce = labeledExpand(Aead.nonce_length, &secret, suite_id, "base_nonce", key_schedule_context),
            },
            .exporter_secret = labeledExpand(prk_length, &secret, suite_id, "exp", key_schedule_context),
        };
    }

    fn deinit(schedule: *KeySchedule) void {
        std.crypto.secureZero(u8, std.mem.asBytes(schedule));
    }
};

/// RFC 9180's `Export` (§5.3): `length` bytes of the exporter's secret
/// under the context that the parts of `info` make in turn.
fn exportSecret(comptime length: usize, exporter_secret: *const [prk_length]u8, info: []const []const u8) [length]u8 {
    return labeledExpand(length, exporter_secret, suite_id, "sec", info);
}

/// The secret from which, with a response nonce, the response context is
/// derived: 32 bytes exported under "{prefix}_RESPONSE", as vodozemac's
/// `create_response_context` exports it after RFC 9458 §4.4.
fn exportResponseSecret(exporter_secret: *const [prk_length]u8, info_prefix: []const u8) [Aead.key_length]u8 {
    return exportSecret(Aead.key_length, exporter_secret, &.{ info_prefix, "_RESPONSE" });
}

/// The context of the recipient's answers, as vodozemac's
/// `create_response_context` derives it after RFC 9458 §4.4: HKDF-SHA256 of
/// the response's secret, salted with the encapsulated key and the
/// response nonce, and its expansions "key" and "nonce" as the AEAD's key
/// and base nonce.
fn deriveResponseContext(
    response_secret: *const [Aead.key_length]u8,
    encapsulated_key: *const [public_length]u8,
    response_nonce: *const [response_nonce_length]u8,
) Context {
    var salt: [public_length + response_nonce_length]u8 = undefined;
    salt[0..public_length].* = encapsulated_key.*;
    salt[public_length..].* = response_nonce.*;
    var prk = HkdfSha256.extract(&salt, response_secret);
    defer std.crypto.secureZero(u8, &prk);
    var context: Context = .{ .key = undefined, .base_nonce = undefined };
    HkdfSha256.expand(context.key.len, &context.key, "key", prk);
    HkdfSha256.expand(context.base_nonce.len, &context.base_nonce, "nonce", prk);
    return context;
}

/// The check code that both sides export from RFC 9180's context, under
/// "{prefix}_CHECKCODE" followed by the raw public keys of device G, the
/// recipient, and device S, the sender, as MSC4388 has it.
fn deriveCheckCode(
    exporter_secret: *const [prk_length]u8,
    info_prefix: []const u8,
    recipient_public_key: *const [public_length]u8,
    encapsulated_key: *const [public_length]u8,
) CheckCode {
    return .{ .bytes = exportSecret(2, exporter_secret, &.{ info_prefix, "_CHECKCODE", recipient_public_key, encapsulated_key }) };
}

/// Device G's key pair, whose public key the QR code shows, for one
/// channel.
pub const KeyPair = struct {
    public_key: [public_length]u8,
    /// The secret key, until `Channel.initRecipient` takes it out, and null
    /// after, as `std.Io.Future`'s future is null once awaited.
    secret_key: ?[secret_length]u8,

    /// The key pair RFC 9180's `DeriveKeyPair` derives from `seed`, as the
    /// `hpke` crate derives one from its random bytes.
    ///
    /// Except in tests, applications should generally call `generate()`
    /// instead.
    pub inline fn generateDeterministic(seed: [seed_length]u8) KeyPair {
        return stack.callThenBurn(.curve, generateDeterministicInner, .{seed});
    }

    fn generateDeterministicInner(seed: [seed_length]u8) KeyPair {
        var pair = deriveKeyPair(&seed);
        defer std.crypto.secureZero(u8, &pair.secret_key);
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

/// One end of a channel between device S, RFC 9180's sender, and device G,
/// its recipient: RFC 9180's context from S to G, and the response context
/// from G to S.
pub const Channel = struct {
    /// RFC 9180's `enc`: the sender's ephemeral public key, which the
    /// `InitialMessage` carries.
    encapsulated_key: [public_length]u8,
    /// The nonce of the response context, which the `InitialResponse`
    /// carries: the recipient's, drawn when it opens its channel, and the
    /// one the sender accepts. Zero at the sender until then.
    response_nonce: [response_nonce_length]u8,
    /// The context that seals what this end sends: RFC 9180's at the
    /// sender, and the response context at the recipient.
    sending: Context,
    /// The context that opens what the other end sends: RFC 9180's at the
    /// recipient, and the response context at the sender, null until it
    /// accepts the response.
    receiving: ?Context,
    /// At the sender, until it accepts the response, the secret from which
    /// the response context is derived. Zero otherwise.
    response_secret: [Aead.key_length]u8,
    check_code: CheckCode,

    /// Opens device S's end of a channel to device G, whose public key is
    /// `their_public_key`: RFC 9180's `SetupBaseS`, which encapsulates a
    /// shared secret to it under an ephemeral key derived from `io`'s
    /// random bytes. Its first `seal` is the ciphertext of the
    /// `InitialMessage`, which carries its `encapsulated_key`. Fails for a
    /// key of small order, which would make the shared secret known to
    /// anyone.
    pub inline fn initSender(io: std.Io, their_public_key: [public_length]u8, options: Options) IdentityElementError!Channel {
        return stack.callThenBurn(.curve, initSenderInner, .{ io, their_public_key, options });
    }

    fn initSenderInner(io: std.Io, their_public_key: [public_length]u8, options: Options) IdentityElementError!Channel {
        var seed: [seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        io.random(&seed);
        return initSenderDeterministicInner(seed, their_public_key, options);
    }

    /// `initSender` with the random bytes of the ephemeral key given, from
    /// which it is derived as the `hpke` crate derives it.
    ///
    /// Except in tests, applications should generally call `initSender()`
    /// instead.
    pub inline fn initSenderDeterministic(seed: [seed_length]u8, their_public_key: [public_length]u8, options: Options) IdentityElementError!Channel {
        return stack.callThenBurn(.curve, initSenderDeterministicInner, .{ seed, their_public_key, options });
    }

    fn initSenderDeterministicInner(seed: [seed_length]u8, their_public_key: [public_length]u8, options: Options) IdentityElementError!Channel {
        var encapsulated = try encapsDeterministic(&seed, &their_public_key);
        defer std.crypto.secureZero(u8, &encapsulated.shared_secret);
        var schedule: KeySchedule = .derive(&encapsulated.shared_secret, options.info_prefix);
        defer schedule.deinit();
        return .{
            .encapsulated_key = encapsulated.encapsulated_key,
            .response_nonce = @splat(0),
            .sending = schedule.context,
            .receiving = null,
            .response_secret = exportResponseSecret(&schedule.exporter_secret, options.info_prefix),
            .check_code = deriveCheckCode(&schedule.exporter_secret, options.info_prefix, &their_public_key, &encapsulated.encapsulated_key),
        };
    }

    pub const InitRecipientError = IdentityElementError || error{
        /// A channel has taken the key pair's secret key already.
        KeyPairAlreadyUsed,
    };

    /// Opens device G's end of the channel that device S opened to `pair`'s
    /// public key, from the `encapsulated_key` of S's `InitialMessage`:
    /// RFC 9180's `SetupBaseR`, and the response context under a nonce
    /// drawn from `io`. It takes `pair`'s secret key out, whether or not
    /// the channel opens, so that the key pair makes no second channel.
    /// Open the `InitialMessage`'s ciphertext next, and discard the channel
    /// if that fails. Its first `seal` is the ciphertext of the
    /// `InitialResponse`, which carries its `response_nonce`.
    pub inline fn initRecipient(io: std.Io, pair: *KeyPair, encapsulated_key: [public_length]u8, options: Options) InitRecipientError!Channel {
        return stack.callThenBurn(.curve, initRecipientInner, .{ io, pair, encapsulated_key, options });
    }

    fn initRecipientInner(io: std.Io, pair: *KeyPair, encapsulated_key: [public_length]u8, options: Options) InitRecipientError!Channel {
        var response_nonce: [response_nonce_length]u8 = undefined;
        io.random(&response_nonce);
        return initRecipientDeterministicInner(response_nonce, pair, encapsulated_key, options);
    }

    /// `initRecipient` with the response nonce given.
    ///
    /// Except in tests, applications should generally call
    /// `initRecipient()` instead.
    pub inline fn initRecipientDeterministic(
        response_nonce: [response_nonce_length]u8,
        pair: *KeyPair,
        encapsulated_key: [public_length]u8,
        options: Options,
    ) InitRecipientError!Channel {
        return stack.callThenBurn(.curve, initRecipientDeterministicInner, .{ response_nonce, pair, encapsulated_key, options });
    }

    fn initRecipientDeterministicInner(
        response_nonce: [response_nonce_length]u8,
        pair: *KeyPair,
        encapsulated_key: [public_length]u8,
        options: Options,
    ) InitRecipientError!Channel {
        var secret_key = try pair.takeSecretKey();
        defer std.crypto.secureZero(u8, &secret_key);
        var shared_secret = try decaps(&secret_key, &pair.public_key, &encapsulated_key);
        defer std.crypto.secureZero(u8, &shared_secret);
        var schedule: KeySchedule = .derive(&shared_secret, options.info_prefix);
        defer schedule.deinit();
        var response_secret = exportResponseSecret(&schedule.exporter_secret, options.info_prefix);
        defer std.crypto.secureZero(u8, &response_secret);
        return .{
            .encapsulated_key = encapsulated_key,
            .response_nonce = response_nonce,
            .sending = deriveResponseContext(&response_secret, &encapsulated_key, &response_nonce),
            .receiving = schedule.context,
            .response_secret = @splat(0),
            .check_code = deriveCheckCode(&schedule.exporter_secret, options.info_prefix, &pair.public_key, &encapsulated_key),
        };
    }

    /// Mixes the response nonce of device G's `InitialResponse` into device
    /// S's end, which then opens what G sends. Open the response's
    /// ciphertext next, and discard the channel if that fails. Fails at the
    /// recipient, and at a sender that has accepted a response.
    pub inline fn acceptResponse(channel: *Channel, response_nonce: [response_nonce_length]u8) error{AlreadyBidirectional}!void {
        return stack.callThenBurn(.symmetric, acceptResponseInner, .{ channel, response_nonce });
    }

    fn acceptResponseInner(channel: *Channel, response_nonce: [response_nonce_length]u8) error{AlreadyBidirectional}!void {
        if (channel.receiving != null) return error.AlreadyBidirectional;
        channel.receiving = deriveResponseContext(&channel.response_secret, &channel.encapsulated_key, &response_nonce);
        channel.response_nonce = response_nonce;
        std.crypto.secureZero(u8, &channel.response_secret);
    }

    /// The code both ends show the user, the same on each when no one
    /// stands between them.
    pub fn checkCode(channel: *const Channel) CheckCode {
        return channel.check_code;
    }

    pub const SealError = error{
        /// The context has sealed the message of the last sequence number.
        MessageLimitReached,
        NoSpaceLeft,
    };

    /// Seals `plaintext` with `aad` for the other end into `ciphertext`,
    /// which holds `ciphertextLength(plaintext.len)` bytes, and returns the
    /// ciphertext.
    pub inline fn seal(channel: *Channel, plaintext: []const u8, aad: []const u8, ciphertext: []u8) SealError![]u8 {
        return stack.callThenBurn(.symmetric, sealInner, .{ channel, plaintext, aad, ciphertext });
    }

    fn sealInner(channel: *Channel, plaintext: []const u8, aad: []const u8, ciphertext: []u8) SealError![]u8 {
        const length = ciphertextLength(plaintext.len);
        if (ciphertext.len < length) return error.NoSpaceLeft;
        try channel.sending.seal(ciphertext[0..length], plaintext, aad);
        return ciphertext[0..length];
    }

    pub const OpenError = AuthenticationError || error{
        /// The context has opened the message of the last sequence number.
        MessageLimitReached,
        /// The sender has not accepted the recipient's response yet.
        NotBidirectional,
        NoSpaceLeft,
    };

    /// Opens the other end's next ciphertext with `aad` into `out`, which
    /// holds `plaintextLength(ciphertext.len)` bytes, and returns the
    /// plaintext. A ciphertext that fails to open, or one opened before,
    /// changes nothing.
    pub inline fn open(channel: *Channel, ciphertext: []const u8, aad: []const u8, out: []u8) OpenError![]u8 {
        return stack.callThenBurn(.symmetric, openInner, .{ channel, ciphertext, aad, out });
    }

    fn openInner(channel: *Channel, ciphertext: []const u8, aad: []const u8, out: []u8) OpenError![]u8 {
        const receiving = if (channel.receiving) |*context| context else return error.NotBidirectional;
        const length = plaintextLength(ciphertext.len);
        if (out.len < length) return error.NoSpaceLeft;
        try receiving.open(out[0..length], ciphertext, aad);
        return out[0..length];
    }

    /// Overwrites the keys.
    pub fn deinit(channel: *Channel) void {
        std.crypto.secureZero(u8, std.mem.asBytes(channel));
    }
};

// The messages, as vodozemac encodes them: standard base64 without
// padding, which they decode padded or not.

/// Device S's first message: the encapsulated key, unauthenticated until
/// the check codes are compared, and the first ciphertext. As bytes, the
/// key and then the ciphertext.
pub const InitialMessage = struct {
    encapsulated_key: [public_length]u8,
    ciphertext: []const u8,

    /// The length of the message as bytes, with a ciphertext of
    /// `ciphertext_length` bytes.
    pub fn bytesLength(ciphertext_length: usize) usize {
        return public_length + ciphertext_length;
    }

    /// The length of the message in base64.
    pub fn encodedLength(ciphertext_length: usize) usize {
        return base64.encodedLength(bytesLength(ciphertext_length));
    }

    /// Writes the key and the ciphertext into `out`, which may hold the
    /// ciphertext already.
    pub fn toBytes(msg: InitialMessage, out: []u8) error{NoSpaceLeft}![]u8 {
        return writePrefixed(&msg.encapsulated_key, msg.ciphertext, out);
    }

    /// The message whose bytes are `bytes`, with its ciphertext in them.
    pub fn fromBytes(bytes: []const u8) error{MessageIncomplete}!InitialMessage {
        if (bytes.len < public_length) return error.MessageIncomplete;
        return .{ .encapsulated_key = bytes[0..public_length].*, .ciphertext = bytes[public_length..] };
    }

    /// Writes the message in base64 into `out`, which may hold the
    /// ciphertext already.
    pub fn encode(msg: InitialMessage, out: []u8) error{NoSpaceLeft}![]u8 {
        return encodePrefixed(&msg.encapsulated_key, msg.ciphertext, out);
    }

    /// Decodes a message, padded or not, into `out`, which holds its
    /// bytes, and returns it with its ciphertext in `out`. `out` may be
    /// `encoded`'s own buffer.
    pub fn decode(encoded: []const u8, out: []u8) DecodeError!InitialMessage {
        return fromBytes(try decodeBase64(out, encoded));
    }
};

/// Device G's answer: the response nonce from which, with RFC 9180's
/// context, both ends derive the response context, and the first
/// ciphertext under it. As bytes, the nonce and then the ciphertext.
pub const InitialResponse = struct {
    response_nonce: [response_nonce_length]u8,
    ciphertext: []const u8,

    pub fn bytesLength(ciphertext_length: usize) usize {
        return response_nonce_length + ciphertext_length;
    }

    pub fn encodedLength(ciphertext_length: usize) usize {
        return base64.encodedLength(bytesLength(ciphertext_length));
    }

    pub fn toBytes(msg: InitialResponse, out: []u8) error{NoSpaceLeft}![]u8 {
        return writePrefixed(&msg.response_nonce, msg.ciphertext, out);
    }

    pub fn fromBytes(bytes: []const u8) error{MessageIncomplete}!InitialResponse {
        if (bytes.len < response_nonce_length) return error.MessageIncomplete;
        return .{ .response_nonce = bytes[0..response_nonce_length].*, .ciphertext = bytes[response_nonce_length..] };
    }

    pub fn encode(msg: InitialResponse, out: []u8) error{NoSpaceLeft}![]u8 {
        return encodePrefixed(&msg.response_nonce, msg.ciphertext, out);
    }

    pub fn decode(encoded: []const u8, out: []u8) DecodeError!InitialResponse {
        return fromBytes(try decodeBase64(out, encoded));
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

    /// Decodes a message, padded or not, into `out`. An empty one is
    /// refused, as vodozemac refuses it.
    pub fn decode(encoded: []const u8, out: []u8) DecodeError!Message {
        const ciphertext = try decodeBase64(out, encoded);
        if (ciphertext.len == 0) return error.MessageIncomplete;
        return .{ .ciphertext = ciphertext };
    }
};

/// Writes `prefix` and then `ciphertext` into `out`, moving the ciphertext
/// first in case it lies in `out` already.
fn writePrefixed(prefix: *const [32]u8, ciphertext: []const u8, out: []u8) error{NoSpaceLeft}![]u8 {
    const length = prefix.len + ciphertext.len;
    if (out.len < length) return error.NoSpaceLeft;
    @memmove(out[prefix.len..length], ciphertext);
    out[0..prefix.len].* = prefix.*;
    return out[0..length];
}

/// Writes `prefix` and `ciphertext` in base64 into `out`: their bytes at
/// the end of the encoding's room, which `base64.encode` then encodes in
/// place.
fn encodePrefixed(prefix: *const [32]u8, ciphertext: []const u8, out: []u8) error{NoSpaceLeft}![]u8 {
    const raw_length = prefix.len + ciphertext.len;
    const length = base64.encodedLength(raw_length);
    if (out.len < length) return error.NoSpaceLeft;
    const raw = try writePrefixed(prefix, ciphertext, out[length - raw_length .. length]);
    return base64.encode(out[0..length], raw);
}

/// Decodes `encoded`, padded or not, as vodozemac's decoder takes it, into
/// the start of `out`.
fn decodeBase64(out: []u8, encoded: []const u8) (base64.DecodeError || base64.PaddingError || error{NoSpaceLeft})![]u8 {
    const unpadded = try base64.trimPadding(encoded);
    if (out.len < try base64.decodedLength(unpadded.len)) return error.NoSpaceLeft;
    return base64.decode(out, unpadded);
}

const testing = std.testing;

fn hexToBytes(comptime hex: []const u8) [hex.len / 2]u8 {
    var bytes: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, hex) catch unreachable;
    return bytes;
}

/// RFC 9180's test vectors for DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
/// ChaCha20Poly1305 in base mode (Appendix A.2.1), with the encryptions of
/// the sequence numbers the RFC prints.
const rfc9180 = struct {
    const info = "Ode on a Grecian Urn";
    const ikm_e = hexToBytes("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
    const pk_em = hexToBytes("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
    const sk_em = hexToBytes("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600");
    const ikm_r = hexToBytes("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df");
    const pk_rm = hexToBytes("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a");
    const sk_rm = hexToBytes("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
    const enc = hexToBytes("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
    const shared_secret = hexToBytes("0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7");
    const key = hexToBytes("ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91");
    const base_nonce = hexToBytes("5c4d98150661b848853b547f");
    const exporter_secret = hexToBytes("a3b010d4994890e2c6968a36f64470d3c824c8f5029942feb11e7a74b2921922");
    const pt = "Beauty is truth, truth beauty";

    const Encryption = struct { sequence: u64, aad: []const u8, nonce: [12]u8, ct: [pt.len + tag_length]u8 };
    const encryptions = encryptions: {
        @setEvalBranchQuota(10_000);
        break :encryptions [_]Encryption{
            .{ .sequence = 0, .aad = "Count-0", .nonce = hexToBytes("5c4d98150661b848853b547f"), .ct = hexToBytes("1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28") },
            .{ .sequence = 1, .aad = "Count-1", .nonce = hexToBytes("5c4d98150661b848853b547e"), .ct = hexToBytes("6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c") },
            .{ .sequence = 2, .aad = "Count-2", .nonce = hexToBytes("5c4d98150661b848853b547d"), .ct = hexToBytes("71146bd6795ccc9c49ce25dda112a48f202ad220559502cef1f34271e0cb4b02b4f10ecac6f48c32f878fae86b") },
            .{ .sequence = 4, .aad = "Count-4", .nonce = hexToBytes("5c4d98150661b848853b547b"), .ct = hexToBytes("63357a2aa291f5a4e5f27db6baa2af8cf77427c7c1a909e0b37214dd47db122bb153495ff0b02e9e54a50dbe16") },
            .{ .sequence = 255, .aad = "Count-255", .nonce = hexToBytes("5c4d98150661b848853b5480"), .ct = hexToBytes("18ab939d63ddec9f6ac2b60d61d36a7375d2070c9b683861110757062c52b8880a5f6b3936da9cd6c23ef2a95c") },
            .{ .sequence = 256, .aad = "Count-256", .nonce = hexToBytes("5c4d98150661b848853b557f"), .ct = hexToBytes("7a4a13e9ef23978e2c520fd4d2e757514ae160cd0cd05e556ef692370ca53076214c0c40d4c728d6ed9e727a5b") },
        };
    };

    const Export = struct { context: []const u8, value: [32]u8 };
    const exports = [_]Export{
        .{ .context = "", .value = hexToBytes("4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e") },
        .{ .context = &.{0x00}, .value = hexToBytes("8c1df14732580e5501b00f82b10a1647b40713191b7c1240ac80e2b68808ba69") },
        .{ .context = "TestContext", .value = hexToBytes("5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53") },
    };
};

test "RFC 9180's vectors for DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20Poly1305 in base mode" {
    const ephemeral = deriveKeyPair(&rfc9180.ikm_e);
    try testing.expectEqualSlices(u8, &rfc9180.sk_em, &ephemeral.secret_key);
    try testing.expectEqualSlices(u8, &rfc9180.pk_em, &ephemeral.public_key);
    const recipient = deriveKeyPair(&rfc9180.ikm_r);
    try testing.expectEqualSlices(u8, &rfc9180.sk_rm, &recipient.secret_key);
    try testing.expectEqualSlices(u8, &rfc9180.pk_rm, &recipient.public_key);

    const encapsulated = try encapsDeterministic(&rfc9180.ikm_e, &rfc9180.pk_rm);
    try testing.expectEqualSlices(u8, &rfc9180.enc, &encapsulated.encapsulated_key);
    try testing.expectEqualSlices(u8, &rfc9180.shared_secret, &encapsulated.shared_secret);
    try testing.expectEqualSlices(u8, &rfc9180.shared_secret, &try decaps(&recipient.secret_key, &recipient.public_key, &rfc9180.enc));

    const schedule: KeySchedule = .derive(&rfc9180.shared_secret, rfc9180.info);
    try testing.expectEqualSlices(u8, &rfc9180.key, &schedule.context.key);
    try testing.expectEqualSlices(u8, &rfc9180.base_nonce, &schedule.context.base_nonce);
    try testing.expectEqualSlices(u8, &rfc9180.exporter_secret, &schedule.exporter_secret);

    for (rfc9180.encryptions) |encryption| {
        var sealing = schedule.context;
        sealing.sequence = encryption.sequence;
        try testing.expectEqualSlices(u8, &encryption.nonce, &sealing.computeNonce());
        var ct: [encryption.ct.len]u8 = undefined;
        try sealing.seal(&ct, rfc9180.pt, encryption.aad);
        try testing.expectEqualSlices(u8, &encryption.ct, &ct);
        try testing.expectEqual(encryption.sequence + 1, sealing.sequence);
        var opening = schedule.context;
        opening.sequence = encryption.sequence;
        var pt: [rfc9180.pt.len]u8 = undefined;
        try opening.open(&pt, &encryption.ct, encryption.aad);
        try testing.expectEqualStrings(rfc9180.pt, &pt);
        try testing.expectEqual(encryption.sequence + 1, opening.sequence);
    }
    for (rfc9180.exports) |exported| {
        try testing.expectEqualSlices(u8, &exported.value, &exportSecret(32, &rfc9180.exporter_secret, &.{exported.context}));
    }
}

test "the RFC's first encryptions are what a sender and a recipient with its keys and info seal and open" {
    var sender: Channel = try .initSenderDeterministic(rfc9180.ikm_e, rfc9180.pk_rm, .{ .info_prefix = rfc9180.info });
    defer sender.deinit();
    try testing.expectEqualSlices(u8, &rfc9180.enc, &sender.encapsulated_key);
    var ciphertexts: [2][ciphertextLength(rfc9180.pt.len)]u8 = undefined;
    for (rfc9180.encryptions[0..2], &ciphertexts) |encryption, *ciphertext| {
        try testing.expectEqualSlices(u8, &encryption.ct, try sender.seal(rfc9180.pt, encryption.aad, ciphertext));
    }

    var pair: KeyPair = .generateDeterministic(rfc9180.ikm_r);
    defer pair.deinit();
    try testing.expectEqualSlices(u8, &rfc9180.pk_rm, &pair.public_key);
    try testing.expectEqualSlices(u8, &rfc9180.sk_rm, &pair.secret_key.?);
    var recipient: Channel = try .initRecipientDeterministic(@splat(0), &pair, sender.encapsulated_key, .{ .info_prefix = rfc9180.info });
    defer recipient.deinit();
    var out: [rfc9180.pt.len]u8 = undefined;
    for (rfc9180.encryptions[0..2], &ciphertexts) |encryption, *ciphertext| {
        try testing.expectEqualStrings(rfc9180.pt, try recipient.open(ciphertext, encryption.aad, &out));
    }
    try testing.expectEqual(sender.checkCode(), recipient.checkCode());
}

/// vodozemac's own test messages (src/hpke/messages.rs).
const vodozemac_messages = struct {
    const initial_message = "9yA/CX8pJKF02Prd75ZyBQHg3fGTVVGDNl86q1z17Uvc6ftAUnItAwASu5r0r/Ig5wkAu+4xhrHUBbSJaB/rgDC1IxlfAADTXZA";
    const initial_response = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADc6ftAUnItAwASu5r0r/Ig5wkAu+4xhrHUBbSJaB/rgDC1IxlfAADTXZA";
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
    try stack.expectWithin(.curve, Channel.initSenderDeterministicInner, .{ seed, bob.public_key, options });
    try stack.expectWithin(.curve, Channel.initSenderInner, .{ testing.io, bob.public_key, options });
    var sender: Channel = try .initSenderDeterministic(seed, bob.public_key, options);
    defer sender.deinit();
    const response_nonce: [response_nonce_length]u8 = @splat(7);
    try stack.expectWithinRestoring(.curve, Channel.initRecipientDeterministicInner, .{ response_nonce, &bob, sender.encapsulated_key, options }, &bob);
    try stack.expectWithinRestoring(.curve, Channel.initRecipientInner, .{ testing.io, &bob, sender.encapsulated_key, options }, &bob);
    var recipient: Channel = try .initRecipientDeterministic(response_nonce, &bob, sender.encapsulated_key, options);
    defer recipient.deinit();
    try stack.expectWithinRestoring(.symmetric, Channel.acceptResponseInner, .{ &sender, response_nonce }, &sender);
    try sender.acceptResponse(response_nonce);

    const plaintext = "a plaintext of a few blocks, so that ChaCha20 encrypts it in a group";
    var ciphertext: [ciphertextLength(plaintext.len)]u8 = undefined;
    try stack.expectWithinRestoring(.symmetric, Channel.sealInner, .{ &sender, plaintext, "aad", &ciphertext }, &sender);
    const sealed = try sender.seal(plaintext, "aad", &ciphertext);
    var out: [plaintext.len]u8 = undefined;
    try stack.expectWithinRestoring(.symmetric, Channel.openInner, .{ &recipient, sealed, "aad", &out }, &recipient);
}

test "messages decode and encode again as vodozemac's own tests have them" {
    var buffer: [128]u8 = undefined;
    var encoded: [128]u8 = undefined;
    var key: [base64.encodedLength(public_length)]u8 = undefined;

    const initial_message = try InitialMessage.decode(vodozemac_messages.initial_message, &buffer);
    try testing.expectEqualStrings(vodozemac_messages.public_key, base64.encode(&key, &initial_message.encapsulated_key));
    try testing.expectEqual(vodozemac_messages.initial_message.len, InitialMessage.encodedLength(initial_message.ciphertext.len));
    try testing.expectEqualStrings(vodozemac_messages.initial_message, try initial_message.encode(&encoded));
    // The ciphertext already lies in the buffer it is encoded into.
    try testing.expectEqualStrings(vodozemac_messages.initial_message, try initial_message.encode(&buffer));
    try testing.expectError(error.MessageIncomplete, InitialMessage.decode("", &buffer));

    const initial_response = try InitialResponse.decode(vodozemac_messages.initial_response, &buffer);
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &initial_response.response_nonce);
    try testing.expectEqualStrings(vodozemac_messages.initial_response, try initial_response.encode(&encoded));
    try testing.expectError(error.MessageIncomplete, InitialResponse.decode("", &buffer));

    const message = try Message.decode(vodozemac_messages.message, &buffer);
    try testing.expectEqualStrings(vodozemac_messages.message, try message.encode(&encoded));
    try testing.expectError(error.MessageIncomplete, Message.decode("", &buffer));

    // As bytes, the key or nonce and then the ciphertext, and a message of
    // just the 32 bytes has an empty ciphertext, as vodozemac's has.
    const bytes = try initial_message.toBytes(&encoded);
    try testing.expectEqualSlices(u8, &initial_message.encapsulated_key, bytes[0..32]);
    try testing.expectEqualSlices(u8, initial_message.ciphertext, bytes[32..]);
    try testing.expectEqual(0, (try InitialResponse.fromBytes(bytes[0..32])).ciphertext.len);
    try testing.expectError(error.MessageIncomplete, InitialResponse.fromBytes(bytes[0..31]));

    // Padded base64 is read as well; a wrong character or length is not.
    const padded = vodozemac_messages.initial_message ++ "=";
    try testing.expectEqualDeep(initial_message.ciphertext, (try InitialMessage.decode(padded, &buffer)).ciphertext);
    try testing.expectError(error.InvalidCharacter, Message.decode("ZmtS*dzM", &buffer));
    try testing.expectError(error.InvalidLength, Message.decode("ZmtSL", &buffer));
    try testing.expectError(error.InvalidPadding, Message.decode("ZmtS=", &buffer));
    try testing.expectError(error.NoSpaceLeft, Message.decode(vodozemac_messages.message, buffer[0..32]));
    try testing.expectError(error.NoSpaceLeft, message.encode(encoded[0 .. vodozemac_messages.message.len - 1]));
    try testing.expectError(error.NoSpaceLeft, initial_message.encode(encoded[0 .. vodozemac_messages.initial_message.len - 1]));
}

test "check codes give vodozemac's digits" {
    for ([_]struct { [2]u8, DigitMode, u8 }{
        .{ .{ 0x00, 0x00 }, .allow_leading_zero, 0 },
        .{ .{ 0x09, 0x09 }, .allow_leading_zero, 99 },
        .{ .{ 0xff, 0xff }, .allow_leading_zero, 55 },
        .{ .{ 0x00, 0x00 }, .no_leading_zero, 10 },
        .{ .{ 0x08, 0x09 }, .no_leading_zero, 99 },
        .{ .{ 0xff, 0xff }, .no_leading_zero, 45 },
    }) |case| {
        const bytes, const mode, const digit = case;
        try testing.expectEqual(digit, (CheckCode{ .bytes = bytes }).toDigit(mode));
    }
    for (0..0x10000) |i| {
        const code: CheckCode = .{ .bytes = .{ @truncate(i >> 8), @truncate(i) } };
        try testing.expect(code.toDigit(.allow_leading_zero) <= 99);
        const digit = code.toDigit(.no_leading_zero);
        try testing.expect(digit >= 10 and digit <= 99);
    }
}

/// The two ends of a channel, both ways, from random keys and nonces.
const Pair = struct {
    alice: Channel,
    bob: Channel,

    fn deinit(pair: *Pair) void {
        pair.alice.deinit();
        pair.bob.deinit();
    }
};

/// Opens a channel as two devices do, through the encoded messages.
fn openPair(options: Options) !Pair {
    const io = testing.io;
    var bob_pair: KeyPair = .generate(io);
    defer bob_pair.deinit();
    var encoded: [256]u8 = undefined;
    var raw: [128]u8 = undefined;
    var out: [26]u8 = undefined;

    var alice: Channel = try .initSender(io, bob_pair.public_key, options);
    errdefer alice.deinit();
    var ciphertext: [ciphertextLength(26)]u8 = undefined;
    const sent: InitialMessage = .{
        .encapsulated_key = alice.encapsulated_key,
        .ciphertext = try alice.seal("It's a secret to everybody", "", &ciphertext),
    };
    try testing.expect(!std.mem.eql(u8, "It's a secret to everybody", sent.ciphertext[0..26]));
    const initial: InitialMessage = try .decode(try sent.encode(&encoded), &raw);

    var bob: Channel = try .initRecipient(io, &bob_pair, initial.encapsulated_key, options);
    errdefer bob.deinit();
    try testing.expectEqualStrings("It's a secret to everybody", try bob.open(initial.ciphertext, "", &out));
    var response_ciphertext: [ciphertextLength(19)]u8 = undefined;
    const answered: InitialResponse = .{
        .response_nonce = bob.response_nonce,
        .ciphertext = try bob.seal("Not a secret to me!", "", &response_ciphertext),
    };
    const response: InitialResponse = try .decode(try answered.encode(&encoded), &raw);

    try alice.acceptResponse(response.response_nonce);
    try testing.expectEqualStrings("Not a secret to me!", try alice.open(response.ciphertext, "", &out));
    try testing.expectEqual(alice.checkCode(), bob.checkCode());
    try testing.expectEqualSlices(u8, &alice.encapsulated_key, &bob.encapsulated_key);
    try testing.expectEqualSlices(u8, &alice.response_nonce, &bob.response_nonce);
    return .{ .alice = alice, .bob = bob };
}

test "a channel round trips both ways, refuses a replay and a wrong AAD, and agrees its check code" {
    var pair = try openPair(.{});
    defer pair.deinit();
    var ciphertext: [ciphertextLength(5)]u8 = undefined;
    var out: [5]u8 = undefined;

    const from_bob = try pair.bob.seal("Fully", "", &ciphertext);
    try testing.expectEqualStrings("Fully", try pair.alice.open(from_bob, "", &out));
    try testing.expectError(error.AuthenticationFailed, pair.alice.open(from_bob, "", &out));

    const from_alice = try pair.alice.seal("Fully", "some additional data", &ciphertext);
    try testing.expectError(error.AuthenticationFailed, pair.bob.open(from_alice, "", &out));
    try testing.expectEqualStrings("Fully", try pair.bob.open(from_alice, "some additional data", &out));
}

test "a key pair opens one channel, and a second from it fails" {
    const io = testing.io;
    var bob: KeyPair = .generate(io);
    defer bob.deinit();
    var alice: Channel = try .initSender(io, bob.public_key, .{});
    defer alice.deinit();

    var first: Channel = try .initRecipient(io, &bob, alice.encapsulated_key, .{});
    defer first.deinit();
    try testing.expectEqual(null, bob.secret_key);
    try testing.expectError(error.KeyPairAlreadyUsed, Channel.initRecipient(io, &bob, alice.encapsulated_key, .{}));

    // A key pair whose channel failed to open is used up too, and so is one
    // that is deinitialized.
    var carol: KeyPair = .generate(io);
    defer carol.deinit();
    try testing.expectError(error.IdentityElement, Channel.initRecipient(io, &carol, @splat(0), .{}));
    try testing.expectError(error.KeyPairAlreadyUsed, Channel.initRecipient(io, &carol, alice.encapsulated_key, .{}));
    var dave: KeyPair = .generate(io);
    dave.deinit();
    try testing.expectError(error.KeyPairAlreadyUsed, Channel.initRecipient(io, &dave, alice.encapsulated_key, .{}));
}

test "the sender opens nothing before it accepts a response, and accepts one response" {
    const io = testing.io;
    var bob_pair: KeyPair = .generate(io);
    defer bob_pair.deinit();
    var alice: Channel = try .initSender(io, bob_pair.public_key, .{});
    defer alice.deinit();
    var bob: Channel = try .initRecipient(io, &bob_pair, alice.encapsulated_key, .{});
    defer bob.deinit();

    var ciphertext: [ciphertextLength(4)]u8 = undefined;
    var out: [4]u8 = undefined;
    const response = try bob.seal("pong", "", &ciphertext);
    try testing.expectError(error.NotBidirectional, alice.open(response, "", &out));
    try testing.expectError(error.AlreadyBidirectional, bob.acceptResponse(bob.response_nonce));
    try alice.acceptResponse(bob.response_nonce);
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &alice.response_secret);
    try testing.expectError(error.AlreadyBidirectional, alice.acceptResponse(@splat(1)));
    try testing.expectEqualStrings("pong", try alice.open(response, "", &out));
}

test "the same plaintext sealed twice differs, and messages open only in order" {
    var pair = try openPair(.{});
    defer pair.deinit();
    var first: [ciphertextLength(5)]u8 = undefined;
    var second: [ciphertextLength(5)]u8 = undefined;
    const one = try pair.alice.seal("hello", "", &first);
    const two = try pair.alice.seal("hello", "", &second);
    try testing.expect(!std.mem.eql(u8, one, two));
    var out: [5]u8 = undefined;
    try testing.expectError(error.AuthenticationFailed, pair.bob.open(two, "", &out));
    try testing.expectEqualStrings("hello", try pair.bob.open(one, "", &out));
    try testing.expectEqualStrings("hello", try pair.bob.open(two, "", &out));
}

test "a changed ciphertext is refused and leaves the context where it was" {
    var pair = try openPair(.{});
    defer pair.deinit();
    var ciphertext: [ciphertextLength(20)]u8 = undefined;
    const sealed = try pair.alice.seal("twenty bytes of text", "aad", &ciphertext);
    const sequence = pair.bob.receiving.?.sequence;
    var out: [20]u8 = undefined;
    for (0..ciphertext.len * 8) |bit| {
        var changed = ciphertext;
        changed[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        try testing.expectError(error.AuthenticationFailed, pair.bob.open(&changed, "aad", &out));
    }
    try testing.expectError(error.AuthenticationFailed, pair.bob.open(ciphertext[0 .. tag_length - 1], "aad", &out));
    try testing.expectEqual(sequence, pair.bob.receiving.?.sequence);
    try testing.expectEqualStrings("twenty bytes of text", try pair.bob.open(sealed, "aad", &out));
}

test "a changed first message or response is refused" {
    const io = testing.io;
    var ciphertext: [ciphertextLength(4)]u8 = undefined;
    var out: [4]u8 = undefined;
    for (0..ciphertext.len + public_length) |i| {
        var bob_pair: KeyPair = .generate(io);
        defer bob_pair.deinit();
        var alice: Channel = try .initSender(io, bob_pair.public_key, .{});
        defer alice.deinit();
        _ = try alice.seal("ping", "", &ciphertext);
        var encapsulated_key = alice.encapsulated_key;
        var changed = ciphertext;
        if (i < public_length) encapsulated_key[i] ^= 0x40 else changed[i - public_length] ^= 0x40;
        var bob: Channel = try .initRecipient(io, &bob_pair, encapsulated_key, .{});
        defer bob.deinit();
        try testing.expectError(error.AuthenticationFailed, bob.open(&changed, "", &out));
    }

    var bob_pair: KeyPair = .generate(io);
    defer bob_pair.deinit();
    var alice: Channel = try .initSender(io, bob_pair.public_key, .{});
    defer alice.deinit();
    var bob: Channel = try .initRecipient(io, &bob_pair, alice.encapsulated_key, .{});
    defer bob.deinit();
    const response = try bob.seal("pong", "", &ciphertext);
    var changed_nonce = bob.response_nonce;
    changed_nonce[31] ^= 1;
    var copy = alice;
    try copy.acceptResponse(changed_nonce);
    try testing.expectError(error.AuthenticationFailed, copy.open(response, "", &out));
    copy = alice;
    try copy.acceptResponse(bob.response_nonce);
    try testing.expectError(error.AuthenticationFailed, copy.open(response, "other aad", &out));
    try alice.acceptResponse(bob.response_nonce);
    try testing.expectEqualStrings("pong", try alice.open(response, "", &out));
}

test "a key of small order is refused on either side" {
    var one: [32]u8 = @splat(0);
    one[0] = 1;
    for ([_][32]u8{ @splat(0), one }) |small_order| {
        try testing.expectError(error.IdentityElement, Channel.initSenderDeterministic(@splat(7), small_order, .{}));
        var bob: KeyPair = .generateDeterministic(@splat(9));
        defer bob.deinit();
        try testing.expectError(error.IdentityElement, Channel.initRecipientDeterministic(@splat(8), &bob, small_order, .{}));
    }
}

test "a short buffer is refused before the sequence number moves" {
    var pair = try openPair(.{});
    defer pair.deinit();
    var ciphertext: [ciphertextLength(4)]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, pair.alice.seal("ping", "", ciphertext[0 .. ciphertext.len - 1]));
    try testing.expectEqual(1, pair.alice.sending.sequence);
    const sealed = try pair.alice.seal("ping", "", &ciphertext);
    var out: [4]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, pair.bob.open(sealed, "", out[0..3]));
    try testing.expectEqual(1, pair.bob.receiving.?.sequence);
    try testing.expectEqualStrings("ping", try pair.bob.open(sealed, "", &out));
}

test "a context ends after the last sequence number, as the hpke crate's does" {
    var pair = try openPair(.{});
    defer pair.deinit();
    var ciphertext: [ciphertextLength(4)]u8 = undefined;
    var out: [4]u8 = undefined;
    const last = std.math.maxInt(u64);
    pair.alice.sending.sequence = last;
    pair.bob.receiving.?.sequence = last;
    const sealed = try pair.alice.seal("last", "", &ciphertext);
    try testing.expectError(error.MessageLimitReached, pair.alice.seal("more", "", &ciphertext));
    try testing.expectEqualStrings("last", try pair.bob.open(sealed, "", &out));
    try testing.expectError(error.MessageLimitReached, pair.bob.open(sealed, "", &out));
    // The other direction goes on.
    const back = try pair.bob.seal("back", "", &ciphertext);
    try testing.expectEqualStrings("back", try pair.alice.open(back, "", &out));
}

test "the check code and the response's keys are derived as vodozemac derives them" {
    // From std's HKDF-SHA256 and ChaCha20-Poly1305, with RFC 9180's labels
    // written out: the check code is exported under the prefix,
    // "_CHECKCODE", G's key and S's key, and the response is sealed under
    // the key and nonce that HKDF expands from the secret exported under
    // "{prefix}_RESPONSE", salted with the encapsulated key and the nonce.
    const prefix = "foobar";
    const StdHkdf = std.crypto.kdf.hkdf.HkdfSha256;
    const seed: [seed_length]u8 = @splat(0x24);
    var bob_pair: KeyPair = .generateDeterministic(@splat(0x42));
    defer bob_pair.deinit();
    const bob_public_key = bob_pair.public_key;
    var alice: Channel = try .initSenderDeterministic(seed, bob_public_key, .{ .info_prefix = prefix });
    defer alice.deinit();
    const enc = alice.encapsulated_key;
    const nonce: [response_nonce_length]u8 = @splat(0x77);
    var bob: Channel = try .initRecipientDeterministic(nonce, &bob_pair, enc, .{ .info_prefix = prefix });
    defer bob.deinit();
    var response: [ciphertextLength(6)]u8 = undefined;
    const sealed = try bob.seal("answer", "aad", &response);
    try alice.acceptResponse(bob.response_nonce);
    var answer: [6]u8 = undefined;
    try testing.expectEqualStrings("answer", try alice.open(sealed, "aad", &answer));

    var encapsulated = try encapsDeterministic(&seed, &bob_public_key);
    defer std.crypto.secureZero(u8, &encapsulated.shared_secret);
    var schedule: KeySchedule = .derive(&encapsulated.shared_secret, prefix);
    defer schedule.deinit();
    const exporter_secret = schedule.exporter_secret;
    const labeled_info_prefix = "HPKE-v1" ++ suite_id ++ "sec" ++ prefix;
    var code: [2]u8 = undefined;
    StdHkdf.expand(&code, "\x00\x02" ++ labeled_info_prefix ++ "_CHECKCODE" ++ bob_public_key ++ enc, exporter_secret);
    try testing.expectEqualSlices(u8, &code, &bob.checkCode().bytes);
    try testing.expectEqualSlices(u8, &code, &alice.checkCode().bytes);

    var secret: [32]u8 = undefined;
    StdHkdf.expand(&secret, "\x00\x20" ++ labeled_info_prefix ++ "_RESPONSE", exporter_secret);
    const prk = StdHkdf.extract(&(enc ++ nonce), &secret);
    var key: [32]u8 = undefined;
    var base_nonce: [12]u8 = undefined;
    StdHkdf.expand(&key, "key", prk);
    StdHkdf.expand(&base_nonce, "nonce", prk);
    var expected: [ciphertextLength(6)]u8 = undefined;
    Aead.encrypt(expected[0..6], expected[6..], "answer", "aad", base_nonce, key);
    try testing.expectEqualSlices(u8, &expected, sealed);
}

test "both sides must use the same info prefix" {
    var bob_pair: KeyPair = .generateDeterministic(@splat(5));
    defer bob_pair.deinit();
    var alice: Channel = try .initSenderDeterministic(@splat(6), bob_pair.public_key, .{ .info_prefix = "another" });
    defer alice.deinit();
    var ciphertext: [ciphertextLength(2)]u8 = undefined;
    const sealed = try alice.seal("hi", "", &ciphertext);
    var bob: Channel = try .initRecipientDeterministic(@splat(0), &bob_pair, alice.encapsulated_key, .{ .info_prefix = "one" });
    defer bob.deinit();
    var out: [2]u8 = undefined;
    try testing.expectError(error.AuthenticationFailed, bob.open(sealed, "", &out));
}

/// An exchange with vodozemac 0.12.0, captured from a run of a program on
/// it against a program on this library, each the other's peer: what
/// vodozemac sent, and what this library sent with these seeds and nonce,
/// each of which vodozemac opened to the plaintext the test names, with
/// the check codes vodozemac showed. Each side is replayed here.
const vodozemac_exchange = struct {
    /// vodozemac's sender to this library's recipient.
    const to_us = struct {
        const our_seed: [32]u8 = @splat(0x33);
        const our_public_key = "oEWIt0aDM09udnDbRcyhKI/CwUmdeHFdlFb12ZJhqCM";
        const initial_message = "X1TUaJXa4G65rM3alkNFasllSRrAOiHKi3bXFYQSX0w2yN622LYDmL7bJYwG3m9xzMaR+Qqxj7ZZCRX7g8pE4pFpisjsB40N60AAcWD6TQ";
        const our_response_nonce: [32]u8 = @splat(0x44);
        const our_response = "RERERERERERERERERERERERERERERERERERERERERET5kD5Th7LgQRbGXaMBObFc6ysM1nC/Im9DOVfR+HZ1oZjYgEhm9pbn5Sg2omvtxyc";
        const check_code: CheckCode = .{ .bytes = .{ 0x2d, 0xa2 } };
        const third = "nc/w9BqA+Xq55yDuIU/mi8rZ5VxBWRQ1FvrAFnsWP3OFi2PahaQuAVB83nTR";
        const fourth = "2/4fD44E5WpY5rlgpAblA59V/pxkccGDSRXEAAgNTQhbXbS7jIWRXjvQopeC5g";
        const our_fifth = "AOTzEfzwJPRUe4SLB14SK5I3ByXwJjOA+ooOv3sTtSQhH160RHSCUVs66ptH";
        const our_sixth = "5410UzTgyhSX49qQtfKIcxz1yo1/o755dwhSDfnl29cxqk5azZnnrBx6RyXB";
    };
    /// This library's sender to vodozemac's recipient.
    const from_us = struct {
        const their_public_key = "ZfPBp06wfKRlJHJKYS9bJDIA2ZdmVghdJKB826Vv3AQ";
        const our_seed: [32]u8 = @splat(0x55);
        const our_initial_message = "edMlGCMt14KSqsbI4ija3IVKNRJLvLQQwkEFu41LUi+jvV/cDnuufCYv6NllP0EK8qF/H1CY5IWUl1tDKRHx78bLNG17teVPnm09X9/Ctg";
        const response = "OvRvsvGYJJl9fbkWHfkjDy6ynrrNfmoMqQ6tzkSApSMcvL4LEzl9+sdyzhrXYXCQJFuiYLrzqAcK3G0Ox0JVJkW+U7+PWpxN4+P0MqDcll4";
        const our_third = "cwh5HlCCpjkEXJLSrpEa+3nvYQSny1BamamgSDNsNxambEP4fru3bYwX1Wc3";
        const our_fourth = "tn1naORcayaDz7U0ZBvG/+bbtehUZbQYIlvQqR0epgyHzekWm6sTuKRBxv190w";
        const check_code: CheckCode = .{ .bytes = .{ 0xcc, 0xbe } };
        const fifth = "51s391EAXUjUSGh0uN64L0bhIhRqTcd2FWj6UlLWwpRPBwyAuO0JqqDV0nda";
        const sixth = "wga91tzpMK9qkS7wEJgcaxbd02ApD45iC1Ump1JpUsAy/3YRIG8K5fry2WrP";
    };
};

test "a channel with vodozemac's sender: its messages open, ours are what it opened, and the check codes agree" {
    const exchange = vodozemac_exchange.to_us;
    var pair: KeyPair = .generateDeterministic(exchange.our_seed);
    defer pair.deinit();
    var key: [base64.encodedLength(public_length)]u8 = undefined;
    try testing.expectEqualStrings(exchange.our_public_key, base64.encode(&key, &pair.public_key));

    var raw: [128]u8 = undefined;
    var out: [128]u8 = undefined;
    var ciphertext: [128]u8 = undefined;
    var encoded: [256]u8 = undefined;
    const initial: InitialMessage = try .decode(exchange.initial_message, &raw);
    var channel: Channel = try .initRecipientDeterministic(exchange.our_response_nonce, &pair, initial.encapsulated_key, .{});
    defer channel.deinit();
    try testing.expectEqualStrings("hpke: vodozemac to zig, initial", try channel.open(initial.ciphertext, "aad-1", &out));
    const response: InitialResponse = .{
        .response_nonce = channel.response_nonce,
        .ciphertext = try channel.seal("hpke: zig to vodozemac, response", "aad-2", &ciphertext),
    };
    try testing.expectEqualStrings(exchange.our_response, try response.encode(&encoded));
    try testing.expectEqual(exchange.check_code, channel.checkCode());
    try testing.expectEqual(52, exchange.check_code.toDigit(.allow_leading_zero));
    try testing.expectEqual(12, exchange.check_code.toDigit(.no_leading_zero));

    const third: Message = try .decode(exchange.third, &raw);
    try testing.expectEqualStrings("hpke: vodozemac to zig, third", try channel.open(third.ciphertext, "aad-3", &out));
    const fourth: Message = try .decode(exchange.fourth, &raw);
    try testing.expectEqualStrings("hpke: vodozemac to zig, fourth", try channel.open(fourth.ciphertext, "", &out));
    const fifth: Message = .{ .ciphertext = try channel.seal("hpke: zig to vodozemac, fifth", "aad-5", &ciphertext) };
    try testing.expectEqualStrings(exchange.our_fifth, try fifth.encode(&encoded));
    const sixth: Message = .{ .ciphertext = try channel.seal("hpke: zig to vodozemac, sixth", "", &ciphertext) };
    try testing.expectEqualStrings(exchange.our_sixth, try sixth.encode(&encoded));
}

test "a channel to vodozemac's recipient: ours are what it opened, its messages open, and the check codes agree" {
    const exchange = vodozemac_exchange.from_us;
    var their_public_key: [public_length]u8 = undefined;
    _ = try base64.decode(&their_public_key, exchange.their_public_key);

    var raw: [128]u8 = undefined;
    var out: [128]u8 = undefined;
    var ciphertext: [128]u8 = undefined;
    var encoded: [256]u8 = undefined;
    var channel: Channel = try .initSenderDeterministic(exchange.our_seed, their_public_key, .{});
    defer channel.deinit();
    const initial: InitialMessage = .{
        .encapsulated_key = channel.encapsulated_key,
        .ciphertext = try channel.seal("hpke: zig to vodozemac, initial", "aad-1", &ciphertext),
    };
    try testing.expectEqualStrings(exchange.our_initial_message, try initial.encode(&encoded));
    const response: InitialResponse = try .decode(exchange.response, &raw);
    try channel.acceptResponse(response.response_nonce);
    try testing.expectEqualStrings("hpke: vodozemac to zig, response", try channel.open(response.ciphertext, "aad-2", &out));
    try testing.expectEqual(exchange.check_code, channel.checkCode());
    try testing.expectEqual(40, exchange.check_code.toDigit(.allow_leading_zero));
    try testing.expectEqual(70, exchange.check_code.toDigit(.no_leading_zero));

    const third: Message = .{ .ciphertext = try channel.seal("hpke: zig to vodozemac, third", "aad-3", &ciphertext) };
    try testing.expectEqualStrings(exchange.our_third, try third.encode(&encoded));
    const fourth: Message = .{ .ciphertext = try channel.seal("hpke: zig to vodozemac, fourth", "", &ciphertext) };
    try testing.expectEqualStrings(exchange.our_fourth, try fourth.encode(&encoded));
    const fifth: Message = try .decode(exchange.fifth, &raw);
    try testing.expectEqualStrings("hpke: vodozemac to zig, fifth", try channel.open(fifth.ciphertext, "aad-5", &out));
    const sixth: Message = try .decode(exchange.sixth, &raw);
    try testing.expectEqualStrings("hpke: vodozemac to zig, sixth", try channel.open(sixth.ciphertext, "", &out));
}
