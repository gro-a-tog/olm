//! The receiving side of a Megolm session: the ratchet at the earliest
//! index it can decrypt, the ratchet at the latest it has reached, and the
//! sender's public key, which checks each message's signature.
//!
//! It starts from a session key, which the sender signed, or from an
//! exported key, which carries no signature. It decrypts a message at any
//! index from the earliest on, and exports its key at any such index. The
//! pickle is libolm's, version 2.

const std = @import("std");
const Ratchet = @import("Ratchet.zig");
const OutboundSession = @import("OutboundSession.zig");
const ed25519 = @import("../crypto/ed25519.zig");
const cipher = @import("../cipher.zig");
const message = @import("../message.zig");
const pickling = @import("../pickle.zig");

const InboundSession = @This();

initial_ratchet: Ratchet,
latest_ratchet: Ratchet,
signing_key: [ed25519.public_length]u8,
/// Whether the session has shown it is genuine: its key was signed, or a
/// message it decrypted was.
is_verified: bool,
/// `signing_key` decoded, once its first signature is checked, so that
/// each message's check skips the decoding. A pickle leaves it out.
verifying_key: ?ed25519.VerifyingKey,

/// The version byte of an exported key.
pub const export_version = 1;
/// The length of an exported key before base64.
pub const export_length = 1 + 4 + Ratchet.length + ed25519.public_length;

pub const session_key_length = OutboundSession.session_key_length;

pub const empty: InboundSession = std.mem.zeroes(InboundSession);

pub fn deinit(session: *InboundSession) void {
    std.crypto.secureZero(u8, std.mem.asBytes(session));
}

pub const InitError = error{
    /// The key has the wrong version byte.
    BadSessionKey,
    /// The session key's signature does not match its public key.
    SignatureVerificationFailed,
};

/// Starts a session from a session key that the sender shared, checking
/// its signature.
pub fn init(session_key: *const [session_key_length]u8) InitError!InboundSession {
    if (session_key[0] != OutboundSession.session_key_version) return error.BadSessionKey;
    const signed = session_key[0 .. session_key_length - ed25519.signature_length];
    var session = fromParts(signed[1..]);
    errdefer session.deinit();
    try (try session.verifyingKey()).verify(signed, session_key[signed.len..].*);
    session.is_verified = true;
    return session;
}

/// Starts a session from a key that `exportAt` gave, which is not signed.
pub fn import(exported: *const [export_length]u8) error{BadSessionKey}!InboundSession {
    if (exported[0] != export_version) return error.BadSessionKey;
    return fromParts(exported[1..]);
}

/// The index, ratchet and public key that both kinds of key hold.
fn fromParts(parts: []const u8) InboundSession {
    const counter = std.mem.readInt(u32, parts[0..4], .big);
    const ratchet: Ratchet = .init(parts[4..][0..Ratchet.length], counter);
    return .{
        .initial_ratchet = ratchet,
        .latest_ratchet = ratchet,
        .signing_key = parts[4 + Ratchet.length ..][0..ed25519.public_length].*,
        .is_verified = false,
        .verifying_key = null,
    };
}

/// `signing_key` decoded, decoding it the first time.
fn verifyingKey(session: *InboundSession) error{SignatureVerificationFailed}!*const ed25519.VerifyingKey {
    if (session.verifying_key == null) session.verifying_key = try .fromBytes(session.signing_key);
    return &session.verifying_key.?;
}

/// The session's ID, the sender's public key.
pub fn id(session: *const InboundSession) [ed25519.public_length]u8 {
    return session.signing_key;
}

/// The earliest index the session can decrypt.
pub fn firstKnownIndex(session: *const InboundSession) u32 {
    return session.initial_ratchet.counter;
}

/// The ratchet at `index`, from the latest one when it is at or past it,
/// else from the initial one, as libolm's `_get_megolm` chooses. Indexes
/// compare as libolm compares them, modulo 2^32.
fn ratchetAt(session: *const InboundSession, index: u32) error{UnknownMessageIndex}!Ratchet {
    if (index -% session.latest_ratchet.counter < 1 << 31) {
        var ratchet = session.latest_ratchet;
        ratchet.advanceTo(index);
        return ratchet;
    }
    if (index -% session.initial_ratchet.counter >= 1 << 31) return error.UnknownMessageIndex;
    var ratchet = session.initial_ratchet;
    ratchet.advanceTo(index);
    return ratchet;
}

pub const DecryptError = error{
    BadMessageVersion,
    BadMessageFormat,
    SignatureVerificationFailed,
    /// The message comes before the earliest index the session knows.
    UnknownMessageIndex,
    AuthenticationFailed,
    NoSpaceLeft,
};

/// The most bytes of plaintext `bytes`, a message before base64, can hold.
pub fn maxPlaintextLength(bytes: []const u8) DecryptError!usize {
    const m = message.GroupMessage.decode(bytes, cipher.mac_length + ed25519.signature_length);
    if (m.version != message.version) return error.BadMessageVersion;
    const ciphertext = m.ciphertext orelse return error.BadMessageFormat;
    return cipher.maxPlaintextLength(ciphertext.len);
}

pub const Decrypted = struct {
    plaintext: []u8,
    message_index: u32,
};

/// Decrypts `bytes`, a message before base64, into `out`, which holds
/// `maxPlaintextLength` bytes. The signature is checked, then the MAC.
/// Remembers the furthest index decrypted, so that decrypting in order
/// costs one step a message.
pub fn decrypt(session: *InboundSession, bytes: []const u8, out: []u8) DecryptError!Decrypted {
    const m = message.GroupMessage.decode(bytes, cipher.mac_length + ed25519.signature_length);
    if (m.version != message.version) return error.BadMessageVersion;
    const index = m.message_index orelse return error.BadMessageFormat;
    const ciphertext = m.ciphertext orelse return error.BadMessageFormat;
    // libolm checks the signature after the version, so that a later
    // version with another kind of signature reads as a bad version.
    const signed = bytes[0 .. bytes.len - ed25519.signature_length];
    try (try session.verifyingKey()).verify(signed, bytes[signed.len..][0..ed25519.signature_length].*);
    if (out.len < cipher.maxPlaintextLength(ciphertext.len)) return error.NoSpaceLeft;

    var ratchet = try session.ratchetAt(index);
    defer ratchet.deinit();
    var keys: cipher.Keys = .derive(ratchet.bytes(), cipher.info.megolm);
    defer keys.deinit();
    const authenticated = signed[0 .. signed.len - cipher.mac_length];
    if (!keys.isAuthentic(authenticated, signed[authenticated.len..][0..cipher.mac_length])) return error.AuthenticationFailed;
    const n = keys.decrypt(out, ciphertext) catch return error.AuthenticationFailed;

    // libolm moves the latest ratchet before the MAC is checked; this moves
    // it once the message has proved genuine.
    if (index -% session.latest_ratchet.counter < 1 << 31) session.latest_ratchet = ratchet;
    session.is_verified = true;
    return .{ .plaintext = out[0..n], .message_index = index };
}

/// The key of the session from `index` on, which must not come before
/// `firstKnownIndex`: the version, the index, the ratchet and the public
/// key, unsigned.
pub fn exportAt(session: *const InboundSession, index: u32) error{UnknownMessageIndex}![export_length]u8 {
    var ratchet = try session.ratchetAt(index);
    defer ratchet.deinit();
    var key: [export_length]u8 = undefined;
    key[0] = export_version;
    std.mem.writeInt(u32, key[1..5], index, .big);
    key[5..][0..Ratchet.length].* = ratchet.bytes().*;
    key[5 + Ratchet.length ..].* = session.signing_key;
    return key;
}

// Pickling, in libolm's format.

const pickle_version = 2;

pub const raw_pickle_length = 4 + 2 * (Ratchet.length + 4) + ed25519.public_length + 1;

pub fn writePickle(session: *const InboundSession, w: *pickling.Writer) void {
    w.writeU32(pickle_version);
    w.writeBytes(session.initial_ratchet.bytes());
    w.writeU32(session.initial_ratchet.counter);
    w.writeBytes(session.latest_ratchet.bytes());
    w.writeU32(session.latest_ratchet.counter);
    w.writeBytes(&session.signing_key);
    w.writeBool(session.is_verified);
}

/// Reads versions 1 and 2; version 1 had no flag, as every key it took was
/// signed.
pub fn readPickle(r: *pickling.Reader) pickling.Error!InboundSession {
    var session: InboundSession = .empty;
    errdefer session.deinit();
    const version = try r.readU32();
    if (version < 1 or version > pickle_version) return error.UnknownPickleVersion;
    session.initial_ratchet = .init(&try r.readArray(Ratchet.length), try r.readU32());
    session.latest_ratchet = .init(&try r.readArray(Ratchet.length), try r.readU32());
    session.signing_key = try r.readArray(ed25519.public_length);
    session.is_verified = if (version == 1) true else try r.readBool();
    return session;
}

pub const pickled_length = pickling.encodedLength(raw_pickle_length);

pub fn pickle(session: *const InboundSession, key: []const u8, out: []u8) error{NoSpaceLeft}![]u8 {
    if (out.len < pickled_length) return error.NoSpaceLeft;
    var w: pickling.Writer = .fixed(out[pickling.rawOffset(raw_pickle_length)..][0..raw_pickle_length]);
    session.writePickle(&w);
    return pickling.seal(key, out, raw_pickle_length);
}

pub const UnpickleError = pickling.Error || pickling.DecryptError;

pub fn unpickle(key: []const u8, pickled: []u8) UnpickleError!InboundSession {
    return unpickleMode(key, pickled, .strict);
}

pub fn unpickleMode(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!InboundSession {
    const raw = try pickling.open(key, pickled, mode);
    defer std.crypto.secureZero(u8, raw);
    var r: pickling.Reader = .fixed(raw);
    var session = try readPickle(&r);
    errdefer session.deinit();
    try r.finish();
    return session;
}
