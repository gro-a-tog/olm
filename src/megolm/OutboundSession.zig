//! The sending side of a Megolm session: the ratchet that keys each message
//! and the Ed25519 key that signs them. Its public key is the session's ID.
//!
//! The session key that the sender shares over Olm is the ratchet at its
//! current index and the public key, signed. The pickle is libolm's,
//! version 1.
//!
//! Each call that handles the ratchet or the signing key overwrites the
//! stack after it (`crypto/stack.zig`): it is inline, and does its work in
//! a function of the same name ending in `Inner`, which the other calls
//! here call. The C functions call the forms in `With(.caller)`, which
//! leave that to them.

const std = @import("std");
const stack = @import("../crypto/stack.zig");
const Ratchet = @import("Ratchet.zig");
const steps = @import("steps.zig");
const ed25519 = @import("../crypto/ed25519.zig").With(.caller);
const cipher = @import("../cipher.zig").With(.caller);
const message = @import("../message.zig");
const pickling = @import("../pickle.zig").With(.caller);
const json = @import("../pickle/json.zig");

const OutboundSession = @This();

ratchet: Ratchet,
signing_key: ed25519.KeyPair,
/// The version of Megolm the session speaks; libolm's is `v1`.
version: message.Version,

/// The random bytes a session is made from: the ratchet, then the seed of
/// the signing key.
pub const seed_length = Ratchet.length + ed25519.seed_length;

/// The version byte of a session key.
pub const session_key_version = 2;
/// The length of a session key before base64.
pub const session_key_length = 1 + 4 + Ratchet.length + ed25519.public_length + ed25519.signature_length;

/// A session that has not been started, as `olm_outbound_group_session`
/// makes one.
pub const empty: OutboundSession = std.mem.zeroes(OutboundSession);

/// Makes a session from `seed_length` random bytes, as libolm's
/// `olm_init_outbound_group_session` does: of version `v1`.
pub inline fn generateDeterministic(seed: [seed_length]u8) OutboundSession {
    return With(.callee).generateDeterministic(seed);
}

/// `generateDeterministic` with random bytes from `io`.
pub inline fn generate(io: std.Io) OutboundSession {
    return stack.callThenBurn(.curve, generateWithVersionInner, .{ io, .v1 });
}

/// `generateDeterministic` for a session of `version`.
pub inline fn generateDeterministicWithVersion(seed: [seed_length]u8, version: message.Version) OutboundSession {
    return stack.callThenBurn(.curve, generateDeterministicWithVersionInner, .{ seed, version });
}

fn generateDeterministicWithVersionInner(seed: [seed_length]u8, version: message.Version) OutboundSession {
    return .{
        .ratchet = .init(seed[0..Ratchet.length], 0),
        .signing_key = ed25519.generateDeterministic(seed[Ratchet.length..].*),
        .version = version,
    };
}

/// `generateDeterministicWithVersion` with random bytes from `io`.
pub inline fn generateWithVersion(io: std.Io, version: message.Version) OutboundSession {
    return stack.callThenBurn(.curve, generateWithVersionInner, .{ io, version });
}

fn generateWithVersionInner(io: std.Io, version: message.Version) OutboundSession {
    var seed: [seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    io.random(&seed);
    return generateDeterministicWithVersionInner(seed, version);
}

pub fn deinit(session: *OutboundSession) void {
    std.crypto.secureZero(u8, std.mem.asBytes(session));
}

/// The calls of a session that libolm's C functions make, with `clearing`
/// (`stack.Clearing`). `With(.callee)`'s are the calls here of the same
/// names. A C function that holds a session or random bytes in its own
/// frame (`c.zig`) calls `With(.caller)`'s, which leave the stack to it,
/// and overwrites the stack once, below its own frame and theirs.
pub fn With(comptime clearing: stack.Clearing) type {
    return struct {
        pub inline fn generateDeterministic(seed: [seed_length]u8) OutboundSession {
            return stack.call(clearing, .curve, generateDeterministicWithVersionInner, .{ seed, .v1 });
        }

        pub inline fn sessionKey(session: *const OutboundSession) [session_key_length]u8 {
            return stack.call(clearing, .curve, sessionKeyInner, .{session});
        }

        pub inline fn unpickleMode(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!OutboundSession {
            return stack.call(clearing, .symmetric, unpickleModeInner, .{ key, pickled, mode });
        }
    };
}

/// The session's ID: its signing key's public half.
pub fn id(session: *const OutboundSession) [ed25519.public_length]u8 {
    return session.signing_key.public_key;
}

/// The index the next message will have.
pub fn messageIndex(session: *const OutboundSession) u32 {
    return session.ratchet.counter;
}

/// The key that lets others decrypt from the next message on: the
/// version, the index big-endian, the ratchet and the public key, signed.
pub inline fn sessionKey(session: *const OutboundSession) [session_key_length]u8 {
    return With(.callee).sessionKey(session);
}

fn sessionKeyInner(session: *const OutboundSession) [session_key_length]u8 {
    var key: [session_key_length]u8 = undefined;
    const signed = key[0 .. session_key_length - ed25519.signature_length];
    signed[0] = session_key_version;
    std.mem.writeInt(u32, signed[1..5], session.ratchet.counter, .big);
    signed[5..][0..Ratchet.length].* = session.ratchet.bytes().*;
    signed[5 + Ratchet.length ..][0..ed25519.public_length].* = session.signing_key.public_key;
    key[signed.len..].* = ed25519.sign(&session.signing_key, signed);
    return key;
}

/// The length of the message, before base64, of a plaintext of
/// `plaintext_length` bytes.
pub fn encryptedLength(session: *const OutboundSession, plaintext_length: usize) usize {
    return message.GroupMessage.encodedLength(
        session.ratchet.counter,
        cipher.ciphertextLength(plaintext_length),
        session.version.macLength(),
        ed25519.signature_length,
    );
}

/// Encrypts `plaintext` into `out`, which holds `encryptedLength` bytes,
/// signs the message, advances the ratchet and returns the message.
pub inline fn encrypt(session: *OutboundSession, plaintext: []const u8, out: []u8) error{NoSpaceLeft}![]u8 {
    return stack.callThenBurn(.curve, encryptInner, .{ session, plaintext, out });
}

fn encryptInner(session: *OutboundSession, plaintext: []const u8, out: []u8) error{NoSpaceLeft}![]u8 {
    const length = session.encryptedLength(plaintext.len);
    if (out.len < length) return error.NoSpaceLeft;
    const ciphertext_length = cipher.ciphertextLength(plaintext.len);
    const ciphertext = message.GroupMessage.encode(out, session.version.toByte(), session.ratchet.counter, ciphertext_length);
    var keys: cipher.Keys = .derive(session.ratchet.bytes(), cipher.info.megolm);
    defer keys.deinit();
    keys.encrypt(ciphertext, plaintext);
    const mac_length = session.version.macLength();
    const macced_length = length - ed25519.signature_length;
    const authenticated = out[0 .. macced_length - mac_length];
    const mac = keys.authenticateFull(authenticated);
    @memcpy(out[authenticated.len..][0..mac_length], mac[0..mac_length]);
    steps.advance(&session.ratchet);
    out[macced_length..][0..ed25519.signature_length].* = ed25519.sign(&session.signing_key, out[0..macced_length]);
    return out[0..length];
}

// Pickling, in libolm's format.

const pickle_version = 1;

pub const raw_pickle_length = 4 + Ratchet.length + 4 + ed25519.public_length + ed25519.secret_length;

/// Writes the session's fields into a pickle in libolm's format.
pub inline fn writePickle(session: *const OutboundSession, w: *pickling.Writer) void {
    stack.callThenBurn(.shallow, writePickleInner, .{ session, w });
}

fn writePickleInner(session: *const OutboundSession, w: *pickling.Writer) void {
    w.writeU32(pickle_version);
    w.writeBytes(session.ratchet.bytes());
    w.writeU32(session.ratchet.counter);
    w.writeBytes(&session.signing_key.public_key);
    w.writeBytes(&session.signing_key.secret_key);
}

/// Reads the session's fields from a pickle in libolm's format.
pub inline fn readPickle(r: *pickling.Reader) pickling.Error!OutboundSession {
    return stack.callThenBurn(.shallow, readPickleInner, .{r});
}

fn readPickleInner(r: *pickling.Reader) pickling.Error!OutboundSession {
    var session: OutboundSession = .empty;
    errdefer session.deinit();
    if (try r.readU32() != pickle_version) return error.UnknownPickleVersion;
    session.ratchet = .init(&try r.readArray(Ratchet.length), try r.readU32());
    session.signing_key.public_key = try r.readArray(ed25519.public_length);
    session.signing_key.secret_key = try r.readArray(ed25519.secret_length);
    return session;
}

pub const pickled_length = pickling.encodedLength(raw_pickle_length);

pub const PickleError = error{
    NoSpaceLeft,
    /// libolm's pickle has no room for a version, so it holds only `v1`
    /// sessions.
    UnsupportedVersion,
};

/// Writes the session's pickle in libolm's format, sealed under `key`,
/// into `out`, which holds `pickled_length` bytes.
pub inline fn pickle(session: *const OutboundSession, key: []const u8, out: []u8) PickleError![]u8 {
    return stack.callThenBurn(.symmetric, pickleInner, .{ session, key, out });
}

fn pickleInner(session: *const OutboundSession, key: []const u8, out: []u8) PickleError![]u8 {
    if (session.version != .v1) return error.UnsupportedVersion;
    if (out.len < pickled_length) return error.NoSpaceLeft;
    var w: pickling.Writer = .fixed(out[pickling.rawOffset(raw_pickle_length)..][0..raw_pickle_length]);
    session.writePickleInner(&w);
    return pickling.seal(key, out, raw_pickle_length);
}

pub const UnpickleError = pickling.Error || pickling.DecryptError;

/// Reads a session from a pickle encrypted under `key`, decrypting
/// `pickled` in place.
pub inline fn unpickle(key: []const u8, pickled: []u8) UnpickleError!OutboundSession {
    return With(.callee).unpickleMode(key, pickled, .strict);
}

/// `unpickle` with `mode`'s base64.
pub inline fn unpickleMode(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!OutboundSession {
    return With(.callee).unpickleMode(key, pickled, mode);
}

fn unpickleModeInner(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!OutboundSession {
    const raw = try pickling.open(key, pickled, mode);
    defer std.crypto.secureZero(u8, raw);
    var r: pickling.Reader = .fixed(raw);
    var session = try readPickleInner(&r);
    errdefer session.deinit();
    try r.finish();
    return session;
}

// Pickling, in vodozemac's format.

/// The session as vodozemac's `GroupSessionPickle` writes it.
const JsonPickle = struct {
    ratchet: Ratchet.JsonPickle,
    signing_key: json.SigningKey,
    config: json.SessionConfig = .v1,
};

fn jsonPickle(session: *const OutboundSession) JsonPickle {
    return .{
        .ratchet = session.ratchet.jsonPickle(),
        .signing_key = .of(&session.signing_key),
        .config = .of(session.version),
    };
}

/// The length of the session's pickle in vodozemac's format, which
/// depends on its secrets.
pub inline fn pickledJsonLength(session: *const OutboundSession) usize {
    return stack.callThenBurn(.hash, pickledJsonLengthInner, .{session});
}

fn pickledJsonLengthInner(session: *const OutboundSession) usize {
    var pickled = session.jsonPickle();
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pickled));
    return json.pickledLength(pickled);
}

/// Writes the session's pickle in vodozemac's format, sealed under `key`,
/// into `out`. A session of either version fits.
pub inline fn pickleJson(session: *const OutboundSession, key: *const [json.key_length]u8, out: []u8) error{NoSpaceLeft}![]u8 {
    return stack.callThenBurn(.symmetric, pickleJsonInner, .{ session, key, out });
}

fn pickleJsonInner(session: *const OutboundSession, key: *const [json.key_length]u8, out: []u8) error{NoSpaceLeft}![]u8 {
    var pickled = session.jsonPickle();
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pickled));
    return json.pickle(pickled, key, out);
}

pub const UnpickleJsonError = json.UnpickleError;

/// Reads a session from a pickle in vodozemac's format, sealed under
/// `key`, decrypting `pickled` in place. A key that vodozemac keeps as
/// its seed is expanded, and the public key computed from it.
pub inline fn unpickleJson(key: *const [json.key_length]u8, pickled: []u8) UnpickleJsonError!OutboundSession {
    return stack.callThenBurn(.curve, unpickleJsonInner, .{ key, pickled });
}

fn unpickleJsonInner(key: *const [json.key_length]u8, pickled: []u8) UnpickleJsonError!OutboundSession {
    var nesting: [json.nesting_length]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&nesting);
    var p = try json.unpickle(JsonPickle, fba.allocator(), key, pickled);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&p));
    return .{
        .ratchet = .fromJsonPickle(&p.ratchet),
        .signing_key = p.signing_key.keyPair(),
        .version = p.config.version.version,
    };
}

test "each call that handles the ratchet or the signing key stays within the stack it overwrites" {
    const seed: [seed_length]u8 = @splat(4);
    try stack.expectWithin(.curve, generateDeterministicWithVersionInner, .{ seed, .v1 });
    try stack.expectWithin(.curve, generateWithVersionInner, .{ std.testing.io, .v1 });

    var session: OutboundSession = .generateDeterministic(seed);
    defer session.deinit();
    try stack.expectWithin(.curve, sessionKeyInner, .{&session});
    // At the index before every byte of the counter rolls over, so that the
    // step after the message rehashes all four parts.
    session.ratchet.counter = 0xffff_ffff;
    var out: [256]u8 = undefined;
    try stack.expectWithinRestoring(.curve, encryptInner, .{ &session, "a plaintext of a few blocks, so that AES encrypts it in a group", &out }, &session);

    var raw: [raw_pickle_length]u8 = undefined;
    var w: pickling.Writer = .fixed(&raw);
    try stack.expectWithinRestoring(.shallow, writePickleInner, .{ &session, &w }, &w);
    var r: pickling.Reader = .fixed(&raw);
    try stack.expectWithinRestoring(.shallow, readPickleInner, .{&r}, &r);

    var pickled: [pickled_length]u8 = undefined;
    try stack.expectWithin(.symmetric, pickleInner, .{ &session, "key", &pickled });
    _ = try session.pickle("key", &pickled);
    try stack.expectWithinRestoring(.symmetric, unpickleModeInner, .{ "key", &pickled, .strict }, &pickled);

    // A session with a seed, whose key `unpickleJson` expands.
    const json_key: [json.key_length]u8 = @splat(5);
    var pickled_json: [2048]u8 = undefined;
    try stack.expectWithin(.hash, pickledJsonLengthInner, .{&session});
    try stack.expectWithin(.symmetric, pickleJsonInner, .{ &session, &json_key, &pickled_json });
    const sealed = try session.pickleJson(&json_key, &pickled_json);
    try stack.expectWithinRestoring(.curve, unpickleJsonInner, .{ &json_key, sealed }, &pickled_json);
}
