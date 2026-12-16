//! The receiving side of a Megolm session: the ratchet at the earliest
//! index it can decrypt, the ratchet at the latest it has reached, and the
//! sender's public key, which checks each message's signature.
//!
//! It starts from a session key, which the sender signed, or from an
//! exported key, which carries no signature. It decrypts a message at any
//! index from the earliest on, and exports its key at any such index. The
//! pickle is libolm's, version 2.
//!
//! Each call that handles the ratchets overwrites the stack after it
//! (`crypto/stack.zig`): it is inline, and does its work in a function of
//! the same name ending in `Inner`, which the other calls here call. The C
//! functions call the forms in `With(.caller)`, which leave that to them.

const std = @import("std");
const stack = @import("../crypto/stack.zig");
const Ratchet = @import("Ratchet.zig");
const steps = @import("steps.zig");
const OutboundSession = @import("OutboundSession.zig");
const ed25519 = @import("../crypto/ed25519.zig").With(.caller);
const cipher = @import("../cipher.zig").With(.caller);
const message = @import("../message.zig");
const pickling = @import("../pickle.zig").With(.caller);
const json = @import("../pickle/json.zig");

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
/// The version of Megolm the session speaks; libolm's is `v1`.
version: message.Version,

/// The version byte of an exported key.
pub const export_version = 1;
/// The length of an exported key before base64.
pub const export_length = 1 + 4 + Ratchet.length + ed25519.public_length;

pub const session_key_length = OutboundSession.session_key_length;

pub const empty: InboundSession = std.mem.zeroes(InboundSession);

pub fn deinit(session: *InboundSession) void {
    std.crypto.secureZero(u8, std.mem.asBytes(session));
}

/// The calls of a session that libolm's C functions make, with `clearing`
/// (`stack.Clearing`). `With(.callee)`'s are the calls here of the same
/// names. A C function that holds a session or a key in its own frame
/// (`c.zig`) calls `With(.caller)`'s, which leave the stack to it, and
/// overwrites the stack once, below its own frame and theirs.
pub fn With(comptime clearing: stack.Clearing) type {
    return struct {
        pub inline fn init(session_key: *const [session_key_length]u8) InitError!InboundSession {
            return stack.call(clearing, .curve, initWithVersionInner, .{ session_key, .v1 });
        }

        pub inline fn import(exported: *const [export_length]u8) error{BadSessionKey}!InboundSession {
            return stack.call(clearing, .shallow, importWithVersionInner, .{ exported, .v1 });
        }

        pub inline fn exportAt(session: *const InboundSession, index: u32) error{UnknownMessageIndex}![export_length]u8 {
            return stack.call(clearing, .hash, exportAtInner, .{ session, index });
        }

        pub inline fn unpickleMode(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!InboundSession {
            return stack.call(clearing, .symmetric, unpickleModeInner, .{ key, pickled, mode });
        }
    };
}

pub const InitError = error{
    /// The key has the wrong version byte.
    BadSessionKey,
    /// The session key's signature does not match its public key.
    SignatureVerificationFailed,
};

/// Starts a session from a session key that the sender shared, checking its
/// signature, as libolm's `olm_init_inbound_group_session` does: of version
/// `v1`.
pub inline fn init(session_key: *const [session_key_length]u8) InitError!InboundSession {
    return With(.callee).init(session_key);
}

/// `init` for a session of `version`.
pub inline fn initWithVersion(session_key: *const [session_key_length]u8, version: message.Version) InitError!InboundSession {
    return stack.callThenBurn(.curve, initWithVersionInner, .{ session_key, version });
}

fn initWithVersionInner(session_key: *const [session_key_length]u8, version: message.Version) InitError!InboundSession {
    if (session_key[0] != OutboundSession.session_key_version) return error.BadSessionKey;
    const signed = session_key[0 .. session_key_length - ed25519.signature_length];
    var session = fromParts(signed[1..], version);
    errdefer session.deinit();
    try (try session.verifyingKey()).verify(signed, session_key[signed.len..].*);
    session.is_verified = true;
    return session;
}

/// Starts a session from a key that `exportAt` gave, which is not signed,
/// as libolm's `olm_import_inbound_group_session` does: of version `v1`.
pub inline fn import(exported: *const [export_length]u8) error{BadSessionKey}!InboundSession {
    return With(.callee).import(exported);
}

/// `import` for a session of `version`.
pub inline fn importWithVersion(exported: *const [export_length]u8, version: message.Version) error{BadSessionKey}!InboundSession {
    return stack.callThenBurn(.shallow, importWithVersionInner, .{ exported, version });
}

fn importWithVersionInner(exported: *const [export_length]u8, version: message.Version) error{BadSessionKey}!InboundSession {
    if (exported[0] != export_version) return error.BadSessionKey;
    return fromParts(exported[1..], version);
}

/// The index, ratchet and public key that both kinds of key hold.
fn fromParts(parts: []const u8, version: message.Version) InboundSession {
    const counter = std.mem.readInt(u32, parts[0..4], .big);
    const ratchet: Ratchet = .init(parts[4..][0..Ratchet.length], counter);
    return .{
        .initial_ratchet = ratchet,
        .latest_ratchet = ratchet,
        .signing_key = parts[4 + Ratchet.length ..][0..ed25519.public_length].*,
        .is_verified = false,
        .verifying_key = null,
        .version = version,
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
        steps.advanceTo(&ratchet, index);
        return ratchet;
    }
    if (index -% session.initial_ratchet.counter >= 1 << 31) return error.UnknownMessageIndex;
    var ratchet = session.initial_ratchet;
    steps.advanceTo(&ratchet, index);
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

/// The most bytes of plaintext `bytes`, a message before base64 of either
/// version, can hold.
pub fn maxPlaintextLength(bytes: []const u8) DecryptError!usize {
    const version = message.Version.of(bytes) orelse return error.BadMessageVersion;
    const m = message.GroupMessage.decode(bytes, version.macLength() + ed25519.signature_length);
    const ciphertext = m.ciphertext orelse return error.BadMessageFormat;
    return cipher.maxPlaintextLength(ciphertext.len);
}

pub const Decrypted = struct {
    plaintext: []u8,
    message_index: u32,
};

/// What a message holds, read before anything is checked.
const Parsed = struct {
    index: u32,
    ciphertext: []const u8,
    /// What the signature covers: the message but its signature.
    signed: []const u8,
    signature: *const [ed25519.signature_length]u8,

    /// Reads a message of `version`. One of the other version fails as a
    /// bad version, as libolm fails one of a version it does not know.
    fn read(bytes: []const u8, version: message.Version) DecryptError!Parsed {
        const m = message.GroupMessage.decode(bytes, version.macLength() + ed25519.signature_length);
        if (m.version != version.toByte()) return error.BadMessageVersion;
        const index = m.message_index orelse return error.BadMessageFormat;
        const ciphertext = m.ciphertext orelse return error.BadMessageFormat;
        const signed = bytes[0 .. bytes.len - ed25519.signature_length];
        return .{ .index = index, .ciphertext = ciphertext, .signed = signed, .signature = bytes[signed.len..][0..ed25519.signature_length] };
    }
};

/// Decrypts `bytes`, a message before base64, into `out`, which holds
/// `maxPlaintextLength` bytes. The signature is checked, then the MAC.
/// Remembers the furthest index decrypted, so that decrypting in order
/// costs one step a message.
pub inline fn decrypt(session: *InboundSession, bytes: []const u8, out: []u8) DecryptError!Decrypted {
    return stack.callThenBurn(.curve, decryptInner, .{ session, bytes, out });
}

fn decryptInner(session: *InboundSession, bytes: []const u8, out: []u8) DecryptError!Decrypted {
    const parsed = try Parsed.read(bytes, session.version);
    // libolm checks the signature after the version, so that a later
    // version with another kind of signature reads as a bad version.
    try (try session.verifyingKey()).verify(parsed.signed, parsed.signature.*);
    return session.open(parsed, out);
}

/// The rest of `decrypt`, for a message whose signature holds.
fn open(session: *InboundSession, parsed: Parsed, out: []u8) DecryptError!Decrypted {
    if (out.len < cipher.maxPlaintextLength(parsed.ciphertext.len)) return error.NoSpaceLeft;

    var ratchet = try session.ratchetAt(parsed.index);
    defer ratchet.deinit();
    var keys: cipher.Keys = .derive(ratchet.bytes(), cipher.info.megolm);
    defer keys.deinit();
    const mac_length = session.version.macLength();
    const authenticated = parsed.signed[0 .. parsed.signed.len - mac_length];
    var is_authentic = keys.isAuthenticOfLength(authenticated, parsed.signed[authenticated.len..]);
    // The caller learns whether the MAC matched, so it is no secret.
    std.crypto.timing_safe.declassify(&is_authentic);
    if (!is_authentic) return error.AuthenticationFailed;
    const n = keys.decrypt(out, parsed.ciphertext) catch return error.AuthenticationFailed;

    // libolm moves the latest ratchet before the MAC is checked; this moves
    // it once the message has proved genuine.
    if (parsed.index -% session.latest_ratchet.counter < 1 << 31) session.latest_ratchet = ratchet;
    session.is_verified = true;
    return .{ .plaintext = out[0..n], .message_index = parsed.index };
}

/// A message of a batch for `decryptBatch`.
pub const BatchItem = struct {
    /// The message, before base64.
    message: []const u8,
    /// Where its plaintext goes: `maxPlaintextLength(message)` bytes.
    out: []u8,
    /// What `decrypt` would have returned for the message; `decryptBatch`
    /// sets it.
    result: DecryptError!Decrypted = undefined,
};

/// Decrypts every message of `items` and sets each one's `result` to what
/// `decrypt` would have returned had it been called on each in turn: the
/// same plaintexts and the same errors, and the session left the same.
/// The signatures are checked as a batch (`ed25519.BatchVerifier`), at a
/// little under half the cost of each alone once there are a few of them,
/// and a bad one fails its own message and no other. It allocates
/// nothing: the batch's scratch, about 40 KiB, is on the stack.
pub inline fn decryptBatch(session: *InboundSession, items: []BatchItem) void {
    const One = struct {
        session: *InboundSession,

        pub fn sessionOf(one: @This(), _: *const BatchItem) *InboundSession {
            return one.session;
        }
    };
    decryptItems(BatchItem, items, One{ .session = session });
}

/// The work of `decryptBatch` and `megolm.decryptBatch`, for items that
/// have a `message`, an `out` and a `result`, and whose sessions
/// `context.sessionOf(item)` gives: each message is read, then the
/// signatures are checked session by session, each session's key
/// prepared once, then each message is decrypted in the order given, so
/// that each session's ratchets move as one call after another would move
/// them.
pub inline fn decryptItems(comptime Item: type, items: []Item, context: anytype) void {
    stack.callThenBurn(.deep, decryptItemsInner, .{ Item, items, context });
}

fn decryptItemsInner(comptime Item: type, items: []Item, context: anytype) void {
    // A message that reads keeps an empty plaintext until it is decrypted,
    // and one whose signature fails becomes that error.
    for (items) |*item| {
        const parsed = Parsed.read(item.message, context.sessionOf(item).version) catch |err| {
            item.result = err;
            continue;
        };
        item.result = .{ .plaintext = item.out[0..0], .message_index = parsed.index };
    }
    for (items, 0..) |*item, i| {
        const session = context.sessionOf(item);
        // Each session's messages are checked when its first comes.
        const seen = for (0..i) |back| {
            if (context.sessionOf(&items[i - 1 - back]) == session) break true;
        } else false;
        if (!seen) session.verifyItems(Item, items[i..], context);
    }
    for (items) |*item| {
        _ = item.result catch continue;
        const session = context.sessionOf(item);
        item.result = session.open(Parsed.read(item.message, session.version) catch unreachable, item.out);
    }
}

/// Checks the signatures of the items of `items` that are this session's
/// and have read, as a batch when there are enough of them.
fn verifyItems(session: *InboundSession, comptime Item: type, items: []Item, context: anytype) void {
    var count: usize = 0;
    for (items) |*item| {
        if (context.sessionOf(item) != session) continue;
        if (item.result) |_| count += 1 else |_| {}
    }
    if (count == 0) return;
    const key = session.verifyingKey() catch {
        for (items) |*item| {
            if (context.sessionOf(item) != session) continue;
            if (item.result) |_| item.result = error.SignatureVerificationFailed else |_| {}
        }
        return;
    };
    if (count < ed25519.BatchVerifier.min_batch) {
        for (items) |*item| {
            if (context.sessionOf(item) != session) continue;
            _ = item.result catch continue;
            const parsed = Parsed.read(item.message, session.version) catch unreachable;
            key.verify(parsed.signed, parsed.signature.*) catch {
                item.result = error.SignatureVerificationFailed;
            };
        }
        return;
    }
    var verifier: ed25519.BatchVerifier = undefined;
    verifier.init(key);
    const chunk_length = 64;
    var chunk: [chunk_length]*Item = undefined;
    var msgs: [chunk_length][]const u8 = undefined;
    var signatures: [chunk_length]*const [ed25519.signature_length]u8 = undefined;
    var valid: [chunk_length]bool = undefined;
    var n: usize = 0;
    for (items, 0..) |*item, i| {
        if (context.sessionOf(item) == session) {
            if (item.result) |_| {
                const parsed = Parsed.read(item.message, session.version) catch unreachable;
                chunk[n] = item;
                msgs[n] = parsed.signed;
                signatures[n] = parsed.signature;
                n += 1;
            } else |_| {}
        }
        if (n == chunk_length or (n > 0 and i == items.len - 1)) {
            verifier.verify(msgs[0..n], signatures[0..n], valid[0..n]);
            for (chunk[0..n], valid[0..n]) |checked, ok| {
                if (!ok) checked.result = error.SignatureVerificationFailed;
            }
            n = 0;
        }
    }
}

/// Moves the session on to `index` for good, so that it can no longer
/// decrypt the messages before it. Does nothing when the session already
/// starts at or after `index`.
pub inline fn advanceTo(session: *InboundSession, index: u32) void {
    stack.callThenBurn(.hash, advanceToInner, .{ session, index });
}

fn advanceToInner(session: *InboundSession, index: u32) void {
    if (session.initial_ratchet.counter >= index) return;
    steps.advanceTo(&session.initial_ratchet, index);
    if (session.latest_ratchet.counter < index) session.latest_ratchet = session.initial_ratchet;
}

/// How two copies of one session compare, as `std.mem.Alignment.order`
/// compares two alignments: by the first index each can decrypt, so that
/// `.lt` means `lhs` decrypts more messages than `rhs`. Null when they are
/// not copies of one session: of another version, another signing key, or
/// a ratchet that the earlier one's does not reach. Neither changes, and
/// the ratchets compare in constant time.
pub inline fn order(lhs: *const InboundSession, rhs: *const InboundSession) ?std.math.Order {
    return stack.callThenBurn(.hash, orderInner, .{ lhs, rhs });
}

fn orderInner(lhs: *const InboundSession, rhs: *const InboundSession) ?std.math.Order {
    if (lhs.version != rhs.version) return null;
    // Public keys, so an ordinary comparison.
    if (!std.mem.eql(u8, &lhs.signing_key, &rhs.signing_key)) return null;
    const result = std.math.order(lhs.firstKnownIndex(), rhs.firstKnownIndex());
    const earlier, const later = if (result == .gt) .{ rhs, lhs } else .{ lhs, rhs };
    const index = later.firstKnownIndex();
    // Move on from whichever of the earlier copy's ratchets is closer.
    var ratchet = if (earlier.latest_ratchet.counter <= index) earlier.latest_ratchet else earlier.initial_ratchet;
    defer ratchet.deinit();
    steps.advanceTo(&ratchet, index);
    var is_same = std.crypto.timing_safe.eql([Ratchet.length]u8, ratchet.bytes().*, later.initial_ratchet.bytes().*);
    // Whether the copies connect is what the caller learns, so it is no
    // secret.
    std.crypto.timing_safe.declassify(&is_same);
    if (!is_same) return null;
    return result;
}

/// The better of two copies of one session: the one that decrypts more,
/// verified when either is. Null when `order` finds them no copies of one
/// session.
pub inline fn merge(lhs: *const InboundSession, rhs: *const InboundSession) ?InboundSession {
    return stack.callThenBurn(.hash, mergeInner, .{ lhs, rhs });
}

fn mergeInner(lhs: *const InboundSession, rhs: *const InboundSession) ?InboundSession {
    const better, const other = switch (orderInner(lhs, rhs) orelse return null) {
        .lt, .eq => .{ lhs, rhs },
        .gt => .{ rhs, lhs },
    };
    var merged = better.*;
    merged.is_verified = better.is_verified or other.is_verified;
    if (merged.verifying_key == null) merged.verifying_key = other.verifying_key;
    return merged;
}

/// The key of the session from `index` on, which must not come before
/// `firstKnownIndex`: the version, the index, the ratchet and the public
/// key, unsigned.
pub inline fn exportAt(session: *const InboundSession, index: u32) error{UnknownMessageIndex}![export_length]u8 {
    return With(.callee).exportAt(session, index);
}

fn exportAtInner(session: *const InboundSession, index: u32) error{UnknownMessageIndex}![export_length]u8 {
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

/// Writes the session's fields into a pickle in libolm's format.
pub inline fn writePickle(session: *const InboundSession, w: *pickling.Writer) void {
    stack.callThenBurn(.shallow, writePickleInner, .{ session, w });
}

fn writePickleInner(session: *const InboundSession, w: *pickling.Writer) void {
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
pub inline fn readPickle(r: *pickling.Reader) pickling.Error!InboundSession {
    return stack.callThenBurn(.shallow, readPickleInner, .{r});
}

fn readPickleInner(r: *pickling.Reader) pickling.Error!InboundSession {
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

pub const PickleError = error{
    NoSpaceLeft,
    /// libolm's pickle has no room for a version, so it holds only `v1`
    /// sessions.
    UnsupportedVersion,
};

/// Writes the session's pickle in libolm's format, sealed under `key`,
/// into `out`, which holds `pickled_length` bytes.
pub inline fn pickle(session: *const InboundSession, key: []const u8, out: []u8) PickleError![]u8 {
    return stack.callThenBurn(.symmetric, pickleInner, .{ session, key, out });
}

fn pickleInner(session: *const InboundSession, key: []const u8, out: []u8) PickleError![]u8 {
    if (session.version != .v1) return error.UnsupportedVersion;
    if (out.len < pickled_length) return error.NoSpaceLeft;
    var w: pickling.Writer = .fixed(out[pickling.rawOffset(raw_pickle_length)..][0..raw_pickle_length]);
    session.writePickleInner(&w);
    return pickling.seal(key, out, raw_pickle_length);
}

pub const UnpickleError = pickling.Error || pickling.DecryptError;

/// Reads a session from a pickle in libolm's format, sealed under `key`,
/// decrypting `pickled` in place.
pub inline fn unpickle(key: []const u8, pickled: []u8) UnpickleError!InboundSession {
    return With(.callee).unpickleMode(key, pickled, .strict);
}

/// `unpickle` with `mode`'s base64.
pub inline fn unpickleMode(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!InboundSession {
    return With(.callee).unpickleMode(key, pickled, mode);
}

fn unpickleModeInner(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!InboundSession {
    const raw = try pickling.open(key, pickled, mode);
    defer std.crypto.secureZero(u8, raw);
    var r: pickling.Reader = .fixed(raw);
    var session = try readPickleInner(&r);
    errdefer session.deinit();
    try r.finish();
    return session;
}

// Pickling, in vodozemac's format.

/// The session as vodozemac's `InboundGroupSessionPickle` writes it, which
/// keeps the ratchet at the first known index and not the latest.
const JsonPickle = struct {
    initial_ratchet: Ratchet.JsonPickle,
    signing_key: json.Bytes(ed25519.public_length),
    signing_key_verified: bool,
    config: json.SessionConfig = .v1,
};

fn jsonPickle(session: *const InboundSession) JsonPickle {
    return .{
        .initial_ratchet = session.initial_ratchet.jsonPickle(),
        .signing_key = .{ .bytes = session.signing_key },
        .signing_key_verified = session.is_verified,
        .config = .of(session.version),
    };
}

/// The length of the session's pickle in vodozemac's format, which
/// depends on its secrets.
pub inline fn pickledJsonLength(session: *const InboundSession) usize {
    return stack.callThenBurn(.hash, pickledJsonLengthInner, .{session});
}

fn pickledJsonLengthInner(session: *const InboundSession) usize {
    var pickled = session.jsonPickle();
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pickled));
    return json.pickledLength(pickled);
}

/// Writes the session's pickle in vodozemac's format, sealed under `key`,
/// into `out`. A session of either version fits. As in vodozemac, the
/// pickle keeps the ratchet at the first known index, so a session read
/// back starts its search for each message's key from there.
pub inline fn pickleJson(session: *const InboundSession, key: *const [json.key_length]u8, out: []u8) error{NoSpaceLeft}![]u8 {
    return stack.callThenBurn(.symmetric, pickleJsonInner, .{ session, key, out });
}

fn pickleJsonInner(session: *const InboundSession, key: *const [json.key_length]u8, out: []u8) error{NoSpaceLeft}![]u8 {
    var pickled = session.jsonPickle();
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pickled));
    return json.pickle(pickled, key, out);
}

pub const UnpickleJsonError = json.UnpickleError;

/// Reads a session from a pickle in vodozemac's format, sealed under
/// `key`, decrypting `pickled` in place.
pub inline fn unpickleJson(key: *const [json.key_length]u8, pickled: []u8) UnpickleJsonError!InboundSession {
    return stack.callThenBurn(.symmetric, unpickleJsonInner, .{ key, pickled });
}

fn unpickleJsonInner(key: *const [json.key_length]u8, pickled: []u8) UnpickleJsonError!InboundSession {
    var nesting: [json.nesting_length]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&nesting);
    var p = try json.unpickle(JsonPickle, fba.allocator(), key, pickled);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&p));
    const ratchet: Ratchet = .fromJsonPickle(&p.initial_ratchet);
    return .{
        .initial_ratchet = ratchet,
        .latest_ratchet = ratchet,
        .signing_key = p.signing_key.bytes,
        .is_verified = p.signing_key_verified,
        .verifying_key = null,
        .version = p.config.version.version,
    };
}

test "each call that handles the ratchets stays within the stack it overwrites" {
    var outbound: OutboundSession = .generateDeterministic(@splat(3));
    defer outbound.deinit();
    const session_key = outbound.sessionKey();
    try stack.expectWithin(.curve, initWithVersionInner, .{ &session_key, .v1 });

    var signed: InboundSession = try .init(&session_key);
    defer signed.deinit();
    const exported = try signed.exportAt(0);
    try stack.expectWithin(.shallow, importWithVersionInner, .{ &exported, .v1 });
    // Imported, so that its first decryption decodes the signing key, and
    // at index zero, so that a message far along advances every part.
    var session: InboundSession = try .import(&exported);
    defer session.deinit();

    const far = 0x0102_0304;
    outbound.ratchet.advanceTo(far);
    var sent: [256]u8 = undefined;
    const sent_message = try outbound.encrypt("a plaintext of a few blocks, so that AES decrypts it in a group", &sent);
    var out: [256]u8 = undefined;
    try stack.expectWithinRestoring(.curve, decryptInner, .{ &session, sent_message, &out }, &session);

    // A whole chunk of messages, whose signatures are checked together.
    const count = 64;
    var buffers: [count][256]u8 = undefined;
    var outs: [count][256]u8 = undefined;
    var items: [count]BatchItem = undefined;
    for (&items, &buffers, &outs) |*item, *buffer, *item_out| {
        item.* = .{ .message = try outbound.encrypt("a message of a batch", buffer), .out = item_out };
    }
    const One = struct {
        session: *InboundSession,

        pub fn sessionOf(one: @This(), _: *const BatchItem) *InboundSession {
            return one.session;
        }
    };
    try stack.expectWithinRestoring(.deep, decryptItemsInner, .{ BatchItem, items[0..], One{ .session = &session } }, &session);

    try stack.expectWithinRestoring(.hash, advanceToInner, .{ &session, far }, &session);
    const later_key = try session.exportAt(far);
    var later: InboundSession = try .import(&later_key);
    defer later.deinit();
    try stack.expectWithin(.hash, orderInner, .{ &session, &later });
    try stack.expectWithin(.hash, mergeInner, .{ &session, &later });
    try stack.expectWithin(.hash, exportAtInner, .{ &session, far });

    var raw: [raw_pickle_length]u8 = undefined;
    var w: pickling.Writer = .fixed(&raw);
    try stack.expectWithinRestoring(.shallow, writePickleInner, .{ &session, &w }, &w);
    var r: pickling.Reader = .fixed(&raw);
    try stack.expectWithinRestoring(.shallow, readPickleInner, .{&r}, &r);

    var pickled: [pickled_length]u8 = undefined;
    try stack.expectWithin(.symmetric, pickleInner, .{ &session, "key", &pickled });
    _ = try session.pickle("key", &pickled);
    try stack.expectWithinRestoring(.symmetric, unpickleModeInner, .{ "key", &pickled, .strict }, &pickled);

    const json_key: [json.key_length]u8 = @splat(5);
    var pickled_json: [2048]u8 = undefined;
    try stack.expectWithin(.hash, pickledJsonLengthInner, .{&session});
    try stack.expectWithin(.symmetric, pickleJsonInner, .{ &session, &json_key, &pickled_json });
    const sealed = try session.pickleJson(&json_key, &pickled_json);
    try stack.expectWithinRestoring(.symmetric, unpickleJsonInner, .{ &json_key, sealed }, &pickled_json);
}

/// Decrypts through `decrypt`, in a frame of its own, as a caller of
/// olm's does.
fn decryptFromCaller(session: *InboundSession, bytes: []const u8, out: []u8) DecryptError!Decrypted {
    return session.decrypt(bytes, out);
}

/// Exports through `exportAt`, in a frame of its own, as a caller of
/// olm's does.
fn exportFromCaller(session: *const InboundSession, index: u32) error{UnknownMessageIndex}![export_length]u8 {
    return session.exportAt(index);
}

test "decrypting and exporting leave no copy of a ratchet below their caller" {
    // A seed of no repeated piece, so that each part searched for is its
    // own.
    var prng = std.Random.DefaultPrng.init(0x6d65676f6c6d);
    var seed: [OutboundSession.seed_length]u8 = undefined;
    prng.random().bytes(&seed);
    var outbound: OutboundSession = .generateDeterministic(seed);
    defer outbound.deinit();
    const session_key = outbound.sessionKey();
    var session: InboundSession = try .init(&session_key);
    defer session.deinit();

    // The third message, so that the ratchet its decryption derives is
    // one the session does not hold, and R(3) on the way to it too.
    const plaintext = "a plaintext of a few blocks, so that AES decrypts it in a group";
    var sent: [3][256]u8 = undefined;
    var sent_message: []const u8 = undefined;
    for (&sent) |*buffer| sent_message = try outbound.encrypt(plaintext, buffer);
    var at_one = session.initial_ratchet;
    at_one.advance();
    var at_two = at_one;
    at_two.advance();
    const keys: cipher.Keys = .derive(at_two.bytes(), cipher.info.megolm);
    const decrypting = [_][]const u8{ &at_one.data[3], at_two.bytes(), &keys.aes_key, &keys.mac_key, &keys.iv, plaintext };
    var out: [256]u8 = undefined;
    try stack.expectNoCopyLeft(&decrypting, decryptFromCaller, .{ &session, sent_message, &out });
    // The call did its work: the plaintext is out, and the session holds
    // the ratchet it derived.
    try std.testing.expectEqualStrings(plaintext, out[0..plaintext.len]);
    try std.testing.expectEqualSlices(u8, at_two.bytes(), session.latest_ratchet.bytes());

    // Exporting at 2^20 rehashes R(1) sixteen times and makes R(2) and
    // R(3) anew from it, so that the key it returns holds none of R(1) to
    // R(3) before it, nor any R(1) on the way.
    const index = 1 << 20;
    var exporting: [4 + 15][]const u8 = undefined;
    for (exporting[0..3], session.initial_ratchet.data[1..]) |*secret, *part| secret.* = part;
    exporting[3] = &session.latest_ratchet.data[3];
    var on_the_way: [15]Ratchet = undefined;
    for (&on_the_way, exporting[4..], 1..) |*ratchet, *secret, step| {
        ratchet.* = session.initial_ratchet;
        ratchet.advanceTo(@intCast(step << 16));
        secret.* = &ratchet.data[1];
    }
    try stack.expectNoCopyLeft(&exporting, exportFromCaller, .{ &session, index });
}
