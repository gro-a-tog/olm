//! An Olm session: an encrypted channel between two devices, kept fresh by
//! the double ratchet.
//!
//! Alice starts a session from Bob's identity key and one of his one-time
//! keys (`createOutbound`); her messages are pre-key messages until she
//! receives a reply. Bob starts his side from her first pre-key message
//! (`createInbound`). Both then encrypt and decrypt as the specification's
//! `olm.md` says, and libolm and vodozemac do.
//!
//! The receiving side keeps up to `max_receiver_chains` chains, refuses to
//! skip more than `max_message_gap` messages at once, and keeps the keys of
//! up to `max_skipped_message_keys` messages that have not arrived. The
//! chains and the gap are vodozemac's bounds, and so is deriving only the
//! skipped keys it will keep, where libolm derives each one. The skipped
//! keys are libolm's bound, 40 for all chains together: vodozemac keeps 40
//! for each chain in a list that grows on the heap, and a session here has
//! a fixed size, so that the C API can place it in its caller's memory.
//! Room for 200 keys made a session of 7796 bytes, where libolm's has 3352.
//!
//! A session pickles in libolm's format, version 1 (`pickle`), and in
//! vodozemac's (`pickleJson`). vodozemac's keeps what libolm's lacks: how
//! many times the root key has advanced, and the other side's ratchet key
//! that the sender chain grew from. The session keeps both, as vodozemac
//! keeps them, for that pickle alone, and keeps where vodozemac's order of
//! the chains and the skipped keys differs from its own.
//!
//! A session has a fixed size and allocates nothing.
//!
//! Each call that handles the session's secrets overwrites the stack after
//! it (`crypto/stack.zig`): it is inline, and does its work in a function
//! of the same name ending in `Inner`, which the other calls here call.
//! The C functions call the forms in `With(.caller)`, which leave that to
//! them.

const std = @import("std");
const stack = @import("crypto/stack.zig");
const x25519 = @import("crypto/x25519.zig").With(.caller);
const Sha256 = std.crypto.hash.sha2.Sha256;
const Account = @import("Account.zig");
const cipher = @import("cipher.zig").With(.caller);
const message = @import("message.zig");
const pickling = @import("pickle.zig").With(.caller);
const json = @import("pickle/json.zig");
const base64 = @import("base64.zig").With(.caller);
const HmacSha256 = @import("crypto/hmac.zig").Hmac(.caller);
const HkdfSha256 = @import("crypto/hmac.zig").Hkdf(.caller);

const Session = @This();

/// Whether a message from the other side has decrypted, after which
/// messages are no longer pre-key messages.
has_received_message: bool,
/// The version of Olm the session speaks; libolm's is `v1`.
version: message.Version,
alice_identity_key: [32]u8,
alice_base_key: [32]u8,
bob_one_time_key: [32]u8,
root_key: [32]u8,
/// How many times the root key has advanced, as vodozemac counts them:
/// zero in a new session, and one more each time the sender chain or a
/// receiver chain begins. Null when it is not known, in a session from
/// libolm's pickle, which keeps no count, as vodozemac's
/// `from_libolm_pickle` leaves it. Only vodozemac's pickle reads it.
ratchet_count: ?u64,
has_sender_chain: bool,
sender_chain: SenderChain,
/// The other side's ratchet key that the sender chain grew from, which is
/// the ratchet key of the newest receiver chain, kept apart because
/// vodozemac's pickle keeps it. Null while there is no sender chain, for
/// the first chain of a session that ours started, and for a sender chain
/// from libolm's pickle, which does not record it.
parent_ratchet_key: ?[32]u8,
receiver_chain_count: u8,
/// The newest first.
receiver_chains: [max_receiver_chains]ReceiverChain,
/// How many of the oldest receiver chains, the last in `receiver_chains`,
/// came from libolm's pickle. vodozemac's `from_libolm_pickle` keeps those
/// in libolm's order, the newest first, and puts each later chain after
/// them, so its pickle lists these in our order and then the rest, the
/// oldest first. Only vodozemac's pickle reads it.
libolm_chain_count: u8,
skipped_count: u8,
/// Keys of messages skipped on any chain, the oldest first.
skipped: [max_skipped_message_keys]SkippedKey,
/// How many of the oldest skipped keys, the first in `skipped`, came from
/// libolm's pickle. vodozemac keeps those of each chain in libolm's order,
/// the newest first, and puts each later key of the chain after them. Only
/// vodozemac's pickle reads it.
libolm_skipped_count: u8,

pub const max_receiver_chains = 5;
pub const max_skipped_message_keys = 40;
pub const max_message_gap = 2000;

/// The random bytes `createOutbound` takes: the base key's secret, then
/// the first ratchet key's.
pub const outbound_seed_length = 2 * x25519.secret_length;
/// The random bytes `encrypt` takes when it must start a new chain.
pub const ratchet_seed_length = x25519.secret_length;

const root_info = "OLM_ROOT";
const ratchet_info = "OLM_RATCHET";

/// The numbers are libolm's `OLM_MESSAGE_TYPE_PRE_KEY` and
/// `OLM_MESSAGE_TYPE_MESSAGE`.
pub const MessageType = enum(u1) {
    pre_key = 0,
    message = 1,
};

pub const ChainKey = struct {
    key: [32]u8,
    index: u32,

    /// Returns the message key at this index and moves to the next index.
    fn step(chain_key: *ChainKey) MessageKey {
        var keyed: HmacSha256 = .init(&chain_key.key);
        defer keyed.deinit();
        const message_key: MessageKey = .{ .key = keyed.mac(&.{0x01}), .index = chain_key.index };
        chain_key.key = keyed.mac(&.{0x02});
        chain_key.index +%= 1;
        return message_key;
    }

    /// Moves to the next index without deriving this one's message key.
    fn skip(chain_key: *ChainKey) void {
        HmacSha256.create(&chain_key.key, &.{0x02}, &chain_key.key);
        chain_key.index +%= 1;
    }
};

pub const MessageKey = struct {
    key: [32]u8,
    index: u32,
};

pub const SenderChain = struct {
    ratchet_secret_key: [32]u8,
    /// The public half of the ratchet key. vodozemac's pickle keeps only
    /// the secret half, and a session read from it leaves this null until
    /// `encrypt` derives it, so that a session that only decrypts never
    /// does.
    ratchet_public_key: ?[32]u8,
    chain_key: ChainKey,
};

/// Whether the sender chain lacks the public half of its ratchet key,
/// which libolm's pickle then derives.
fn isMissingRatchetPublicKey(session: *const Session) bool {
    return session.has_sender_chain and session.sender_chain.ratchet_public_key == null;
}

pub const ReceiverChain = struct {
    ratchet_key: [32]u8,
    chain_key: ChainKey,
    /// The session's `ratchet_count` once the chain began, which
    /// vodozemac's pickle keeps for each chain; null when it is not known.
    ratchet_count: ?u64,
};

pub const SkippedKey = struct {
    message_key: MessageKey,
    /// Where in `receiver_chains` the key's chain is.
    chain: u8,
};

/// Keeps the key of a message skipped on the chain at `chain`, dropping
/// the oldest key when the store is full, as libolm's list does.
fn pushSkipped(session: *Session, key: MessageKey, chain: u8) void {
    if (session.skipped_count == max_skipped_message_keys) session.removeSkipped(0);
    session.skipped[session.skipped_count] = .{ .message_key = key, .chain = chain };
    session.skipped_count += 1;
}

fn removeSkipped(session: *Session, i: usize) void {
    const keys = session.skipped[0..session.skipped_count];
    std.mem.copyForwards(SkippedKey, keys[i .. keys.len - 1], keys[i + 1 ..]);
    std.crypto.secureZero(u8, std.mem.asBytes(&keys[keys.len - 1]));
    session.skipped_count -= 1;
    if (i < session.libolm_skipped_count) session.libolm_skipped_count -= 1;
}

/// A ratchet count one step on, as vodozemac's `RatchetCount::advance`
/// makes it: a count that is not known stays so.
fn advanceCount(count: ?u64) ?u64 {
    return if (count) |n| n +% 1 else null;
}

/// A session that has not been started, as `olm_session` makes one.
pub const empty: Session = std.mem.zeroes(Session);

pub fn deinit(session: *Session) void {
    std.crypto.secureZero(u8, std.mem.asBytes(session));
}

/// The calls of a session that libolm's C functions make, with `clearing`
/// (`stack.Clearing`). `With(.callee)`'s are the calls here of the same
/// names. A C function that holds a session or random bytes in its own
/// frame (`c.zig`) calls `With(.caller)`'s, which leave the stack to it,
/// and overwrites the stack once, below its own frame and theirs.
pub fn With(comptime clearing: stack.Clearing) type {
    return struct {
        pub inline fn createOutboundDeterministic(
            account: *const Account,
            their_identity_key: [32]u8,
            their_one_time_key: [32]u8,
            seed: [outbound_seed_length]u8,
        ) CreateError!Session {
            return stack.call(clearing, .curve, createOutboundDeterministicWithVersionInner, .{ account, their_identity_key, their_one_time_key, seed, .v1 });
        }

        pub inline fn createInbound(
            account: *const Account,
            their_identity_key: ?[32]u8,
            pre_key_message: []const u8,
        ) CreateInboundError!Session {
            return stack.call(clearing, .curve, createInboundWithVersionInner, .{ account, their_identity_key, pre_key_message, .v1 });
        }

        pub inline fn encryptDeterministic(
            session: *Session,
            plaintext: []const u8,
            seed: [ratchet_seed_length]u8,
            out: []u8,
        ) EncryptError!Encrypted {
            return stack.call(clearing, .curve, encryptDeterministicInner, .{ session, plaintext, seed, out });
        }

        pub inline fn unpickleMode(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!Session {
            return stack.call(clearing, .large, unpickleModeInner, .{ key, pickled, mode });
        }
    };
}

pub const CreateError = error{
    /// A key is a point of small order, which would leave the shared
    /// secret known to anyone. libolm does not check.
    IdentityElement,
};

/// Starts a session with the owner of `their_identity_key`, using one of
/// their one-time keys, from `outbound_seed_length` random bytes, as
/// libolm's `olm_create_outbound_session` does: of version `v1`.
pub inline fn createOutboundDeterministic(
    account: *const Account,
    their_identity_key: [32]u8,
    their_one_time_key: [32]u8,
    seed: [outbound_seed_length]u8,
) CreateError!Session {
    return With(.callee).createOutboundDeterministic(account, their_identity_key, their_one_time_key, seed);
}

/// `createOutboundDeterministic` for a session of `version`.
pub inline fn createOutboundDeterministicWithVersion(
    account: *const Account,
    their_identity_key: [32]u8,
    their_one_time_key: [32]u8,
    seed: [outbound_seed_length]u8,
    version: message.Version,
) CreateError!Session {
    return stack.callThenBurn(.curve, createOutboundDeterministicWithVersionInner, .{ account, their_identity_key, their_one_time_key, seed, version });
}

fn createOutboundDeterministicWithVersionInner(
    account: *const Account,
    their_identity_key: [32]u8,
    their_one_time_key: [32]u8,
    seed: [outbound_seed_length]u8,
    version: message.Version,
) CreateError!Session {
    var base_key = x25519.generateDeterministic(seed[0..32].*);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&base_key));
    const ratchet_key = x25519.generateDeterministic(seed[32..64].*);

    var secret: [96]u8 = undefined;
    defer std.crypto.secureZero(u8, &secret);
    secret[0..32].* = try x25519.scalarmult(account.curve25519_key.secret_key, their_one_time_key);
    secret[32..64].* = try x25519.scalarmult(base_key.secret_key, their_identity_key);
    secret[64..96].* = try x25519.scalarmult(base_key.secret_key, their_one_time_key);

    var session: Session = .empty;
    session.version = version;
    session.alice_identity_key = account.curve25519_key.public_key;
    session.alice_base_key = base_key.public_key;
    session.bob_one_time_key = their_one_time_key;
    var derived: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &derived);
    HkdfSha256.derive(derived.len, &derived, "", &secret, root_info);
    session.root_key = derived[0..32].*;
    session.ratchet_count = 0;
    session.has_sender_chain = true;
    session.sender_chain = .{
        .ratchet_secret_key = ratchet_key.secret_key,
        .ratchet_public_key = ratchet_key.public_key,
        .chain_key = .{ .key = derived[32..64].*, .index = 0 },
    };
    return session;
}

/// `createOutboundDeterministic` with random bytes from `io`.
pub inline fn createOutbound(
    io: std.Io,
    account: *const Account,
    their_identity_key: [32]u8,
    their_one_time_key: [32]u8,
) CreateError!Session {
    return stack.callThenBurn(.curve, createOutboundInner, .{ io, account, their_identity_key, their_one_time_key });
}

fn createOutboundInner(
    io: std.Io,
    account: *const Account,
    their_identity_key: [32]u8,
    their_one_time_key: [32]u8,
) CreateError!Session {
    var seed: [outbound_seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    io.random(&seed);
    return createOutboundDeterministicWithVersionInner(account, their_identity_key, their_one_time_key, seed, .v1);
}

/// `createOutboundDeterministicWithVersion` with random bytes from `io`.
pub inline fn createOutboundWithVersion(
    io: std.Io,
    account: *const Account,
    their_identity_key: [32]u8,
    their_one_time_key: [32]u8,
    version: message.Version,
) CreateError!Session {
    return stack.callThenBurn(.curve, createOutboundWithVersionInner, .{ io, account, their_identity_key, their_one_time_key, version });
}

fn createOutboundWithVersionInner(
    io: std.Io,
    account: *const Account,
    their_identity_key: [32]u8,
    their_one_time_key: [32]u8,
    version: message.Version,
) CreateError!Session {
    var seed: [outbound_seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    io.random(&seed);
    return createOutboundDeterministicWithVersionInner(account, their_identity_key, their_one_time_key, seed, version);
}

pub const CreateInboundError = CreateError || error{
    /// The pre-key message lacks a key or its message, or a key has the
    /// wrong length.
    BadMessageFormat,
    /// The message names a one-time key the account does not have, or an
    /// identity key other than the one given.
    BadMessageKeyId,
};

/// Starts the receiving side of a session from the first pre-key message
/// that `account`'s owner received. When `their_identity_key` is given, the
/// message must come from it. The one-time key the message used stays in the
/// account until `Account.removeOneTimeKey`, as in libolm; decrypt the
/// message with the new session first.
pub inline fn createInbound(
    account: *const Account,
    their_identity_key: ?[32]u8,
    pre_key_message: []const u8,
) CreateInboundError!Session {
    return With(.callee).createInbound(account, their_identity_key, pre_key_message);
}

/// `createInbound` for a session of `version`. A pre-key message of the
/// other version fails in one of two ways. If the message inside it is too
/// short to hold a ratchet key once `version`'s MAC is cut from its end, as
/// a short message of version 1 read as version 2 is, this returns
/// `error.BadMessageFormat`. Otherwise it makes a session that cannot
/// decrypt the message, and `decrypt` returns `error.BadMessageVersion`.
/// Either way, a caller that removes the one-time key only once the message
/// decrypts keeps the key.
pub inline fn createInboundWithVersion(
    account: *const Account,
    their_identity_key: ?[32]u8,
    pre_key_message: []const u8,
    version: message.Version,
) CreateInboundError!Session {
    return stack.callThenBurn(.curve, createInboundWithVersionInner, .{ account, their_identity_key, pre_key_message, version });
}

fn createInboundWithVersionInner(
    account: *const Account,
    their_identity_key: ?[32]u8,
    pre_key_message: []const u8,
    version: message.Version,
) CreateInboundError!Session {
    const pre_key = message.PreKeyMessage.decode(pre_key_message);
    if (!hasPreKeyFields(pre_key, their_identity_key != null)) return error.BadMessageFormat;
    const alice_identity_key: [32]u8 = if (pre_key.identity_key) |key| key[0..32].* else their_identity_key.?;
    if (their_identity_key) |key| {
        if (!std.mem.eql(u8, &key, &alice_identity_key)) return error.BadMessageKeyId;
    }
    const inner = message.Message.decode(pre_key.message.?, version.macLength());
    const their_ratchet_key = inner.ratchet_key orelse return error.BadMessageFormat;
    if (their_ratchet_key.len != 32) return error.BadMessageFormat;

    const alice_base_key = pre_key.base_key.?[0..32].*;
    const bob_one_time_key = pre_key.one_time_key.?[0..32].*;
    const our_one_time_key = account.findOneTimeKey(bob_one_time_key) orelse return error.BadMessageKeyId;

    var secret: [96]u8 = undefined;
    defer std.crypto.secureZero(u8, &secret);
    secret[0..32].* = try x25519.scalarmult(our_one_time_key.key_pair.secret_key, alice_identity_key);
    secret[32..64].* = try x25519.scalarmult(account.curve25519_key.secret_key, alice_base_key);
    secret[64..96].* = try x25519.scalarmult(our_one_time_key.key_pair.secret_key, alice_base_key);

    var session: Session = .empty;
    session.version = version;
    session.alice_identity_key = alice_identity_key;
    session.alice_base_key = alice_base_key;
    session.bob_one_time_key = bob_one_time_key;
    var derived: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &derived);
    HkdfSha256.derive(derived.len, &derived, "", &secret, root_info);
    session.root_key = derived[0..32].*;
    session.ratchet_count = 0;
    session.receiver_chain_count = 1;
    session.receiver_chains[0] = .{
        .ratchet_key = their_ratchet_key[0..32].*,
        .chain_key = .{ .key = derived[32..64].*, .index = 0 },
        .ratchet_count = 0,
    };
    return session;
}

/// libolm's `check_message_fields`.
fn hasPreKeyFields(pre_key: message.PreKeyMessage, has_their_identity_key: bool) bool {
    if (pre_key.identity_key) |key| {
        if (key.len != 32) return false;
    } else if (!has_their_identity_key) return false;
    if (pre_key.message == null) return false;
    const base_key = pre_key.base_key orelse return false;
    if (base_key.len != 32) return false;
    const one_time_key = pre_key.one_time_key orelse return false;
    return one_time_key.len == 32;
}

/// Whether `pre_key_message` began this session, so that it should
/// decrypt it rather than start a new one. When `their_identity_key` is
/// given, the message must also come from it.
pub fn matchesInbound(session: *const Session, their_identity_key: ?[32]u8, pre_key_message: []const u8) bool {
    const pre_key = message.PreKeyMessage.decode(pre_key_message);
    if (!hasPreKeyFields(pre_key, their_identity_key != null)) return false;
    var same = true;
    if (pre_key.identity_key) |key| same = same and std.mem.eql(u8, key, &session.alice_identity_key);
    if (their_identity_key) |key| same = same and std.mem.eql(u8, &key, &session.alice_identity_key);
    same = same and std.mem.eql(u8, pre_key.base_key.?, &session.alice_base_key);
    same = same and std.mem.eql(u8, pre_key.one_time_key.?, &session.bob_one_time_key);
    return same;
}

/// The session's ID: SHA-256 of Alice's identity and base keys and Bob's
/// one-time key, the same on both sides.
pub fn id(session: *const Session) [Sha256.digest_length]u8 {
    var h = Sha256.init(.{});
    h.update(&session.alice_identity_key);
    h.update(&session.alice_base_key);
    h.update(&session.bob_one_time_key);
    return h.finalResult();
}

/// The type the next message will have.
pub fn messageType(session: *const Session) MessageType {
    return if (session.has_received_message) .message else .pre_key;
}

/// The random bytes the next `encrypt` needs: a new ratchet key's, when
/// the last message received moved the other side to a new chain.
pub fn encryptRandomLength(session: *const Session) usize {
    return if (session.has_sender_chain) 0 else ratchet_seed_length;
}

/// The length of the next message, before base64, for a plaintext of
/// `plaintext_length` bytes.
pub fn encryptedLength(session: *const Session, plaintext_length: usize) usize {
    const counter = if (session.has_sender_chain) session.sender_chain.chain_key.index else 0;
    const body = message.Message.encodedLength(counter, 32, cipher.ciphertextLength(plaintext_length), session.version.macLength());
    if (session.has_received_message) return body;
    return message.PreKeyMessage.encodedLength(32, body);
}

pub const Encrypted = struct {
    message_type: MessageType,
    /// The message, before base64.
    bytes: []u8,
};

pub const EncryptError = CreateError || error{NoSpaceLeft};

/// Encrypts `plaintext` into `out`, which holds `encryptedLength` bytes.
/// `seed` makes the new ratchet key when `encryptRandomLength` is not
/// zero, and is ignored otherwise.
pub inline fn encryptDeterministic(
    session: *Session,
    plaintext: []const u8,
    seed: [ratchet_seed_length]u8,
    out: []u8,
) EncryptError!Encrypted {
    return With(.callee).encryptDeterministic(session, plaintext, seed, out);
}

fn encryptDeterministicInner(
    session: *Session,
    plaintext: []const u8,
    seed: [ratchet_seed_length]u8,
    out: []u8,
) EncryptError!Encrypted {
    const length = session.encryptedLength(plaintext.len);
    if (out.len < length) return error.NoSpaceLeft;
    if (!session.has_sender_chain) {
        const ratchet_key = x25519.generateDeterministic(seed);
        var chain_key: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &chain_key);
        try advanceRoot(&session.root_key, ratchet_key.secret_key, session.receiver_chains[0].ratchet_key, &chain_key);
        session.sender_chain = .{
            .ratchet_secret_key = ratchet_key.secret_key,
            .ratchet_public_key = ratchet_key.public_key,
            .chain_key = .{ .key = chain_key, .index = 0 },
        };
        session.has_sender_chain = true;
        session.parent_ratchet_key = session.receiver_chains[0].ratchet_key;
        session.ratchet_count = advanceCount(session.ratchet_count);
    }
    if (session.sender_chain.ratchet_public_key == null)
        session.sender_chain.ratchet_public_key = x25519.recoverPublicKey(session.sender_chain.ratchet_secret_key);
    const ratchet_public_key = &session.sender_chain.ratchet_public_key.?;
    var message_key = session.sender_chain.chain_key.step();
    defer std.crypto.secureZero(u8, std.mem.asBytes(&message_key));
    var keys: cipher.Keys = .derive(&message_key.key, cipher.info.olm);
    defer keys.deinit();

    const ciphertext_length = cipher.ciphertextLength(plaintext.len);
    const mac_length = session.version.macLength();
    const body_length = message.Message.encodedLength(message_key.index, 32, ciphertext_length, mac_length);
    const body = if (session.has_received_message)
        out[0..body_length]
    else
        message.PreKeyMessage.encode(out, &session.bob_one_time_key, &session.alice_base_key, &session.alice_identity_key, body_length);
    const ciphertext = message.Message.encode(body, session.version.toByte(), message_key.index, ratchet_public_key, ciphertext_length);
    keys.encrypt(ciphertext, plaintext);
    const authenticated = body[0 .. body_length - mac_length];
    const mac = keys.authenticateFull(authenticated);
    @memcpy(body[authenticated.len..][0..mac_length], mac[0..mac_length]);
    return .{ .message_type = session.messageType(), .bytes = out[0..length] };
}

/// `encryptDeterministic` with random bytes from `io` when they are needed.
pub inline fn encrypt(session: *Session, io: std.Io, plaintext: []const u8, out: []u8) EncryptError!Encrypted {
    return stack.callThenBurn(.curve, encryptInner, .{ session, io, plaintext, out });
}

fn encryptInner(session: *Session, io: std.Io, plaintext: []const u8, out: []u8) EncryptError!Encrypted {
    var seed: [ratchet_seed_length]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &seed);
    if (!session.has_sender_chain) io.random(&seed);
    return session.encryptDeterministicInner(plaintext, seed, out);
}

/// Derives a new root key and chain key from the root key and a Diffie-
/// Hellman exchange of ratchet keys, the specification's "advancing the
/// root key".
fn advanceRoot(root_key: *[32]u8, our_secret: [32]u8, their_public: [32]u8, chain_key: *[32]u8) CreateError!void {
    var shared = try x25519.scalarmult(our_secret, their_public);
    defer std.crypto.secureZero(u8, &shared);
    var derived: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &derived);
    HkdfSha256.derive(derived.len, &derived, root_key, &shared, ratchet_info);
    root_key.* = derived[0..32].*;
    chain_key.* = derived[32..64].*;
}

pub const DecryptError = error{
    BadMessageVersion,
    /// A field is missing or has the wrong length.
    BadMessageFormat,
    /// The MAC did not match, or no key could be found for the message:
    /// it is too far ahead, too old, or replayed. libolm reports all of
    /// these as a bad MAC.
    AuthenticationFailed,
    NoSpaceLeft,
};

/// The most bytes of plaintext `bytes`, a message of `message_type` before
/// base64, can hold.
pub fn maxPlaintextLength(message_type: MessageType, bytes: []const u8) DecryptError!usize {
    const body = try messageBody(message_type, bytes);
    // A first byte of no version reads as version 1, as libolm reads every
    // message here.
    const version: message.Version = message.Version.of(body) orelse .v1;
    const m = message.Message.decode(body, version.macLength());
    const ciphertext = m.ciphertext orelse return error.BadMessageFormat;
    return cipher.maxPlaintextLength(ciphertext.len);
}

fn messageBody(message_type: MessageType, bytes: []const u8) DecryptError![]const u8 {
    return switch (message_type) {
        .message => bytes,
        .pre_key => message.PreKeyMessage.decode(bytes).message orelse error.BadMessageFormat,
    };
}

/// Decrypts `bytes`, a message of `message_type` before base64, into
/// `out`, which holds `maxPlaintextLength` bytes, and returns the
/// plaintext. Leaves the session as it was on an error.
pub inline fn decrypt(session: *Session, message_type: MessageType, bytes: []const u8, out: []u8) DecryptError![]u8 {
    return stack.callThenBurn(.curve, decryptInner, .{ session, message_type, bytes, out });
}

fn decryptInner(session: *Session, message_type: MessageType, bytes: []const u8, out: []u8) DecryptError![]u8 {
    const body = try messageBody(message_type, bytes);
    // A message of the other version fails as a bad version, as libolm
    // fails a message of a version it does not know.
    const m = message.Message.decode(body, session.version.macLength());
    if (m.version != session.version.toByte()) return error.BadMessageVersion;
    const counter = m.counter orelse return error.BadMessageFormat;
    const ratchet_key = m.ratchet_key orelse return error.BadMessageFormat;
    const ciphertext = m.ciphertext orelse return error.BadMessageFormat;
    if (out.len < cipher.maxPlaintextLength(ciphertext.len)) return error.NoSpaceLeft;
    if (ratchet_key.len != 32) return error.BadMessageFormat;
    const sealed: Sealed = .{ .authenticated = m.authenticated, .mac = m.mac.?, .ciphertext = ciphertext };

    const chains = session.receiver_chains[0..session.receiver_chain_count];
    const n = for (chains, 0..) |*chain, i| {
        if (std.mem.eql(u8, &chain.ratchet_key, ratchet_key)) break try session.decryptOnChain(@intCast(i), counter, sealed, out);
    } else try session.decryptOnNewChain(ratchet_key[0..32].*, counter, sealed, out);
    session.has_received_message = true;
    return out[0..n];
}

const Sealed = struct {
    authenticated: []const u8,
    /// `Version.macLength` bytes.
    mac: []const u8,
    ciphertext: []const u8,

    fn open(sealed: Sealed, message_key: *const [32]u8, out: []u8) DecryptError!usize {
        var keys: cipher.Keys = .derive(message_key, cipher.info.olm);
        defer keys.deinit();
        var is_authentic = keys.isAuthenticOfLength(sealed.authenticated, sealed.mac);
        // The caller learns whether the MAC matched, so it is no secret.
        std.crypto.timing_safe.declassify(&is_authentic);
        if (!is_authentic) return error.AuthenticationFailed;
        return keys.decrypt(out, sealed.ciphertext) catch error.AuthenticationFailed;
    }
};

/// The keys a decryption finds on a chain without changing it.
const Found = struct {
    /// The chain key after the message's, which the chain moves to.
    chain_key: ChainKey,
    message_key: MessageKey,
    skipped_count: u8 = 0,
    /// The keys skipped on the way, the oldest first: at most the last
    /// `max_skipped_message_keys` of them, as vodozemac keeps.
    skipped: [max_skipped_message_keys]MessageKey = undefined,

    fn deinit(found: *Found) void {
        std.crypto.secureZero(u8, std.mem.asBytes(found));
    }
};

/// Advances a copy of `chain_key` to `counter`, which is at most
/// `max_message_gap` ahead, keeping the keys of the messages skipped close
/// enough to it to be kept.
fn findAhead(chain_key: ChainKey, counter: u32) Found {
    var found: Found = .{ .chain_key = chain_key, .message_key = undefined };
    while (found.chain_key.index != counter) {
        if (counter - found.chain_key.index > max_skipped_message_keys) {
            // Too far back to be kept: skip without deriving the key.
            found.chain_key.skip();
        } else {
            found.skipped[found.skipped_count] = found.chain_key.step();
            found.skipped_count += 1;
        }
    }
    found.message_key = found.chain_key.step();
    return found;
}

fn decryptOnChain(session: *Session, position: u8, counter: u32, sealed: Sealed, out: []u8) DecryptError!usize {
    const chain = &session.receiver_chains[position];
    if (counter < chain.chain_key.index) {
        for (session.skipped[0..session.skipped_count], 0..) |*skipped, i| {
            if (skipped.chain != position or skipped.message_key.index != counter) continue;
            const n = try sealed.open(&skipped.message_key.key, out);
            session.removeSkipped(i);
            return n;
        }
        return error.AuthenticationFailed;
    }
    if (counter - chain.chain_key.index > max_message_gap) return error.AuthenticationFailed;
    var found = findAhead(chain.chain_key, counter);
    defer found.deinit();
    const n = try sealed.open(&found.message_key.key, out);
    chain.chain_key = found.chain_key;
    for (found.skipped[0..found.skipped_count]) |key| session.pushSkipped(key, position);
    return n;
}

fn decryptOnNewChain(session: *Session, their_ratchet_key: [32]u8, counter: u32, sealed: Sealed, out: []u8) DecryptError!usize {
    // The other side moves to a new chain only after a message of ours,
    // which needed a sender chain.
    if (!session.has_sender_chain) return error.AuthenticationFailed;
    if (counter > max_message_gap) return error.AuthenticationFailed;
    var root_key = session.root_key;
    defer std.crypto.secureZero(u8, &root_key);
    var chain_key: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &chain_key);
    advanceRoot(&root_key, session.sender_chain.ratchet_secret_key, their_ratchet_key, &chain_key) catch
        return error.AuthenticationFailed;
    var found = findAhead(.{ .key = chain_key, .index = 0 }, counter);
    defer found.deinit();
    const n = try sealed.open(&found.message_key.key, out);

    // The new chain goes first; the oldest goes, with its skipped keys,
    // when there are too many. vodozemac drops the first in its order,
    // which is the oldest unless the chains came from libolm's pickle.
    if (session.receiver_chain_count == max_receiver_chains) {
        const oldest = max_receiver_chains - 1;
        var i: usize = session.skipped_count;
        while (i > 0) {
            i -= 1;
            if (session.skipped[i].chain == oldest) session.removeSkipped(i);
        }
        std.crypto.secureZero(u8, std.mem.asBytes(&session.receiver_chains[oldest]));
        if (session.libolm_chain_count > 0) session.libolm_chain_count -= 1;
    } else {
        session.receiver_chain_count += 1;
    }
    for (session.skipped[0..session.skipped_count]) |*skipped| skipped.chain += 1;
    const chains = session.receiver_chains[0..session.receiver_chain_count];
    std.mem.copyBackwards(ReceiverChain, chains[1..], chains[0 .. chains.len - 1]);
    session.ratchet_count = advanceCount(session.ratchet_count);
    chains[0] = .{ .ratchet_key = their_ratchet_key, .chain_key = found.chain_key, .ratchet_count = session.ratchet_count };
    for (found.skipped[0..found.skipped_count]) |key| session.pushSkipped(key, 0);
    session.root_key = root_key;
    // The next message of ours starts a new chain with a new ratchet key.
    std.crypto.secureZero(u8, std.mem.asBytes(&session.sender_chain));
    session.has_sender_chain = false;
    session.parent_ratchet_key = null;
    return n;
}

// Pickling, in libolm's format.

const pickle_version = 1;
/// A version libolm briefly wrote, with a chain index after the ratchet.
const pickle_version_with_chain_index = 0x80000001;

pub fn rawPickleLength(session: *const Session) usize {
    return 4 + 1 + 3 * 32 + 32 +
        4 + @as(usize, @intFromBool(session.has_sender_chain)) * (64 + 32 + 4) +
        4 + @as(usize, session.receiver_chain_count) * (32 + 32 + 4) +
        4 + @as(usize, session.skipped_count) * (32 + 32 + 4);
}

/// Writes the raw pickle. The skipped keys go in libolm's list, the newest
/// first, each with its chain's ratchet key.
pub inline fn writePickle(session: *const Session, w: *pickling.Writer) void {
    if (session.isMissingRatchetPublicKey()) return stack.callThenBurn(.curve, writePickleInner, .{ session, w });
    return stack.callThenBurn(.shallow, writePickleInner, .{ session, w });
}

fn writePickleInner(session: *const Session, w: *pickling.Writer) void {
    w.writeU32(pickle_version);
    w.writeBool(session.has_received_message);
    w.writeBytes(&session.alice_identity_key);
    w.writeBytes(&session.alice_base_key);
    w.writeBytes(&session.bob_one_time_key);
    w.writeBytes(&session.root_key);
    w.writeU32(@intFromBool(session.has_sender_chain));
    if (session.has_sender_chain) {
        const chain = &session.sender_chain;
        w.writeBytes(&(chain.ratchet_public_key orelse x25519.recoverPublicKey(chain.ratchet_secret_key)));
        w.writeBytes(&chain.ratchet_secret_key);
        w.writeBytes(&chain.chain_key.key);
        w.writeU32(chain.chain_key.index);
    }
    const chains = session.receiver_chains[0..session.receiver_chain_count];
    w.writeU32(@intCast(chains.len));
    for (chains) |*chain| {
        w.writeBytes(&chain.ratchet_key);
        w.writeBytes(&chain.chain_key.key);
        w.writeU32(chain.chain_key.index);
    }
    w.writeU32(session.skipped_count);
    var i: usize = session.skipped_count;
    while (i > 0) {
        i -= 1;
        const skipped = &session.skipped[i];
        w.writeBytes(&chains[skipped.chain].ratchet_key);
        w.writeBytes(&skipped.message_key.key);
        w.writeU32(skipped.message_key.index);
    }
}

/// Reads a raw pickle of libolm's version 1, or of the version that also
/// stored a chain index.
pub inline fn readPickle(r: *pickling.Reader) pickling.Error!Session {
    return stack.callThenBurn(.large, readPickleInner, .{r});
}

fn readPickleInner(r: *pickling.Reader) pickling.Error!Session {
    var session: Session = .empty;
    errdefer session.deinit();
    const version = try r.readU32();
    const has_chain_index = switch (version) {
        pickle_version => false,
        pickle_version_with_chain_index => true,
        else => return error.UnknownPickleVersion,
    };
    session.has_received_message = try r.readBool();
    session.alice_identity_key = try r.readArray(32);
    session.alice_base_key = try r.readArray(32);
    session.bob_one_time_key = try r.readArray(32);
    session.root_key = try r.readArray(32);

    // libolm reads each list until its count or the end of the input, and
    // past a list's capacity overwrites its last item.
    var count = try r.readU32();
    while (count > 0 and !r.isAtEnd()) : (count -= 1) {
        session.sender_chain = .{
            .ratchet_public_key = try r.readArray(32),
            .ratchet_secret_key = try r.readArray(32),
            .chain_key = .{ .key = try r.readArray(32), .index = try r.readU32() },
        };
        session.has_sender_chain = true;
    }
    count = try r.readU32();
    while (count > 0 and !r.isAtEnd()) : (count -= 1) {
        const chain: ReceiverChain = .{
            .ratchet_key = try r.readArray(32),
            .chain_key = .{ .key = try r.readArray(32), .index = try r.readU32() },
            .ratchet_count = null,
        };
        if (session.receiver_chain_count < max_receiver_chains) session.receiver_chain_count += 1;
        session.receiver_chains[session.receiver_chain_count - 1] = chain;
    }
    count = try r.readU32();
    const chains = session.receiver_chains[0..session.receiver_chain_count];
    while (count > 0 and !r.isAtEnd()) : (count -= 1) {
        const ratchet_key = try r.readArray(32);
        const key: MessageKey = .{ .key = try r.readArray(32), .index = try r.readU32() };
        // libolm uses a skipped key only through a chain it still has, so
        // the key of a dropped chain is dropped. The list is the newest
        // first, and libolm keeps the first 40 of a longer one.
        const position = for (chains, 0..) |*chain, i| {
            if (std.mem.eql(u8, &chain.ratchet_key, &ratchet_key)) break i;
        } else continue;
        if (session.skipped_count == max_skipped_message_keys) continue;
        session.skipped[session.skipped_count] = .{ .message_key = key, .chain = @intCast(position) };
        session.skipped_count += 1;
    }
    std.mem.reverse(SkippedKey, session.skipped[0..session.skipped_count]);
    if (has_chain_index) _ = try r.readU32();
    // libolm's pickle keeps no ratchet count and no parent ratchet key, and
    // `.empty` leaves them null; vodozemac keeps its chains and their keys
    // in libolm's order.
    session.libolm_chain_count = session.receiver_chain_count;
    session.libolm_skipped_count = session.skipped_count;
    return session;
}

pub fn pickledLength(session: *const Session) usize {
    return pickling.encodedLength(session.rawPickleLength());
}

pub const PickleError = error{
    NoSpaceLeft,
    /// libolm's pickle has no room for a version, so it holds only `v1`
    /// sessions.
    UnsupportedVersion,
};

/// Writes the session's pickle, encrypted under `key`, into `out`.
pub inline fn pickle(session: *const Session, key: []const u8, out: []u8) PickleError![]u8 {
    if (session.isMissingRatchetPublicKey()) return stack.callThenBurn(.curve, pickleInner, .{ session, key, out });
    return stack.callThenBurn(.symmetric, pickleInner, .{ session, key, out });
}

fn pickleInner(session: *const Session, key: []const u8, out: []u8) PickleError![]u8 {
    if (session.version != .v1) return error.UnsupportedVersion;
    const raw_length = session.rawPickleLength();
    if (out.len < pickling.encodedLength(raw_length)) return error.NoSpaceLeft;
    var w: pickling.Writer = .fixed(out[pickling.rawOffset(raw_length)..][0..raw_length]);
    session.writePickleInner(&w);
    return pickling.seal(key, out, raw_length);
}

pub const UnpickleError = pickling.Error || pickling.DecryptError;

/// Reads a session from a pickle encrypted under `key`. Decrypts `pickled`
/// in place, so its bytes are lost.
pub inline fn unpickle(key: []const u8, pickled: []u8) UnpickleError!Session {
    return With(.callee).unpickleMode(key, pickled, .strict);
}

pub inline fn unpickleMode(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!Session {
    return With(.callee).unpickleMode(key, pickled, mode);
}

fn unpickleModeInner(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!Session {
    const raw = try pickling.open(key, pickled, mode);
    defer std.crypto.secureZero(u8, raw);
    var r: pickling.Reader = .fixed(raw);
    var session = try readPickleInner(&r);
    errdefer session.deinit();
    try r.finish();
    return session;
}

// Pickling, in vodozemac's format.

/// The session as vodozemac's `SessionPickle` writes it.
const JsonPickle = struct {
    session_keys: SessionKeysJson,
    sending_ratchet: RatchetJson,
    receiving_chains: struct { inner: json.List(ReceiverChainJson, max_receiver_chains) },
    config: json.SessionConfig = .v1,
};

/// vodozemac's `SessionKeys`, the keys the session's ID is made of.
const SessionKeysJson = struct {
    identity_key: PublicKeyJson,
    base_key: PublicKeyJson,
    one_time_key: PublicKeyJson,
};

const PublicKeyJson = json.Bytes(x25519.public_length);
const SecretKeyJson = json.Bytes(x25519.secret_length);

/// A key and its index: vodozemac's `ChainKey`, `RemoteChainKey` and
/// `RemoteMessageKey`.
const IndexedKeyJson = struct {
    key: json.Bytes(32),
    index: json.Unsigned(u64),

    fn of(key: [32]u8, index: u32) IndexedKeyJson {
        return .{ .key = .{ .bytes = key }, .index = .{ .value = index } };
    }

    /// The key's index, which vodozemac keeps in 64 bits and this session,
    /// as libolm's, in 32.
    fn index32(key: *const IndexedKeyJson) error{IndexOutOfRange}!u32 {
        return std.math.cast(u32, key.index.value) orelse error.IndexOutOfRange;
    }
};

/// vodozemac's `RatchetCount`, which serde writes as `{"Known":n}`, or
/// `{"Unknown":null}` when the count is not known. serde reads only those
/// two forms, and a field with no count as `Unknown`.
const RatchetCountJson = struct {
    count: ?u64,

    const unknown: RatchetCountJson = .{ .count = null };

    pub fn jsonStringify(c: RatchetCountJson, jw: *std.json.Stringify) std.json.Stringify.Error!void {
        try jw.beginObject();
        if (c.count) |count| {
            try jw.objectField("Known");
            try jw.write(count);
        } else {
            try jw.objectField("Unknown");
            try jw.write(null);
        }
        try jw.endObject();
    }

    pub fn jsonParse(
        _: std.mem.Allocator,
        source: *std.json.Scanner,
        _: std.json.ParseOptions,
    ) std.json.ParseError(std.json.Scanner)!RatchetCountJson {
        if (try source.next() != .object_begin) return error.UnexpectedToken;
        const name = switch (try source.next()) {
            .string => |name| name,
            else => return error.UnexpectedToken,
        };
        const c: RatchetCountJson = if (std.mem.eql(u8, name, "Known"))
            .{ .count = try json.innerParseUnsigned(u64, source) }
        else if (std.mem.eql(u8, name, "Unknown"))
            if (try source.next() == .null) .unknown else return error.UnexpectedToken
        else
            return error.InvalidEnumTag;
        if (try source.next() != .object_end) return error.UnexpectedToken;
        return c;
    }
};

/// vodozemac's `DoubleRatchet`, the sending side: active while the session
/// has a sender chain, and inactive from a message on a new chain until the
/// session sends again. serde writes the state's name in a field `type`,
/// before its other fields.
const RatchetJson = union(enum) {
    inactive: Inactive,
    active: Active,

    const Inactive = struct {
        /// vodozemac's `RemoteRootKey`.
        root_key: struct { key: json.Bytes(32) },
        /// The ratchet key of the newest receiver chain.
        ratchet_key: PublicKeyJson,
        ratchet_count: RatchetCountJson,
    };

    const Active = struct {
        parent_ratchet_key: ?PublicKeyJson,
        ratchet_count: RatchetCountJson,
        /// vodozemac's `Ratchet`: the root key, and the secret of the
        /// sender chain's ratchet key.
        active_ratchet: struct { root_key: json.Bytes(32), ratchet_key: SecretKeyJson },
        symmetric_key_ratchet: IndexedKeyJson,
    };

    pub fn jsonStringify(ratchet: RatchetJson, jw: *std.json.Stringify) std.json.Stringify.Error!void {
        try jw.beginObject();
        try jw.objectField("type");
        try jw.write(std.meta.activeTag(ratchet));
        switch (ratchet) {
            inline else => |state| {
                inline for (@typeInfo(@TypeOf(state)).@"struct".field_names) |name| {
                    try jw.objectField(name);
                    try jw.write(@field(state, name));
                }
            },
        }
        try jw.endObject();
    }

    /// Parses the fields of both states, as `std.json` parses a struct,
    /// since serde finds `type` wherever it falls in the object, and then
    /// takes those of the state that `type` names. No field name is in
    /// both states. A field the state lacks is missing, but for those serde
    /// gives a default; a field of the other state is checked, where serde
    /// would skip it.
    pub fn jsonParse(
        allocator: std.mem.Allocator,
        source: *std.json.Scanner,
        options: std.json.ParseOptions,
    ) std.json.ParseError(std.json.Scanner)!RatchetJson {
        const Fields = struct {
            type: std.meta.Tag(RatchetJson),
            root_key: ?@FieldType(Inactive, "root_key") = null,
            ratchet_key: ?PublicKeyJson = null,
            ratchet_count: RatchetCountJson = .unknown,
            parent_ratchet_key: ?PublicKeyJson = null,
            active_ratchet: ?@FieldType(Active, "active_ratchet") = null,
            symmetric_key_ratchet: ?IndexedKeyJson = null,
        };
        var fields = try std.json.innerParse(Fields, allocator, source, options);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&fields));
        return switch (fields.type) {
            .inactive => .{ .inactive = .{
                .root_key = fields.root_key orelse return error.MissingField,
                .ratchet_key = fields.ratchet_key orelse return error.MissingField,
                .ratchet_count = fields.ratchet_count,
            } },
            .active => .{ .active = .{
                .parent_ratchet_key = fields.parent_ratchet_key,
                .ratchet_count = fields.ratchet_count,
                .active_ratchet = fields.active_ratchet orelse return error.MissingField,
                .symmetric_key_ratchet = fields.symmetric_key_ratchet orelse return error.MissingField,
            } },
        };
    }
};

/// vodozemac's `ReceiverChain`, with the skipped keys of that chain alone.
const ReceiverChainJson = struct {
    ratchet_key: PublicKeyJson,
    hkdf_ratchet: IndexedKeyJson,
    skipped_message_keys: struct { inner: json.List(IndexedKeyJson, max_skipped_message_keys) },
    ratchet_count: RatchetCountJson = .unknown,
};

/// Where a session's mirror (`jsonPickle`) keeps the items of its lists:
/// room for its chains, and for its skipped keys, of which it keeps forty
/// in all.
const JsonStorage = struct {
    chains: [max_receiver_chains]ReceiverChainJson,
    keys: [max_skipped_message_keys]IndexedKeyJson,
};

/// The bytes that `unpickleJson` parses vodozemac's pickle with: the
/// scanner's nesting, and room for as many chains as vodozemac's pickle
/// holds and for forty skipped keys on each, with what aligning each list
/// may cost.
const json_scratch_length = json.nesting_length +
    max_receiver_chains * (@sizeOf(ReceiverChainJson) + max_skipped_message_keys * @sizeOf(IndexedKeyJson)) +
    (1 + max_receiver_chains) * @alignOf(ReceiverChainJson);

/// The session as vodozemac's pickle holds it, with the items of its lists
/// in `storage`. vodozemac's order of the receiver chains is ours turned
/// round, the oldest first, but for those from libolm's pickle
/// (`libolm_chain_count`), which come first and in our order. A session
/// with no chain at all writes an inactive ratchet on a ratchet key of
/// zeros, which `pickleJson` refuses.
fn jsonPickle(session: *const Session, storage: *JsonStorage) JsonPickle {
    var pickled: JsonPickle = .{
        .session_keys = .{
            .identity_key = .{ .bytes = session.alice_identity_key },
            .base_key = .{ .bytes = session.alice_base_key },
            .one_time_key = .{ .bytes = session.bob_one_time_key },
        },
        .sending_ratchet = if (session.has_sender_chain) .{ .active = .{
            .parent_ratchet_key = if (session.parent_ratchet_key) |key| .{ .bytes = key } else null,
            .ratchet_count = .{ .count = session.ratchet_count },
            .active_ratchet = .{
                .root_key = .{ .bytes = session.root_key },
                .ratchet_key = .{ .bytes = session.sender_chain.ratchet_secret_key },
            },
            .symmetric_key_ratchet = .of(session.sender_chain.chain_key.key, session.sender_chain.chain_key.index),
        } } else .{ .inactive = .{
            .root_key = .{ .key = .{ .bytes = session.root_key } },
            .ratchet_key = .{ .bytes = if (session.receiver_chain_count > 0) session.receiver_chains[0].ratchet_key else @splat(0) },
            .ratchet_count = .{ .count = session.ratchet_count },
        } },
        .receiving_chains = .{ .inner = .initBuffer(&storage.chains) },
        .config = .of(session.version),
    };
    const n = session.receiver_chain_count;
    const from_libolm = session.libolm_chain_count;
    var keys: []IndexedKeyJson = &storage.keys;
    for (0..n) |place| {
        const i = if (place < from_libolm) n - from_libolm + place else n - 1 - place;
        pickled.receiving_chains.inner.list.appendAssumeCapacity(session.receiverChainJson(@intCast(i), &keys));
    }
    return pickled;
}

/// The receiver chain at `position`, with its skipped keys in vodozemac's
/// order: those from libolm's pickle (`libolm_skipped_count`), the newest
/// first, then the rest, the oldest first. They go at the start of `keys`,
/// which moves past them, in a list with room for them alone.
fn receiverChainJson(session: *const Session, position: u8, keys: *[]IndexedKeyJson) ReceiverChainJson {
    const chain = &session.receiver_chains[position];
    var count: usize = 0;
    for (session.skipped[0..session.skipped_count]) |*skipped| count += @intFromBool(skipped.chain == position);
    var pickled: ReceiverChainJson = .{
        .ratchet_key = .{ .bytes = chain.ratchet_key },
        .hkdf_ratchet = .of(chain.chain_key.key, chain.chain_key.index),
        .skipped_message_keys = .{ .inner = .initBuffer(keys.*[0..count]) },
        .ratchet_count = .{ .count = chain.ratchet_count },
    };
    keys.* = keys.*[count..];
    const list = &pickled.skipped_message_keys.inner.list;
    const from_libolm = session.skipped[0..session.libolm_skipped_count];
    var i = from_libolm.len;
    while (i > 0) {
        i -= 1;
        const skipped = &from_libolm[i];
        if (skipped.chain == position) list.appendAssumeCapacity(.of(skipped.message_key.key, skipped.message_key.index));
    }
    for (session.skipped[from_libolm.len..session.skipped_count]) |*skipped| {
        if (skipped.chain == position) list.appendAssumeCapacity(.of(skipped.message_key.key, skipped.message_key.index));
    }
    return pickled;
}

/// The length of the session's pickle in vodozemac's format, which depends
/// on its secrets.
pub inline fn pickledJsonLength(session: *const Session) usize {
    return stack.callThenBurn(.symmetric, pickledJsonLengthInner, .{session});
}

fn pickledJsonLengthInner(session: *const Session) usize {
    var storage: JsonStorage = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&storage));
    var pickled = session.jsonPickle(&storage);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pickled));
    return json.pickledLength(pickled);
}

pub const PickleJsonError = error{
    NoSpaceLeft,
    /// The session has neither a sender chain nor a receiver chain, as a
    /// session from libolm's pickle may. vodozemac's pickle has no form for
    /// it, and its `from_libolm_pickle` refuses such a session.
    NoChain,
};

/// Writes the session's pickle in vodozemac's format, sealed under `key`,
/// into `out`. A session of either version fits.
pub inline fn pickleJson(session: *const Session, key: *const [json.key_length]u8, out: []u8) PickleJsonError![]u8 {
    return stack.callThenBurn(.symmetric, pickleJsonInner, .{ session, key, out });
}

fn pickleJsonInner(session: *const Session, key: *const [json.key_length]u8, out: []u8) PickleJsonError![]u8 {
    if (!session.has_sender_chain and session.receiver_chain_count == 0) return error.NoChain;
    var storage: JsonStorage = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&storage));
    var pickled = session.jsonPickle(&storage);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pickled));
    return json.pickle(pickled, key, out);
}

pub const UnpickleJsonError = json.UnpickleError || error{
    /// A chain's index, or a skipped key's, needs more than the 32 bits
    /// that this session, as libolm's, keeps. vodozemac keeps 64.
    IndexOutOfRange,
};

/// Reads a session from a pickle in vodozemac's format, sealed under
/// `key`, decrypting `pickled` in place.
///
/// vodozemac keeps up to 40 skipped keys for each chain, and this session
/// 40 in all, as libolm does: of more, it keeps the newest, taking the
/// chains from the oldest to the newest and each chain's keys in order. An
/// inactive ratchet whose ratchet key is not the newest chain's, which
/// vodozemac does not write, cannot be held, and fails as
/// `CorruptedPickle`.
pub inline fn unpickleJson(key: *const [json.key_length]u8, pickled: []u8) UnpickleJsonError!Session {
    return stack.callThenBurn(.large, unpickleJsonInner, .{ key, pickled });
}

fn unpickleJsonInner(key: *const [json.key_length]u8, pickled: []u8) UnpickleJsonError!Session {
    var scratch: [json_scratch_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &scratch);
    var fba: std.heap.FixedBufferAllocator = .init(&scratch);
    var p = try json.unpickle(JsonPickle, fba.allocator(), key, pickled);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&p));
    return fromJsonPickle(&p);
}

fn fromJsonPickle(p: *const JsonPickle) (json.Error || error{IndexOutOfRange})!Session {
    var session: Session = .empty;
    errdefer session.deinit();
    session.version = p.config.version.version;
    session.alice_identity_key = p.session_keys.identity_key.bytes;
    session.alice_base_key = p.session_keys.base_key.bytes;
    session.bob_one_time_key = p.session_keys.one_time_key.bytes;

    // The ratchet key of the chain the ratchet grew from: an inactive
    // ratchet's own, or an active one's parent.
    var parent: ?[32]u8 = null;
    switch (p.sending_ratchet) {
        .active => |*active| {
            session.root_key = active.active_ratchet.root_key.bytes;
            session.ratchet_count = active.ratchet_count.count;
            session.has_sender_chain = true;
            session.sender_chain = .{
                .ratchet_secret_key = active.active_ratchet.ratchet_key.bytes,
                .ratchet_public_key = null,
                .chain_key = .{ .key = active.symmetric_key_ratchet.key.bytes, .index = try active.symmetric_key_ratchet.index32() },
            };
            if (active.parent_ratchet_key) |key| {
                session.parent_ratchet_key = key.bytes;
                parent = key.bytes;
            }
        },
        .inactive => |*inactive| {
            session.root_key = inactive.root_key.key.bytes;
            session.ratchet_count = inactive.ratchet_count.count;
            parent = inactive.ratchet_key.bytes;
        },
    }

    // vodozemac holds the chains the oldest first, but for a session from
    // libolm's pickle, whose chains it holds in libolm's order, the newest
    // first, until the next chain begins. Those show by a ratchet that
    // stands on the first of several chains, or by an active one with no
    // parent beside chains, which only libolm's pickle gives.
    const chains = p.receiving_chains.inner.list.items;
    const n = chains.len;
    const is_libolm_order = if (parent) |key| n > 1 and std.mem.eql(u8, &chains[0].ratchet_key.bytes, &key) else n > 0;
    for (chains, 0..) |*chain, place| {
        session.receiver_chains[if (is_libolm_order) place else n - 1 - place] = .{
            .ratchet_key = chain.ratchet_key.bytes,
            .chain_key = .{ .key = chain.hkdf_ratchet.key.bytes, .index = try chain.hkdf_ratchet.index32() },
            .ratchet_count = chain.ratchet_count.count,
        };
    }
    session.receiver_chain_count = @intCast(n);
    session.libolm_chain_count = if (is_libolm_order) @intCast(n) else 0;
    session.has_received_message = n > 0;
    // An inactive ratchet's next chain grows from the newest receiver
    // chain, which this session keeps first.
    if (p.sending_ratchet == .inactive and (n == 0 or !std.mem.eql(u8, &session.receiver_chains[0].ratchet_key, &parent.?)))
        return error.CorruptedPickle;

    var total: usize = 0;
    for (chains) |*chain| total += chain.skipped_message_keys.inner.list.items.len;
    var dropped = total -| max_skipped_message_keys;
    var position = n;
    while (position > 0) {
        position -= 1;
        const chain = &chains[if (is_libolm_order) position else n - 1 - position];
        for (chain.skipped_message_keys.inner.list.items) |*key| {
            const index = try key.index32();
            if (dropped > 0) {
                dropped -= 1;
                continue;
            }
            session.skipped[session.skipped_count] = .{
                .message_key = .{ .key = key.key.bytes, .index = index },
                .chain = @intCast(position),
            };
            session.skipped_count += 1;
        }
    }
    return session;
}

const testing = std.testing;

/// Two accounts, Bob's with one one-time key, and the session Alice starts
/// with him.
const Pair = struct {
    alice: Account,
    bob: Account,
    alice_session: Session,

    fn init() !Pair {
        var pair: Pair = .{
            .alice = .generateDeterministic(@splat(1)),
            .bob = .generateDeterministic(@splat(2)),
            .alice_session = undefined,
        };
        pair.bob.generateOneTimeKeysDeterministic(&.{@splat(3)});
        pair.alice_session = try createOutboundDeterministic(
            &pair.alice,
            pair.bob.curve25519_key.public_key,
            pair.bob.one_time_keys[0].key_pair.public_key,
            @splat(4),
        );
        return pair;
    }

    fn deinit(pair: *Pair) void {
        pair.alice.deinit();
        pair.bob.deinit();
        pair.alice_session.deinit();
    }
};

/// A message and the buffer it lives in.
const Sent = struct {
    buffer: [512]u8 = undefined,
    message_type: MessageType = undefined,
    length: usize = 0,

    fn bytes(sent: *const Sent) []const u8 {
        return sent.buffer[0..sent.length];
    }
};

fn send(session: *Session, plaintext: []const u8, seed_byte: u8) !Sent {
    var sent: Sent = .{};
    const encrypted = try session.encryptDeterministic(plaintext, @splat(seed_byte), &sent.buffer);
    sent.message_type = encrypted.message_type;
    sent.length = encrypted.bytes.len;
    return sent;
}

fn expectReceived(session: *Session, sent: *const Sent, plaintext: []const u8) !void {
    var out: [512]u8 = undefined;
    try testing.expectEqual(plaintext.len + 16 - plaintext.len % 16, try maxPlaintextLength(sent.message_type, sent.bytes()));
    try testing.expectEqualStrings(plaintext, try session.decrypt(sent.message_type, sent.bytes(), &out));
}

fn expectRefused(session: *Session, sent: *const Sent) !void {
    var out: [512]u8 = undefined;
    try testing.expectError(error.AuthenticationFailed, session.decrypt(sent.message_type, sent.bytes(), &out));
}

test "each call that handles the session's secrets stays within the stack it overwrites" {
    var pair: Pair = try .init();
    defer pair.deinit();
    const bob_identity_key = pair.bob.curve25519_key.public_key;
    const bob_one_time_key = pair.bob.one_time_keys[0].key_pair.public_key;
    const seed: [outbound_seed_length]u8 = @splat(4);
    try stack.expectWithin(.curve, createOutboundDeterministicWithVersionInner, .{ &pair.alice, bob_identity_key, bob_one_time_key, seed, .v1 });
    try stack.expectWithin(.curve, createOutboundInner, .{ testing.io, &pair.alice, bob_identity_key, bob_one_time_key });
    try stack.expectWithin(.curve, createOutboundWithVersionInner, .{ testing.io, &pair.alice, bob_identity_key, bob_one_time_key, .v1 });

    const first = try send(&pair.alice_session, "the first message", 5);
    try stack.expectWithin(.curve, createInboundWithVersionInner, .{ &pair.bob, null, first.bytes(), .v1 });
    var bob_session = try createInbound(&pair.bob, null, first.bytes());
    defer bob_session.deinit();
    var out: [512]u8 = undefined;
    _ = try bob_session.decrypt(first.message_type, first.bytes(), &out);

    // Bob's first reply moves him to a new ratchet key, the most an
    // encryption does.
    var reply: [512]u8 = undefined;
    const ratchet_seed: [ratchet_seed_length]u8 = @splat(6);
    try stack.expectWithinRestoring(.curve, encryptDeterministicInner, .{ &bob_session, "a reply of a few blocks, so that AES encrypts it in a group", ratchet_seed, &reply }, &bob_session);
    try stack.expectWithinRestoring(.curve, encryptInner, .{ &bob_session, testing.io, "a reply", &reply }, &bob_session);

    // Alice decrypts Bob's fiftieth reply first: a new chain, and the keys
    // of the replies before it skipped, the most a decryption does.
    var replies: [50]Sent = undefined;
    for (&replies, 0..) |*sent, i| sent.* = try send(&bob_session, "a reply", @intCast(i));
    const last = &replies[replies.len - 1];
    try stack.expectWithinRestoring(.curve, decryptInner, .{ &pair.alice_session, last.message_type, last.bytes(), &out }, &pair.alice_session);
    _ = try pair.alice_session.decrypt(last.message_type, last.bytes(), &out);

    // Alice's session now holds two chains and forty skipped keys.
    const session = &pair.alice_session;
    var raw: [8192]u8 = undefined;
    const raw_length = session.rawPickleLength();
    var w: pickling.Writer = .fixed(raw[0..raw_length]);
    try stack.expectWithinRestoring(.shallow, writePickleInner, .{ session, &w }, &w);
    session.writePickle(&w);
    var r: pickling.Reader = .fixed(raw[0..raw_length]);
    try stack.expectWithinRestoring(.large, readPickleInner, .{&r}, &r);

    var pickled: [8192]u8 = undefined;
    try stack.expectWithin(.symmetric, pickleInner, .{ session, "key", &pickled });
    const sealed = try session.pickle("key", &pickled);
    try stack.expectWithinRestoring(.large, unpickleModeInner, .{ "key", sealed, .strict }, &pickled);

    const json_key: [json.key_length]u8 = @splat(5);
    var pickled_json: [32 * 1024]u8 = undefined;
    try stack.expectWithin(.symmetric, pickledJsonLengthInner, .{session});
    try stack.expectWithin(.symmetric, pickleJsonInner, .{ session, &json_key, &pickled_json });
    const sealed_json = try session.pickleJson(&json_key, &pickled_json);
    try stack.expectWithinRestoring(.large, unpickleJsonInner, .{ &json_key, sealed_json }, &pickled_json);

    // Bob's session read from vodozemac's pickle lacks its ratchet public
    // key, which libolm's pickle and his next reply derive.
    var bob_json = try unpickleJson(&json_key, try bob_session.pickleJson(&json_key, &pickled_json));
    defer bob_json.deinit();
    try testing.expect(bob_json.isMissingRatchetPublicKey());
    var bob_w: pickling.Writer = .fixed(raw[0..bob_json.rawPickleLength()]);
    try stack.expectWithinRestoring(.curve, writePickleInner, .{ &bob_json, &bob_w }, &bob_w);
    try stack.expectWithin(.curve, pickleInner, .{ &bob_json, "key", &pickled });
    try stack.expectWithinRestoring(.curve, encryptDeterministicInner, .{ &bob_json, "a reply", ratchet_seed, &reply }, &bob_json);
    try testing.expect(bob_json.isMissingRatchetPublicKey());
}

/// Encrypts through `encryptDeterministic`, in a frame of its own, as a
/// caller of olm's does.
fn encryptFromCaller(session: *Session, plaintext: []const u8, seed: [ratchet_seed_length]u8, out: []u8) EncryptError!Encrypted {
    return session.encryptDeterministic(plaintext, seed, out);
}

/// Decrypts through `decrypt`, in a frame of its own, as a caller of
/// olm's does.
fn decryptFromCaller(session: *Session, message_type: MessageType, bytes: []const u8, out: []u8) DecryptError![]u8 {
    return session.decrypt(message_type, bytes, out);
}

test "a reply and its decryption leave no copy of the keys they derive below their caller" {
    // Seeds of no repeated piece, so that each key searched for is its own.
    var prng = std.Random.DefaultPrng.init(0x6f6c6d);
    const random = prng.random();
    var alice_seed: [outbound_seed_length]u8 = undefined;
    random.bytes(&alice_seed);
    var bob_seed: [ratchet_seed_length]u8 = undefined;
    random.bytes(&bob_seed);

    var pair: Pair = try .init();
    defer pair.deinit();
    const alice = &pair.alice_session;
    alice.deinit();
    alice.* = try createOutboundDeterministic(&pair.alice, pair.bob.curve25519_key.public_key, pair.bob.one_time_keys[0].key_pair.public_key, alice_seed);
    const first = try send(alice, "the first message", 0);
    var bob = try createInbound(&pair.bob, null, first.bytes());
    defer bob.deinit();
    try expectReceived(&bob, &first, "the first message");

    // What Bob's first reply derives and Alice's decryption derives again:
    // the exchange of his new ratchet key with hers, the root key after
    // the old one, the first chain key and the one after it, the message
    // key, and the keys of AES and the MAC. His new ratchet key's secret
    // is `bob_seed`, which his caller holds, so only her decryption is
    // searched for hers.
    const alice_ratchet_secret = alice.sender_chain.ratchet_secret_key;
    const alice_ratchet_key = alice.sender_chain.ratchet_public_key.?;
    const old_root_key = bob.root_key;
    const shared = try x25519.scalarmult(bob_seed, alice_ratchet_key);
    var root_key = bob.root_key;
    var chain_key: ChainKey = .{ .key = undefined, .index = 0 };
    try advanceRoot(&root_key, bob_seed, alice_ratchet_key, &chain_key.key);
    const first_chain_key = chain_key.key;
    const message_key = chain_key.step();
    const keys: cipher.Keys = .derive(&message_key.key, cipher.info.olm);
    const plaintext = "a reply of a few blocks, so that AES encrypts it in a group";
    const secrets = [_][]const u8{ &old_root_key, &shared, &root_key, &first_chain_key, &chain_key.key, &message_key.key, &keys.aes_key, &keys.mac_key, &keys.iv, plaintext, &alice_ratchet_secret };

    var reply: [512]u8 = undefined;
    try stack.expectNoCopyLeft(secrets[0 .. secrets.len - 1], encryptFromCaller, .{ &bob, plaintext, bob_seed, &reply });
    // The call did its work: Bob holds the keys searched for.
    try testing.expectEqualSlices(u8, &root_key, &bob.root_key);
    try testing.expectEqualSlices(u8, &chain_key.key, &bob.sender_chain.chain_key.key);

    var out: [512]u8 = undefined;
    const reply_length = bob.encryptedLength(plaintext.len);
    try stack.expectNoCopyLeft(&secrets, decryptFromCaller, .{ alice, .message, reply[0..reply_length], &out });
    try testing.expectEqualStrings(plaintext, out[0..plaintext.len]);
    try testing.expectEqualSlices(u8, &root_key, &alice.root_key);
}

/// Pickles through `pickle`, in a frame of its own, as a caller of olm's
/// does.
fn pickleFromCaller(session: *const Session, key: []const u8, out: []u8) PickleError![]u8 {
    return session.pickle(key, out);
}

test "a session from vodozemac's pickle derives its ratchet public key when it needs it, leaving no copy of the secret key below its caller" {
    var prng = std.Random.DefaultPrng.init(0x6a736f6e);
    var alice_seed: [outbound_seed_length]u8 = undefined;
    prng.random().bytes(&alice_seed);
    var pair: Pair = try .init();
    defer pair.deinit();
    const alice = &pair.alice_session;
    alice.deinit();
    alice.* = try createOutboundDeterministic(&pair.alice, pair.bob.curve25519_key.public_key, pair.bob.one_time_keys[0].key_pair.public_key, alice_seed);

    const json_key: [json.key_length]u8 = @splat(5);
    var pickled_json: [8192]u8 = undefined;
    var restored = try unpickleJson(&json_key, try alice.pickleJson(&json_key, &pickled_json));
    defer restored.deinit();
    try testing.expectEqual(null, restored.sender_chain.ratchet_public_key);
    const secrets = [_][]const u8{ &restored.sender_chain.ratchet_secret_key, &restored.root_key, &restored.sender_chain.chain_key.key };

    // libolm's pickle derives the key and leaves the session as it was.
    var expected: [8192]u8 = undefined;
    var pickled: [8192]u8 = undefined;
    try stack.expectNoCopyLeft(&secrets, pickleFromCaller, .{ &restored, "key", &pickled });
    try testing.expectEqualStrings(try alice.pickle("key", &expected), pickled[0..alice.pickledLength()]);
    try testing.expectEqual(null, restored.sender_chain.ratchet_public_key);

    // The first message derives it and keeps it.
    const unused_seed: [ratchet_seed_length]u8 = @splat(0);
    var sent: [512]u8 = undefined;
    try stack.expectNoCopyLeft(&secrets, encryptFromCaller, .{ &restored, "the first message", unused_seed, &sent });
    try testing.expectEqual(alice.sender_chain.ratchet_public_key, restored.sender_chain.ratchet_public_key);
    const first = try send(alice, "the first message", 0);
    try testing.expectEqualSlices(u8, first.bytes(), sent[0..first.length]);
}

test "a session carries messages both ways, pre-key messages until the first reply" {
    var pair: Pair = try .init();
    defer pair.deinit();
    const alice = &pair.alice_session;
    const one_time_key = pair.bob.one_time_keys[0].key_pair.public_key;

    const first = try send(alice, "Hello, Bob", 0);
    try testing.expectEqual(.pre_key, first.message_type);
    try testing.expectEqual(alice.encryptedLength(10), first.length);
    var bob = try createInbound(&pair.bob, pair.alice.curve25519_key.public_key, first.bytes());
    defer bob.deinit();
    try testing.expectEqual(alice.id(), bob.id());
    try testing.expect(bob.matchesInbound(null, first.bytes()));
    try testing.expect(bob.matchesInbound(pair.alice.curve25519_key.public_key, first.bytes()));
    try expectReceived(&bob, &first, "Hello, Bob");
    try testing.expect(pair.bob.removeOneTimeKey(one_time_key) != null);

    // Alice keeps sending pre-key messages until Bob answers.
    const second = try send(alice, "Are you there?", 0);
    try testing.expectEqual(.pre_key, second.message_type);
    try expectReceived(&bob, &second, "Are you there?");

    try testing.expectEqual(ratchet_seed_length, bob.encryptRandomLength());
    const reply = try send(&bob, "Hello, Alice", 5);
    try testing.expectEqual(.message, reply.message_type);
    try testing.expectEqual(0, bob.encryptRandomLength());
    try expectReceived(alice, &reply, "Hello, Alice");
    try testing.expectEqual(.message, alice.messageType());

    for (0..4) |round| {
        const a = try send(alice, "ping", @intCast(10 + round));
        try testing.expectEqual(.message, a.message_type);
        try expectReceived(&bob, &a, "ping");
        const b = try send(&bob, "pong", @intCast(20 + round));
        try expectReceived(alice, &b, "pong");
    }
}

test "each reply moves the sender to a new ratchet key" {
    var pair: Pair = try .init();
    defer pair.deinit();
    const alice = &pair.alice_session;
    const first = try send(alice, "one", 0);
    var bob = try createInbound(&pair.bob, null, first.bytes());
    defer bob.deinit();
    try expectReceived(&bob, &first, "one");
    const reply = try send(&bob, "two", 5);
    try expectReceived(alice, &reply, "two");
    try testing.expectEqual(ratchet_seed_length, alice.encryptRandomLength());
    const third = try send(alice, "three", 6);
    try expectReceived(&bob, &third, "three");

    const first_key = message.Message.decode(message.PreKeyMessage.decode(first.bytes()).message.?, cipher.mac_length).ratchet_key.?;
    const third_key = message.Message.decode(third.bytes(), cipher.mac_length).ratchet_key.?;
    try testing.expect(!std.mem.eql(u8, first_key, third_key));
    try testing.expectEqualSlices(u8, &std.crypto.dh.X25519.KeyPair.generateDeterministic(@splat(6)).public_key, third_key);
    try testing.expectEqual(2, bob.receiver_chain_count);
}

test "messages decrypt out of order, each once" {
    var pair: Pair = try .init();
    defer pair.deinit();
    var sent: [5]Sent = undefined;
    const texts = [_][]const u8{ "zero", "one", "two", "three", "four" };
    for (&sent, texts) |*s, text| s.* = try send(&pair.alice_session, text, 0);
    var bob = try createInbound(&pair.bob, null, sent[3].bytes());
    defer bob.deinit();
    for ([_]usize{ 3, 1, 4, 0, 2 }) |i| try expectReceived(&bob, &sent[i], texts[i]);
    try testing.expectEqual(0, bob.skipped_count);
    for (&sent) |*s| try expectRefused(&bob, s);
}

test "a changed MAC is refused and leaves the session as it was" {
    var pair: Pair = try .init();
    defer pair.deinit();
    const first = try send(&pair.alice_session, "first", 0);
    var bob = try createInbound(&pair.bob, null, first.bytes());
    defer bob.deinit();
    var changed = first;
    changed.buffer[changed.length - 1] ^= 1;
    try expectRefused(&bob, &changed);
    const before = bob;
    changed = first;
    // The last byte of the ciphertext, just before the MAC.
    changed.buffer[changed.length - cipher.mac_length - 1] ^= 1;
    try expectRefused(&bob, &changed);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&before), std.mem.asBytes(&bob));
    try expectReceived(&bob, &first, "first");
}

test "a receiver keeps the last 40 skipped keys and skips at most 2000" {
    var pair: Pair = try .init();
    defer pair.deinit();
    const alice = &pair.alice_session;
    const first = try send(alice, "0", 0);
    var bob = try createInbound(&pair.bob, null, first.bytes());
    defer bob.deinit();
    try expectReceived(&bob, &first, "0");

    var sent: [50]Sent = undefined;
    for (&sent) |*s| s.* = try send(alice, "skipped", 0);
    // Index 50 skips 1 to 49; only 10 to 49 are derived and kept.
    try expectReceived(&bob, &sent[49], "skipped");
    try testing.expectEqual(max_skipped_message_keys, bob.skipped_count);
    try testing.expectEqual(10, bob.skipped[0].message_key.index);
    try expectRefused(&bob, &sent[8]);
    try expectReceived(&bob, &sent[9], "skipped");
    try expectReceived(&bob, &sent[48], "skipped");
    try testing.expectEqual(max_skipped_message_keys - 2, bob.skipped_count);

    // Bob's chain is at 51: 2051 is the furthest he will go.
    for (51..2051) |_| _ = try send(alice, "lost", 0);
    const too_far_back = try send(alice, "2051", 0);
    const too_far = try send(alice, "2052", 0);
    try expectRefused(&bob, &too_far);
    try expectReceived(&bob, &too_far_back, "2051");
}

test "chains share forty skipped keys, and the oldest go first" {
    var pair: Pair = try .init();
    defer pair.deinit();
    const alice = &pair.alice_session;
    const first = try send(alice, "first", 0);
    var bob = try createInbound(&pair.bob, null, first.bytes());
    defer bob.deinit();
    try expectReceived(&bob, &first, "first");

    // 29 keys skipped on Alice's first chain, 1 to 29.
    var first_chain: [30]Sent = undefined;
    for (&first_chain) |*m| m.* = try send(alice, "one", 0);
    try expectReceived(&bob, &first_chain[29], "one");
    const reply = try send(&bob, "reply", 5);
    try expectReceived(alice, &reply, "reply");
    // 20 more on her second, 0 to 19, push out the oldest nine.
    var second_chain: [21]Sent = undefined;
    for (&second_chain) |*m| m.* = try send(alice, "two", 6);
    try expectReceived(&bob, &second_chain[20], "two");
    try testing.expectEqual(max_skipped_message_keys, bob.skipped_count);

    try expectRefused(&bob, &first_chain[8]);
    try expectReceived(&bob, &first_chain[9], "one");
    try expectReceived(&bob, &second_chain[0], "two");
    try expectReceived(&bob, &first_chain[28], "one");
}

test "a receiver keeps five chains and forgets the oldest" {
    var pair: Pair = try .init();
    defer pair.deinit();
    const alice = &pair.alice_session;
    const first = try send(alice, "first", 0);
    const late = try send(alice, "late", 0);
    var bob = try createInbound(&pair.bob, null, first.bytes());
    defer bob.deinit();
    try expectReceived(&bob, &first, "first");

    for (0..max_receiver_chains) |round| {
        const reply = try send(&bob, "reply", @intCast(30 + round));
        try expectReceived(alice, &reply, "reply");
        const next = try send(alice, "next", @intCast(40 + round));
        try expectReceived(&bob, &next, "next");
    }
    try testing.expectEqual(max_receiver_chains, bob.receiver_chain_count);
    // The chain of Alice's first two messages is gone, and the skipped key
    // with it.
    try expectRefused(&bob, &late);
}

test "a pre-key message from another session does not match" {
    var pair: Pair = try .init();
    defer pair.deinit();
    const first = try send(&pair.alice_session, "first", 0);
    var bob = try createInbound(&pair.bob, null, first.bytes());
    defer bob.deinit();

    var other = try createOutboundDeterministic(&pair.alice, pair.bob.curve25519_key.public_key, pair.bob.one_time_keys[0].key_pair.public_key, @splat(9));
    defer other.deinit();
    const other_first = try send(&other, "other", 0);
    try testing.expect(!bob.matchesInbound(null, other_first.bytes()));
    try testing.expect(!bob.matchesInbound(pair.bob.curve25519_key.public_key, first.bytes()));

    try testing.expectError(error.BadMessageKeyId, createInbound(&pair.bob, pair.bob.curve25519_key.public_key, first.bytes()));
    _ = pair.bob.removeOneTimeKey(pair.bob.one_time_keys[0].key_pair.public_key);
    try testing.expectError(error.BadMessageKeyId, createInbound(&pair.bob, null, first.bytes()));
    try testing.expectError(error.BadMessageFormat, createInbound(&pair.bob, null, first.bytes()[0..10]));
}

test "a session survives its pickle, skipped keys and all" {
    var pair: Pair = try .init();
    defer pair.deinit();
    const alice = &pair.alice_session;
    var sent: [4]Sent = undefined;
    for (&sent) |*s| s.* = try send(alice, "message", 0);
    var bob = try createInbound(&pair.bob, null, sent[0].bytes());
    defer bob.deinit();
    try expectReceived(&bob, &sent[3], "message");
    const reply = try send(&bob, "reply", 7);
    try expectReceived(alice, &reply, "reply");
    const next = try send(alice, "next", 8);
    try expectReceived(&bob, &next, "next");

    var buffer: [4096]u8 = undefined;
    const pickled = try bob.pickle("secret", &buffer);
    try testing.expectEqual(bob.pickledLength(), pickled.len);
    var copy: [4096]u8 = undefined;
    @memcpy(copy[0..pickled.len], pickled);
    var restored = try unpickle("secret", copy[0..pickled.len]);
    defer restored.deinit();
    var again: [4096]u8 = undefined;
    try testing.expectEqualStrings(pickled, try restored.pickle("secret", &again));
    try testing.expectEqual(bob.id(), restored.id());
    try expectReceived(&restored, &sent[1], "message");
    try expectReceived(&restored, &sent[0], "message");
    try expectReceived(&restored, &sent[2], "message");

    @memcpy(copy[0..pickled.len], pickled);
    try testing.expectError(error.AuthenticationFailed, unpickle("wrong", copy[0..pickled.len]));
    @memcpy(copy[0..pickled.len], pickled);
    try testing.expectError(error.InvalidBase64, unpickle("secret", copy[0 .. pickled.len - 1]));
}

test "a session of version 2 keeps its whole MAC, and a session of the other version refuses its messages" {
    var alice: Account = .generateDeterministic(@splat(1));
    defer alice.deinit();
    var bob: Account = .generateDeterministic(@splat(2));
    defer bob.deinit();
    bob.generateOneTimeKeysDeterministic(&.{@splat(3)});
    const one_time_key = bob.one_time_keys[0].key_pair.public_key;
    var alice_session = try createOutboundDeterministicWithVersion(&alice, bob.curve25519_key.public_key, one_time_key, @splat(4), .v2);
    defer alice_session.deinit();
    var v1_session = try createOutboundDeterministic(&alice, bob.curve25519_key.public_key, one_time_key, @splat(4));
    defer v1_session.deinit();
    try testing.expectEqual(v1_session.encryptedLength(5) + 24, alice_session.encryptedLength(5));

    const first = try send(&alice_session, "Hello", 0);
    // The pre-key message keeps version 1's byte around a message of version 2.
    try testing.expectEqual(3, first.bytes()[0]);
    try testing.expectEqual(.v2, message.Version.of(message.PreKeyMessage.decode(first.bytes()).message.?));

    // A session of version 1 cannot read it, so the one-time key stays.
    var out: [512]u8 = undefined;
    if (createInbound(&bob, alice.curve25519_key.public_key, first.bytes())) |session| {
        var wrong = session;
        defer wrong.deinit();
        try testing.expectError(error.BadMessageVersion, wrong.decrypt(first.message_type, first.bytes(), &out));
    } else |err| try testing.expectEqual(error.BadMessageFormat, err);

    var bob_session = try createInboundWithVersion(&bob, alice.curve25519_key.public_key, first.bytes(), .v2);
    defer bob_session.deinit();
    try expectReceived(&bob_session, &first, "Hello");
    try testing.expect(bob.removeOneTimeKey(one_time_key) != null);

    const reply = try send(&bob_session, "Hi", 5);
    try testing.expectEqual(.message, reply.message_type);
    try testing.expectEqual(4, reply.bytes()[0]);
    try expectReceived(&alice_session, &reply, "Hi");
    // A message of version 1 to a session of version 2 is refused too.
    const v1_message = try send(&v1_session, "Hello", 0);
    try testing.expectError(error.BadMessageVersion, bob_session.decrypt(v1_message.message_type, v1_message.bytes(), &out));

    var pickled: [4096]u8 = undefined;
    try testing.expectError(error.UnsupportedVersion, alice_session.pickle("key", &pickled));
}

test "a pre-key message of version 1 makes no session of version 2 when it is short, and one that refuses it otherwise" {
    var alice: Account = .generateDeterministic(@splat(1));
    defer alice.deinit();
    var bob: Account = .generateDeterministic(@splat(2));
    defer bob.deinit();
    bob.generateOneTimeKeysDeterministic(&.{@splat(3)});
    var v1_session = try createOutboundDeterministic(&alice, bob.curve25519_key.public_key, bob.one_time_keys[0].key_pair.public_key, @splat(4));
    defer v1_session.deinit();

    // Version 2's MAC is 32 bytes, so cutting it from a message of one block
    // cuts into the ratchet key.
    const short = try send(&v1_session, "Hello", 0);
    try testing.expectError(error.BadMessageFormat, createInboundWithVersion(&bob, alice.curve25519_key.public_key, short.bytes(), .v2));

    const long = try send(&v1_session, "a plaintext of thirty-two bytes!", 1);
    var bob_session = try createInboundWithVersion(&bob, alice.curve25519_key.public_key, long.bytes(), .v2);
    defer bob_session.deinit();
    var out: [512]u8 = undefined;
    try testing.expectError(error.BadMessageVersion, bob_session.decrypt(long.message_type, long.bytes(), &out));
}

/// The exchange that the pickler of vodozemac's vectors also runs
/// (`.audit/probes/olm-vodozemac/pickler`): Alice sends a0 to a2, and Bob's
/// session starts from a2; Bob sends b0 to b2, and Alice reads b2 and b0;
/// Alice sends c0 to c4, and Bob reads c4 and c1; Bob sends d0 to d2, and
/// Alice reads d2. Each side is left with two receiver chains, each with
/// keys skipped, Alice with no sender chain and Bob with one. The three
/// new chains take their ratchet keys from `seeds`, Bob's, Alice's and
/// Bob's again.
const Exchange = struct {
    alice_account: Account,
    bob_account: Account,
    alice: Session,
    bob: Session,
    a: [3]Sent = undefined,
    b: [3]Sent = undefined,
    c: [5]Sent = undefined,
    d: [3]Sent = undefined,

    /// The accounts and Alice's new session of `Pair`.
    fn init(version: message.Version) !Exchange {
        var exchange: Exchange = .{
            .alice_account = .generateDeterministic(@splat(1)),
            .bob_account = .generateDeterministic(@splat(2)),
            .alice = undefined,
            .bob = undefined,
        };
        exchange.bob_account.generateOneTimeKeysDeterministic(&.{@splat(3)});
        exchange.alice = try createOutboundDeterministicWithVersion(
            &exchange.alice_account,
            exchange.bob_account.curve25519_key.public_key,
            exchange.bob_account.one_time_keys[0].key_pair.public_key,
            @splat(4),
            version,
        );
        return exchange;
    }

    fn run(exchange: *Exchange, seeds: [3][32]u8) !void {
        const alice = &exchange.alice;
        for (&exchange.a, 0..) |*m, i| m.* = try sendSeeded(alice, &.{ 'a', '0' + @as(u8, @intCast(i)) }, @splat(0));
        exchange.bob = try createInboundWithVersion(&exchange.bob_account, exchange.alice_account.curve25519_key.public_key, exchange.a[2].bytes(), alice.version);
        const bob = &exchange.bob;
        try expectReceived(bob, &exchange.a[2], "a2");
        for (&exchange.b, 0..) |*m, i| m.* = try sendSeeded(bob, &.{ 'b', '0' + @as(u8, @intCast(i)) }, seeds[0]);
        try expectReceived(alice, &exchange.b[2], "b2");
        try expectReceived(alice, &exchange.b[0], "b0");
        for (&exchange.c, 0..) |*m, i| m.* = try sendSeeded(alice, &.{ 'c', '0' + @as(u8, @intCast(i)) }, seeds[1]);
        try expectReceived(bob, &exchange.c[4], "c4");
        try expectReceived(bob, &exchange.c[1], "c1");
        for (&exchange.d, 0..) |*m, i| m.* = try sendSeeded(bob, &.{ 'd', '0' + @as(u8, @intCast(i)) }, seeds[2]);
        try expectReceived(alice, &exchange.d[2], "d2");
    }

    /// The messages not read: to Bob a0, a1, c0, c2 and c3, and to Alice
    /// b1, d0 and d1.
    fn expectWithheldReceived(exchange: *const Exchange, alice: *Session, bob: *Session) !void {
        for ([_]*const Sent{ &exchange.a[0], &exchange.a[1], &exchange.c[0], &exchange.c[2], &exchange.c[3] }, [_][]const u8{ "a0", "a1", "c0", "c2", "c3" }) |m, text|
            try expectReceived(bob, m, text);
        for ([_]*const Sent{ &exchange.b[1], &exchange.d[0], &exchange.d[1] }, [_][]const u8{ "b1", "d0", "d1" }) |m, text|
            try expectReceived(alice, m, text);
    }

    fn deinit(exchange: *Exchange) void {
        exchange.alice_account.deinit();
        exchange.bob_account.deinit();
        exchange.alice.deinit();
        exchange.bob.deinit();
    }
};

fn sendSeeded(session: *Session, plaintext: []const u8, seed: [ratchet_seed_length]u8) !Sent {
    var sent: Sent = .{};
    const encrypted = try session.encryptDeterministic(plaintext, seed, &sent.buffer);
    sent.message_type = encrypted.message_type;
    sent.length = encrypted.bytes.len;
    return sent;
}

/// The three ratchet keys of an exchange that vodozemac drew, in base64.
fn decodeSeeds(encoded: [3][]const u8) ![3][32]u8 {
    var seeds: [3][32]u8 = undefined;
    for (&seeds, encoded) |*seed, e| _ = try base64.decode(seed, e);
    return seeds;
}

const vodozemac = @import("pickle/vectors.zig");

/// `session`'s pickle in vodozemac's format is `expected`, and reading
/// `expected` gives a session whose pickle is `expected` again, which it
/// returns.
fn expectPickleJson(session: *const Session, expected: []const u8) !Session {
    var buffer: [8192]u8 = undefined;
    try testing.expectEqual(expected.len, session.pickledJsonLength());
    try testing.expectEqualStrings(expected, try session.pickleJson(&vodozemac.key, &buffer));
    return expectUnpickleJson(expected);
}

/// Reads `pickled`, a pickle in vodozemac's format, and shows that the
/// session read writes it back unchanged.
fn expectUnpickleJson(pickled: []const u8) !Session {
    var copy: [8192]u8 = undefined;
    @memcpy(copy[0..pickled.len], pickled);
    var restored = try unpickleJson(&vodozemac.key, copy[0..pickled.len]);
    errdefer restored.deinit();
    var buffer: [8192]u8 = undefined;
    try testing.expectEqualStrings(pickled, try restored.pickleJson(&vodozemac.key, &buffer));
    return restored;
}

/// A message of vodozemac's vectors.
fn sentOf(m: vodozemac.Message) !Sent {
    var sent: Sent = .{ .message_type = @fromBackingInt(@intCast(m.message_type)) };
    sent.length = (try base64.decode(&sent.buffer, m.bytes)).len;
    return sent;
}

test "sessions pickle in vodozemac's format as vodozemac does, byte for byte, after an exchange that leaves two chains on each side" {
    for ([_]message.Version{ .v1, .v2 }, [_]vodozemac.Exchange{ vodozemac.exchange_v1, vodozemac.exchange_v2 }) |version, expected| {
        var exchange: Exchange = try .init(version);
        defer exchange.deinit();
        // vodozemac read Alice's new session and wrote it back unchanged.
        var start = try expectPickleJson(&exchange.alice, expected.start);
        start.deinit();

        try exchange.run(try decodeSeeds(expected.seeds));
        try testing.expectEqual(3, exchange.alice.ratchet_count);
        try testing.expectEqual(null, exchange.alice.parent_ratchet_key);
        try testing.expectEqual(3, exchange.bob.ratchet_count);
        try testing.expectEqual(exchange.bob.receiver_chains[0].ratchet_key, exchange.bob.parent_ratchet_key);
        var alice = try expectPickleJson(&exchange.alice, expected.alice);
        defer alice.deinit();
        var bob = try expectPickleJson(&exchange.bob, expected.bob);
        defer bob.deinit();
        try testing.expectEqual(version, alice.version);

        // The sessions read back decrypt what was not read, and go on as
        // the originals do.
        try exchange.expectWithheldReceived(&alice, &bob);
        const ours = try send(&exchange.bob, "e0", 0);
        const theirs = try send(&bob, "e0", 0);
        try testing.expectEqualSlices(u8, ours.bytes(), theirs.bytes());
        const reply = try send(&alice, "f0", 9);
        try expectReceived(&bob, &reply, "f0");
        try testing.expectEqual(4, alice.ratchet_count);
        try testing.expectEqual(4, bob.ratchet_count);
        try testing.expectEqual(4, bob.receiver_chains[0].ratchet_count);
    }
}

test "a session from libolm's pickle pickles in vodozemac's format as vodozemac's from_libolm_pickle makes it" {
    var exchange: Exchange = try .init(.v1);
    defer exchange.deinit();
    try exchange.run(try decodeSeeds(vodozemac.exchange_v1.seeds));
    var buffer: [8192]u8 = undefined;
    var alice_from_libolm = try unpickle(vodozemac.libolm_key, try exchange.alice.pickle(vodozemac.libolm_key, &buffer));
    defer alice_from_libolm.deinit();
    var bob_from_libolm = try unpickle(vodozemac.libolm_key, try exchange.bob.pickle(vodozemac.libolm_key, &buffer));
    defer bob_from_libolm.deinit();
    try testing.expectEqual(null, bob_from_libolm.ratchet_count);
    try testing.expectEqual(null, bob_from_libolm.receiver_chains[1].ratchet_count);

    // vodozemac lists the chains, and each chain's skipped keys, in
    // libolm's order, the newest first.
    var alice = try expectPickleJson(&alice_from_libolm, vodozemac.exchange_v1_alice_from_libolm);
    defer alice.deinit();
    var bob = try expectPickleJson(&bob_from_libolm, vodozemac.exchange_v1_bob_from_libolm);
    defer bob.deinit();

    // Read back, Alice's ratchet stands on the first of the chains, the
    // newest: she reads what was not read and starts her next chain from
    // the right one.
    try testing.expectEqual(2, alice.libolm_chain_count);
    try testing.expectEqualSlices(u8, &alice_from_libolm.receiver_chains[0].ratchet_key, &alice.receiver_chains[0].ratchet_key);
    try exchange.expectWithheldReceived(&alice, &bob);
    const next = try send(&alice, "next", 9);
    try expectReceived(&bob, &next, "next");
    const reply = try send(&bob, "reply", 10);
    try expectReceived(&alice, &reply, "reply");
    try testing.expectEqual(null, alice.ratchet_count);
    try testing.expectEqual(null, bob.receiver_chains[0].ratchet_count);
}

test "vodozemac's pickle keeps libolm's chains first as new chains come, and this session drops the oldest" {
    var exchange: Exchange = try .init(.v1);
    defer exchange.deinit();
    try exchange.run(try decodeSeeds(vodozemac.exchange_v1.seeds));
    var buffer: [8192]u8 = undefined;
    var bob = try unpickle(vodozemac.libolm_key, try exchange.bob.pickle(vodozemac.libolm_key, &buffer));
    defer bob.deinit();
    const a1 = bob.receiver_chains[0].ratchet_key;
    const a0 = bob.receiver_chains[1].ratchet_key;

    // Three new chains of Alice's, each after a reply of Bob's.
    var new_chains: [4][32]u8 = undefined;
    for (&new_chains, 0..) |*key, round| {
        const reply = try send(&bob, "reply", @intCast(20 + round));
        try expectReceived(&exchange.alice, &reply, "reply");
        const next = try send(&exchange.alice, "next", @intCast(30 + round));
        try expectReceived(&bob, &next, "next");
        key.* = bob.receiver_chains[0].ratchet_key;
        if (round == 2) {
            var storage: JsonStorage = undefined;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&storage));
            var pickled = bob.jsonPickle(&storage);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&pickled));
            const chains = pickled.receiving_chains.inner.list.items;
            for ([_][32]u8{ a1, a0, new_chains[0], new_chains[1], new_chains[2] }, chains) |expected, *chain|
                try testing.expectEqualSlices(u8, &expected, &chain.ratchet_key.bytes);
        }
    }
    // A sixth chain drops A0, the oldest, as libolm does; vodozemac drops
    // the first in its order, A1.
    var storage: JsonStorage = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&storage));
    var pickled = bob.jsonPickle(&storage);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pickled));
    const chains = pickled.receiving_chains.inner.list.items;
    try testing.expectEqual(1, bob.libolm_chain_count);
    for ([_][32]u8{ a1, new_chains[0], new_chains[1], new_chains[2], new_chains[3] }, chains) |expected, *chain|
        try testing.expectEqualSlices(u8, &expected, &chain.ratchet_key.bytes);
}

test "sessions vodozemac made read here, decrypt what vodozemac sent, and pickle back to its bytes" {
    for ([_]vodozemac.Native{ vodozemac.native_v1, vodozemac.native_v2 }, [_]message.Version{ .v1, .v2 }) |native, version| {
        var alice = try expectUnpickleJson(native.alice);
        defer alice.deinit();
        var bob = try expectUnpickleJson(native.bob);
        defer bob.deinit();
        try testing.expectEqual(version, bob.version);
        var encoded: [base64.encodedLength(32)]u8 = undefined;
        try testing.expectEqualStrings(native.id, base64.encode(&encoded, &alice.id()));
        try testing.expectEqual(alice.id(), bob.id());

        for (native.to_bob, [_][]const u8{ "a0", "a1", "c0", "c2", "c3" }) |m, text| try expectReceived(&bob, &try sentOf(m), text);
        for (native.to_alice, [_][]const u8{ "b1", "d0", "d1" }) |m, text| try expectReceived(&alice, &try sentOf(m), text);
        const next = try sentOf(native.next);
        const ours = try send(&bob, "e0", 0);
        try testing.expectEqual(next.message_type, ours.message_type);
        try testing.expectEqualSlices(u8, next.bytes(), ours.bytes());
        try expectReceived(&alice, &ours, "e0");
        const reply = try send(&alice, "f0", 9);
        try expectReceived(&bob, &reply, "f0");
        try expectRefused(&bob, &reply);
    }
}

/// `p` in JSON, with each of `edits`, a pair of the text to find once and
/// the text to put in its place, made in turn.
fn editedJson(p: *const JsonPickle, edits: []const [2][]const u8, out: []u8) ![]u8 {
    var w: std.Io.Writer = .fixed(out);
    try json.write(p.*, &w);
    var len = w.buffered().len;
    var scratch: [16384]u8 = undefined;
    for (edits) |edit| {
        const text = out[0..len];
        const at = std.mem.find(u8, text, edit[0]) orelse return error.TestUnexpectedResult;
        const edited = try std.mem.print(&scratch, "{s}{s}{s}", .{ text[0..at], edit[1], text[at + edit[0].len ..] });
        @memcpy(out[0..edited.len], edited);
        len = edited.len;
    }
    return out[0..len];
}

/// `raw` with the items of the list between the first `start` and the
/// `end` after it written twice.
fn doubleList(raw: []const u8, start: []const u8, end: []const u8, out: []u8) []const u8 {
    const from = std.mem.find(u8, raw, start).? + start.len;
    const to = std.mem.findPos(u8, raw, from, end).?;
    return std.mem.print(out, "{s}{s},{s}", .{ raw[0..to], raw[from..to], raw[to..] }) catch unreachable;
}

fn parseJson(raw: []const u8) (json.Error || error{IndexOutOfRange})!Session {
    var scratch: [json_scratch_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &scratch);
    var fba: std.heap.FixedBufferAllocator = .init(&scratch);
    var p = try json.parse(JsonPickle, fba.allocator(), raw);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&p));
    return fromJsonPickle(&p);
}

/// A mirror of `session`'s pickle whose lists have room for as many items
/// as vodozemac's pickle holds, read back from its JSON into `scratch`, for
/// a test that adds to them.
fn roomyJsonPickle(session: *const Session, scratch: *[json_scratch_length]u8) !JsonPickle {
    var storage: JsonStorage = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&storage));
    var out: [16384]u8 = undefined;
    defer std.crypto.secureZero(u8, &out);
    var w: std.Io.Writer = .fixed(&out);
    try json.write(session.jsonPickle(&storage), &w);
    var fba: std.heap.FixedBufferAllocator = .init(scratch);
    return json.parse(JsonPickle, fba.allocator(), w.buffered());
}

test "a pickle in vodozemac's format reads serde's defaults, and refuses what serde refuses or this session cannot hold" {
    var exchange: Exchange = try .init(.v1);
    defer exchange.deinit();
    try exchange.run(try decodeSeeds(vodozemac.exchange_v1.seeds));
    var bob_storage: JsonStorage = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&bob_storage));
    var bob_pickle = exchange.bob.jsonPickle(&bob_storage);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&bob_pickle));
    var alice_storage: JsonStorage = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&alice_storage));
    var alice_pickle = exchange.alice.jsonPickle(&alice_storage);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&alice_pickle));
    var out: [16384]u8 = undefined;

    // serde's defaults: no parent, no counts and no config; and `type` may
    // come last.
    var defaults = try parseJson(try editedJson(&bob_pickle, &.{
        .{ "\"type\":\"active\",", "" },
        .{ "\"symmetric_key_ratchet\"", "\"type\":\"active\",\"symmetric_key_ratchet\"" },
        .{ "\"ratchet_count\":{\"Known\":3},", "" },
        .{ ",\"ratchet_count\":{\"Known\":0}", "" },
        .{ ",\"config\":{\"version\":\"V1\"}", "" },
    }, &out));
    defer defaults.deinit();
    try testing.expectEqual(null, defaults.ratchet_count);
    try testing.expectEqual(null, defaults.receiver_chains[1].ratchet_count);
    try testing.expectEqual(2, defaults.receiver_chains[0].ratchet_count);
    try testing.expectEqual(.v1, defaults.version);
    var no_parent = try parseJson(try editedJson(&bob_pickle, &.{.{ "\"parent_ratchet_key\":[", "\"parent_ratchet_key\":null,\"unknown_field\":[" }}, &out));
    defer no_parent.deinit();
    try testing.expectEqual(null, no_parent.parent_ratchet_key);
    var unknown = try parseJson(try editedJson(&bob_pickle, &.{.{ "{\"Known\":3}", "{\"Unknown\":null}" }}, &out));
    defer unknown.deinit();
    try testing.expectEqual(null, unknown.ratchet_count);

    // What serde refuses.
    for ([_][2][]const u8{
        .{ "{\"Known\":3}", "\"Unknown\"" },
        .{ "{\"Known\":3}", "{\"Unknown\":0}" },
        .{ "{\"Known\":3}", "{\"Known\":-1}" },
        .{ "{\"Known\":3}", "{\"Known\":3,\"Unknown\":null}" },
        .{ "{\"Known\":3}", "{\"Sometimes\":3}" },
        .{ "\"type\":\"active\"", "\"type\":\"passive\"" },
        .{ "\"type\":\"active\",", "" },
        .{ "\"type\":\"active\"", "\"type\":\"inactive\"" },
        .{ "\"symmetric_key_ratchet\"", "\"other_key_ratchet\"" },
        .{ "\"V1\"", "\"V3\"" },
        .{ "\"inner\":[{", "\"inner\":{" },
    }) |edit| try testing.expectError(error.CorruptedPickle, parseJson(try editedJson(&bob_pickle, &.{edit}, &out)));
    try testing.expectError(error.CorruptedPickle, parseJson(try editedJson(&alice_pickle, &.{.{ "\"type\":\"inactive\"", "\"type\":\"active\"" }}, &out)));

    // More than vodozemac's five chains, or forty keys on a chain. Five
    // chains fill the room that `unpickleJson` gives them.
    var scratch: [json_scratch_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &scratch);
    var p = try roomyJsonPickle(&exchange.bob, &scratch);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&p));
    const chains = &p.receiving_chains.inner.list;
    for (0..3) |_| chains.appendAssumeCapacity(chains.items[0]);
    const keys = &chains.items[0].skipped_message_keys.inner.list;
    while (keys.items.len < max_skipped_message_keys) keys.appendAssumeCapacity(keys.items[0]);
    const full = try editedJson(&p, &.{}, &out);
    var held = try parseJson(full);
    held.deinit();
    var doubled: [32768]u8 = undefined;
    try testing.expectError(error.CorruptedPickle, parseJson(doubleList(full, "\"receiving_chains\":{\"inner\":[", "]},\"config\"", &doubled)));
    try testing.expectError(error.CorruptedPickle, parseJson(doubleList(full, "\"skipped_message_keys\":{\"inner\":[", "]},\"ratchet_count\"", &doubled)));

    // Indexes past 32 bits. A change to an item of a list changes every
    // copy of the mirror, so each starts from a mirror of its own.
    p = try roomyJsonPickle(&exchange.bob, &scratch);
    p.receiving_chains.inner.list.items[1].hkdf_ratchet.index = .{ .value = 1 << 32 };
    try testing.expectError(error.IndexOutOfRange, fromJsonPickle(&p));
    p = try roomyJsonPickle(&exchange.bob, &scratch);
    p.receiving_chains.inner.list.items[1].skipped_message_keys.inner.list.items[0].index = .{ .value = 1 << 32 };
    try testing.expectError(error.IndexOutOfRange, fromJsonPickle(&p));
    p = bob_pickle;
    p.sending_ratchet.active.symmetric_key_ratchet.index = .{ .value = 1 << 32 };
    try testing.expectError(error.IndexOutOfRange, fromJsonPickle(&p));

    // An inactive ratchet that stands on no chain, or on one in the middle.
    p = alice_pickle;
    p.sending_ratchet.inactive.ratchet_key = .{ .bytes = @splat(7) };
    try testing.expectError(error.CorruptedPickle, fromJsonPickle(&p));
    p.receiving_chains.inner.list.clearRetainingCapacity();
    try testing.expectError(error.CorruptedPickle, fromJsonPickle(&p));
    p = try roomyJsonPickle(&exchange.alice, &scratch);
    p.receiving_chains.inner.list.appendAssumeCapacity(p.receiving_chains.inner.list.items[0]);
    p.receiving_chains.inner.list.items[2].ratchet_key = .{ .bytes = @splat(8) };
    try testing.expectError(error.CorruptedPickle, fromJsonPickle(&p));

    // A session with no chain at all has no form in vodozemac's pickle.
    var buffer: [8192]u8 = undefined;
    try testing.expectError(error.NoChain, empty.pickleJson(&vodozemac.key, &buffer));
    try testing.expectError(error.NoSpaceLeft, exchange.bob.pickleJson(&vodozemac.key, buffer[0 .. exchange.bob.pickledJsonLength() - 1]));
    const sealed = try exchange.bob.pickleJson(&vodozemac.key, &buffer);
    try testing.expectError(error.AuthenticationFailed, unpickleJson(&@as([json.key_length]u8, @splat(1)), sealed));
}

test "of more than forty skipped keys in vodozemac's pickle, a session keeps the newest" {
    var exchange: Exchange = try .init(.v1);
    defer exchange.deinit();
    try exchange.run(try decodeSeeds(vodozemac.exchange_v1.seeds));
    var scratch: [json_scratch_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &scratch);
    var p = try roomyJsonPickle(&exchange.bob, &scratch);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&p));
    // 30 keys on each of Bob's chains, A0 then A1, the oldest first.
    for (p.receiving_chains.inner.list.items[0..2]) |*chain| {
        const keys = &chain.skipped_message_keys.inner.list;
        keys.clearRetainingCapacity();
        chain.hkdf_ratchet.index = .{ .value = 40 };
        for (0..30) |i| keys.appendAssumeCapacity(.of(@splat(@intCast(i)), @intCast(i)));
    }
    var bob = try fromJsonPickle(&p);
    defer bob.deinit();
    try testing.expectEqual(max_skipped_message_keys, bob.skipped_count);
    // The last ten of A0's, then all of A1's.
    try testing.expectEqual(1, bob.skipped[0].chain);
    try testing.expectEqual(20, bob.skipped[0].message_key.index);
    try testing.expectEqual(0, bob.skipped[10].chain);
    try testing.expectEqual(0, bob.skipped[10].message_key.index);
    var storage: JsonStorage = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&storage));
    var again = bob.jsonPickle(&storage);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&again));
    const chains = again.receiving_chains.inner.list.items;
    try testing.expectEqual(10, chains[0].skipped_message_keys.inner.list.items.len);
    try testing.expectEqual(30, chains[1].skipped_message_keys.inner.list.items.len);
}
