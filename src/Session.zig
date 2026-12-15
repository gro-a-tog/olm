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
//! The pickle is libolm's, version 1.
//!
//! A session has a fixed size and allocates nothing.

const std = @import("std");
const x25519 = @import("crypto/x25519.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;
const Account = @import("Account.zig");
const cipher = @import("cipher.zig");
const message = @import("message.zig");
const pickling = @import("pickle.zig");
const HmacSha256 = @import("crypto/hmac.zig").HmacSha256;
const HkdfSha256 = @import("crypto/hmac.zig").HkdfSha256;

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
has_sender_chain: bool,
sender_chain: SenderChain,
receiver_chain_count: u8,
/// The newest first.
receiver_chains: [max_receiver_chains]ReceiverChain,
skipped_count: u8,
/// Keys of messages skipped on any chain, the oldest first.
skipped: [max_skipped_message_keys]SkippedKey,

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
    ratchet_key: x25519.KeyPair,
    chain_key: ChainKey,
};

pub const ReceiverChain = struct {
    ratchet_key: [32]u8,
    chain_key: ChainKey,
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
}

/// A session that has not been started, as `olm_session` makes one.
pub const empty: Session = std.mem.zeroes(Session);

pub fn deinit(session: *Session) void {
    std.crypto.secureZero(u8, std.mem.asBytes(session));
}

pub const CreateError = error{
    /// A key is a point of small order, which would leave the shared
    /// secret known to anyone. libolm does not check.
    IdentityElement,
};

/// Starts a session with the owner of `their_identity_key`, using one of
/// their one-time keys, from `outbound_seed_length` random bytes, as
/// libolm's `olm_create_outbound_session` does: of version `v1`.
pub fn createOutboundDeterministic(
    account: *const Account,
    their_identity_key: [32]u8,
    their_one_time_key: [32]u8,
    seed: [outbound_seed_length]u8,
) CreateError!Session {
    return createOutboundDeterministicWithVersion(account, their_identity_key, their_one_time_key, seed, .v1);
}

/// `createOutboundDeterministic` for a session of `version`.
pub fn createOutboundDeterministicWithVersion(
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
    HkdfSha256.derive(&derived, "", &secret, root_info);
    session.root_key = derived[0..32].*;
    session.has_sender_chain = true;
    session.sender_chain = .{ .ratchet_key = ratchet_key, .chain_key = .{ .key = derived[32..64].*, .index = 0 } };
    return session;
}

/// `createOutboundDeterministic` with random bytes from `io`.
pub fn createOutbound(
    io: std.Io,
    account: *const Account,
    their_identity_key: [32]u8,
    their_one_time_key: [32]u8,
) CreateError!Session {
    var seed: [outbound_seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    io.random(&seed);
    return createOutboundDeterministic(account, their_identity_key, their_one_time_key, seed);
}

/// `createOutboundDeterministicWithVersion` with random bytes from `io`.
pub fn createOutboundWithVersion(
    io: std.Io,
    account: *const Account,
    their_identity_key: [32]u8,
    their_one_time_key: [32]u8,
    version: message.Version,
) CreateError!Session {
    var seed: [outbound_seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    io.random(&seed);
    return createOutboundDeterministicWithVersion(account, their_identity_key, their_one_time_key, seed, version);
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
pub fn createInbound(
    account: *const Account,
    their_identity_key: ?[32]u8,
    pre_key_message: []const u8,
) CreateInboundError!Session {
    return createInboundWithVersion(account, their_identity_key, pre_key_message, .v1);
}

/// `createInbound` for a session of `version`. A pre-key message of the
/// other version fails in one of two ways. If the message inside it is too
/// short to hold a ratchet key once `version`'s MAC is cut from its end, as
/// a short message of version 1 read as version 2 is, this returns
/// `error.BadMessageFormat`. Otherwise it makes a session that cannot
/// decrypt the message, and `decrypt` returns `error.BadMessageVersion`.
/// Either way, a caller that removes the one-time key only once the message
/// decrypts keeps the key.
pub fn createInboundWithVersion(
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
    HkdfSha256.derive(&derived, "", &secret, root_info);
    session.root_key = derived[0..32].*;
    session.receiver_chain_count = 1;
    session.receiver_chains[0].ratchet_key = their_ratchet_key[0..32].*;
    session.receiver_chains[0].chain_key = .{ .key = derived[32..64].*, .index = 0 };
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
pub fn encryptDeterministic(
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
        session.sender_chain = .{ .ratchet_key = ratchet_key, .chain_key = .{ .key = chain_key, .index = 0 } };
        session.has_sender_chain = true;
    }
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
    const ciphertext = message.Message.encode(body, session.version.toByte(), message_key.index, &session.sender_chain.ratchet_key.public_key, ciphertext_length);
    keys.encrypt(ciphertext, plaintext);
    const authenticated = body[0 .. body_length - mac_length];
    const mac = keys.authenticateFull(authenticated);
    @memcpy(body[authenticated.len..][0..mac_length], mac[0..mac_length]);
    return .{ .message_type = session.messageType(), .bytes = out[0..length] };
}

/// `encryptDeterministic` with random bytes from `io` when they are needed.
pub fn encrypt(session: *Session, io: std.Io, plaintext: []const u8, out: []u8) EncryptError!Encrypted {
    var seed: [ratchet_seed_length]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &seed);
    if (!session.has_sender_chain) io.random(&seed);
    return session.encryptDeterministic(plaintext, seed, out);
}

/// Derives a new root key and chain key from the root key and a Diffie-
/// Hellman exchange of ratchet keys, the specification's "advancing the
/// root key".
fn advanceRoot(root_key: *[32]u8, our_secret: [32]u8, their_public: [32]u8, chain_key: *[32]u8) CreateError!void {
    var shared = try x25519.scalarmult(our_secret, their_public);
    defer std.crypto.secureZero(u8, &shared);
    var derived: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &derived);
    HkdfSha256.derive(&derived, root_key, &shared, ratchet_info);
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
pub fn decrypt(session: *Session, message_type: MessageType, bytes: []const u8, out: []u8) DecryptError![]u8 {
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
        if (!keys.isAuthenticOfLength(sealed.authenticated, sealed.mac)) return error.AuthenticationFailed;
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
    advanceRoot(&root_key, session.sender_chain.ratchet_key.secret_key, their_ratchet_key, &chain_key) catch
        return error.AuthenticationFailed;
    var found = findAhead(.{ .key = chain_key, .index = 0 }, counter);
    defer found.deinit();
    const n = try sealed.open(&found.message_key.key, out);

    // The new chain goes first; the oldest goes, with its skipped keys,
    // when there are too many.
    if (session.receiver_chain_count == max_receiver_chains) {
        const oldest = max_receiver_chains - 1;
        var i: usize = session.skipped_count;
        while (i > 0) {
            i -= 1;
            if (session.skipped[i].chain == oldest) session.removeSkipped(i);
        }
        std.crypto.secureZero(u8, std.mem.asBytes(&session.receiver_chains[oldest]));
    } else {
        session.receiver_chain_count += 1;
    }
    for (session.skipped[0..session.skipped_count]) |*skipped| skipped.chain += 1;
    const chains = session.receiver_chains[0..session.receiver_chain_count];
    std.mem.copyBackwards(ReceiverChain, chains[1..], chains[0 .. chains.len - 1]);
    chains[0] = .{ .ratchet_key = their_ratchet_key, .chain_key = found.chain_key };
    for (found.skipped[0..found.skipped_count]) |key| session.pushSkipped(key, 0);
    session.root_key = root_key;
    // The next message of ours starts a new chain with a new ratchet key.
    std.crypto.secureZero(u8, std.mem.asBytes(&session.sender_chain));
    session.has_sender_chain = false;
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
pub fn writePickle(session: *const Session, w: *pickling.Writer) void {
    w.writeU32(pickle_version);
    w.writeBool(session.has_received_message);
    w.writeBytes(&session.alice_identity_key);
    w.writeBytes(&session.alice_base_key);
    w.writeBytes(&session.bob_one_time_key);
    w.writeBytes(&session.root_key);
    w.writeU32(@intFromBool(session.has_sender_chain));
    if (session.has_sender_chain) {
        w.writeBytes(&session.sender_chain.ratchet_key.public_key);
        w.writeBytes(&session.sender_chain.ratchet_key.secret_key);
        w.writeBytes(&session.sender_chain.chain_key.key);
        w.writeU32(session.sender_chain.chain_key.index);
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
pub fn readPickle(r: *pickling.Reader) pickling.Error!Session {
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
            .ratchet_key = .{ .public_key = try r.readArray(32), .secret_key = try r.readArray(32) },
            .chain_key = .{ .key = try r.readArray(32), .index = try r.readU32() },
        };
        session.has_sender_chain = true;
    }
    count = try r.readU32();
    while (count > 0 and !r.isAtEnd()) : (count -= 1) {
        const chain: ReceiverChain = .{
            .ratchet_key = try r.readArray(32),
            .chain_key = .{ .key = try r.readArray(32), .index = try r.readU32() },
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
pub fn pickle(session: *const Session, key: []const u8, out: []u8) PickleError![]u8 {
    if (session.version != .v1) return error.UnsupportedVersion;
    const raw_length = session.rawPickleLength();
    if (out.len < pickling.encodedLength(raw_length)) return error.NoSpaceLeft;
    var w: pickling.Writer = .fixed(out[pickling.rawOffset(raw_length)..][0..raw_length]);
    session.writePickle(&w);
    return pickling.seal(key, out, raw_length);
}

pub const UnpickleError = pickling.Error || pickling.DecryptError;

/// Reads a session from a pickle encrypted under `key`. Decrypts `pickled`
/// in place, so its bytes are lost.
pub fn unpickle(key: []const u8, pickled: []u8) UnpickleError!Session {
    return unpickleMode(key, pickled, .strict);
}

pub fn unpickleMode(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!Session {
    const raw = try pickling.open(key, pickled, mode);
    defer std.crypto.secureZero(u8, raw);
    var r: pickling.Reader = .fixed(raw);
    var session = try readPickle(&r);
    errdefer session.deinit();
    try r.finish();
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
