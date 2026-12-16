//! libolm's C API, as its last release, 3.2.16, has it: the same function
//! names, arguments, errors and formats, over this library, so that a
//! program built on libolm runs on this one unchanged. The headers are in
//! `include/olm/`. This file is the root of the shared and static
//! libraries; Zig programs use `root.zig` and see none of it.
//!
//! Each object lives in memory its caller provides, `olm_account_size()`
//! bytes for an account, and keeps the error of its last failed call. A
//! function that fails returns `olm_error()`, the largest `size_t`. Keys,
//! messages and pickles cross the API in base64: input is decoded in place
//! and as laxly as libolm decodes it, and output is written raw at the end
//! of the caller's buffer and encoded in place from its start, as libolm
//! does.
//!
//! The exports are written as Zig's own libc writes its functions
//! (lib/c/string.zig): Zig types for C's, a pointer and a length made into
//! a slice at the edge, and the library's errors turned into libolm's codes
//! in one switch for each kind of call. `sas.h` and `pk.h` are here too:
//! the short authentication string, and PK encryption and signing.
//!
//! A call that holds a secret by value, a key pair or a session that it
//! makes or the random bytes it copies, holds it in its own frame, above
//! the stack that the library's calls overwrite after them. So each such
//! call does its work in a frame of its own and overwrites the stack after
//! it (`crypto/stack.zig`), as the library's public calls do. The calls of
//! the library that it makes there are the forms that leave the stack to
//! it, each type's `With(.caller)`, so that it overwrites the stack once,
//! after all of its work. A test searches the stack below each call that
//! handles a secret for any copy of it.
//!
//! base64 here leaves the stack to the call that runs it. It handles a
//! secret, a session key or an exported key, only within a call that
//! overwrites the stack after it; elsewhere it decodes messages,
//! signatures and public keys, and encodes what the call returns.

// zlinter-disable function_naming no_name_prefix no_c_outside_ffi - libolm's C ABI, whose names are libolm's and whose objects are memory the caller passes untyped

const std = @import("std");
const x25519 = @import("crypto/x25519.zig").With(.caller);
const ed25519 = @import("crypto/ed25519.zig").With(.caller);
const base64 = @import("base64.zig").With(.caller);
const stack = @import("crypto/stack.zig");
const olm = @import("root.zig");
const Account = olm.Account;
const Session = olm.Session;
const OutboundGroupSession: type = olm.megolm.OutboundSession;
const InboundGroupSession: type = olm.megolm.InboundSession;
const cipher = olm.cipher;
const message = olm.message;
const Version = message.Version;
const pickling = olm.pickle;
const sas = olm.sas;
const pk = olm.pk;

/// libolm's `enum OlmErrorCode`.
pub const ErrorCode = enum(c_uint) {
    success = 0,
    not_enough_random = 1,
    output_buffer_too_small = 2,
    bad_message_version = 3,
    bad_message_format = 4,
    bad_message_mac = 5,
    bad_message_key_id = 6,
    invalid_base64 = 7,
    bad_account_key = 8,
    unknown_pickle_version = 9,
    corrupted_pickle = 10,
    bad_session_key = 11,
    unknown_message_index = 12,
    bad_legacy_account_pickle = 13,
    bad_signature = 14,
    input_buffer_too_small = 15,
    sas_their_key_not_set = 16,
    pickle_extra_data = 17,
    _,

    /// libolm's string for the code: its name without `OLM_`, but for the
    /// last three, which kept it.
    pub fn toString(code: ErrorCode) [*:0]const u8 {
        return switch (code) {
            .success => "SUCCESS",
            .not_enough_random => "NOT_ENOUGH_RANDOM",
            .output_buffer_too_small => "OUTPUT_BUFFER_TOO_SMALL",
            .bad_message_version => "BAD_MESSAGE_VERSION",
            .bad_message_format => "BAD_MESSAGE_FORMAT",
            .bad_message_mac => "BAD_MESSAGE_MAC",
            .bad_message_key_id => "BAD_MESSAGE_KEY_ID",
            .invalid_base64 => "INVALID_BASE64",
            .bad_account_key => "BAD_ACCOUNT_KEY",
            .unknown_pickle_version => "UNKNOWN_PICKLE_VERSION",
            .corrupted_pickle => "CORRUPTED_PICKLE",
            .bad_session_key => "BAD_SESSION_KEY",
            .unknown_message_index => "UNKNOWN_MESSAGE_INDEX",
            .bad_legacy_account_pickle => "BAD_LEGACY_ACCOUNT_PICKLE",
            .bad_signature => "BAD_SIGNATURE",
            .input_buffer_too_small => "OLM_INPUT_BUFFER_TOO_SMALL",
            .sas_their_key_not_set => "OLM_SAS_THEIR_KEY_NOT_SET",
            .pickle_extra_data => "OLM_PICKLE_EXTRA_DATA",
            _ => "UNKNOWN_ERROR",
        };
    }
};

/// What every function returns on failure, libolm's `(size_t)-1`.
const failure = std.math.maxInt(usize);

pub const OlmAccount = struct {
    last_error: ErrorCode,
    value: Account,
};

pub const OlmSession = struct {
    last_error: ErrorCode,
    value: Session,
};

pub const OlmUtility = struct {
    last_error: ErrorCode,
};

pub const OlmOutboundGroupSession = struct {
    last_error: ErrorCode,
    value: OutboundGroupSession,
};

pub const OlmInboundGroupSession = struct {
    last_error: ErrorCode,
    value: InboundGroupSession,
};

pub const OlmSAS = struct {
    last_error: ErrorCode,
    key_pair: sas.KeyPair,
    /// The agreed secret, once `their_key_set`.
    established: sas.Established,
    their_key_set: bool,
};

pub const OlmPkEncryption = struct {
    last_error: ErrorCode,
    value: pk.Encryption,
};

pub const OlmPkDecryption = struct {
    last_error: ErrorCode,
    value: pk.Decryption,
};

pub const OlmPkSigning = struct {
    last_error: ErrorCode,
    value: pk.Signing,
};

// Helpers at the edge.

fn fail(object: anytype, code: ErrorCode) usize {
    object.last_error = code;
    return failure;
}

/// The `len` bytes at `ptr`, which C may pass as NULL when `len` is zero.
fn constBytes(ptr: ?[*]const u8, len: usize) []const u8 {
    return if (len == 0) &.{} else ptr.?[0..len];
}

fn bytes(ptr: ?[*]u8, len: usize) []u8 {
    return if (len == 0) &.{} else ptr.?[0..len];
}

/// Places a new object in `memory`, zeroed first as libolm zeroes it.
fn place(comptime T: type, memory: *anyopaque) *T {
    const object: *T = @ptrCast(@alignCast(memory));
    clear(object);
    return object;
}

/// Overwrites an object and leaves a fresh one, as libolm's `olm_clear_*`
/// functions do.
fn clear(object: anytype) void {
    std.crypto.secureZero(u8, std.mem.asBytes(object));
    object.* = std.mem.zeroes(@TypeOf(object.*));
}

/// Where in `out` to write `raw_length` bytes that `encodeInPlace` encodes:
/// the end of the first `base64.encodedLength(raw_length)` bytes.
fn rawSlot(out: []u8, raw_length: usize) []u8 {
    const encoded_length = base64.encodedLength(raw_length);
    return out[encoded_length - raw_length .. encoded_length];
}

fn encodeInPlace(out: []u8, raw_length: usize) usize {
    return base64.encode(out, rawSlot(out, raw_length)).len;
}

/// Decodes `input` in place as libolm does; null when no encoding has its
/// length.
fn decodeInPlace(input: []u8) ?[]u8 {
    return base64.decodeLax(input, input) catch null;
}

/// Decodes a public key, whose encoding must be of 32 bytes.
fn decodeKey(input: []const u8) ?[32]u8 {
    const length = base64.decodedLength(input.len) catch return null;
    if (length != 32) return null;
    var key: [32]u8 = undefined;
    _ = base64.decodeLax(&key, input) catch unreachable;
    return key;
}

fn unpickleErrorCode(err: anyerror) ErrorCode {
    return switch (err) {
        error.InvalidBase64 => .invalid_base64,
        error.AuthenticationFailed => .bad_account_key,
        error.UnknownPickleVersion => .unknown_pickle_version,
        error.PickleExtraData => .pickle_extra_data,
        error.BadLegacyAccountPickle => .bad_legacy_account_pickle,
        else => .corrupted_pickle,
    };
}

/// Reads `T` from a pickle, decoding the caller's buffer in place, and
/// replaces the object's value only when the whole pickle reads.
fn unpickle(object: anytype, key: ?[*]const u8, key_length: usize, pickled: ?[*]u8, pickled_length: usize) usize {
    const T = @TypeOf(object.value);
    const value = T.With(.caller).unpickleMode(constBytes(key, key_length), bytes(pickled, pickled_length), .lax) catch |err|
        return fail(object, unpickleErrorCode(err));
    object.value.deinit();
    object.value = value;
    return pickled_length;
}

fn pickle(object: anytype, key: ?[*]const u8, key_length: usize, pickled: ?[*]u8, pickled_length: usize) usize {
    const encoded = object.value.pickle(constBytes(key, key_length), bytes(pickled, pickled_length)) catch
        return fail(object, .output_buffer_too_small);
    return encoded.len;
}

// error.h and the library's version.

export fn _olm_error_to_string(code: ErrorCode) [*:0]const u8 {
    return code.toString();
}

export fn olm_get_library_version(major: ?*u8, minor: ?*u8, patch: ?*u8) void {
    if (major) |p| p.* = olm.libolm_version.major;
    if (minor) |p| p.* = olm.libolm_version.minor;
    if (patch) |p| p.* = olm.libolm_version.patch;
}

export fn olm_error() usize {
    return failure;
}

// Accounts.

export fn olm_account_size() usize {
    return @sizeOf(OlmAccount);
}

export fn olm_account(memory: *anyopaque) *OlmAccount {
    return place(OlmAccount, memory);
}

export fn olm_account_last_error(account: *const OlmAccount) [*:0]const u8 {
    return account.last_error.toString();
}

export fn olm_account_last_error_code(account: *const OlmAccount) ErrorCode {
    return account.last_error;
}

export fn olm_clear_account(account: *OlmAccount) usize {
    clear(account);
    return @sizeOf(OlmAccount);
}

export fn olm_pickle_account_length(account: *const OlmAccount) usize {
    return account.value.pickledLength();
}

export fn olm_pickle_account(account: *OlmAccount, key: ?[*]const u8, key_length: usize, pickled: ?[*]u8, pickled_length: usize) usize {
    return pickle(account, key, key_length, pickled, pickled_length);
}

export fn olm_unpickle_account(account: *OlmAccount, key: ?[*]const u8, key_length: usize, pickled: ?[*]u8, pickled_length: usize) usize {
    return stack.callThenBurn(.large, unpickle, .{ account, key, key_length, pickled, pickled_length });
}

export fn olm_create_account_random_length(_: *const OlmAccount) usize {
    return Account.seed_length;
}

/// Sets the account's identity keys from the random bytes, which it then
/// zeroes, as libolm does; its one-time keys stay.
export fn olm_create_account(account: *OlmAccount, random: ?[*]u8, random_length: usize) usize {
    return stack.callThenBurn(.curve, createAccount, .{ account, random, random_length });
}

/// The work of `olm_create_account`, which overwrites the stack after it.
fn createAccount(account: *OlmAccount, random: ?[*]u8, random_length: usize) usize {
    const seed = bytes(random, random_length);
    defer std.crypto.secureZero(u8, seed);
    if (seed.len < Account.seed_length) return fail(account, .not_enough_random);
    account.value.ed25519_key = ed25519.generateDeterministic(seed[0..ed25519.seed_length].*);
    account.value.curve25519_key = x25519.generateDeterministic(seed[ed25519.seed_length..][0..x25519.secret_length].*);
    return 0;
}

export fn olm_account_identity_keys_length(_: *const OlmAccount) usize {
    return Account.identity_keys_json_length;
}

export fn olm_account_identity_keys(account: *OlmAccount, identity_keys: ?[*]u8, identity_key_length: usize) usize {
    const json = account.value.identityKeysJson(bytes(identity_keys, identity_key_length)) catch
        return fail(account, .output_buffer_too_small);
    return json.len;
}

export fn olm_account_signature_length(_: *const OlmAccount) usize {
    return base64.encodedLength(ed25519.signature_length);
}

export fn olm_account_sign(
    account: *OlmAccount,
    msg: ?[*]const u8,
    message_length: usize,
    signature: ?[*]u8,
    signature_length: usize,
) usize {
    const out = bytes(signature, signature_length);
    if (out.len < base64.encodedLength(ed25519.signature_length)) return fail(account, .output_buffer_too_small);
    rawSlot(out, ed25519.signature_length)[0..ed25519.signature_length].* = account.value.sign(constBytes(msg, message_length));
    return encodeInPlace(out, ed25519.signature_length);
}

export fn olm_account_one_time_keys_length(account: *const OlmAccount) usize {
    return account.value.oneTimeKeysJsonLength();
}

export fn olm_account_one_time_keys(account: *OlmAccount, one_time_keys: ?[*]u8, one_time_keys_length: usize) usize {
    const json = account.value.oneTimeKeysJson(bytes(one_time_keys, one_time_keys_length)) catch
        return fail(account, .output_buffer_too_small);
    return json.len;
}

export fn olm_account_mark_keys_as_published(account: *OlmAccount) usize {
    return account.value.markKeysAsPublished();
}

export fn olm_account_max_number_of_one_time_keys(_: *const OlmAccount) usize {
    return Account.max_one_time_keys;
}

export fn olm_account_generate_one_time_keys_random_length(_: *const OlmAccount, number_of_keys: usize) usize {
    return Account.key_seed_length *% number_of_keys;
}

export fn olm_account_generate_one_time_keys(
    account: *OlmAccount,
    number_of_keys: usize,
    random: ?[*]u8,
    random_length: usize,
) usize {
    const seed = bytes(random, random_length);
    defer std.crypto.secureZero(u8, seed);
    // libolm's product wraps and then reads past the buffer; this refuses.
    const needed = std.math.mul(usize, Account.key_seed_length, number_of_keys) catch
        return fail(account, .not_enough_random);
    if (seed.len < needed) return fail(account, .not_enough_random);
    account.value.generateOneTimeKeysDeterministic(std.mem.bytesAsSlice([Account.key_seed_length]u8, seed[0..needed]));
    return number_of_keys;
}

export fn olm_account_generate_fallback_key_random_length(_: *const OlmAccount) usize {
    return Account.key_seed_length;
}

export fn olm_account_generate_fallback_key(account: *OlmAccount, random: ?[*]u8, random_length: usize) usize {
    return stack.callThenBurn(.curve, generateFallbackKey, .{ account, random, random_length });
}

/// The work of `olm_account_generate_fallback_key`, which overwrites the stack after it.
fn generateFallbackKey(account: *OlmAccount, random: ?[*]u8, random_length: usize) usize {
    const seed = bytes(random, random_length);
    defer std.crypto.secureZero(u8, seed);
    if (seed.len < Account.key_seed_length) return fail(account, .not_enough_random);
    Account.With(.caller).generateFallbackKeyDeterministic(&account.value, seed[0..Account.key_seed_length].*);
    return 1;
}

export fn olm_account_fallback_key_length(account: *const OlmAccount) usize {
    return Account.fallbackKeyJsonLength(account.value.fallbackKey());
}

export fn olm_account_fallback_key(account: *OlmAccount, fallback_key: ?[*]u8, fallback_key_size: usize) usize {
    const json = Account.fallbackKeyJson(account.value.fallbackKey(), bytes(fallback_key, fallback_key_size)) catch
        return fail(account, .output_buffer_too_small);
    return json.len;
}

export fn olm_account_unpublished_fallback_key_length(account: *const OlmAccount) usize {
    return Account.fallbackKeyJsonLength(account.value.unpublishedFallbackKey());
}

export fn olm_account_unpublished_fallback_key(account: *OlmAccount, fallback_key: ?[*]u8, fallback_key_size: usize) usize {
    const json = Account.fallbackKeyJson(account.value.unpublishedFallbackKey(), bytes(fallback_key, fallback_key_size)) catch
        return fail(account, .output_buffer_too_small);
    return json.len;
}

export fn olm_account_forget_old_fallback_key(account: *OlmAccount) void {
    account.value.forgetOldFallbackKey();
}

/// Removes the one-time key that `session` was started with and returns its
/// ID. A fallback key stays, but the call succeeds.
export fn olm_remove_one_time_keys(account: *OlmAccount, session: *OlmSession) usize {
    return account.value.removeOneTimeKey(session.value.bob_one_time_key) orelse
        fail(account, .bad_message_key_id);
}

// Olm sessions.

export fn olm_session_size() usize {
    return @sizeOf(OlmSession);
}

export fn olm_session(memory: *anyopaque) *OlmSession {
    return place(OlmSession, memory);
}

export fn olm_session_last_error(session: *const OlmSession) [*:0]const u8 {
    return session.last_error.toString();
}

export fn olm_session_last_error_code(session: *const OlmSession) ErrorCode {
    return session.last_error;
}

export fn olm_clear_session(session: *OlmSession) usize {
    clear(session);
    return @sizeOf(OlmSession);
}

export fn olm_pickle_session_length(session: *const OlmSession) usize {
    return session.value.pickledLength();
}

export fn olm_pickle_session(session: *OlmSession, key: ?[*]const u8, key_length: usize, pickled: ?[*]u8, pickled_length: usize) usize {
    return pickle(session, key, key_length, pickled, pickled_length);
}

export fn olm_unpickle_session(session: *OlmSession, key: ?[*]const u8, key_length: usize, pickled: ?[*]u8, pickled_length: usize) usize {
    return stack.callThenBurn(.large, unpickle, .{ session, key, key_length, pickled, pickled_length });
}

export fn olm_create_outbound_session_random_length(_: *const OlmSession) usize {
    return Session.outbound_seed_length;
}

/// Starts a session. A key of small order, which libolm accepts and which
/// leaves the shared secret known to anyone, fails with
/// `OLM_BAD_MESSAGE_KEY_ID`.
export fn olm_create_outbound_session(
    session: *OlmSession,
    account: *const OlmAccount,
    their_identity_key: ?[*]const u8,
    their_identity_key_length: usize,
    their_one_time_key: ?[*]const u8,
    their_one_time_key_length: usize,
    random: ?[*]u8,
    random_length: usize,
) usize {
    return stack.callThenBurn(.curve, createOutboundSession, .{ session, account, their_identity_key, their_identity_key_length, their_one_time_key, their_one_time_key_length, random, random_length });
}

/// The work of `olm_create_outbound_session`, which overwrites the stack after it.
fn createOutboundSession(
    session: *OlmSession,
    account: *const OlmAccount,
    their_identity_key: ?[*]const u8,
    their_identity_key_length: usize,
    their_one_time_key: ?[*]const u8,
    their_one_time_key_length: usize,
    random: ?[*]u8,
    random_length: usize,
) usize {
    const identity_key = decodeKey(constBytes(their_identity_key, their_identity_key_length)) orelse
        return fail(session, .invalid_base64);
    const one_time_key = decodeKey(constBytes(their_one_time_key, their_one_time_key_length)) orelse
        return fail(session, .invalid_base64);
    const seed = bytes(random, random_length);
    defer std.crypto.secureZero(u8, seed);
    if (seed.len < Session.outbound_seed_length) return fail(session, .not_enough_random);
    const created = Session.With(.caller).createOutboundDeterministic(&account.value, identity_key, one_time_key, seed[0..Session.outbound_seed_length].*) catch
        return fail(session, .bad_message_key_id);
    session.value.deinit();
    session.value = created;
    return 0;
}

fn createInbound(session: *OlmSession, account: *OlmAccount, their_identity_key: ?[32]u8, raw: []const u8) usize {
    const created = Session.With(.caller).createInbound(&account.value, their_identity_key, raw) catch |err| return fail(session, switch (err) {
        error.BadMessageFormat => .bad_message_format,
        error.BadMessageKeyId, error.IdentityElement => .bad_message_key_id,
    });
    session.value.deinit();
    session.value = created;
    return 0;
}

export fn olm_create_inbound_session(
    session: *OlmSession,
    account: *OlmAccount,
    one_time_key_message: ?[*]u8,
    message_length: usize,
) usize {
    const raw = decodeInPlace(bytes(one_time_key_message, message_length)) orelse return fail(session, .invalid_base64);
    return stack.callThenBurn(.curve, createInbound, .{ session, account, null, raw });
}

export fn olm_create_inbound_session_from(
    session: *OlmSession,
    account: *OlmAccount,
    their_identity_key: ?[*]const u8,
    their_identity_key_length: usize,
    one_time_key_message: ?[*]u8,
    message_length: usize,
) usize {
    const identity_key = decodeKey(constBytes(their_identity_key, their_identity_key_length)) orelse
        return fail(session, .invalid_base64);
    const raw = decodeInPlace(bytes(one_time_key_message, message_length)) orelse return fail(session, .invalid_base64);
    return stack.callThenBurn(.curve, createInbound, .{ session, account, identity_key, raw });
}

export fn olm_session_id_length(_: *const OlmSession) usize {
    return base64.encodedLength(32);
}

export fn olm_session_id(session: *OlmSession, id: ?[*]u8, id_length: usize) usize {
    const out = bytes(id, id_length);
    if (out.len < base64.encodedLength(32)) return fail(session, .output_buffer_too_small);
    rawSlot(out, 32)[0..32].* = session.value.id();
    return encodeInPlace(out, 32);
}

export fn olm_session_has_received_message(session: *const OlmSession) c_int {
    return @intFromBool(session.value.has_received_message);
}

/// Writes the chain indexes and skipped message keys of the session, as
/// libolm's `Session::describe` does, ending in "..." when they do not fit.
export fn olm_session_describe(session: *OlmSession, buf: ?[*]u8, buflen: usize) void {
    if (buflen == 0 or buflen > std.math.maxInt(c_int)) return;
    const out = buf.?[0..buflen];
    out[0] = 0;
    // libolm needs room for any of it to mean something.
    if (buflen < 23) return;
    var d: Description = .{ .out = out };
    describe(&session.value, &d) catch {};
}

fn describe(session: *const Session, d: *Description) error{Full}!void {
    try d.print("sender chain index: {d} ", .{signed(session.sender_chain.chain_key.index)});
    try d.print("receiver chain indices:", .{});
    const chains = session.receiver_chains[0..session.receiver_chain_count];
    for (chains) |*chain| try d.print(" {d}", .{signed(chain.chain_key.index)});
    try d.print(" skipped message keys:", .{});
    // libolm lists the newest first; the session keeps the oldest first.
    var i: usize = session.skipped_count;
    while (i > 0) {
        i -= 1;
        try d.print(" {d}", .{signed(session.skipped[i].message_key.index)});
    }
}

/// libolm prints an index with `%d`.
fn signed(index: u32) i32 {
    return @bitCast(index);
}

/// Appends to a buffer as libolm's `snprintf` and its
/// `CHECK_SIZE_AND_ADVANCE` do.
const Description = struct {
    out: []u8,
    used: usize = 0,

    fn print(d: *Description, comptime fmt: []const u8, args: anytype) error{Full}!void {
        var piece_buffer: [32]u8 = undefined;
        const piece = std.mem.print(&piece_buffer, fmt, args) catch unreachable;
        const remaining = d.out.len - d.used;
        // snprintf writes what fits before its terminating zero.
        if (remaining > 0) {
            const n = @min(piece.len, remaining - 1);
            @memcpy(d.out[d.used..][0..n], piece[0..n]);
            d.out[d.used + n] = 0;
        }
        if (piece.len > remaining) {
            @memcpy(d.out[d.out.len - 4 ..], "...\x00");
            return error.Full;
        }
        d.used += piece.len;
    }
};

export fn olm_matches_inbound_session(session: *OlmSession, one_time_key_message: ?[*]u8, message_length: usize) usize {
    const raw = decodeInPlace(bytes(one_time_key_message, message_length)) orelse return fail(session, .invalid_base64);
    return @intFromBool(session.value.matchesInbound(null, raw));
}

export fn olm_matches_inbound_session_from(
    session: *OlmSession,
    their_identity_key: ?[*]const u8,
    their_identity_key_length: usize,
    one_time_key_message: ?[*]u8,
    message_length: usize,
) usize {
    const identity_key = decodeKey(constBytes(their_identity_key, their_identity_key_length)) orelse
        return fail(session, .invalid_base64);
    const raw = decodeInPlace(bytes(one_time_key_message, message_length)) orelse return fail(session, .invalid_base64);
    return @intFromBool(session.value.matchesInbound(identity_key, raw));
}

export fn olm_encrypt_message_type(session: *const OlmSession) usize {
    return @backingInt(session.value.messageType());
}

export fn olm_encrypt_random_length(session: *const OlmSession) usize {
    return session.value.encryptRandomLength();
}

export fn olm_encrypt_message_length(session: *const OlmSession, plaintext_length: usize) usize {
    return base64.encodedLength(session.value.encryptedLength(plaintext_length));
}

export fn olm_encrypt(
    session: *OlmSession,
    plaintext: ?[*]const u8,
    plaintext_length: usize,
    random: ?[*]u8,
    random_length: usize,
    msg: ?[*]u8,
    message_length: usize,
) usize {
    return stack.callThenBurn(.curve, encrypt, .{ session, plaintext, plaintext_length, random, random_length, msg, message_length });
}

/// The work of `olm_encrypt`, which overwrites the stack after it.
fn encrypt(
    session: *OlmSession,
    plaintext: ?[*]const u8,
    plaintext_length: usize,
    random: ?[*]u8,
    random_length: usize,
    msg: ?[*]u8,
    message_length: usize,
) usize {
    const raw_length = session.value.encryptedLength(plaintext_length);
    const out = bytes(msg, message_length);
    if (out.len < base64.encodedLength(raw_length)) return fail(session, .output_buffer_too_small);
    const random_bytes = bytes(random, random_length);
    defer std.crypto.secureZero(u8, random_bytes);
    if (random_bytes.len < session.value.encryptRandomLength()) return fail(session, .not_enough_random);
    var seed: [Session.ratchet_seed_length]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &seed);
    if (random_bytes.len >= seed.len) seed = random_bytes[0..seed.len].*;
    _ = Session.With(.caller).encryptDeterministic(&session.value, constBytes(plaintext, plaintext_length), seed, rawSlot(out, raw_length)) catch |err|
        return fail(session, switch (err) {
            error.NoSpaceLeft => .output_buffer_too_small,
            error.IdentityElement => .bad_message_key_id,
        });
    return encodeInPlace(out, raw_length);
}

/// libolm reads any type but `OLM_MESSAGE_TYPE_MESSAGE` as a pre-key
/// message.
fn messageType(message_type: usize) Session.MessageType {
    return if (message_type == @backingInt(Session.MessageType.message)) .message else .pre_key;
}

fn decryptErrorCode(err: Session.DecryptError) ErrorCode {
    return switch (err) {
        error.BadMessageVersion => .bad_message_version,
        error.BadMessageFormat => .bad_message_format,
        error.AuthenticationFailed => .bad_message_mac,
        error.NoSpaceLeft => .output_buffer_too_small,
    };
}

export fn olm_decrypt_max_plaintext_length(session: *OlmSession, message_type: usize, msg: ?[*]u8, message_length: usize) usize {
    const raw = decodeInPlace(bytes(msg, message_length)) orelse return fail(session, .invalid_base64);
    return Session.maxPlaintextLength(messageType(message_type), raw) catch |err| fail(session, decryptErrorCode(err));
}

export fn olm_decrypt(
    session: *OlmSession,
    message_type: usize,
    msg: ?[*]u8,
    message_length: usize,
    plaintext: ?[*]u8,
    max_plaintext_length: usize,
) usize {
    const raw = decodeInPlace(bytes(msg, message_length)) orelse return fail(session, .invalid_base64);
    const decrypted = session.value.decrypt(messageType(message_type), raw, bytes(plaintext, max_plaintext_length)) catch |err|
        return fail(session, decryptErrorCode(err));
    return decrypted.len;
}

// The utility.

export fn olm_utility_size() usize {
    return @sizeOf(OlmUtility);
}

export fn olm_utility(memory: *anyopaque) *OlmUtility {
    return place(OlmUtility, memory);
}

export fn olm_utility_last_error(utility: *const OlmUtility) [*:0]const u8 {
    return utility.last_error.toString();
}

export fn olm_utility_last_error_code(utility: *const OlmUtility) ErrorCode {
    return utility.last_error;
}

export fn olm_clear_utility(utility: *OlmUtility) usize {
    clear(utility);
    return @sizeOf(OlmUtility);
}

export fn olm_sha256_length(_: *const OlmUtility) usize {
    return base64.encodedLength(32);
}

export fn olm_sha256(utility: *OlmUtility, input: ?[*]const u8, input_length: usize, output: ?[*]u8, output_length: usize) usize {
    const out = bytes(output, output_length);
    if (out.len < base64.encodedLength(32)) return fail(utility, .output_buffer_too_small);
    rawSlot(out, 32)[0..32].* = olm.sha256(constBytes(input, input_length));
    return encodeInPlace(out, 32);
}

/// Checks a signature strictly, as vodozemac does; libolm also accepts a
/// key of small order and some encodings that are not canonical.
export fn olm_ed25519_verify(
    utility: *OlmUtility,
    key: ?[*]const u8,
    key_length: usize,
    msg: ?[*]const u8,
    message_length: usize,
    signature: ?[*]u8,
    signature_length: usize,
) usize {
    const public_key = decodeKey(constBytes(key, key_length)) orelse return fail(utility, .invalid_base64);
    const raw = decodeInPlace(bytes(signature, signature_length)) orelse return fail(utility, .invalid_base64);
    if (raw.len < ed25519.signature_length) return fail(utility, .bad_message_mac);
    ed25519.verify(public_key, constBytes(msg, message_length), raw[0..ed25519.signature_length].*) catch
        return fail(utility, .bad_message_mac);
    return 0;
}

// Outbound group sessions.

export fn olm_outbound_group_session_size() usize {
    return @sizeOf(OlmOutboundGroupSession);
}

export fn olm_outbound_group_session(memory: *anyopaque) *OlmOutboundGroupSession {
    return place(OlmOutboundGroupSession, memory);
}

export fn olm_outbound_group_session_last_error(session: *const OlmOutboundGroupSession) [*:0]const u8 {
    return session.last_error.toString();
}

export fn olm_outbound_group_session_last_error_code(session: *const OlmOutboundGroupSession) ErrorCode {
    return session.last_error;
}

export fn olm_clear_outbound_group_session(session: *OlmOutboundGroupSession) usize {
    clear(session);
    return @sizeOf(OlmOutboundGroupSession);
}

export fn olm_pickle_outbound_group_session_length(_: *const OlmOutboundGroupSession) usize {
    return OutboundGroupSession.pickled_length;
}

export fn olm_pickle_outbound_group_session(
    session: *OlmOutboundGroupSession,
    key: ?[*]const u8,
    key_length: usize,
    pickled: ?[*]u8,
    pickled_length: usize,
) usize {
    return pickle(session, key, key_length, pickled, pickled_length);
}

export fn olm_unpickle_outbound_group_session(
    session: *OlmOutboundGroupSession,
    key: ?[*]const u8,
    key_length: usize,
    pickled: ?[*]u8,
    pickled_length: usize,
) usize {
    return stack.callThenBurn(.symmetric, unpickle, .{ session, key, key_length, pickled, pickled_length });
}

export fn olm_init_outbound_group_session_random_length(_: *const OlmOutboundGroupSession) usize {
    return OutboundGroupSession.seed_length;
}

export fn olm_init_outbound_group_session(session: *OlmOutboundGroupSession, random: ?[*]u8, random_length: usize) usize {
    return stack.callThenBurn(.curve, initOutboundGroupSession, .{ session, random, random_length });
}

/// The work of `olm_init_outbound_group_session`, which overwrites the stack after it.
fn initOutboundGroupSession(session: *OlmOutboundGroupSession, random: ?[*]u8, random_length: usize) usize {
    const seed = bytes(random, random_length);
    // libolm leaves the random bytes as they were when there are too few.
    if (seed.len < OutboundGroupSession.seed_length) return fail(session, .not_enough_random);
    defer std.crypto.secureZero(u8, seed);
    session.value.deinit();
    session.value = OutboundGroupSession.With(.caller).generateDeterministic(seed[0..OutboundGroupSession.seed_length].*);
    return 0;
}

export fn olm_group_encrypt_message_length(session: *OlmOutboundGroupSession, plaintext_length: usize) usize {
    return base64.encodedLength(session.value.encryptedLength(plaintext_length));
}

export fn olm_group_encrypt(
    session: *OlmOutboundGroupSession,
    plaintext: ?[*]const u8,
    plaintext_length: usize,
    msg: ?[*]u8,
    max_message_length: usize,
) usize {
    const raw_length = session.value.encryptedLength(plaintext_length);
    const out = bytes(msg, max_message_length);
    if (out.len < base64.encodedLength(raw_length)) return fail(session, .output_buffer_too_small);
    _ = session.value.encrypt(constBytes(plaintext, plaintext_length), rawSlot(out, raw_length)) catch
        return fail(session, .output_buffer_too_small);
    return encodeInPlace(out, raw_length);
}

export fn olm_outbound_group_session_id_length(_: *const OlmOutboundGroupSession) usize {
    return base64.encodedLength(ed25519.public_length);
}

export fn olm_outbound_group_session_id(session: *OlmOutboundGroupSession, id: ?[*]u8, id_length: usize) usize {
    const out = bytes(id, id_length);
    if (out.len < base64.encodedLength(ed25519.public_length)) return fail(session, .output_buffer_too_small);
    return base64.encode(out, &session.value.id()).len;
}

export fn olm_outbound_group_session_message_index(session: *OlmOutboundGroupSession) u32 {
    return session.value.messageIndex();
}

export fn olm_outbound_group_session_key_length(_: *const OlmOutboundGroupSession) usize {
    return base64.encodedLength(OutboundGroupSession.session_key_length);
}

export fn olm_outbound_group_session_key(session: *OlmOutboundGroupSession, key: ?[*]u8, key_length: usize) usize {
    return stack.callThenBurn(.curve, writeOutboundGroupSessionKey, .{ session, key, key_length });
}

/// The work of `olm_outbound_group_session_key`, which overwrites the stack after it.
fn writeOutboundGroupSessionKey(session: *OlmOutboundGroupSession, key: ?[*]u8, key_length: usize) usize {
    const out = bytes(key, key_length);
    const raw_length = OutboundGroupSession.session_key_length;
    if (out.len < base64.encodedLength(raw_length)) return fail(session, .output_buffer_too_small);
    rawSlot(out, raw_length)[0..raw_length].* = OutboundGroupSession.With(.caller).sessionKey(&session.value);
    return encodeInPlace(out, raw_length);
}

// Inbound group sessions.

export fn olm_inbound_group_session_size() usize {
    return @sizeOf(OlmInboundGroupSession);
}

export fn olm_inbound_group_session(memory: *anyopaque) *OlmInboundGroupSession {
    return place(OlmInboundGroupSession, memory);
}

export fn olm_inbound_group_session_last_error(session: *const OlmInboundGroupSession) [*:0]const u8 {
    return session.last_error.toString();
}

export fn olm_inbound_group_session_last_error_code(session: *const OlmInboundGroupSession) ErrorCode {
    return session.last_error;
}

export fn olm_clear_inbound_group_session(session: *OlmInboundGroupSession) usize {
    clear(session);
    return @sizeOf(OlmInboundGroupSession);
}

export fn olm_pickle_inbound_group_session_length(_: *const OlmInboundGroupSession) usize {
    return InboundGroupSession.pickled_length;
}

export fn olm_pickle_inbound_group_session(
    session: *OlmInboundGroupSession,
    key: ?[*]const u8,
    key_length: usize,
    pickled: ?[*]u8,
    pickled_length: usize,
) usize {
    return pickle(session, key, key_length, pickled, pickled_length);
}

export fn olm_unpickle_inbound_group_session(
    session: *OlmInboundGroupSession,
    key: ?[*]const u8,
    key_length: usize,
    pickled: ?[*]u8,
    pickled_length: usize,
) usize {
    return stack.callThenBurn(.symmetric, unpickle, .{ session, key, key_length, pickled, pickled_length });
}

/// Decodes a session key or an exported key of `raw_length` bytes.
fn decodeGroupKey(comptime raw_length: usize, input: []const u8) error{ InvalidBase64, BadSessionKey }![raw_length]u8 {
    const length = base64.decodedLength(input.len) catch return error.InvalidBase64;
    if (length != raw_length) return error.BadSessionKey;
    var key: [raw_length]u8 = undefined;
    _ = base64.decodeLax(&key, input) catch unreachable;
    return key;
}

export fn olm_init_inbound_group_session(session: *OlmInboundGroupSession, session_key: ?[*]const u8, session_key_length: usize) usize {
    return stack.callThenBurn(.curve, initInboundGroupSession, .{ session, session_key, session_key_length });
}

/// The work of `olm_init_inbound_group_session`, which overwrites the stack after it.
fn initInboundGroupSession(session: *OlmInboundGroupSession, session_key: ?[*]const u8, session_key_length: usize) usize {
    var key = decodeGroupKey(InboundGroupSession.session_key_length, constBytes(session_key, session_key_length)) catch |err|
        return fail(session, switch (err) {
            error.InvalidBase64 => .invalid_base64,
            error.BadSessionKey => .bad_session_key,
        });
    defer std.crypto.secureZero(u8, &key);
    const value = InboundGroupSession.With(.caller).init(&key) catch |err| return fail(session, switch (err) {
        error.BadSessionKey => .bad_session_key,
        error.SignatureVerificationFailed => .bad_signature,
    });
    session.value.deinit();
    session.value = value;
    return 0;
}

export fn olm_import_inbound_group_session(session: *OlmInboundGroupSession, session_key: ?[*]const u8, session_key_length: usize) usize {
    return stack.callThenBurn(.hash, importInboundGroupSession, .{ session, session_key, session_key_length });
}

/// The work of `olm_import_inbound_group_session`, which overwrites the stack after it.
fn importInboundGroupSession(session: *OlmInboundGroupSession, session_key: ?[*]const u8, session_key_length: usize) usize {
    var key = decodeGroupKey(InboundGroupSession.export_length, constBytes(session_key, session_key_length)) catch |err|
        return fail(session, switch (err) {
            error.InvalidBase64 => .invalid_base64,
            error.BadSessionKey => .bad_session_key,
        });
    defer std.crypto.secureZero(u8, &key);
    const value = InboundGroupSession.With(.caller).import(&key) catch return fail(session, .bad_session_key);
    session.value.deinit();
    session.value = value;
    return 0;
}

fn groupDecryptErrorCode(err: InboundGroupSession.DecryptError) ErrorCode {
    return switch (err) {
        error.BadMessageVersion => .bad_message_version,
        error.BadMessageFormat => .bad_message_format,
        error.SignatureVerificationFailed => .bad_signature,
        error.UnknownMessageIndex => .unknown_message_index,
        error.AuthenticationFailed => .bad_message_mac,
        error.NoSpaceLeft => .output_buffer_too_small,
    };
}

export fn olm_group_decrypt_max_plaintext_length(session: *OlmInboundGroupSession, msg: ?[*]u8, message_length: usize) usize {
    const raw = decodeInPlace(bytes(msg, message_length)) orelse return fail(session, .invalid_base64);
    // A session of the C API is libolm's, of version 1, and libolm refuses
    // a message of another version here.
    if (Version.of(raw) != .v1) return fail(session, .bad_message_version);
    return InboundGroupSession.maxPlaintextLength(raw) catch |err| fail(session, groupDecryptErrorCode(err));
}

/// Decrypts a message, setting `*message_index` once the message's format
/// has proved good, before its signature is checked, as libolm does.
export fn olm_group_decrypt(
    session: *OlmInboundGroupSession,
    msg: ?[*]u8,
    message_length: usize,
    plaintext: ?[*]u8,
    max_plaintext_length: usize,
    message_index: ?*u32,
) usize {
    const raw = decodeInPlace(bytes(msg, message_length)) orelse return fail(session, .invalid_base64);
    if (message_index) |index| {
        const decoded = message.GroupMessage.decode(raw, cipher.mac_length + ed25519.signature_length);
        if (decoded.version == message.Version.v1.toByte() and decoded.ciphertext != null) {
            if (decoded.message_index) |i| index.* = i;
        }
    }
    const decrypted = session.value.decrypt(raw, bytes(plaintext, max_plaintext_length)) catch |err|
        return fail(session, groupDecryptErrorCode(err));
    return decrypted.plaintext.len;
}

/// The arrays of a batch, as `olm_group_decrypt_batch` takes them.
const GroupBatch = struct {
    count: usize,
    messages: ?[*]const ?[*]u8,
    message_lengths: ?[*]const usize,
    plaintexts: ?[*]const ?[*]u8,
    max_plaintext_lengths: ?[*]const usize,
    plaintext_lengths: ?[*]usize,
    message_indexes: ?[*]u32,
    errors: ?[*]ErrorCode,

    /// Records that message `i` failed with `code`, in its session too, as
    /// the call for it alone would have.
    fn fail(batch: GroupBatch, session: *OlmInboundGroupSession, i: usize, code: ErrorCode) void {
        session.last_error = code;
        batch.plaintext_lengths.?[i] = failure;
        if (batch.errors) |errors| errors[i] = code;
    }
};

/// How many messages a batch takes into the Zig call at a time, so that
/// their items stay on the stack, 9 KiB of it: a session with more pays
/// for its comb once in each 128, about 5,000 instructions a message.
const group_batch_chunk = 128;

/// The work of both batch calls: each message is decoded in place, and
/// its index read, as `olm_group_decrypt` does, then those that decoded go
/// to `megolm.decryptBatch` in chunks, in order. The results are recorded
/// in the order of the messages, so that each session's last error is
/// that of its last message to fail, as the calls one by one leave it.
fn groupDecryptBatch(batch: GroupBatch, sessions: anytype) usize {
    if (batch.count == 0) return 0;
    var items: [group_batch_chunk]olm.megolm.BatchItem = undefined;
    var positions: [group_batch_chunk]usize = undefined;
    var decrypted: usize = 0;
    var i: usize = 0;
    while (i < batch.count) {
        const start = i;
        var n: usize = 0;
        while (i < batch.count and n < group_batch_chunk) : (i += 1) {
            const session = sessions.at(i);
            const raw = decodeInPlace(bytes(batch.messages.?[i], batch.message_lengths.?[i])) orelse continue;
            if (batch.message_indexes) |indexes| {
                const decoded = message.GroupMessage.decode(raw, cipher.mac_length + ed25519.signature_length);
                if (decoded.version == message.Version.v1.toByte() and decoded.ciphertext != null) {
                    if (decoded.message_index) |index| indexes[i] = index;
                }
            }
            items[n] = .{
                .session = &session.value,
                .message = raw,
                .out = bytes(batch.plaintexts.?[i], batch.max_plaintext_lengths.?[i]),
            };
            positions[n] = i;
            n += 1;
        }
        olm.megolm.decryptBatch(items[0..n]);
        var k: usize = 0;
        for (start..i) |position| {
            if (k == n or positions[k] != position) {
                batch.fail(sessions.at(position), position, .invalid_base64);
                continue;
            }
            const result = items[k].result catch |err| {
                batch.fail(sessions.at(position), position, groupDecryptErrorCode(err));
                k += 1;
                continue;
            };
            k += 1;
            batch.plaintext_lengths.?[position] = result.plaintext.len;
            if (batch.errors) |errors| errors[position] = .success;
            decrypted += 1;
        }
    }
    return decrypted;
}

export fn olm_group_decrypt_batch(
    session: *OlmInboundGroupSession,
    count: usize,
    messages: ?[*]const ?[*]u8,
    message_lengths: ?[*]const usize,
    plaintexts: ?[*]const ?[*]u8,
    max_plaintext_lengths: ?[*]const usize,
    plaintext_lengths: ?[*]usize,
    message_indexes: ?[*]u32,
    errors: ?[*]ErrorCode,
) usize {
    const One = struct {
        session: *OlmInboundGroupSession,

        fn at(one: @This(), _: usize) *OlmInboundGroupSession {
            return one.session;
        }
    };
    return groupDecryptBatch(.{
        .count = count,
        .messages = messages,
        .message_lengths = message_lengths,
        .plaintexts = plaintexts,
        .max_plaintext_lengths = max_plaintext_lengths,
        .plaintext_lengths = plaintext_lengths,
        .message_indexes = message_indexes,
        .errors = errors,
    }, One{ .session = session });
}

export fn olm_group_decrypt_batch_sessions(
    sessions: ?[*]const *OlmInboundGroupSession,
    count: usize,
    messages: ?[*]const ?[*]u8,
    message_lengths: ?[*]const usize,
    plaintexts: ?[*]const ?[*]u8,
    max_plaintext_lengths: ?[*]const usize,
    plaintext_lengths: ?[*]usize,
    message_indexes: ?[*]u32,
    errors: ?[*]ErrorCode,
) usize {
    const Each = struct {
        sessions: ?[*]const *OlmInboundGroupSession,

        fn at(each: @This(), i: usize) *OlmInboundGroupSession {
            return each.sessions.?[i];
        }
    };
    return groupDecryptBatch(.{
        .count = count,
        .messages = messages,
        .message_lengths = message_lengths,
        .plaintexts = plaintexts,
        .max_plaintext_lengths = max_plaintext_lengths,
        .plaintext_lengths = plaintext_lengths,
        .message_indexes = message_indexes,
        .errors = errors,
    }, Each{ .sessions = sessions });
}

export fn olm_inbound_group_session_id_length(_: *const OlmInboundGroupSession) usize {
    return base64.encodedLength(ed25519.public_length);
}

export fn olm_inbound_group_session_id(session: *OlmInboundGroupSession, id: ?[*]u8, id_length: usize) usize {
    const out = bytes(id, id_length);
    if (out.len < base64.encodedLength(ed25519.public_length)) return fail(session, .output_buffer_too_small);
    return base64.encode(out, &session.value.id()).len;
}

export fn olm_inbound_group_session_first_known_index(session: *const OlmInboundGroupSession) u32 {
    return session.value.firstKnownIndex();
}

export fn olm_inbound_group_session_is_verified(session: *const OlmInboundGroupSession) c_int {
    return @intFromBool(session.value.is_verified);
}

export fn olm_export_inbound_group_session_length(_: *const OlmInboundGroupSession) usize {
    return base64.encodedLength(InboundGroupSession.export_length);
}

export fn olm_export_inbound_group_session(
    session: *OlmInboundGroupSession,
    key: ?[*]u8,
    key_length: usize,
    message_index: u32,
) usize {
    return stack.callThenBurn(.hash, exportInboundGroupSession, .{ session, key, key_length, message_index });
}

/// The work of `olm_export_inbound_group_session`, which overwrites the stack after it.
fn exportInboundGroupSession(
    session: *OlmInboundGroupSession,
    key: ?[*]u8,
    key_length: usize,
    message_index: u32,
) usize {
    const out = bytes(key, key_length);
    const raw_length = InboundGroupSession.export_length;
    if (out.len < base64.encodedLength(raw_length)) return fail(session, .output_buffer_too_small);
    var exported = InboundGroupSession.With(.caller).exportAt(&session.value, message_index) catch return fail(session, .unknown_message_index);
    defer std.crypto.secureZero(u8, &exported);
    rawSlot(out, raw_length)[0..raw_length].* = exported;
    return encodeInPlace(out, raw_length);
}

// sas.h.

export fn olm_sas_last_error(sas_object: *const OlmSAS) [*:0]const u8 {
    return sas_object.last_error.toString();
}

export fn olm_sas_last_error_code(sas_object: *const OlmSAS) ErrorCode {
    return sas_object.last_error;
}

export fn olm_sas_size() usize {
    return @sizeOf(OlmSAS);
}

export fn olm_sas(memory: *anyopaque) *OlmSAS {
    return place(OlmSAS, memory);
}

export fn olm_clear_sas(sas_object: *OlmSAS) usize {
    clear(sas_object);
    return @sizeOf(OlmSAS);
}

export fn olm_create_sas_random_length(_: *const OlmSAS) usize {
    return sas.seed_length;
}

/// Makes the key pair from the random bytes, which it then zeroes, as
/// libolm's header allows, and forgets their key.
export fn olm_create_sas(sas_object: *OlmSAS, random: ?[*]u8, random_length: usize) usize {
    return stack.callThenBurn(.curve, createSas, .{ sas_object, random, random_length });
}

/// The work of `olm_create_sas`, which overwrites the stack after it.
fn createSas(sas_object: *OlmSAS, random: ?[*]u8, random_length: usize) usize {
    const seed = bytes(random, random_length);
    if (seed.len < sas.seed_length) return fail(sas_object, .not_enough_random);
    defer std.crypto.secureZero(u8, seed);
    sas_object.key_pair.deinit();
    sas_object.established.deinit();
    sas_object.key_pair = sas.KeyPair.With(.caller).generateDeterministic(seed[0..sas.seed_length].*);
    sas_object.their_key_set = false;
    return 0;
}

export fn olm_sas_pubkey_length(_: *const OlmSAS) usize {
    return sas.public_base64_length;
}

export fn olm_sas_get_pubkey(sas_object: *OlmSAS, pubkey: ?[*]u8, pubkey_length: usize) usize {
    const out = bytes(pubkey, pubkey_length);
    if (out.len < sas.public_base64_length) return fail(sas_object, .output_buffer_too_small);
    _ = base64.encode(out, &sas_object.key_pair.public_key);
    return 0;
}

/// Decodes their key in place, as libolm does, and agrees the secret from
/// its first 32 bytes. A key of small order, which libolm accepts and
/// which leaves the secret known to anyone, fails with
/// `OLM_BAD_MESSAGE_KEY_ID`.
export fn olm_sas_set_their_key(sas_object: *OlmSAS, their_key: ?[*]u8, their_key_length: usize) usize {
    return stack.callThenBurn(.curve, setTheirSasKey, .{ sas_object, their_key, their_key_length });
}

/// The work of `olm_sas_set_their_key`, which overwrites the stack after it.
fn setTheirSasKey(sas_object: *OlmSAS, their_key: ?[*]u8, their_key_length: usize) usize {
    const input = bytes(their_key, their_key_length);
    if (input.len < sas.public_base64_length) return fail(sas_object, .input_buffer_too_small);
    const raw = decodeInPlace(input) orelse return fail(sas_object, .invalid_base64);
    const established = sas.KeyPair.With(.caller).establish(&sas_object.key_pair, raw[0..sas.public_length].*) catch
        return fail(sas_object, .bad_message_key_id);
    sas_object.established.deinit();
    sas_object.established = established;
    sas_object.their_key_set = true;
    return 0;
}

export fn olm_sas_is_their_key_set(sas_object: *const OlmSAS) c_int {
    return @intFromBool(sas_object.their_key_set);
}

export fn olm_sas_generate_bytes(
    sas_object: *OlmSAS,
    info: ?[*]const u8,
    info_length: usize,
    output: ?[*]u8,
    output_length: usize,
) usize {
    if (!sas_object.their_key_set) return fail(sas_object, .sas_their_key_not_set);
    sas_object.established.generateBytes(constBytes(info, info_length), bytes(output, output_length));
    return 0;
}

export fn olm_sas_mac_length(_: *const OlmSAS) usize {
    return sas.mac_base64_length;
}

/// The work of the three MAC calls, which differ in their method.
fn calculateSasMac(
    sas_object: *OlmSAS,
    input: ?[*]const u8,
    input_length: usize,
    info: ?[*]const u8,
    info_length: usize,
    mac: ?[*]u8,
    mac_length: usize,
    method: sas.MacMethod,
) usize {
    const out = bytes(mac, mac_length);
    if (out.len < sas.mac_base64_length) return fail(sas_object, .output_buffer_too_small);
    if (!sas_object.their_key_set) return fail(sas_object, .sas_their_key_not_set);
    out[0..sas.mac_base64_length].* = sas_object.established.calculateMacBase64(
        constBytes(input, input_length),
        constBytes(info, info_length),
        method,
    );
    return 0;
}

export fn olm_sas_calculate_mac(
    sas_object: *OlmSAS,
    input: ?[*]const u8,
    input_length: usize,
    info: ?[*]const u8,
    info_length: usize,
    mac: ?[*]u8,
    mac_length: usize,
) usize {
    return calculateSasMac(sas_object, input, input_length, info, info_length, mac, mac_length, .hkdf_hmac_sha256);
}

export fn olm_sas_calculate_mac_fixed_base64(
    sas_object: *OlmSAS,
    input: ?[*]const u8,
    input_length: usize,
    info: ?[*]const u8,
    info_length: usize,
    mac: ?[*]u8,
    mac_length: usize,
) usize {
    return calculateSasMac(sas_object, input, input_length, info, info_length, mac, mac_length, .hkdf_hmac_sha256_v2);
}

export fn olm_sas_calculate_mac_long_kdf(
    sas_object: *OlmSAS,
    input: ?[*]const u8,
    input_length: usize,
    info: ?[*]const u8,
    info_length: usize,
    mac: ?[*]u8,
    mac_length: usize,
) usize {
    return calculateSasMac(sas_object, input, input_length, info, info_length, mac, mac_length, .long_kdf);
}

// pk.h: encryption.

export fn olm_pk_encryption_size() usize {
    return @sizeOf(OlmPkEncryption);
}

export fn olm_pk_encryption(memory: *anyopaque) *OlmPkEncryption {
    return place(OlmPkEncryption, memory);
}

export fn olm_pk_encryption_last_error(encryption: *const OlmPkEncryption) [*:0]const u8 {
    return encryption.last_error.toString();
}

export fn olm_pk_encryption_last_error_code(encryption: *const OlmPkEncryption) ErrorCode {
    return encryption.last_error;
}

export fn olm_clear_pk_encryption(encryption: *OlmPkEncryption) usize {
    clear(encryption);
    return @sizeOf(OlmPkEncryption);
}

/// Decodes the first 43 characters of the key as laxly as libolm does,
/// which never refuses one.
export fn olm_pk_encryption_set_recipient_key(encryption: *OlmPkEncryption, key: ?[*]const u8, key_length: usize) usize {
    const input = constBytes(key, key_length);
    if (input.len < base64.encodedLength(pk.public_length)) return fail(encryption, .input_buffer_too_small);
    var recipient_key: [pk.public_length]u8 = undefined;
    _ = base64.decodeLax(&recipient_key, input[0..base64.encodedLength(pk.public_length)]) catch unreachable;
    encryption.value = .init(recipient_key);
    return 0;
}

export fn olm_pk_ciphertext_length(_: *const OlmPkEncryption, plaintext_length: usize) usize {
    return base64.encodedLength(pk.ciphertextLength(plaintext_length));
}

export fn olm_pk_mac_length(_: *const OlmPkEncryption) usize {
    return base64.encodedLength(pk.mac_length);
}

export fn olm_pk_key_length() usize {
    return base64.encodedLength(pk.public_length);
}

export fn olm_pk_encrypt_random_length(_: *const OlmPkEncryption) usize {
    return pk.seed_length;
}

/// Encrypts to the recipient's key and writes the ciphertext, the MAC and
/// the ephemeral key in base64. The random bytes are const, so they stay
/// as they were. Returns 8, the length of the MAC before base64, as libolm
/// does. libolm checks the MAC's buffer against that length and then
/// writes 11 bytes into it; this checks it against the 11. A recipient key
/// of small order fails with `OLM_BAD_MESSAGE_KEY_ID`.
export fn olm_pk_encrypt(
    encryption: *OlmPkEncryption,
    plaintext: ?[*]const u8,
    plaintext_length: usize,
    ciphertext: ?[*]u8,
    ciphertext_length: usize,
    mac: ?[*]u8,
    mac_length: usize,
    ephemeral_key: ?[*]u8,
    ephemeral_key_size: usize,
    random: ?[*]const u8,
    random_length: usize,
) usize {
    return stack.callThenBurn(.curve, encryptPk, .{ encryption, plaintext, plaintext_length, ciphertext, ciphertext_length, mac, mac_length, ephemeral_key, ephemeral_key_size, random, random_length });
}

/// The work of `olm_pk_encrypt`, which overwrites the stack after it.
fn encryptPk(
    encryption: *OlmPkEncryption,
    plaintext: ?[*]const u8,
    plaintext_length: usize,
    ciphertext: ?[*]u8,
    ciphertext_length: usize,
    mac: ?[*]u8,
    mac_length: usize,
    ephemeral_key: ?[*]u8,
    ephemeral_key_size: usize,
    random: ?[*]const u8,
    random_length: usize,
) usize {
    const raw_length = pk.ciphertextLength(plaintext_length);
    const ciphertext_out = bytes(ciphertext, ciphertext_length);
    const mac_out = bytes(mac, mac_length);
    const key_out = bytes(ephemeral_key, ephemeral_key_size);
    if (ciphertext_out.len < base64.encodedLength(raw_length) or
        mac_out.len < base64.encodedLength(pk.mac_length) or
        key_out.len < base64.encodedLength(pk.public_length)) return fail(encryption, .output_buffer_too_small);
    const random_bytes = constBytes(random, random_length);
    if (random_bytes.len < pk.seed_length) return fail(encryption, .not_enough_random);
    var seed: [pk.seed_length]u8 = random_bytes[0..pk.seed_length].*;
    defer std.crypto.secureZero(u8, &seed);
    const sent = pk.Encryption.With(.caller).encryptDeterministic(&encryption.value, constBytes(plaintext, plaintext_length), seed, rawSlot(ciphertext_out, raw_length)) catch |err|
        return fail(encryption, switch (err) {
            error.IdentityElement => .bad_message_key_id,
            error.NoSpaceLeft => .output_buffer_too_small,
        });
    _ = base64.encode(mac_out, &sent.mac);
    _ = base64.encode(key_out, &sent.ephemeral_key);
    _ = encodeInPlace(ciphertext_out, raw_length);
    return pk.mac_length;
}

// pk.h: decryption.

export fn olm_pk_decryption_size() usize {
    return @sizeOf(OlmPkDecryption);
}

export fn olm_pk_decryption(memory: *anyopaque) *OlmPkDecryption {
    return place(OlmPkDecryption, memory);
}

export fn olm_pk_decryption_last_error(decryption: *const OlmPkDecryption) [*:0]const u8 {
    return decryption.last_error.toString();
}

export fn olm_pk_decryption_last_error_code(decryption: *const OlmPkDecryption) ErrorCode {
    return decryption.last_error;
}

export fn olm_clear_pk_decryption(decryption: *OlmPkDecryption) usize {
    clear(decryption);
    return @sizeOf(OlmPkDecryption);
}

export fn olm_pk_private_key_length() usize {
    return pk.secret_length;
}

export fn olm_pk_generate_key_random_length() usize {
    return pk.secret_length;
}

/// Takes the key pair of the private key, which is raw bytes and const,
/// and writes its public key in base64.
export fn olm_pk_key_from_private(
    decryption: *OlmPkDecryption,
    pubkey: ?[*]u8,
    pubkey_length: usize,
    privkey: ?[*]const u8,
    privkey_length: usize,
) usize {
    return stack.callThenBurn(.curve, setPkPrivateKey, .{ decryption, pubkey, pubkey_length, privkey, privkey_length });
}

/// The work of `olm_pk_key_from_private`, which overwrites the stack after it.
fn setPkPrivateKey(
    decryption: *OlmPkDecryption,
    pubkey: ?[*]u8,
    pubkey_length: usize,
    privkey: ?[*]const u8,
    privkey_length: usize,
) usize {
    const out = bytes(pubkey, pubkey_length);
    if (out.len < base64.encodedLength(pk.public_length)) return fail(decryption, .output_buffer_too_small);
    const secret_key = constBytes(privkey, privkey_length);
    if (secret_key.len < pk.secret_length) return fail(decryption, .input_buffer_too_small);
    decryption.value.deinit();
    decryption.value = pk.Decryption.With(.caller).fromSecretKey(secret_key[0..pk.secret_length].*);
    _ = base64.encode(out, &decryption.value.key_pair.public_key);
    return 0;
}

export fn olm_pk_generate_key(
    decryption: *OlmPkDecryption,
    pubkey: ?[*]u8,
    pubkey_length: usize,
    privkey: ?[*]const u8,
    privkey_length: usize,
) usize {
    return olm_pk_key_from_private(decryption, pubkey, pubkey_length, privkey, privkey_length);
}

export fn olm_pickle_pk_decryption_length(_: *const OlmPkDecryption) usize {
    return pk.Decryption.pickled_length;
}

export fn olm_pickle_pk_decryption(
    decryption: *OlmPkDecryption,
    key: ?[*]const u8,
    key_length: usize,
    pickled: ?[*]u8,
    pickled_length: usize,
) usize {
    return pickle(decryption, key, key_length, pickled, pickled_length);
}

/// Reads the key pair from a pickle, decoding pickled in place, and writes
/// its public key in base64 when pubkey is not NULL.
export fn olm_unpickle_pk_decryption(
    decryption: *OlmPkDecryption,
    key: ?[*]const u8,
    key_length: usize,
    pickled: ?[*]u8,
    pickled_length: usize,
    pubkey: ?[*]u8,
    pubkey_length: usize,
) usize {
    return stack.callThenBurn(.symmetric, unpicklePkDecryption, .{ decryption, key, key_length, pickled, pickled_length, pubkey, pubkey_length });
}

/// The work of `olm_unpickle_pk_decryption`, which overwrites the stack after it.
fn unpicklePkDecryption(
    decryption: *OlmPkDecryption,
    key: ?[*]const u8,
    key_length: usize,
    pickled: ?[*]u8,
    pickled_length: usize,
    pubkey: ?[*]u8,
    pubkey_length: usize,
) usize {
    if (pubkey != null and pubkey_length < base64.encodedLength(pk.public_length))
        return fail(decryption, .output_buffer_too_small);
    const result = unpickle(decryption, key, key_length, pickled, pickled_length);
    if (result == failure) return failure;
    if (pubkey) |out| _ = base64.encode(out[0..base64.encodedLength(pk.public_length)], &decryption.value.key_pair.public_key);
    return result;
}

export fn olm_pk_max_plaintext_length(_: *const OlmPkDecryption, ciphertext_length: usize) usize {
    return pk.maxPlaintextLength(base64.decodedLength(ciphertext_length) catch failure);
}

/// Decrypts a message, decoding the ciphertext in place. A wrong MAC or a
/// plaintext whose padding is wrong fails with `BAD_MESSAGE_MAC`, as in
/// libolm; an ephemeral key of small order fails with
/// `OLM_BAD_MESSAGE_KEY_ID`, where libolm accepts it.
export fn olm_pk_decrypt(
    decryption: *OlmPkDecryption,
    ephemeral_key: ?[*]const u8,
    ephemeral_key_length: usize,
    mac: ?[*]const u8,
    mac_length: usize,
    ciphertext: ?[*]u8,
    ciphertext_length: usize,
    plaintext: ?[*]u8,
    max_plaintext_length: usize,
) usize {
    if (max_plaintext_length < olm_pk_max_plaintext_length(decryption, ciphertext_length))
        return fail(decryption, .output_buffer_too_small);
    const key_input = constBytes(ephemeral_key, ephemeral_key_length);
    const mac_input = constBytes(mac, mac_length);
    if (key_input.len != base64.encodedLength(pk.public_length) or mac_input.len != base64.encodedLength(pk.mac_length))
        return fail(decryption, .invalid_base64);
    const raw = decodeInPlace(bytes(ciphertext, ciphertext_length)) orelse return fail(decryption, .invalid_base64);
    var received: pk.Message = .{ .ciphertext = raw, .mac = undefined, .ephemeral_key = undefined };
    _ = base64.decodeLax(&received.ephemeral_key, key_input) catch unreachable;
    _ = base64.decodeLax(&received.mac, mac_input) catch unreachable;
    const decrypted = decryption.value.decrypt(received, bytes(plaintext, max_plaintext_length)) catch |err|
        return fail(decryption, switch (err) {
            error.AuthenticationFailed => .bad_message_mac,
            error.IdentityElement => .bad_message_key_id,
            error.NoSpaceLeft => .output_buffer_too_small,
        });
    return decrypted.len;
}

export fn olm_pk_get_private_key(decryption: *OlmPkDecryption, private_key: ?[*]u8, private_key_length: usize) usize {
    return stack.callThenBurn(.shallow, writePkPrivateKey, .{ decryption, private_key, private_key_length });
}

/// The work of `olm_pk_get_private_key`, which overwrites the stack after it.
fn writePkPrivateKey(decryption: *OlmPkDecryption, private_key: ?[*]u8, private_key_length: usize) usize {
    const out = bytes(private_key, private_key_length);
    if (out.len < pk.secret_length) return fail(decryption, .output_buffer_too_small);
    out[0..pk.secret_length].* = decryption.value.key_pair.secret_key;
    return pk.secret_length;
}

// pk.h: signing.

export fn olm_pk_signing_size() usize {
    return @sizeOf(OlmPkSigning);
}

export fn olm_pk_signing(memory: *anyopaque) *OlmPkSigning {
    return place(OlmPkSigning, memory);
}

export fn olm_pk_signing_last_error(signing: *const OlmPkSigning) [*:0]const u8 {
    return signing.last_error.toString();
}

export fn olm_pk_signing_last_error_code(signing: *const OlmPkSigning) ErrorCode {
    return signing.last_error;
}

export fn olm_clear_pk_signing(signing: *OlmPkSigning) usize {
    clear(signing);
    return @sizeOf(OlmPkSigning);
}

export fn olm_pk_signing_seed_length() usize {
    return pk.Signing.seed_length;
}

export fn olm_pk_signing_public_key_length() usize {
    return base64.encodedLength(pk.Signing.public_length);
}

/// Makes the key of the seed, which is const, and writes its public key in
/// base64.
export fn olm_pk_signing_key_from_seed(
    signing: *OlmPkSigning,
    pubkey: ?[*]u8,
    pubkey_length: usize,
    seed: ?[*]const u8,
    seed_length: usize,
) usize {
    return stack.callThenBurn(.curve, setPkSigningSeed, .{ signing, pubkey, pubkey_length, seed, seed_length });
}

/// The work of `olm_pk_signing_key_from_seed`, which overwrites the stack after it.
fn setPkSigningSeed(
    signing: *OlmPkSigning,
    pubkey: ?[*]u8,
    pubkey_length: usize,
    seed: ?[*]const u8,
    seed_length: usize,
) usize {
    const out = bytes(pubkey, pubkey_length);
    if (out.len < base64.encodedLength(pk.Signing.public_length)) return fail(signing, .output_buffer_too_small);
    const seed_bytes = constBytes(seed, seed_length);
    if (seed_bytes.len < pk.Signing.seed_length) return fail(signing, .input_buffer_too_small);
    signing.value.deinit();
    signing.value = pk.Signing.With(.caller).fromSeed(seed_bytes[0..pk.Signing.seed_length].*);
    _ = base64.encode(out, &signing.value.publicKey());
    return 0;
}

export fn olm_pk_signature_length() usize {
    return base64.encodedLength(pk.Signing.signature_length);
}

export fn olm_pk_sign(
    signing: *OlmPkSigning,
    msg: ?[*]const u8,
    message_length: usize,
    signature: ?[*]u8,
    signature_length: usize,
) usize {
    const out = bytes(signature, signature_length);
    const raw_length = pk.Signing.signature_length;
    if (out.len < base64.encodedLength(raw_length)) return fail(signing, .output_buffer_too_small);
    rawSlot(out, raw_length)[0..raw_length].* = signing.value.sign(constBytes(msg, message_length));
    return encodeInPlace(out, raw_length);
}

// pickle_encoding.h, which libolm exports for its tests.

export fn _olm_enc_output_length(raw_length: usize) usize {
    return pickling.encodedLength(raw_length);
}

export fn _olm_enc_output_pos(output: [*]u8, raw_length: usize) [*]u8 {
    return output + pickling.rawOffset(raw_length);
}

export fn _olm_enc_output(key: ?[*]const u8, key_length: usize, pickled: [*]u8, raw_length: usize) usize {
    return pickling.seal(constBytes(key, key_length), pickled[0..pickling.encodedLength(raw_length)], raw_length).len;
}

export fn _olm_enc_input(key: ?[*]const u8, key_length: usize, input: ?[*]u8, b64_length: usize, last_error: ?*ErrorCode) usize {
    const raw = pickling.open(constBytes(key, key_length), bytes(input, b64_length), .lax) catch |err| {
        if (last_error) |code| code.* = switch (err) {
            error.InvalidBase64 => .invalid_base64,
            error.AuthenticationFailed => .bad_account_key,
        };
        return failure;
    };
    return raw.len;
}

const testing = std.testing;

test "error strings are libolm's" {
    try testing.expectEqualStrings("SUCCESS", std.mem.span(_olm_error_to_string(.success)));
    try testing.expectEqualStrings("BAD_MESSAGE_MAC", std.mem.span(_olm_error_to_string(.bad_message_mac)));
    try testing.expectEqualStrings("OLM_PICKLE_EXTRA_DATA", std.mem.span(_olm_error_to_string(.pickle_extra_data)));
    try testing.expectEqualStrings("UNKNOWN_ERROR", std.mem.span(_olm_error_to_string(@fromBackingInt(18))));
}

/// An object of type `T` in memory of its own, as a C caller makes one.
fn Placed(comptime T: type) type {
    return struct {
        memory: [@sizeOf(T)]u8 align(@alignOf(T)) = undefined,

        fn get(placed: *@This(), comptime make: fn (*anyopaque) callconv(.c) *T) *T {
            return make(&placed.memory);
        }
    };
}

test "a session through the C API carries a message and describes itself" {
    var alice_memory: Placed(OlmAccount) = .{};
    var bob_memory: Placed(OlmAccount) = .{};
    const alice = alice_memory.get(olm_account);
    const bob = bob_memory.get(olm_account);
    var random: [64]u8 = @splat(1);
    try testing.expectEqual(0, olm_create_account(alice, &random, random.len));
    try testing.expectEqualSlices(u8, &@as([64]u8, @splat(0)), &random);
    random = @splat(2);
    _ = olm_create_account(bob, &random, random.len);
    random = @splat(3);
    try testing.expectEqual(1, olm_account_generate_one_time_keys(bob, 1, &random, 32));
    try testing.expectEqual(failure, olm_account_generate_one_time_keys(bob, 2, &random, 32));
    try testing.expectEqual(.not_enough_random, olm_account_last_error_code(bob));

    var bob_keys: [128]u8 = undefined;
    const identity = bob_keys[0..olm_account_identity_keys(bob, &bob_keys, bob_keys.len)];
    try testing.expectEqualStrings("{\"curve25519\":\"", identity[0..15]);
    var otk_json: [128]u8 = undefined;
    _ = olm_account_one_time_keys(bob, &otk_json, otk_json.len);

    var session_memory: Placed(OlmSession) = .{};
    const session = session_memory.get(olm_session);
    random = @splat(4);
    try testing.expectEqual(0, olm_create_outbound_session(session, alice, identity[15..].ptr, 43, otk_json[25..].ptr, 43, &random, 64));
    var msg: [256]u8 = undefined;
    const length = olm_encrypt(session, "hello", 5, null, 0, &msg, msg.len);
    try testing.expectEqual(olm_encrypt_message_length(session, 5), length);

    var bob_session_memory: Placed(OlmSession) = .{};
    const bob_session = bob_session_memory.get(olm_session);
    var copy = msg;
    try testing.expectEqual(0, olm_create_inbound_session(bob_session, bob, &copy, length));
    copy = msg;
    var plaintext: [256]u8 = undefined;
    try testing.expectEqual(5, olm_decrypt(bob_session, 0, &copy, length, &plaintext, plaintext.len));
    try testing.expectEqualStrings("hello", plaintext[0..5]);
    copy = msg;
    try testing.expectEqual(failure, olm_decrypt(bob_session, 0, &copy, length, &plaintext, plaintext.len));
    try testing.expectEqualStrings("BAD_MESSAGE_MAC", std.mem.span(olm_session_last_error(bob_session)));

    var description: [128]u8 = undefined;
    olm_session_describe(bob_session, &description, description.len);
    try testing.expectEqualStrings(
        "sender chain index: 0 receiver chain indices: 1 skipped message keys:",
        std.mem.sliceTo(&description, 0),
    );
    olm_session_describe(bob_session, &description, 30);
    try testing.expectEqualStrings("sender chain index: 0 rece...", std.mem.sliceTo(&description, 0));
    olm_session_describe(bob_session, &description, 22);
    try testing.expectEqualStrings("", std.mem.sliceTo(&description, 0));
}

/// Messages of `session_count` outbound sessions through the C API, in
/// base64, and inbound sessions to decrypt them one by one and as a batch.
const CBatchCase = struct {
    outbound: []Placed(OlmOutboundGroupSession),
    singles: []Placed(OlmInboundGroupSession),
    batched: []Placed(OlmInboundGroupSession),
    /// Each message in base64, and the session of each.
    encoded: [][420]u8,
    lengths: []usize,
    senders: []usize,

    fn init(gpa: std.mem.Allocator, session_count: usize, n: usize, seed: u8) !CBatchCase {
        var case: CBatchCase = .{
            .outbound = try gpa.alloc(Placed(OlmOutboundGroupSession), session_count),
            .singles = try gpa.alloc(Placed(OlmInboundGroupSession), session_count),
            .batched = try gpa.alloc(Placed(OlmInboundGroupSession), session_count),
            .encoded = try gpa.alloc([420]u8, n),
            .lengths = try gpa.alloc(usize, n),
            .senders = try gpa.alloc(usize, n),
        };
        for (case.outbound, case.singles, case.batched, 0..) |*outbound, *single, *batched, k| {
            const out = outbound.get(olm_outbound_group_session);
            var random: [OutboundGroupSession.seed_length]u8 = @splat(seed +% @as(u8, @truncate(k)));
            try testing.expectEqual(0, olm_init_outbound_group_session(out, &random, random.len));
            var key: [512]u8 = undefined;
            const key_length = olm_outbound_group_session_key(out, &key, key.len);
            try testing.expectEqual(0, olm_init_inbound_group_session(single.get(olm_inbound_group_session), &key, key_length));
            try testing.expectEqual(0, olm_init_inbound_group_session(batched.get(olm_inbound_group_session), &key, key_length));
        }
        var prng: std.Random.DefaultPrng = .init(seed);
        const random = prng.random();
        var text: [200]u8 = undefined;
        for (case.encoded, case.lengths, case.senders, 0..) |*encoded, *length, *sender, i| {
            sender.* = random.uintLessThan(usize, session_count);
            random.bytes(&text);
            const out: *OlmOutboundGroupSession = @ptrCast(&case.outbound[sender.*].memory);
            length.* = olm_group_encrypt(out, &text, i % 200, encoded, encoded.len);
            try testing.expect(length.* != failure);
        }
        return case;
    }

    fn deinit(case: *CBatchCase, gpa: std.mem.Allocator) void {
        gpa.free(case.outbound);
        gpa.free(case.singles);
        gpa.free(case.batched);
        gpa.free(case.encoded);
        gpa.free(case.lengths);
        gpa.free(case.senders);
    }

    fn session(placed: *Placed(OlmInboundGroupSession)) *OlmInboundGroupSession {
        return @ptrCast(&placed.memory);
    }

    /// Changes one bit of message `i`'s signature, through its base64.
    fn spoilSignature(case: *CBatchCase, i: usize, bit: usize) !void {
        var raw: [320]u8 = undefined;
        const decoded = try base64.decode(&raw, case.encoded[i][0..case.lengths[i]]);
        decoded[decoded.len - ed25519.signature_length + (bit / 8) % 64] ^= @as(u8, 1) << @intCast(bit % 8);
        try testing.expectEqual(case.lengths[i], base64.encode(&case.encoded[i], decoded).len);
    }

    /// Decrypts each message with `olm_group_decrypt` and all as one batch,
    /// and expects the same lengths, plaintexts, indexes, errors and
    /// sessions.
    fn expectBatchMatches(case: *CBatchCase, gpa: std.mem.Allocator, across_sessions: bool) !void {
        const n = case.encoded.len;
        const copies = try gpa.alloc([420]u8, n);
        defer gpa.free(copies);
        const single_out = try gpa.alloc([300]u8, n);
        defer gpa.free(single_out);
        const batch_out = try gpa.alloc([300]u8, n);
        defer gpa.free(batch_out);
        const expected_lengths = try gpa.alloc(usize, n);
        defer gpa.free(expected_lengths);
        const expected_errors = try gpa.alloc(ErrorCode, n);
        defer gpa.free(expected_errors);
        const expected_indexes = try gpa.alloc(u32, n);
        defer gpa.free(expected_indexes);
        for (copies, case.encoded, single_out, expected_lengths, expected_errors, expected_indexes, case.senders, case.lengths) |*copy, encoded, *out, *length, *code, *index, sender, message_length| {
            copy.* = encoded;
            index.* = std.math.maxInt(u32);
            const single = session(&case.singles[sender]);
            length.* = olm_group_decrypt(single, copy, message_length, out, out.len, index);
            code.* = if (length.* == failure) single.last_error else .success;
        }

        const messages = try gpa.alloc(?[*]u8, n);
        defer gpa.free(messages);
        const plaintexts = try gpa.alloc(?[*]u8, n);
        defer gpa.free(plaintexts);
        const max_lengths = try gpa.alloc(usize, n);
        defer gpa.free(max_lengths);
        const lengths = try gpa.alloc(usize, n);
        defer gpa.free(lengths);
        const errors = try gpa.alloc(ErrorCode, n);
        defer gpa.free(errors);
        const indexes = try gpa.alloc(u32, n);
        defer gpa.free(indexes);
        const sessions = try gpa.alloc(*OlmInboundGroupSession, n);
        defer gpa.free(sessions);
        for (copies, case.encoded, messages, batch_out, plaintexts, max_lengths, indexes, sessions, case.senders) |*copy, encoded, *msg, *out, *plaintext, *max_length, *index, *s, sender| {
            copy.* = encoded;
            msg.* = copy;
            plaintext.* = out;
            max_length.* = out.len;
            index.* = std.math.maxInt(u32);
            s.* = session(&case.batched[sender]);
        }
        const decrypted = if (across_sessions)
            olm_group_decrypt_batch_sessions(sessions.ptr, n, messages.ptr, case.lengths.ptr, plaintexts.ptr, max_lengths.ptr, lengths.ptr, indexes.ptr, errors.ptr)
        else
            olm_group_decrypt_batch(sessions[0], n, messages.ptr, case.lengths.ptr, plaintexts.ptr, max_lengths.ptr, lengths.ptr, indexes.ptr, errors.ptr);

        var successes: usize = 0;
        for (expected_lengths, expected_errors, expected_indexes, lengths, errors, indexes, single_out, batch_out) |want_length, want_error, want_index, length, code, index, want_out, out| {
            try testing.expectEqual(want_length, length);
            try testing.expectEqual(want_error, code);
            try testing.expectEqual(want_index, index);
            if (length != failure) {
                successes += 1;
                try testing.expectEqualSlices(u8, want_out[0..length], out[0..length]);
            }
        }
        try testing.expectEqual(successes, decrypted);
        for (case.singles, case.batched) |*single, *batched| {
            try testing.expectEqual(session(single).last_error, session(batched).last_error);
            var a: [1024]u8 = undefined;
            var b: [1024]u8 = undefined;
            const a_length = olm_pickle_inbound_group_session(session(single), "k", 1, &a, a.len);
            const b_length = olm_pickle_inbound_group_session(session(batched), "k", 1, &b, b.len);
            try testing.expectEqualStrings(a[0..a_length], b[0..b_length]);
        }
    }
};

test "a batch through the C API gives what olm_group_decrypt gives each message, with a bad signature at the start, the middle or the end" {
    const gpa = testing.allocator;
    for ([_]usize{ 1, 2, 64, 1000 }, 0..) |n, k| {
        for ([_]?usize{ null, 0, n / 2, n - 1 }, 0..) |bad, j| {
            var case: CBatchCase = try .init(gpa, 1, n, @truncate(k * 16 + j));
            defer case.deinit(gpa);
            if (bad) |i| try case.spoilSignature(i, 13 * n + j);
            try case.expectBatchMatches(gpa, false);
        }
    }
}

test "a batch across sessions through the C API gives what olm_group_decrypt gives each message, base64 and all" {
    const gpa = testing.allocator;
    var case: CBatchCase = try .init(gpa, 4, 300, 0x41);
    defer case.deinit(gpa);
    try case.spoilSignature(0, 3);
    try case.spoilSignature(150, 300);
    try case.spoilSignature(299, 511);
    // A character outside base64, and a length no base64 has.
    case.encoded[10][5] = '!';
    case.lengths[20] = 1;
    try case.expectBatchMatches(gpa, true);
}

test "a SAS through the C API agrees between two objects and reports libolm's errors" {
    var alice_memory: Placed(OlmSAS) = .{};
    var bob_memory: Placed(OlmSAS) = .{};
    const alice = alice_memory.get(olm_sas);
    const bob = bob_memory.get(olm_sas);
    var random: [32]u8 = @splat(1);
    try testing.expectEqual(failure, olm_create_sas(alice, &random, 31));
    try testing.expectEqual(.not_enough_random, olm_sas_last_error_code(alice));
    try testing.expectEqual(0, olm_create_sas(alice, &random, random.len));
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &random);
    random = @splat(2);
    try testing.expectEqual(0, olm_create_sas(bob, &random, random.len));

    var mac: [43]u8 = undefined;
    var info_bytes: [6]u8 = undefined;
    try testing.expectEqual(failure, olm_sas_generate_bytes(alice, "SAS", 3, &info_bytes, info_bytes.len));
    try testing.expectEqualStrings("OLM_SAS_THEIR_KEY_NOT_SET", std.mem.span(olm_sas_last_error(alice)));
    // libolm checks the buffer before the key.
    try testing.expectEqual(failure, olm_sas_calculate_mac(alice, "x", 1, "y", 1, &mac, 42));
    try testing.expectEqual(.output_buffer_too_small, olm_sas_last_error_code(alice));
    try testing.expectEqual(failure, olm_sas_calculate_mac(alice, "x", 1, "y", 1, &mac, mac.len));
    try testing.expectEqual(.sas_their_key_not_set, olm_sas_last_error_code(alice));

    var alice_key: [43]u8 = undefined;
    var bob_key: [44]u8 = undefined;
    try testing.expectEqual(failure, olm_sas_get_pubkey(alice, &alice_key, 42));
    try testing.expectEqual(0, olm_sas_get_pubkey(alice, &alice_key, alice_key.len));
    try testing.expectEqual(0, olm_sas_get_pubkey(bob, &bob_key, bob_key.len));
    var copy = bob_key;
    try testing.expectEqual(failure, olm_sas_set_their_key(alice, &copy, 42));
    try testing.expectEqual(.input_buffer_too_small, olm_sas_last_error_code(alice));
    // Four characters more than a key decode to three bytes more, and
    // libolm takes the first 32; one character more is no base64 length.
    var long_key: [47]u8 = @splat('A');
    @memcpy(long_key[0..43], bob_key[0..43]);
    try testing.expectEqual(0, olm_sas_set_their_key(alice, &long_key, long_key.len));
    copy = bob_key;
    copy[43] = 'A';
    try testing.expectEqual(failure, olm_sas_set_their_key(alice, &copy, 44 + 1));
    try testing.expectEqual(.invalid_base64, olm_sas_last_error_code(alice));
    // A key of small order, all zeros, is refused and leaves the secret.
    var zero_key: [43]u8 = @splat('A');
    try testing.expectEqual(failure, olm_sas_set_their_key(alice, &zero_key, zero_key.len));
    try testing.expectEqual(.bad_message_key_id, olm_sas_last_error_code(alice));
    try testing.expectEqual(1, olm_sas_is_their_key_set(alice));
    try testing.expectEqual(0, olm_sas_is_their_key_set(bob));
    var alice_copy = alice_key;
    try testing.expectEqual(0, olm_sas_set_their_key(bob, &alice_copy, alice_copy.len));

    var a: [6]u8 = undefined;
    var b: [6]u8 = undefined;
    try testing.expectEqual(0, olm_sas_generate_bytes(alice, "SAS", 3, &a, a.len));
    try testing.expectEqual(0, olm_sas_generate_bytes(bob, "SAS", 3, &b, b.len));
    try testing.expectEqualSlices(u8, &a, &b);
    inline for (.{ olm_sas_calculate_mac, olm_sas_calculate_mac_fixed_base64, olm_sas_calculate_mac_long_kdf }) |calculate| {
        var bob_mac: [43]u8 = undefined;
        try testing.expectEqual(0, calculate(alice, "Hello world!", 12, "MAC", 3, &mac, mac.len));
        try testing.expectEqual(0, calculate(bob, "Hello world!", 12, "MAC", 3, &bob_mac, bob_mac.len));
        try testing.expectEqualStrings(&mac, &bob_mac);
    }
    try testing.expectEqual(@sizeOf(OlmSAS), olm_clear_sas(alice));
    try testing.expectEqual(0, olm_sas_is_their_key_set(alice));
}

test "a PK message, a pickle and a signature through the C API, and libolm's errors" {
    var decryption_memory: Placed(OlmPkDecryption) = .{};
    const decryption = decryption_memory.get(olm_pk_decryption);
    const private_key: [32]u8 = @splat(0x33);
    var public_key: [43]u8 = undefined;
    try testing.expectEqual(failure, olm_pk_key_from_private(decryption, &public_key, 42, &private_key, 32));
    try testing.expectEqual(.output_buffer_too_small, olm_pk_decryption_last_error_code(decryption));
    try testing.expectEqual(failure, olm_pk_key_from_private(decryption, &public_key, 43, &private_key, 31));
    try testing.expectEqual(.input_buffer_too_small, olm_pk_decryption_last_error_code(decryption));
    try testing.expectEqual(0, olm_pk_key_from_private(decryption, &public_key, 43, &private_key, 32));

    var encryption_memory: Placed(OlmPkEncryption) = .{};
    const encryption = encryption_memory.get(olm_pk_encryption);
    try testing.expectEqual(failure, olm_pk_encryption_set_recipient_key(encryption, &public_key, 42));
    try testing.expectEqual(.input_buffer_too_small, olm_pk_encryption_last_error_code(encryption));
    try testing.expectEqual(0, olm_pk_encryption_set_recipient_key(encryption, &public_key, 43));
    const plaintext = "a room key";
    var ciphertext: [64]u8 = undefined;
    const ciphertext_length = olm_pk_ciphertext_length(encryption, plaintext.len);
    try testing.expectEqual(22, ciphertext_length);
    var mac: [11]u8 = undefined;
    var ephemeral_key: [43]u8 = undefined;
    const random: [32]u8 = @splat(0x44);
    // libolm would take a MAC buffer of 8 and write 11 bytes into it.
    try testing.expectEqual(failure, olm_pk_encrypt(encryption, plaintext, plaintext.len, &ciphertext, ciphertext_length, &mac, 8, &ephemeral_key, 43, &random, 32));
    try testing.expectEqual(.output_buffer_too_small, olm_pk_encryption_last_error_code(encryption));
    try testing.expectEqual(failure, olm_pk_encrypt(encryption, plaintext, plaintext.len, &ciphertext, ciphertext_length, &mac, 11, &ephemeral_key, 43, &random, 31));
    try testing.expectEqual(.not_enough_random, olm_pk_encryption_last_error_code(encryption));
    try testing.expectEqual(8, olm_pk_encrypt(encryption, plaintext, plaintext.len, &ciphertext, ciphertext_length, &mac, 11, &ephemeral_key, 43, &random, 32));

    var out: [32]u8 = undefined;
    var copy = ciphertext;
    try testing.expectEqual(failure, olm_pk_decrypt(decryption, &ephemeral_key, 43, &mac, 11, &copy, ciphertext_length, &out, 15));
    try testing.expectEqual(.output_buffer_too_small, olm_pk_decryption_last_error_code(decryption));
    try testing.expectEqual(failure, olm_pk_decrypt(decryption, &ephemeral_key, 42, &mac, 11, &copy, ciphertext_length, &out, out.len));
    try testing.expectEqual(.invalid_base64, olm_pk_decryption_last_error_code(decryption));
    var bad_mac = mac;
    bad_mac[0] ^= 1;
    try testing.expectEqual(failure, olm_pk_decrypt(decryption, &ephemeral_key, 43, &bad_mac, 11, &copy, ciphertext_length, &out, out.len));
    try testing.expectEqualStrings("BAD_MESSAGE_MAC", std.mem.span(olm_pk_decryption_last_error(decryption)));
    copy = ciphertext;
    try testing.expectEqual(plaintext.len, olm_pk_decrypt(decryption, &ephemeral_key, 43, &mac, 11, &copy, ciphertext_length, &out, out.len));
    try testing.expectEqualStrings(plaintext, out[0..plaintext.len]);
    // An ephemeral key of small order, all zeros, is refused.
    copy = ciphertext;
    const zero_key: [43]u8 = @splat('A');
    try testing.expectEqual(failure, olm_pk_decrypt(decryption, &zero_key, 43, &mac, 11, &copy, ciphertext_length, &out, out.len));
    try testing.expectEqual(.bad_message_key_id, olm_pk_decryption_last_error_code(decryption));

    var exported: [32]u8 = undefined;
    try testing.expectEqual(failure, olm_pk_get_private_key(decryption, &exported, 31));
    try testing.expectEqual(32, olm_pk_get_private_key(decryption, &exported, 32));
    try testing.expectEqualSlices(u8, &private_key, &exported);

    var pickled: [256]u8 = undefined;
    const pickled_length = olm_pickle_pk_decryption(decryption, "k", 1, &pickled, pickled.len);
    try testing.expectEqual(olm_pickle_pk_decryption_length(decryption), pickled_length);
    var restored_memory: Placed(OlmPkDecryption) = .{};
    const restored = restored_memory.get(olm_pk_decryption);
    var restored_key: [43]u8 = undefined;
    var pickle_copy = pickled;
    try testing.expectEqual(failure, olm_unpickle_pk_decryption(restored, "k", 1, &pickle_copy, pickled_length, &restored_key, 42));
    try testing.expectEqual(.output_buffer_too_small, olm_pk_decryption_last_error_code(restored));
    try testing.expectEqual(failure, olm_unpickle_pk_decryption(restored, "j", 1, &pickle_copy, pickled_length, null, 0));
    try testing.expectEqual(.bad_account_key, olm_pk_decryption_last_error_code(restored));
    pickle_copy = pickled;
    try testing.expectEqual(pickled_length, olm_unpickle_pk_decryption(restored, "k", 1, &pickle_copy, pickled_length, &restored_key, 43));
    try testing.expectEqualStrings(&public_key, &restored_key);
    pickle_copy = pickled;
    try testing.expectEqual(pickled_length, olm_unpickle_pk_decryption(restored, "k", 1, &pickle_copy, pickled_length, null, 0));

    var signing_memory: Placed(OlmPkSigning) = .{};
    const signing = signing_memory.get(olm_pk_signing);
    const seed: [32]u8 = @splat(0x55);
    var signing_key: [43]u8 = undefined;
    try testing.expectEqual(failure, olm_pk_signing_key_from_seed(signing, &signing_key, 43, &seed, 31));
    try testing.expectEqual(.input_buffer_too_small, olm_pk_signing_last_error_code(signing));
    try testing.expectEqual(0, olm_pk_signing_key_from_seed(signing, &signing_key, 43, &seed, 32));
    var signature: [86]u8 = undefined;
    try testing.expectEqual(failure, olm_pk_sign(signing, "msg", 3, &signature, 85));
    try testing.expectEqual(86, olm_pk_sign(signing, "msg", 3, &signature, 86));
    var utility_memory: Placed(OlmUtility) = .{};
    const utility = utility_memory.get(olm_utility);
    try testing.expectEqual(0, olm_ed25519_verify(utility, &signing_key, 43, "msg", 3, &signature, 86));
}

/// The calls of a test that each leave no copy of a secret below their
/// caller, and the count of those that left one, so that one run names
/// every call that leaks.
const Leaks = struct {
    count: usize = 0,

    fn check(leaks: *Leaks, name: []const u8, secrets: []const []const u8, comptime function: anytype, args: anytype) !void {
        const copies = try stack.countCopiesLeft(secrets, function, args);
        if (copies != 0) {
            std.debug.print("{s} left {d} pieces of its secrets below its caller\n", .{ name, copies });
            leaks.count += 1;
        }
    }
};

test "each C call that handles a secret leaves no copy of it below its caller" {
    var prng: std.Random.DefaultPrng = .init(0x0c0f_fee5);
    const random = prng.random();
    var leaks: Leaks = .{};
    const pickle_key = "a key for the pickles";

    // Accounts.
    var alice_memory: Placed(OlmAccount) = .{};
    var bob_memory: Placed(OlmAccount) = .{};
    var carol_memory: Placed(OlmAccount) = .{};
    const alice = alice_memory.get(olm_account);
    const bob = bob_memory.get(olm_account);
    const carol = carol_memory.get(olm_account);
    var seed: [64]u8 = undefined;
    random.bytes(&seed);
    var buffer = seed;
    try leaks.check("olm_create_account", &.{ &seed, &alice.value.ed25519_key.secret_key, &alice.value.curve25519_key.secret_key }, olm_create_account, .{ alice, &buffer, buffer.len });
    random.bytes(&seed);
    buffer = seed;
    try testing.expectEqual(0, olm_create_account(bob, &buffer, buffer.len));
    random.bytes(seed[0..32]);
    buffer = seed;
    try leaks.check("olm_account_generate_one_time_keys", &.{ seed[0..32], &bob.value.one_time_keys[0].key_pair.secret_key }, olm_account_generate_one_time_keys, .{ bob, 1, &buffer, 32 });
    random.bytes(seed[0..32]);
    buffer = seed;
    try leaks.check("olm_account_generate_fallback_key", &.{ seed[0..32], &bob.value.fallback_key.key_pair.secret_key }, olm_account_generate_fallback_key, .{ bob, &buffer, 32 });
    const bob_secrets: []const []const u8 = &.{ &bob.value.ed25519_key.secret_key, &bob.value.curve25519_key.secret_key, &bob.value.one_time_keys[0].key_pair.secret_key, &bob.value.fallback_key.key_pair.secret_key };
    var signature: [128]u8 = undefined;
    try leaks.check("olm_account_sign", bob_secrets, olm_account_sign, .{ bob, "a message", 9, &signature, signature.len });
    var pickled: [8 * 1024]u8 = undefined;
    const account_pickled_length = olm_pickle_account_length(bob);
    try leaks.check("olm_pickle_account", bob_secrets, olm_pickle_account, .{ bob, pickle_key, pickle_key.len, &pickled, pickled.len });
    try leaks.check("olm_unpickle_account", bob_secrets, olm_unpickle_account, .{ carol, pickle_key, pickle_key.len, &pickled, account_pickled_length });

    // Olm sessions.
    var identity_keys: [128]u8 = undefined;
    _ = olm_account_identity_keys(bob, &identity_keys, identity_keys.len);
    var one_time_keys: [128]u8 = undefined;
    _ = olm_account_one_time_keys(bob, &one_time_keys, one_time_keys.len);
    var session_memory: Placed(OlmSession) = .{};
    var bob_session_memory: Placed(OlmSession) = .{};
    var copy_memory: Placed(OlmSession) = .{};
    const session = session_memory.get(olm_session);
    const bob_session = bob_session_memory.get(olm_session);
    const copy = copy_memory.get(olm_session);
    random.bytes(&seed);
    buffer = seed;
    try leaks.check("olm_create_outbound_session", &.{ &seed, &session.value.root_key, &session.value.sender_chain.chain_key.key, &session.value.sender_chain.ratchet_key.secret_key }, olm_create_outbound_session, .{ session, alice, identity_keys[15..].ptr, 43, one_time_keys[25..].ptr, 43, &buffer, 64 });
    var chain_key = session.value.sender_chain.chain_key.key;
    var encrypted: [512]u8 = undefined;
    const encrypted_length = olm_encrypt_message_length(session, 5);
    try leaks.check("olm_encrypt", &.{ &chain_key, &session.value.sender_chain.chain_key.key, &session.value.root_key }, olm_encrypt, .{ session, "hello", 5, @as(?[*]u8, null), 0, &encrypted, encrypted.len });
    var received = encrypted;
    try leaks.check("olm_create_inbound_session", &.{ &bob_session.value.root_key, &bob_session.value.receiver_chains[0].chain_key.key, &bob.value.one_time_keys[0].key_pair.secret_key }, olm_create_inbound_session, .{ bob_session, bob, &received, encrypted_length });
    received = encrypted;
    chain_key = bob_session.value.receiver_chains[0].chain_key.key;
    var plaintext: [256]u8 = undefined;
    try leaks.check("olm_decrypt", &.{ &chain_key, &bob_session.value.receiver_chains[0].chain_key.key }, olm_decrypt, .{ bob_session, 0, &received, encrypted_length, &plaintext, plaintext.len });
    random.bytes(seed[0..32]);
    buffer = seed;
    const reply_length = olm_encrypt_message_length(bob_session, 5);
    try leaks.check("olm_encrypt with a new ratchet key", &.{ seed[0..32], &bob_session.value.root_key, &bob_session.value.sender_chain.chain_key.key, &bob_session.value.sender_chain.ratchet_key.secret_key }, olm_encrypt, .{ bob_session, "hello", 5, &buffer, 32, &encrypted, encrypted.len });
    received = encrypted;
    const root_key = session.value.root_key;
    const ratchet_key = session.value.sender_chain.ratchet_key.secret_key;
    try leaks.check("olm_decrypt with a new ratchet key", &.{ &root_key, &ratchet_key, &session.value.root_key, &session.value.receiver_chains[0].chain_key.key }, olm_decrypt, .{ session, 1, &received, reply_length, &plaintext, plaintext.len });
    const session_secrets: []const []const u8 = &.{ &bob_session.value.root_key, &bob_session.value.sender_chain.chain_key.key, &bob_session.value.sender_chain.ratchet_key.secret_key, &bob_session.value.receiver_chains[0].chain_key.key };
    const session_pickled_length = olm_pickle_session_length(bob_session);
    try leaks.check("olm_pickle_session", session_secrets, olm_pickle_session, .{ bob_session, pickle_key, pickle_key.len, &pickled, pickled.len });
    try leaks.check("olm_unpickle_session", session_secrets, olm_unpickle_session, .{ copy, pickle_key, pickle_key.len, &pickled, session_pickled_length });

    // Group sessions.
    var outbound_memory: Placed(OlmOutboundGroupSession) = .{};
    var outbound_copy_memory: Placed(OlmOutboundGroupSession) = .{};
    var inbound_memory: Placed(OlmInboundGroupSession) = .{};
    var imported_memory: Placed(OlmInboundGroupSession) = .{};
    var inbound_copy_memory: Placed(OlmInboundGroupSession) = .{};
    const outbound = outbound_memory.get(olm_outbound_group_session);
    const outbound_copy = outbound_copy_memory.get(olm_outbound_group_session);
    const inbound = inbound_memory.get(olm_inbound_group_session);
    const imported = imported_memory.get(olm_inbound_group_session);
    const inbound_copy = inbound_copy_memory.get(olm_inbound_group_session);
    var group_seed: [OutboundGroupSession.seed_length]u8 = undefined;
    random.bytes(&group_seed);
    var group_buffer = group_seed;
    try leaks.check("olm_init_outbound_group_session", &.{ &group_seed, std.mem.asBytes(&outbound.value.ratchet.data), &outbound.value.signing_key.secret_key }, olm_init_outbound_group_session, .{ outbound, &group_buffer, group_buffer.len });
    const ratchet = outbound.value.ratchet.data;
    var session_key: [512]u8 = undefined;
    const session_key_length = olm_outbound_group_session_key_length(outbound);
    try leaks.check("olm_outbound_group_session_key", &.{std.mem.asBytes(&ratchet)}, olm_outbound_group_session_key, .{ outbound, &session_key, session_key.len });
    const group_length = olm_group_encrypt_message_length(outbound, 5);
    try leaks.check("olm_group_encrypt", &.{ std.mem.asBytes(&ratchet), std.mem.asBytes(&outbound.value.ratchet.data), &outbound.value.signing_key.secret_key }, olm_group_encrypt, .{ outbound, "hello", 5, &encrypted, encrypted.len });
    const outbound_secrets: []const []const u8 = &.{ std.mem.asBytes(&outbound.value.ratchet.data), &outbound.value.signing_key.secret_key };
    try leaks.check("olm_pickle_outbound_group_session", outbound_secrets, olm_pickle_outbound_group_session, .{ outbound, pickle_key, pickle_key.len, &pickled, pickled.len });
    try leaks.check("olm_unpickle_outbound_group_session", outbound_secrets, olm_unpickle_outbound_group_session, .{ outbound_copy, pickle_key, pickle_key.len, &pickled, OutboundGroupSession.pickled_length });
    try leaks.check("olm_init_inbound_group_session", &.{std.mem.asBytes(&ratchet)}, olm_init_inbound_group_session, .{ inbound, &session_key, session_key_length });
    received = encrypted;
    try leaks.check("olm_group_decrypt", &.{std.mem.asBytes(&ratchet)}, olm_group_decrypt, .{ inbound, &received, group_length, &plaintext, plaintext.len, @as(?*u32, null) });
    var exported: [512]u8 = undefined;
    const exported_length = olm_export_inbound_group_session_length(inbound);
    try leaks.check("olm_export_inbound_group_session", &.{std.mem.asBytes(&ratchet)}, olm_export_inbound_group_session, .{ inbound, &exported, exported.len, 0 });
    try leaks.check("olm_import_inbound_group_session", &.{std.mem.asBytes(&ratchet)}, olm_import_inbound_group_session, .{ imported, &exported, exported_length });
    try leaks.check("olm_pickle_inbound_group_session", &.{std.mem.asBytes(&ratchet)}, olm_pickle_inbound_group_session, .{ inbound, pickle_key, pickle_key.len, &pickled, pickled.len });
    try leaks.check("olm_unpickle_inbound_group_session", &.{std.mem.asBytes(&ratchet)}, olm_unpickle_inbound_group_session, .{ inbound_copy, pickle_key, pickle_key.len, &pickled, InboundGroupSession.pickled_length });

    // SAS.
    var sas_memory: Placed(OlmSAS) = .{};
    var their_sas_memory: Placed(OlmSAS) = .{};
    const sas_object = sas_memory.get(olm_sas);
    const their_sas = their_sas_memory.get(olm_sas);
    random.bytes(seed[0..32]);
    buffer = seed;
    try leaks.check("olm_create_sas", &.{ seed[0..32], &sas_object.key_pair.secret_key }, olm_create_sas, .{ sas_object, &buffer, 32 });
    random.bytes(seed[0..32]);
    buffer = seed;
    try testing.expectEqual(0, olm_create_sas(their_sas, &buffer, 32));
    var their_key: [64]u8 = undefined;
    _ = olm_sas_get_pubkey(their_sas, &their_key, their_key.len);
    const prk = sas_object.established.prk.state[0..32];
    try leaks.check("olm_sas_set_their_key", &.{ &sas_object.key_pair.secret_key, prk }, olm_sas_set_their_key, .{ sas_object, &their_key, 43 });
    var sas_bytes: [6]u8 = undefined;
    try leaks.check("olm_sas_generate_bytes", &.{prk}, olm_sas_generate_bytes, .{ sas_object, "info", 4, &sas_bytes, sas_bytes.len });
    var mac: [64]u8 = undefined;
    try leaks.check("olm_sas_calculate_mac", &.{prk}, olm_sas_calculate_mac, .{ sas_object, "input", 5, "info", 4, &mac, mac.len });

    // PK.
    var decryption_memory: Placed(OlmPkDecryption) = .{};
    var decryption_copy_memory: Placed(OlmPkDecryption) = .{};
    var encryption_memory: Placed(OlmPkEncryption) = .{};
    var signing_memory: Placed(OlmPkSigning) = .{};
    const decryption = decryption_memory.get(olm_pk_decryption);
    const decryption_copy = decryption_copy_memory.get(olm_pk_decryption);
    const encryption = encryption_memory.get(olm_pk_encryption);
    const signing = signing_memory.get(olm_pk_signing);
    random.bytes(seed[0..32]);
    var public_key: [64]u8 = undefined;
    try leaks.check("olm_pk_key_from_private", &.{ seed[0..32], &decryption.value.key_pair.secret_key }, olm_pk_key_from_private, .{ decryption, &public_key, public_key.len, &seed, 32 });
    try testing.expectEqual(0, olm_pk_encryption_set_recipient_key(encryption, &public_key, 43));
    var ephemeral_seed: [32]u8 = undefined;
    random.bytes(&ephemeral_seed);
    var pk_mac: [64]u8 = undefined;
    var ephemeral_key: [64]u8 = undefined;
    const ciphertext_length = olm_pk_ciphertext_length(encryption, 5);
    try leaks.check("olm_pk_encrypt", &.{&ephemeral_seed}, olm_pk_encrypt, .{ encryption, "hello", 5, &encrypted, encrypted.len, &pk_mac, pk_mac.len, &ephemeral_key, ephemeral_key.len, &ephemeral_seed, 32 });
    try leaks.check("olm_pk_decrypt", &.{ &decryption.value.key_pair.secret_key, &ephemeral_seed }, olm_pk_decrypt, .{ decryption, &ephemeral_key, 43, &pk_mac, 11, &encrypted, ciphertext_length, &plaintext, plaintext.len });
    try leaks.check("olm_pickle_pk_decryption", &.{&decryption.value.key_pair.secret_key}, olm_pickle_pk_decryption, .{ decryption, pickle_key, pickle_key.len, &pickled, pickled.len });
    try leaks.check("olm_unpickle_pk_decryption", &.{&decryption.value.key_pair.secret_key}, olm_unpickle_pk_decryption, .{ decryption_copy, pickle_key, pickle_key.len, &pickled, pk.Decryption.pickled_length, &public_key, public_key.len });
    try leaks.check("olm_pk_get_private_key", &.{&decryption.value.key_pair.secret_key}, olm_pk_get_private_key, .{ decryption, &public_key, public_key.len });
    random.bytes(seed[0..32]);
    try leaks.check("olm_pk_signing_key_from_seed", &.{ seed[0..32], &signing.value.key_pair.secret_key }, olm_pk_signing_key_from_seed, .{ signing, &public_key, public_key.len, &seed, 32 });
    try leaks.check("olm_pk_sign", &.{&signing.value.key_pair.secret_key}, olm_pk_sign, .{ signing, "a message", 9, &signature, signature.len });

    // The utility and the pickle format.
    var utility_memory: Placed(OlmUtility) = .{};
    const utility = utility_memory.get(olm_utility);
    random.bytes(&seed);
    var digest: [64]u8 = undefined;
    try leaks.check("olm_sha256", &.{&seed}, olm_sha256, .{ utility, &seed, seed.len, &digest, digest.len });
    const raw_length = 48;
    const sealed_length = _olm_enc_output_length(raw_length);
    random.bytes(seed[0..raw_length]);
    @memcpy(_olm_enc_output_pos(&pickled, raw_length)[0..raw_length], seed[0..raw_length]);
    try leaks.check("_olm_enc_output", &.{seed[0..raw_length]}, _olm_enc_output, .{ pickle_key, pickle_key.len, &pickled, raw_length });
    try leaks.check("_olm_enc_input", &.{seed[0..raw_length]}, _olm_enc_input, .{ pickle_key, pickle_key.len, &pickled, sealed_length, @as(?*ErrorCode, null) });

    try testing.expectEqual(0, leaks.count);
}

test "each C call that holds a secret stays within the stack it overwrites" {
    var prng: std.Random.DefaultPrng = .init(0x5eed_0c0f);
    const random = prng.random();
    const pickle_key = "a key for the pickles";
    var pickled: [8 * 1024]u8 = undefined;

    // Accounts.
    var accounts: struct { alice: Placed(OlmAccount) = .{}, bob: Placed(OlmAccount) = .{}, random: [64]u8 = undefined } = .{};
    const alice = accounts.alice.get(olm_account);
    const bob = accounts.bob.get(olm_account);
    random.bytes(&accounts.random);
    try stack.expectWithinRestoring(.curve, createAccount, .{ alice, &accounts.random, accounts.random.len }, &accounts);
    for ([_]*OlmAccount{ alice, bob }) |account| {
        random.bytes(&accounts.random);
        try testing.expectEqual(0, olm_create_account(account, &accounts.random, accounts.random.len));
    }
    random.bytes(&accounts.random);
    try testing.expectEqual(1, olm_account_generate_one_time_keys(bob, 1, &accounts.random, 32));
    random.bytes(&accounts.random);
    try stack.expectWithinRestoring(.curve, generateFallbackKey, .{ bob, &accounts.random, 32 }, &accounts);
    var unpickled: struct { account: Placed(OlmAccount) = .{}, pickled: [8 * 1024]u8 = undefined } = .{};
    const account_copy = unpickled.account.get(olm_account);
    const account_pickled_length = olm_pickle_account(bob, pickle_key, pickle_key.len, &unpickled.pickled, unpickled.pickled.len);
    try stack.expectWithinRestoring(.large, unpickle, .{ account_copy, pickle_key, pickle_key.len, &unpickled.pickled, account_pickled_length }, &unpickled);

    // Olm sessions, through Bob's first reply, which makes a ratchet key.
    var identity_keys: [128]u8 = undefined;
    _ = olm_account_identity_keys(bob, &identity_keys, identity_keys.len);
    var one_time_keys: [128]u8 = undefined;
    _ = olm_account_one_time_keys(bob, &one_time_keys, one_time_keys.len);
    var sessions: struct { alice: Placed(OlmSession) = .{}, bob: Placed(OlmSession) = .{}, random: [64]u8 = undefined } = .{};
    const session = sessions.alice.get(olm_session);
    const bob_session = sessions.bob.get(olm_session);
    random.bytes(&sessions.random);
    const outbound_args = .{ session, alice, identity_keys[15..].ptr, 43, one_time_keys[25..].ptr, 43, &sessions.random, 64 };
    try stack.expectWithinRestoring(.curve, createOutboundSession, outbound_args, &sessions);
    try testing.expectEqual(0, @call(.auto, olm_create_outbound_session, outbound_args));
    var encrypted: [512]u8 = undefined;
    const encrypted_length = olm_encrypt(session, "hello", 5, null, 0, &encrypted, encrypted.len);
    var received = encrypted;
    const raw = decodeInPlace(received[0..encrypted_length]).?;
    try stack.expectWithinRestoring(.curve, createInbound, .{ bob_session, bob, null, raw }, &sessions);
    try testing.expectEqual(0, createInbound(bob_session, bob, null, raw));
    random.bytes(sessions.random[0..32]);
    try stack.expectWithinRestoring(.curve, encrypt, .{ bob_session, "hello", 5, &sessions.random, 32, &encrypted, encrypted.len }, &sessions);
    const session_pickled_length = olm_pickle_session(bob_session, pickle_key, pickle_key.len, &pickled, pickled.len);
    var unpickled_session: struct { session: Placed(OlmSession) = .{}, pickled: [8 * 1024]u8 } = .{ .pickled = pickled };
    const session_copy = unpickled_session.session.get(olm_session);
    try stack.expectWithinRestoring(.large, unpickle, .{ session_copy, pickle_key, pickle_key.len, &unpickled_session.pickled, session_pickled_length }, &unpickled_session);

    // Group sessions, with an export far along the ratchet.
    var groups: struct {
        outbound: Placed(OlmOutboundGroupSession) = .{},
        inbound: Placed(OlmInboundGroupSession) = .{},
        random: [OutboundGroupSession.seed_length]u8 = undefined,
        pickled: [1024]u8 = undefined,
    } = .{};
    const outbound = groups.outbound.get(olm_outbound_group_session);
    const inbound = groups.inbound.get(olm_inbound_group_session);
    random.bytes(&groups.random);
    try stack.expectWithinRestoring(.curve, initOutboundGroupSession, .{ outbound, &groups.random, groups.random.len }, &groups);
    try testing.expectEqual(0, olm_init_outbound_group_session(outbound, &groups.random, groups.random.len));
    var session_key: [512]u8 = undefined;
    try stack.expectWithin(.curve, writeOutboundGroupSessionKey, .{ outbound, &session_key, session_key.len });
    const session_key_length = olm_outbound_group_session_key(outbound, &session_key, session_key.len);
    try stack.expectWithinRestoring(.curve, initInboundGroupSession, .{ inbound, &session_key, session_key_length }, &groups);
    try testing.expectEqual(0, olm_init_inbound_group_session(inbound, &session_key, session_key_length));
    var exported: [512]u8 = undefined;
    try stack.expectWithin(.hash, exportInboundGroupSession, .{ inbound, &exported, exported.len, 0x0102_0304 });
    const exported_length = olm_export_inbound_group_session(inbound, &exported, exported.len, 0);
    try stack.expectWithinRestoring(.hash, importInboundGroupSession, .{ inbound, &exported, exported_length }, &groups);
    var pickled_length = olm_pickle_outbound_group_session(outbound, pickle_key, pickle_key.len, &groups.pickled, groups.pickled.len);
    try stack.expectWithinRestoring(.symmetric, unpickle, .{ outbound, pickle_key, pickle_key.len, &groups.pickled, pickled_length }, &groups);
    pickled_length = olm_pickle_inbound_group_session(inbound, pickle_key, pickle_key.len, &groups.pickled, groups.pickled.len);
    try stack.expectWithinRestoring(.symmetric, unpickle, .{ inbound, pickle_key, pickle_key.len, &groups.pickled, pickled_length }, &groups);

    // SAS.
    var sas_state: struct { ours: Placed(OlmSAS) = .{}, theirs: Placed(OlmSAS) = .{}, random: [32]u8 = undefined, their_key: [64]u8 = undefined } = .{};
    const ours = sas_state.ours.get(olm_sas);
    const theirs = sas_state.theirs.get(olm_sas);
    random.bytes(&sas_state.random);
    try stack.expectWithinRestoring(.curve, createSas, .{ ours, &sas_state.random, sas_state.random.len }, &sas_state);
    for ([_]*OlmSAS{ ours, theirs }) |sas_object| {
        random.bytes(&sas_state.random);
        try testing.expectEqual(0, olm_create_sas(sas_object, &sas_state.random, sas_state.random.len));
    }
    _ = olm_sas_get_pubkey(theirs, &sas_state.their_key, sas_state.their_key.len);
    try stack.expectWithinRestoring(.curve, setTheirSasKey, .{ ours, &sas_state.their_key, 43 }, &sas_state);

    // PK.
    var pk_state: struct {
        decryption: Placed(OlmPkDecryption) = .{},
        encryption: Placed(OlmPkEncryption) = .{},
        signing: Placed(OlmPkSigning) = .{},
        pickled: [256]u8 = undefined,
    } = .{};
    const decryption = pk_state.decryption.get(olm_pk_decryption);
    const encryption = pk_state.encryption.get(olm_pk_encryption);
    const signing = pk_state.signing.get(olm_pk_signing);
    var secret_key: [32]u8 = undefined;
    random.bytes(&secret_key);
    var public_key: [64]u8 = undefined;
    try stack.expectWithinRestoring(.curve, setPkPrivateKey, .{ decryption, &public_key, public_key.len, &secret_key, secret_key.len }, &pk_state);
    try testing.expectEqual(0, olm_pk_key_from_private(decryption, &public_key, public_key.len, &secret_key, secret_key.len));
    try testing.expectEqual(0, olm_pk_encryption_set_recipient_key(encryption, &public_key, 43));
    var ephemeral_seed: [32]u8 = undefined;
    random.bytes(&ephemeral_seed);
    var mac: [64]u8 = undefined;
    var ephemeral_key: [64]u8 = undefined;
    try stack.expectWithin(.curve, encryptPk, .{ encryption, "hello", 5, &encrypted, encrypted.len, &mac, mac.len, &ephemeral_key, ephemeral_key.len, &ephemeral_seed, ephemeral_seed.len });
    const pk_pickled_length = olm_pickle_pk_decryption(decryption, pickle_key, pickle_key.len, &pk_state.pickled, pk_state.pickled.len);
    try stack.expectWithinRestoring(.symmetric, unpicklePkDecryption, .{ decryption, pickle_key, pickle_key.len, &pk_state.pickled, pk_pickled_length, &public_key, public_key.len }, &pk_state);
    try stack.expectWithin(.shallow, writePkPrivateKey, .{ decryption, &secret_key, secret_key.len });
    random.bytes(&secret_key);
    try stack.expectWithinRestoring(.curve, setPkSigningSeed, .{ signing, &public_key, public_key.len, &secret_key, secret_key.len }, &pk_state);
}
