//! The parts of olm's Zig API that libolm's C API lacks, exported for the
//! test against vodozemac (`bench/vodozemac/src/bin/interop/`), which drives
//! libolm's C API (`src/c.zig`) and these side by side. `zig build
//! interop-vodozemac` builds this file as a static library beside the C
//! library and links both into the test. Nothing installs it, and it is no
//! part of olm's API: the owner said on 2026-12-15 that the new parts need
//! no C API yet.
//!
//! The exports are written as `src/c.zig` writes libolm's, after Zig's own
//! libc (lib/c/string.zig): Zig types for C's, and a pointer and a length
//! made into a slice at the edge. Each value is one of olm's, in memory the
//! caller provides: `interop_<value>_size()` bytes, aligned to
//! `value_alignment`. A call writes it whole, as Zig assigns it. A call that
//! can fail returns null, or the name of its error as `@errorName` gives it,
//! which the test compares with the error it expects. A version is passed as
//! the number vodozemac's `SessionConfig::version()` gives, 1 or 2. Where a
//! call takes its random bytes as an optional seed, null draws them from
//! an `std.Io`, so that the test reaches both forms of the call.
//!
//! A part is added in two places: a section here that exports what its
//! check needs, with each value it holds named in the `comptime` block that
//! exports the calls every value has, and a module in
//! `bench/vodozemac/src/bin/interop/` with its checks, which `main.rs`
//! lists. `zig.rs` there declares these exports for Rust.

// zlinter-disable function_naming - exports for vodozemac's test, a Rust program, under C's names; each takes its values as typed pointers, so none of the raw C that no_c_outside_ffi flags is here

const std = @import("std");
const olm = @import("olm");
const Account = olm.Account;
const Session = olm.Session;
const OutboundSession = olm.megolm.OutboundSession;
const InboundSession = olm.megolm.InboundSession;
const Version = olm.message.Version;
const json = olm.pickle.json;

/// What a call that can fail returns: null, or its error's name.
const Result = ?[*:0]const u8;

/// The alignment of the memory the caller provides for each value.
const value_alignment = 16;

// The values the test holds, under the names their exports carry: each
// has `interop_<name>_size`, `interop_<name>_copy` and
// `interop_<name>_deinit`.
comptime {
    exportValue("account", Account);
    exportValue("session", Session);
    exportValue("megolm_outbound", OutboundSession);
    exportValue("megolm_inbound", InboundSession);
}

/// Exports the calls every value has, with `@export`, as Zig's libc
/// exports its functions (`symbol` in lib/c.zig).
fn exportValue(comptime name: []const u8, comptime T: type) void {
    if (@alignOf(T) > value_alignment) @compileError(name ++ " needs more alignment than the test gives it");
    const Exports = struct {
        fn size() callconv(.c) usize {
            return @sizeOf(T);
        }

        fn copy(dest: *T, source: *const T) callconv(.c) void {
            dest.* = source.*;
        }

        fn deinit(object: *T) callconv(.c) void {
            object.deinit();
        }
    };
    @export(&Exports.size, .{ .name = "interop_" ++ name ++ "_size" });
    @export(&Exports.copy, .{ .name = "interop_" ++ name ++ "_copy" });
    @export(&Exports.deinit, .{ .name = "interop_" ++ name ++ "_deinit" });
}

// Helpers at the edge.

/// The `len` bytes at `ptr`, which Rust passes dangling when `len` is zero.
fn constBytes(ptr: [*]const u8, len: usize) []const u8 {
    return if (len == 0) &.{} else ptr[0..len];
}

fn bytes(ptr: [*]u8, len: usize) []u8 {
    return if (len == 0) &.{} else ptr[0..len];
}

/// The version that vodozemac numbers `number`.
fn version(number: u8) Version {
    return switch (number) {
        1 => .v1,
        2 => .v2,
        else => std.debug.panic("no version {d} of Olm or Megolm", .{number}),
    };
}

/// An `std.Io` for one call, as an application that holds no other makes
/// one (`std.Io.Threaded.init_single_threaded`).
const CallIo = struct {
    threaded: std.Io.Threaded = .init_single_threaded,

    fn io(call_io: *CallIo) std.Io {
        return call_io.threaded.io();
    }
};

// Accounts.

export fn interop_account_generate(account: *Account, seed: *const [Account.seed_length]u8) void {
    account.* = .generateDeterministic(seed.*);
}

export fn interop_account_identity_key(account: *const Account, curve25519: *[32]u8) void {
    curve25519.* = account.identityKeys().curve25519;
}

export fn interop_account_ed25519_key(account: *const Account, ed25519: *[32]u8) void {
    ed25519.* = account.identityKeys().ed25519;
}

/// Makes one one-time key from `seed` and writes its public key.
export fn interop_account_generate_one_time_key(account: *Account, seed: *const [Account.key_seed_length]u8, public_key: *[32]u8) void {
    account.generateOneTimeKeysDeterministic(&.{seed.*});
    var keys = account.unpublishedOneTimeKeys();
    public_key.* = keys.next().?.public_key;
}

// Olm sessions of either version.

export fn interop_session_create_outbound(
    session: *Session,
    account: *const Account,
    their_identity_key: *const [32]u8,
    their_one_time_key: *const [32]u8,
    seed: ?*const [Session.outbound_seed_length]u8,
    version_number: u8,
) Result {
    var call_io: CallIo = .{};
    session.* = if (seed) |s|
        Session.createOutboundDeterministicWithVersion(account, their_identity_key.*, their_one_time_key.*, s.*, version(version_number)) catch |err|
            return @errorName(err)
    else
        Session.createOutboundWithVersion(call_io.io(), account, their_identity_key.*, their_one_time_key.*, version(version_number)) catch |err|
            return @errorName(err);
    return null;
}

export fn interop_session_create_inbound(
    session: *Session,
    account: *const Account,
    their_identity_key: ?*const [32]u8,
    message: [*]const u8,
    message_length: usize,
    version_number: u8,
) Result {
    const key: ?[32]u8 = if (their_identity_key) |k| k.* else null;
    session.* = Session.createInboundWithVersion(account, key, constBytes(message, message_length), version(version_number)) catch |err|
        return @errorName(err);
    return null;
}

/// Sets the version a session speaks, as a Zig caller may set the field, so
/// that the test can write a message of the other version under the same
/// keys.
export fn interop_session_set_version(session: *Session, version_number: u8) void {
    session.version = version(version_number);
}

export fn interop_session_id(session: *const Session, id: *[32]u8) void {
    id.* = session.id();
}

export fn interop_session_encrypted_length(session: *const Session, plaintext_length: usize) usize {
    return session.encryptedLength(plaintext_length);
}

/// Encrypts, with the new ratchet key's random bytes from `seed`, or from
/// an `std.Io` when it is null, and writes the message type, 0 for a
/// pre-key message and 1 for a normal one, and the length.
export fn interop_session_encrypt(
    session: *Session,
    plaintext: [*]const u8,
    plaintext_length: usize,
    seed: ?*const [Session.ratchet_seed_length]u8,
    message: [*]u8,
    message_length: usize,
    message_type: *usize,
    written: *usize,
) Result {
    var call_io: CallIo = .{};
    const input = constBytes(plaintext, plaintext_length);
    const out = bytes(message, message_length);
    const encrypted = if (seed) |s|
        session.encryptDeterministic(input, s.*, out) catch |err| return @errorName(err)
    else
        session.encrypt(call_io.io(), input, out) catch |err| return @errorName(err);
    message_type.* = @backingInt(encrypted.message_type);
    written.* = encrypted.bytes.len;
    return null;
}

export fn interop_session_decrypt(
    session: *Session,
    message_type: usize,
    message: [*]const u8,
    message_length: usize,
    plaintext: [*]u8,
    plaintext_length: usize,
    written: *usize,
) Result {
    const kind: Session.MessageType = switch (message_type) {
        0 => .pre_key,
        1 => .message,
        else => return "BadMessageType",
    };
    const decrypted = session.decrypt(kind, constBytes(message, message_length), bytes(plaintext, plaintext_length)) catch |err|
        return @errorName(err);
    written.* = decrypted.len;
    return null;
}

export fn interop_session_pickled_length(session: *const Session) usize {
    return session.pickledLength();
}

/// Writes libolm's pickle, which holds only sessions of version 1.
export fn interop_session_pickle(
    session: *const Session,
    key: [*]const u8,
    key_length: usize,
    pickled: [*]u8,
    pickled_length: usize,
    written: *usize,
) Result {
    const out = session.pickle(constBytes(key, key_length), bytes(pickled, pickled_length)) catch |err| return @errorName(err);
    written.* = out.len;
    return null;
}

/// Reads libolm's pickle, decrypting `pickled` in place.
export fn interop_session_unpickle(session: *Session, key: [*]const u8, key_length: usize, pickled: [*]u8, pickled_length: usize) Result {
    session.* = Session.unpickle(constBytes(key, key_length), bytes(pickled, pickled_length)) catch |err| return @errorName(err);
    return null;
}

// Megolm sessions of either version.

export fn interop_megolm_session_key_length() usize {
    return OutboundSession.session_key_length;
}

export fn interop_megolm_export_length() usize {
    return InboundSession.export_length;
}

/// Makes a session from `seed`, or from an `std.Io` when it is null.
export fn interop_megolm_outbound_generate(session: *OutboundSession, seed: ?*const [OutboundSession.seed_length]u8, version_number: u8) void {
    var call_io: CallIo = .{};
    session.* = if (seed) |s|
        .generateDeterministicWithVersion(s.*, version(version_number))
    else
        .generateWithVersion(call_io.io(), version(version_number));
}

export fn interop_megolm_outbound_id(session: *const OutboundSession, id: *[32]u8) void {
    id.* = session.id();
}

export fn interop_megolm_outbound_session_key(session: *const OutboundSession, key: *[OutboundSession.session_key_length]u8) void {
    key.* = session.sessionKey();
}

export fn interop_megolm_outbound_encrypted_length(session: *const OutboundSession, plaintext_length: usize) usize {
    return session.encryptedLength(plaintext_length);
}

export fn interop_megolm_outbound_encrypt(
    session: *OutboundSession,
    plaintext: [*]const u8,
    plaintext_length: usize,
    message: [*]u8,
    message_length: usize,
    written: *usize,
) Result {
    const out = session.encrypt(constBytes(plaintext, plaintext_length), bytes(message, message_length)) catch |err|
        return @errorName(err);
    written.* = out.len;
    return null;
}

/// Writes libolm's pickle, which holds only sessions of version 1.
export fn interop_megolm_outbound_pickle(
    session: *const OutboundSession,
    key: [*]const u8,
    key_length: usize,
    pickled: [*]u8,
    pickled_length: usize,
    written: *usize,
) Result {
    const out = session.pickle(constBytes(key, key_length), bytes(pickled, pickled_length)) catch |err| return @errorName(err);
    written.* = out.len;
    return null;
}

export fn interop_megolm_outbound_pickled_length() usize {
    return OutboundSession.pickled_length;
}

export fn interop_megolm_inbound_init(session: *InboundSession, key: *const [InboundSession.session_key_length]u8, version_number: u8) Result {
    session.* = InboundSession.initWithVersion(key, version(version_number)) catch |err| return @errorName(err);
    return null;
}

export fn interop_megolm_inbound_import(session: *InboundSession, exported: *const [InboundSession.export_length]u8, version_number: u8) Result {
    session.* = InboundSession.importWithVersion(exported, version(version_number)) catch |err| return @errorName(err);
    return null;
}

export fn interop_megolm_inbound_decrypt(
    session: *InboundSession,
    message: [*]const u8,
    message_length: usize,
    plaintext: [*]u8,
    plaintext_length: usize,
    written: *usize,
    message_index: *u32,
) Result {
    const decrypted = session.decrypt(constBytes(message, message_length), bytes(plaintext, plaintext_length)) catch |err|
        return @errorName(err);
    written.* = decrypted.plaintext.len;
    message_index.* = decrypted.message_index;
    return null;
}

export fn interop_megolm_inbound_first_known_index(session: *const InboundSession) u32 {
    return session.firstKnownIndex();
}

export fn interop_megolm_inbound_is_verified(session: *const InboundSession) bool {
    return session.is_verified;
}

export fn interop_megolm_inbound_export_at(session: *const InboundSession, index: u32, exported: *[InboundSession.export_length]u8) Result {
    exported.* = session.exportAt(index) catch |err| return @errorName(err);
    return null;
}

/// `InboundSession.order` as the name of its `std.math.Order`, or null
/// when the two are not copies of one session.
export fn interop_megolm_inbound_order(lhs: *const InboundSession, rhs: *const InboundSession) ?[*:0]const u8 {
    const order = lhs.order(rhs) orelse return null;
    return @tagName(order);
}

/// Writes `InboundSession.merge`'s result to `merged`, when there is one.
export fn interop_megolm_inbound_merge(merged: *InboundSession, lhs: *const InboundSession, rhs: *const InboundSession) bool {
    merged.* = lhs.merge(rhs) orelse return false;
    return true;
}

export fn interop_megolm_inbound_advance_to(session: *InboundSession, index: u32) void {
    session.advanceTo(index);
}

// vodozemac's pickle format, which each value has.

comptime {
    exportJsonPickle("account", Account);
    exportJsonPickle("session", Session);
    exportJsonPickle("megolm_outbound", OutboundSession);
    exportJsonPickle("megolm_inbound", InboundSession);
}

/// Exports `pickledJsonLength`, `pickleJson` and `unpickleJson` of `T`, as
/// `exportValue` exports the calls every value has. The key is the 32
/// bytes vodozemac's `encrypt` takes, and `unpickle_json` decrypts the
/// pickle in place, as `unpickleJson` does.
fn exportJsonPickle(comptime name: []const u8, comptime T: type) void {
    const Exports = struct {
        fn pickledLength(value: *const T) callconv(.c) usize {
            return value.pickledJsonLength();
        }

        fn pickle(
            value: *const T,
            key: *const [json.key_length]u8,
            pickled: [*]u8,
            pickled_length: usize,
            written: *usize,
        ) callconv(.c) Result {
            const out = value.pickleJson(key, bytes(pickled, pickled_length)) catch |err| return @errorName(err);
            written.* = out.len;
            return null;
        }

        fn unpickle(value: *T, key: *const [json.key_length]u8, pickled: [*]u8, pickled_length: usize) callconv(.c) Result {
            value.* = T.unpickleJson(key, bytes(pickled, pickled_length)) catch |err| return @errorName(err);
            return null;
        }
    };
    @export(&Exports.pickledLength, .{ .name = "interop_" ++ name ++ "_pickled_json_length" });
    @export(&Exports.pickle, .{ .name = "interop_" ++ name ++ "_pickle_json" });
    @export(&Exports.unpickle, .{ .name = "interop_" ++ name ++ "_unpickle_json" });
}
