//! Runs one measure of the benchmark on libolm's C API, as `bench/olm.zig`
//! runs it on this library's Zig API and with the same arguments:
//!
//!     bench-libolm <measure> <count> <measured>
//!
//! The build links it twice: to libolm 3.2.16 as `bench-libolm`, and to this
//! library's C library as `bench-olm-c`, so that the two C libraries meet
//! under the same calls, base64 and all.
//!
//! `megolm-each-<n>` and `megolm-batch-<n>` decrypt `n` messages of one
//! session in each operation: one by one, or in one call to
//! `olm_group_decrypt_batch`. libolm has no batch call, so its batch is
//! the `n` calls one by one.
//!
//! `sas`, `pk-encrypt`, `pk-decrypt` and `pk-sign` are those of
//! `bench/olm.zig`, with every key, MAC and message in base64 as libolm's
//! calls take and give them.
//!
//! libolm's C API has no call for the parts of vodozemac that libolm lacks,
//! and `Lacking` lists their measures in `bench/olm.zig`. Run with one, the
//! program prints `none` and runs nothing, which `bench/run.sh` reads as a
//! measure it lacks.

// zlinter-disable no_c_outside_ffi - calls libolm's C API, whose objects are memory the caller passes untyped

const std = @import("std");
const Io = std.Io;
const c = @import("libolm");
const options = @import("options");

/// This library's batch call (`include/olm/inbound_group_session.h`),
/// which libolm's header lacks.
extern fn olm_group_decrypt_batch(
    session: *c.OlmInboundGroupSession,
    count: usize,
    messages: [*]const [*]u8,
    message_lengths: [*]const usize,
    plaintexts: [*]const [*]u8,
    max_plaintext_lengths: [*]const usize,
    plaintext_lengths: [*]usize,
    message_indexes: ?[*]u32,
    errors: ?[*]c.OlmErrorCode,
) usize;

const Measure = enum {
    account,
    otk50,
    outbound,
    inbound,
    @"olm-encrypt",
    @"olm-decrypt",
    @"megolm-encrypt",
    @"megolm-decrypt",
    @"advance-20",
    @"advance-24",
    @"pickle-session",
    @"unpickle-session",
    @"pickle-account",
    @"unpickle-account",
    sas,
    @"pk-encrypt",
    @"pk-decrypt",
    @"pk-sign",
    memory,
};

/// The measures of `bench/olm.zig` that libolm's C API has no call for:
/// sessions of version 2, vodozemac's pickles, dehydrated devices, merging
/// group sessions, and the secure channels of a QR login.
const Lacking = enum {
    @"olm-encrypt-v2",
    @"olm-decrypt-v2",
    @"megolm-encrypt-v2",
    @"megolm-decrypt-v2",
    @"pickle-account-json",
    @"unpickle-account-json",
    @"pickle-megolm-outbound-json",
    @"unpickle-megolm-outbound-json",
    @"pickle-megolm-inbound-json",
    @"unpickle-megolm-inbound-json",
    @"pickle-session-json",
    @"unpickle-session-json",
    dehydrate,
    rehydrate,
    @"megolm-merge",
    @"ecies-establish",
    @"ecies-encrypt",
    @"ecies-decrypt",
    @"hpke-establish",
    @"hpke-seal",
    @"hpke-open",
};

/// A measure that decrypts `messages` messages of one session in each
/// operation, one by one or in one batch call.
const Many = struct {
    batch: bool,
    messages: usize,

    /// The measure that `name` asks for, `megolm-each-<n>` or
    /// `megolm-batch-<n>`, or null for a measure of `Measure`.
    fn parse(name: []const u8) ?Many {
        for ([_]bool{ false, true }, [_][]const u8{ "megolm-each-", "megolm-batch-" }) |batch, prefix| {
            const n = std.mem.cutPrefix(u8, name, prefix) orelse continue;
            return .{ .batch = batch, .messages = std.fmt.parseUnsigned(usize, n, 10) catch return null };
        }
        return null;
    }
};

const plaintext: [1024]u8 = @splat('x');
const pickle_key: [32]u8 = @splat(0x5a);

/// The strings, room key and signed bytes of `bench/olm.zig`.
const sas_info = "MATRIX_KEY_VERIFICATION_SAS|@alice:example.org|ALICEDEVICE|hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo|@bob:example.org|BOBDEVICE|3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08|txn";
const sas_key_info = "MATRIX_KEY_VERIFICATION_MAC@alice:example.orgALICEDEVICE@bob:example.orgBOBDEVICEtxned25519:ALICEDEVICE";
const sas_key_ids_info = "MATRIX_KEY_VERIFICATION_MAC@alice:example.orgALICEDEVICE@bob:example.orgBOBDEVICEtxnKEY_IDS";
const sas_device_key = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo";
const sas_key_ids = "ed25519:ALICEDEVICE";
const room_key: [449]u8 = @splat('k');
const signed: [300]u8 = @splat('s');

/// What every measure gets.
const Bench = struct {
    io: Io,
    gpa: std.mem.Allocator,
    count: usize,
    measured: bool,
    start: Io.Timestamp = undefined,

    fn begin(b: *Bench) bool {
        if (!b.measured) return false;
        b.start = .now(b.io, .awake);
        return true;
    }

    /// Nanoseconds of one operation since `begin`.
    fn end(b: *const Bench) f64 {
        const elapsed = b.start.untilNow(b.io, .awake).nanoseconds;
        return @as(f64, @floatFromInt(elapsed)) / @as(f64, @floatFromInt(b.count));
    }

    /// Memory for a libolm object, aligned as malloc aligns it.
    fn memory(b: *const Bench, size: usize) ![]align(16) u8 {
        return b.gpa.alignedAlloc(u8, .@"16", size);
    }

    fn random(b: *const Bench, length: usize) ![]u8 {
        const bytes = try b.gpa.alloc(u8, length);
        b.io.random(bytes);
        return bytes;
    }
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 4) std.process.fatal("usage: {s} <measure> <count> <measured 0|1>", .{args[0]});
    var bench: Bench = .{
        .io = init.io,
        .gpa = init.gpa,
        .count = try std.fmt.parseUnsigned(usize, args[2], 10),
        .measured = std.mem.eql(u8, args[3], "1"),
    };

    var stdout_buffer: [256]u8 = undefined;
    var stdout_writer = Io.File.stdout().writer(init.io, &stdout_buffer);
    const stdout = &stdout_writer.interface;
    if (std.meta.stringToEnum(Lacking, args[1]) != null) {
        try stdout.writeAll("none\n");
    } else if (Many.parse(args[1])) |many| {
        if (try measures.decryptMany(&bench, many)) |ns| try stdout.print("{d:.1}\n", .{ns});
    } else {
        const measure = std.meta.stringToEnum(Measure, args[1]) orelse std.process.fatal("no measure {s}", .{args[1]});
        switch (measure) {
            .memory => try stdout.print("established {d}\nfull {d}\n", .{ c.olm_session_size(), c.olm_session_size() }),
            inline else => |m| if (try @field(measures, @tagName(m))(&bench)) |ns| try stdout.print("{d:.1}\n", .{ns}),
        }
    }
    try stdout.flush();
}

/// Stops the program with libolm's error string when `result` is libolm's
/// error value.
fn check(result: usize, last_error: [*c]const u8) usize {
    if (result == c.olm_error()) std.process.fatal("libolm failed: {s}", .{last_error});
    return result;
}

const Account = struct {
    ptr: *c.OlmAccount,

    fn init(b: *const Bench) !Account {
        const account: Account = .{ .ptr = c.olm_account((try b.memory(c.olm_account_size())).ptr).? };
        const random = try b.random(c.olm_create_account_random_length(account.ptr));
        _ = check(c.olm_create_account(account.ptr, random.ptr, random.len), account.lastError());
        return account;
    }

    fn lastError(account: Account) [*c]const u8 {
        return c.olm_account_last_error(account.ptr);
    }

    fn generateOneTimeKeys(account: Account, b: *const Bench, count: usize) !void {
        const random = try b.random(c.olm_account_generate_one_time_keys_random_length(account.ptr, count));
        _ = check(c.olm_account_generate_one_time_keys(account.ptr, count, random.ptr, random.len), account.lastError());
    }

    /// The Curve25519 identity key in base64.
    fn identityKey(account: Account) [43]u8 {
        var json: [256]u8 = undefined;
        _ = check(c.olm_account_identity_keys(account.ptr, &json, json.len), account.lastError());
        return json["{\"curve25519\":\"".len..][0..43].*;
    }

    /// The first unpublished one-time key in base64.
    fn oneTimeKey(account: Account) [43]u8 {
        var json: [8192]u8 = undefined;
        _ = check(c.olm_account_one_time_keys(account.ptr, &json, json.len), account.lastError());
        return json["{\"curve25519\":{\"AAAAAQ\":\"".len..][0..43].*;
    }
};

const Session = struct {
    ptr: *c.OlmSession,

    fn init(memory: []align(16) u8) Session {
        return .{ .ptr = c.olm_session(memory.ptr).? };
    }

    fn lastError(session: Session) [*c]const u8 {
        return c.olm_session_last_error(session.ptr);
    }

    fn createOutbound(session: Session, b: *const Bench, account: Account, identity_key: *const [43]u8, one_time_key: *const [43]u8) !void {
        const random = try b.random(c.olm_create_outbound_session_random_length(session.ptr));
        defer b.gpa.free(random);
        _ = check(c.olm_create_outbound_session(session.ptr, account.ptr, identity_key, 43, one_time_key, 43, random.ptr, random.len), session.lastError());
    }

    /// Encrypts `text` into `out` with fresh random bytes and returns the
    /// message type and the message in base64.
    fn encrypt(session: Session, b: *const Bench, text: []const u8, out: []u8) struct { usize, []u8 } {
        const message_type = c.olm_encrypt_message_type(session.ptr);
        var random: [32]u8 = undefined;
        const random_length = c.olm_encrypt_random_length(session.ptr);
        b.io.random(random[0..random_length]);
        const n = check(c.olm_encrypt(session.ptr, text.ptr, text.len, &random, random_length, out.ptr, out.len), session.lastError());
        return .{ message_type, out[0..n] };
    }

    /// Decrypts a copy of `message`, since libolm decodes it in place.
    fn decryptCopy(session: Session, message_type: usize, message: []const u8) void {
        var copy: [4096]u8 = undefined;
        var out: [4096]u8 = undefined;
        @memcpy(copy[0..message.len], message);
        _ = check(c.olm_decrypt(session.ptr, message_type, &copy, message.len, &out, out.len), session.lastError());
    }
};

/// Two devices, each with a session to the other, after one message each
/// way and one more from Alice, as in `bench/olm.zig`.
const Pair = struct {
    alice: Account,
    bob: Account,
    alice_session: Session,
    bob_session: Session,

    fn init(b: *const Bench) !Pair {
        const pair: Pair = .{
            .alice = try .init(b),
            .bob = try .init(b),
            .alice_session = .init(try b.memory(c.olm_session_size())),
            .bob_session = .init(try b.memory(c.olm_session_size())),
        };
        try pair.bob.generateOneTimeKeys(b, 1);
        try pair.alice_session.createOutbound(b, pair.alice, &pair.bob.identityKey(), &pair.bob.oneTimeKey());
        var buffer: [4096]u8 = undefined;
        const first_type, const first = pair.alice_session.encrypt(b, "hello", &buffer);
        var copy: [4096]u8 = undefined;
        @memcpy(copy[0..first.len], first);
        _ = check(c.olm_create_inbound_session(pair.bob_session.ptr, pair.bob.ptr, &copy, first.len), pair.bob_session.lastError());
        pair.bob_session.decryptCopy(first_type, first);
        const reply_type, const reply = pair.bob_session.encrypt(b, "reply", &buffer);
        pair.alice_session.decryptCopy(reply_type, reply);
        const next_type, const next = pair.alice_session.encrypt(b, "next", &buffer);
        pair.bob_session.decryptCopy(next_type, next);
        return pair;
    }
};

/// Messages that one setup encrypts and the measured loop decrypts, each in
/// a slot of its own, since libolm decodes them in place.
const Messages = struct {
    bytes: []u8,
    lengths: []usize,
    stride: usize,

    fn init(gpa: std.mem.Allocator, count: usize, stride: usize) !Messages {
        return .{ .bytes = try gpa.alloc(u8, count * stride), .lengths = try gpa.alloc(usize, count), .stride = stride };
    }

    fn slot(m: Messages, i: usize) []u8 {
        return m.bytes[i * m.stride ..][0..m.stride];
    }

    fn get(m: Messages, i: usize) []u8 {
        return m.slot(i)[0..m.lengths[i]];
    }
};

const OutboundGroupSession = struct {
    ptr: *c.OlmOutboundGroupSession,

    fn init(b: *const Bench) !OutboundGroupSession {
        const session: OutboundGroupSession = .{
            .ptr = c.olm_outbound_group_session((try b.memory(c.olm_outbound_group_session_size())).ptr).?,
        };
        const random = try b.random(c.olm_init_outbound_group_session_random_length(session.ptr));
        _ = check(c.olm_init_outbound_group_session(session.ptr, random.ptr, random.len), session.lastError());
        return session;
    }

    fn lastError(session: OutboundGroupSession) [*c]const u8 {
        return c.olm_outbound_group_session_last_error(session.ptr);
    }

    fn sessionKey(session: OutboundGroupSession, out: []u8) []u8 {
        return out[0..check(c.olm_outbound_group_session_key(session.ptr, out.ptr, out.len), session.lastError())];
    }

    fn encrypt(session: OutboundGroupSession, out: []u8) []u8 {
        return out[0..check(c.olm_group_encrypt(session.ptr, &plaintext, plaintext.len, out.ptr, out.len), session.lastError())];
    }
};

fn inboundLastError(session: *c.OlmInboundGroupSession) [*c]const u8 {
    return c.olm_inbound_group_session_last_error(session);
}

/// A PK decryption of a fresh private key, and its public key in base64.
const PkRecipient = struct {
    ptr: *c.OlmPkDecryption,
    public_key: [43]u8,

    fn init(b: *const Bench) !PkRecipient {
        var recipient: PkRecipient = .{
            .ptr = c.olm_pk_decryption((try b.memory(c.olm_pk_decryption_size())).ptr).?,
            .public_key = undefined,
        };
        const private_key = try b.random(c.olm_pk_private_key_length());
        _ = check(c.olm_pk_key_from_private(recipient.ptr, &recipient.public_key, recipient.public_key.len, private_key.ptr, private_key.len), recipient.lastError());
        return recipient;
    }

    fn lastError(recipient: PkRecipient) [*c]const u8 {
        return c.olm_pk_decryption_last_error(recipient.ptr);
    }
};

/// An encryption to a recipient's public key, which encrypts the room key.
const PkEncryption = struct {
    ptr: *c.OlmPkEncryption,

    fn init(b: *const Bench, public_key: *const [43]u8) !PkEncryption {
        const encryption: PkEncryption = .{ .ptr = c.olm_pk_encryption((try b.memory(c.olm_pk_encryption_size())).ptr).? };
        _ = check(c.olm_pk_encryption_set_recipient_key(encryption.ptr, public_key, public_key.len), encryption.lastError());
        return encryption;
    }

    fn lastError(encryption: PkEncryption) [*c]const u8 {
        return c.olm_pk_encryption_last_error(encryption.ptr);
    }

    fn ciphertextLength(encryption: PkEncryption) usize {
        return c.olm_pk_ciphertext_length(encryption.ptr, room_key.len);
    }

    /// Encrypts the room key with fresh random bytes, each field in base64.
    fn encrypt(encryption: PkEncryption, b: *const Bench, ciphertext: []u8, mac: *[11]u8, ephemeral_key: *[43]u8) void {
        var random: [32]u8 = undefined;
        b.io.random(&random);
        _ = check(c.olm_pk_encrypt(
            encryption.ptr,
            &room_key,
            room_key.len,
            ciphertext.ptr,
            ciphertext.len,
            mac,
            mac.len,
            ephemeral_key,
            ephemeral_key.len,
            &random,
            random.len,
        ), encryption.lastError());
    }
};

const measures = struct {
    fn account(b: *Bench) !?f64 {
        const memory = try b.memory(c.olm_account_size());
        var random: [64]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            const a = c.olm_account(memory.ptr).?;
            b.io.random(&random);
            _ = check(c.olm_create_account(a, &random, random.len), c.olm_account_last_error(a));
            std.mem.doNotOptimizeAway(a);
            _ = c.olm_clear_account(a);
        }
        return b.end();
    }

    fn otk50(b: *Bench) !?f64 {
        const a: Account = try .init(b);
        var random: [50 * 32]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            b.io.random(&random);
            _ = check(c.olm_account_generate_one_time_keys(a.ptr, 50, &random, random.len), a.lastError());
        }
        return b.end();
    }

    fn outbound(b: *Bench) !?f64 {
        const alice: Account = try .init(b);
        const bob: Account = try .init(b);
        try bob.generateOneTimeKeys(b, 1);
        const identity_key = bob.identityKey();
        const one_time_key = bob.oneTimeKey();
        const memory = try b.memory(c.olm_session_size());
        var random: [64]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            const s = c.olm_session(memory.ptr).?;
            b.io.random(&random);
            _ = check(c.olm_create_outbound_session(s, alice.ptr, &identity_key, 43, &one_time_key, 43, &random, random.len), c.olm_session_last_error(s));
            std.mem.doNotOptimizeAway(s);
            _ = c.olm_clear_session(s);
        }
        return b.end();
    }

    /// A first message to each of `count` accounts, which each receives:
    /// it makes the session, decrypts the message and forgets the one-time
    /// key, as vodozemac's `create_inbound_session` does in one call.
    fn inbound(b: *Bench) !?f64 {
        const alice: Account = try .init(b);
        const alice_key = alice.identityKey();
        const bobs = try b.gpa.alloc(Account, b.count);
        // libolm decodes the message in place both to make the session and
        // to decrypt, so each takes a copy of its own.
        const for_session: Messages = try .init(b.gpa, b.count, 512);
        const for_decrypt: Messages = try .init(b.gpa, b.count, 512);
        const sending = Session.init(try b.memory(c.olm_session_size()));
        for (bobs, 0..) |*bob, i| {
            bob.* = try .init(b);
            try bob.generateOneTimeKeys(b, 1);
            try sending.createOutbound(b, alice, &bob.identityKey(), &bob.oneTimeKey());
            _, const message = sending.encrypt(b, "hello", for_session.slot(i));
            for_session.lengths[i] = message.len;
            for_decrypt.lengths[i] = message.len;
            @memcpy(for_decrypt.get(i), message);
        }
        const memory = try b.memory(c.olm_session_size());
        var out: [512]u8 = undefined;
        if (!b.begin()) return null;
        for (bobs, 0..) |bob, i| {
            const s = c.olm_session(memory.ptr).?;
            const message = for_session.get(i);
            _ = check(c.olm_create_inbound_session_from(s, bob.ptr, &alice_key, 43, message.ptr, message.len), c.olm_session_last_error(s));
            const decrypting = for_decrypt.get(i);
            _ = check(c.olm_decrypt(s, c.OLM_MESSAGE_TYPE_PRE_KEY, decrypting.ptr, decrypting.len, &out, out.len), c.olm_session_last_error(s));
            _ = check(c.olm_remove_one_time_keys(bob.ptr, s), bob.lastError());
            std.mem.doNotOptimizeAway(s);
            _ = c.olm_clear_session(s);
        }
        return b.end();
    }

    fn @"olm-encrypt"(b: *Bench) !?f64 {
        const pair: Pair = try .init(b);
        var out: [4096]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(pair.alice_session.encrypt(b, &plaintext, &out));
        return b.end();
    }

    fn @"olm-decrypt"(b: *Bench) !?f64 {
        const pair: Pair = try .init(b);
        // Later messages carry a longer counter, so each slot has room to spare.
        const messages: Messages = try .init(b.gpa, b.count, c.olm_encrypt_message_length(pair.alice_session.ptr, plaintext.len) + 16);
        for (messages.lengths, 0..) |*length, i| {
            _, const message = pair.alice_session.encrypt(b, &plaintext, messages.slot(i));
            length.* = message.len;
        }
        var out: [4096]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |i| {
            const message = messages.get(i);
            const n = check(c.olm_decrypt(pair.bob_session.ptr, c.OLM_MESSAGE_TYPE_MESSAGE, message.ptr, message.len, &out, out.len), pair.bob_session.lastError());
            std.mem.doNotOptimizeAway(out[0..n]);
        }
        return b.end();
    }

    fn @"megolm-encrypt"(b: *Bench) !?f64 {
        const session: OutboundGroupSession = try .init(b);
        var out: [4096]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(session.encrypt(&out));
        return b.end();
    }

    fn @"megolm-decrypt"(b: *Bench) !?f64 {
        const outbound_session: OutboundGroupSession = try .init(b);
        const session = c.olm_inbound_group_session((try b.memory(c.olm_inbound_group_session_size())).ptr).?;
        var key: [512]u8 = undefined;
        const session_key = outbound_session.sessionKey(&key);
        _ = check(c.olm_init_inbound_group_session(session, session_key.ptr, session_key.len), inboundLastError(session));
        const messages: Messages = try .init(b.gpa, b.count, c.olm_group_encrypt_message_length(outbound_session.ptr, plaintext.len) + 16);
        for (messages.lengths, 0..) |*length, i| length.* = outbound_session.encrypt(messages.slot(i)).len;
        var out: [4096]u8 = undefined;
        var index: u32 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |i| {
            const message = messages.get(i);
            const n = check(c.olm_group_decrypt(session, message.ptr, message.len, &out, out.len, &index), inboundLastError(session));
            std.mem.doNotOptimizeAway(out[0..n]);
        }
        return b.end();
    }

    /// `count` operations of `many.messages` messages each, all of one
    /// session, decrypted one by one or each operation's in one call to
    /// `olm_group_decrypt_batch`, which checks their signatures together.
    fn decryptMany(b: *Bench, many: Many) !?f64 {
        const outbound_session: OutboundGroupSession = try .init(b);
        const session = c.olm_inbound_group_session((try b.memory(c.olm_inbound_group_session_size())).ptr).?;
        var key: [512]u8 = undefined;
        const session_key = outbound_session.sessionKey(&key);
        _ = check(c.olm_init_inbound_group_session(session, session_key.ptr, session_key.len), inboundLastError(session));
        const total = b.count * many.messages;
        const messages: Messages = try .init(b.gpa, total, c.olm_group_encrypt_message_length(outbound_session.ptr, plaintext.len) + 16);
        for (messages.lengths, 0..) |*length, i| length.* = outbound_session.encrypt(messages.slot(i)).len;
        const message_ptrs = try b.gpa.alloc([*]u8, total);
        for (message_ptrs, 0..) |*ptr, i| ptr.* = messages.slot(i).ptr;
        const outs = try b.gpa.alloc([4096]u8, many.messages);
        const plaintexts = try b.gpa.alloc([*]u8, many.messages);
        for (plaintexts, outs) |*ptr, *out| ptr.* = out;
        const max_lengths = try b.gpa.alloc(usize, many.messages);
        @memset(max_lengths, outs[0].len);
        const lengths = try b.gpa.alloc(usize, many.messages);
        const indexes = try b.gpa.alloc(u32, many.messages);
        if (!b.begin()) return null;
        for (0..b.count) |k| {
            const first = k * many.messages;
            if (options.has_batch and many.batch) {
                const decrypted = olm_group_decrypt_batch(
                    session,
                    many.messages,
                    message_ptrs[first..].ptr,
                    messages.lengths[first..].ptr,
                    plaintexts.ptr,
                    max_lengths.ptr,
                    lengths.ptr,
                    indexes.ptr,
                    null,
                );
                if (decrypted != many.messages) std.process.fatal("the batch failed: {s}", .{inboundLastError(session)});
            } else {
                for (lengths, outs, indexes, first..) |*length, *out, *index, i| {
                    const message = messages.get(i);
                    length.* = check(c.olm_group_decrypt(session, message.ptr, message.len, out, out.len, index), inboundLastError(session));
                }
            }
            for (lengths, outs) |length, *out| std.mem.doNotOptimizeAway(out[0..length]);
        }
        return b.end();
    }

    fn @"advance-20"(b: *Bench) !?f64 {
        return advance(b, 1 << 20);
    }

    fn @"advance-24"(b: *Bench) !?f64 {
        return advance(b, 1 << 24);
    }

    /// Imports a session at index 0 and exports it at `index`, so that the
    /// ratchet advances by `index`; importing checks no signature.
    fn advance(b: *Bench, index: u32) !?f64 {
        const outbound_session: OutboundGroupSession = try .init(b);
        const memory = try b.memory(c.olm_inbound_group_session_size());
        const first = c.olm_inbound_group_session(memory.ptr).?;
        var key: [512]u8 = undefined;
        const session_key = outbound_session.sessionKey(&key);
        _ = check(c.olm_init_inbound_group_session(first, session_key.ptr, session_key.len), inboundLastError(first));
        var exported_buffer: [512]u8 = undefined;
        const exported = exported_buffer[0..check(c.olm_export_inbound_group_session(first, &exported_buffer, exported_buffer.len, 0), inboundLastError(first))];
        var out: [512]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            const s = c.olm_inbound_group_session(memory.ptr).?;
            _ = check(c.olm_import_inbound_group_session(s, exported.ptr, exported.len), inboundLastError(s));
            const n = check(c.olm_export_inbound_group_session(s, &out, out.len, index), inboundLastError(s));
            std.mem.doNotOptimizeAway(out[0..n]);
            _ = c.olm_clear_inbound_group_session(s);
        }
        return b.end();
    }

    fn @"pickle-session"(b: *Bench) !?f64 {
        const pair: Pair = try .init(b);
        var out: [8192]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            const n = check(c.olm_pickle_session(pair.alice_session.ptr, &pickle_key, pickle_key.len, &out, out.len), pair.alice_session.lastError());
            std.mem.doNotOptimizeAway(out[0..n]);
        }
        return b.end();
    }

    fn @"unpickle-session"(b: *Bench) !?f64 {
        const pair: Pair = try .init(b);
        var buffer: [8192]u8 = undefined;
        const pickled = buffer[0..check(c.olm_pickle_session(pair.alice_session.ptr, &pickle_key, pickle_key.len, &buffer, buffer.len), pair.alice_session.lastError())];
        const memory = try b.memory(c.olm_session_size());
        var copy: [8192]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            // Unpickling decodes in place, so each takes a fresh copy.
            @memcpy(copy[0..pickled.len], pickled);
            const s = c.olm_session(memory.ptr).?;
            _ = check(c.olm_unpickle_session(s, &pickle_key, pickle_key.len, &copy, pickled.len), c.olm_session_last_error(s));
            std.mem.doNotOptimizeAway(s);
            _ = c.olm_clear_session(s);
        }
        return b.end();
    }

    /// An account with fifty unpublished one-time keys.
    fn accountWithKeys(b: *const Bench) !Account {
        const a: Account = try .init(b);
        try a.generateOneTimeKeys(b, 50);
        return a;
    }

    fn @"pickle-account"(b: *Bench) !?f64 {
        const a = try accountWithKeys(b);
        var out: [32768]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            const n = check(c.olm_pickle_account(a.ptr, &pickle_key, pickle_key.len, &out, out.len), a.lastError());
            std.mem.doNotOptimizeAway(out[0..n]);
        }
        return b.end();
    }

    fn @"unpickle-account"(b: *Bench) !?f64 {
        const a = try accountWithKeys(b);
        var buffer: [32768]u8 = undefined;
        const pickled = buffer[0..check(c.olm_pickle_account(a.ptr, &pickle_key, pickle_key.len, &buffer, buffer.len), a.lastError())];
        const memory = try b.memory(c.olm_account_size());
        var copy: [32768]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            @memcpy(copy[0..pickled.len], pickled);
            const restored = c.olm_account(memory.ptr).?;
            _ = check(c.olm_unpickle_account(restored, &pickle_key, pickle_key.len, &copy, pickled.len), c.olm_account_last_error(restored));
            std.mem.doNotOptimizeAway(restored);
            _ = c.olm_clear_account(restored);
        }
        return b.end();
    }

    fn sas(b: *Bench) !?f64 {
        const peer = c.olm_sas((try b.memory(c.olm_sas_size())).ptr).?;
        const peer_random = try b.random(c.olm_create_sas_random_length(peer));
        _ = check(c.olm_create_sas(peer, peer_random.ptr, peer_random.len), c.olm_sas_last_error(peer));
        var peer_key: [43]u8 = undefined;
        _ = check(c.olm_sas_get_pubkey(peer, &peer_key, peer_key.len), c.olm_sas_last_error(peer));
        const memory = try b.memory(c.olm_sas_size());
        var random: [32]u8 = undefined;
        var public_key: [43]u8 = undefined;
        var their_key: [43]u8 = undefined;
        var emoji: [6]u8 = undefined;
        var mac: [43]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            const s = c.olm_sas(memory.ptr).?;
            b.io.random(&random);
            _ = check(c.olm_create_sas(s, &random, random.len), c.olm_sas_last_error(s));
            _ = check(c.olm_sas_get_pubkey(s, &public_key, public_key.len), c.olm_sas_last_error(s));
            std.mem.doNotOptimizeAway(&public_key);
            // Setting the key decodes it in place, so each takes a copy.
            their_key = peer_key;
            _ = check(c.olm_sas_set_their_key(s, &their_key, their_key.len), c.olm_sas_last_error(s));
            _ = check(c.olm_sas_generate_bytes(s, sas_info, sas_info.len, &emoji, emoji.len), c.olm_sas_last_error(s));
            std.mem.doNotOptimizeAway(&emoji);
            _ = check(c.olm_sas_calculate_mac_fixed_base64(s, sas_device_key, sas_device_key.len, sas_key_info, sas_key_info.len, &mac, mac.len), c.olm_sas_last_error(s));
            std.mem.doNotOptimizeAway(&mac);
            _ = check(c.olm_sas_calculate_mac_fixed_base64(s, sas_key_ids, sas_key_ids.len, sas_key_ids_info, sas_key_ids_info.len, &mac, mac.len), c.olm_sas_last_error(s));
            std.mem.doNotOptimizeAway(&mac);
            _ = c.olm_clear_sas(s);
        }
        return b.end();
    }

    fn @"pk-encrypt"(b: *Bench) !?f64 {
        const recipient: PkRecipient = try .init(b);
        const encryption: PkEncryption = try .init(b, &recipient.public_key);
        const ciphertext = try b.gpa.alloc(u8, encryption.ciphertextLength());
        var mac: [11]u8 = undefined;
        var ephemeral_key: [43]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            encryption.encrypt(b, ciphertext, &mac, &ephemeral_key);
            std.mem.doNotOptimizeAway(ciphertext);
        }
        return b.end();
    }

    fn @"pk-decrypt"(b: *Bench) !?f64 {
        const recipient: PkRecipient = try .init(b);
        const encryption: PkEncryption = try .init(b, &recipient.public_key);
        const messages: Messages = try .init(b.gpa, b.count, encryption.ciphertextLength());
        const macs = try b.gpa.alloc([11]u8, b.count);
        const ephemeral_keys = try b.gpa.alloc([43]u8, b.count);
        for (messages.lengths, macs, ephemeral_keys, 0..) |*length, *mac, *ephemeral_key, i| {
            encryption.encrypt(b, messages.slot(i), mac, ephemeral_key);
            length.* = messages.stride;
        }
        var out: [1024]u8 = undefined;
        if (!b.begin()) return null;
        for (macs, ephemeral_keys, 0..) |*mac, *ephemeral_key, i| {
            const message = messages.get(i);
            const n = check(c.olm_pk_decrypt(
                recipient.ptr,
                ephemeral_key,
                ephemeral_key.len,
                mac,
                mac.len,
                message.ptr,
                message.len,
                &out,
                out.len,
            ), recipient.lastError());
            std.mem.doNotOptimizeAway(out[0..n]);
        }
        return b.end();
    }

    fn @"pk-sign"(b: *Bench) !?f64 {
        const signing = c.olm_pk_signing((try b.memory(c.olm_pk_signing_size())).ptr).?;
        const seed = try b.random(c.olm_pk_signing_seed_length());
        var public_key: [43]u8 = undefined;
        _ = check(c.olm_pk_signing_key_from_seed(signing, &public_key, public_key.len, seed.ptr, seed.len), c.olm_pk_signing_last_error(signing));
        var signature: [86]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            _ = check(c.olm_pk_sign(signing, &signed, signed.len, &signature, signature.len), c.olm_pk_signing_last_error(signing));
            std.mem.doNotOptimizeAway(&signature);
        }
        return b.end();
    }
};
