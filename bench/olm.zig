//! Runs one measure of the benchmark on this library's Zig API.
//!
//!     bench-olm <measure> <count> <measured>
//!
//! Each measure first builds what its operations need, `count` of them where
//! each operation uses up its input, and then, when `measured` is 1, runs
//! the operation `count` times and prints the nanoseconds of one. Run with
//! `measured` 0, it builds the same and stops, so that `bench/run.sh` can
//! subtract the instructions of the setup from those of the measured run.
//! `memory` prints the bytes a session keeps instead.
//!
//! `megolm-each-<n>` and `megolm-batch-<n>` decrypt `n` messages of one
//! session in each operation: one by one, or in one call to the batch.
//!
//! `sas` is one side of a verification by emoji, from its key pair to both
//! of the MACs it sends; `pk-encrypt` and `pk-decrypt` are key backup's
//! encryption of one room key; `pk-sign` is a cross-signing signature.
//!
//! A measure that ends in `-v2` is the measure of its name without the
//! suffix, on sessions of version 2, whose MACs are whole. One that ends in
//! `-json` pickles in vodozemac's format, as vodozemac's own pickles are:
//! the account of `pickle-account`, and an outbound and an inbound Megolm
//! session.
//! `dehydrate` and `rehydrate` turn that account into a dehydrated device
//! (MSC3814) and back. `megolm-merge` merges two copies of one session,
//! `merge_gap` indices apart. The measures that start with `ecies-` and
//! `hpke-` are the secure channel of a QR login, of MSC4108 and of
//! MSC4388: `-establish` opens both ends of one, and the others send one
//! `m.login.secrets` from device S to device G on an open one.
//!
//! A program that lacks a measure prints `none` for it, and runs nothing,
//! so that `bench/run.sh` leaves it out of that row; this one lacks none.
//!
//! `bench/c_api.zig` runs the same measures on libolm's C API, and
//! `bench/vodozemac/src/bin/bench.rs` on vodozemac. Each takes its random
//! bytes from a CSPRNG in the process, seeded once by the system.

const std = @import("std");
const Io = std.Io;
const olm = @import("olm");
const Account = olm.Account;
const Session = olm.Session;
const OutboundGroupSession: type = olm.megolm.OutboundSession;
const InboundGroupSession: type = olm.megolm.InboundSession;
const Version = olm.message.Version;

pub const Measure = enum {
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
    memory,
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

/// The strings of one side of an m.sas.v1 exchange: the info of the bytes
/// and of the two MACs, and what the MACs cover, a device key and the list
/// of key ids.
const sas_info = "MATRIX_KEY_VERIFICATION_SAS|@alice:example.org|ALICEDEVICE|hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo|@bob:example.org|BOBDEVICE|3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08|txn";
const sas_key_info = "MATRIX_KEY_VERIFICATION_MAC@alice:example.orgALICEDEVICE@bob:example.orgBOBDEVICEtxned25519:ALICEDEVICE";
const sas_key_ids_info = "MATRIX_KEY_VERIFICATION_MAC@alice:example.orgALICEDEVICE@bob:example.orgBOBDEVICEtxnKEY_IDS";
const sas_device_key = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo";
const sas_key_ids = "ed25519:ALICEDEVICE";

/// A room key as key backup encrypts it: the JSON of a session's export,
/// with its sender's keys, is 449 bytes.
const room_key: [449]u8 = @splat('k');

/// What a cross-signing key signs, about the length of a device's keys in
/// canonical JSON.
const signed: [300]u8 = @splat('s');

/// The key a dehydrated device is sealed under.
const dehydration_key: [Account.dehydration_key_length]u8 = @splat(0x3c);

/// How many indices apart the two copies are that `megolm-merge` merges.
const merge_gap = 4;

/// The first message of a QR login's secure channel, which device S sends
/// as it opens its end, and device G's answer, as MSC4108 has them.
const login_initiate = "MATRIX_QR_CODE_LOGIN_INITIATE";
const login_ok = "MATRIX_QR_CODE_LOGIN_OK";

/// The longest message the channel then carries, `m.login.secrets`, with
/// three cross-signing keys and a backup key in compact JSON: 370 bytes.
const login_secrets: [370]u8 = @splat('q');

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
    if (Many.parse(args[1])) |many| {
        if (try measures.decryptMany(&bench, many)) |ns| try stdout.print("{d:.1}\n", .{ns});
    } else {
        const measure = std.meta.stringToEnum(Measure, args[1]) orelse std.process.fatal("no measure {s}", .{args[1]});
        switch (measure) {
            .memory => try stdout.print("established {d}\nfull {d}\n", .{ @sizeOf(Session), @sizeOf(Session) }),
            inline else => |m| if (try @field(measures, @tagName(m))(&bench)) |ns| try stdout.print("{d:.1}\n", .{ns}),
        }
    }
    try stdout.flush();
}

/// Two devices, each with a session of `version` to the other, after one
/// message each way and one more from Alice, so that each has a sending and
/// a receiving chain.
const Pair = struct {
    alice: Account,
    bob: Account,
    alice_session: Session,
    bob_session: Session,

    fn init(io: Io, version: Version) !Pair {
        var pair: Pair = .{ .alice = .generate(io), .bob = .generate(io), .alice_session = undefined, .bob_session = undefined };
        pair.bob.generateOneTimeKeys(io, 1);
        var it = pair.bob.unpublishedOneTimeKeys();
        const one_time_key = it.next().?.public_key;
        pair.alice_session = try .createOutboundWithVersion(io, &pair.alice, pair.bob.identityKeys().curve25519, one_time_key, version);
        var buffer: [2048]u8 = undefined;
        var out: [2048]u8 = undefined;
        const first = try pair.alice_session.encrypt(io, "hello", &buffer);
        pair.bob_session = try .createInboundWithVersion(&pair.bob, pair.alice.identityKeys().curve25519, first.bytes, version);
        _ = try pair.bob_session.decrypt(first.message_type, first.bytes, &out);
        const reply = try pair.bob_session.encrypt(io, "reply", &buffer);
        _ = try pair.alice_session.decrypt(reply.message_type, reply.bytes, &out);
        const next = try pair.alice_session.encrypt(io, "next", &buffer);
        // A message of the version starts with its byte.
        if (next.bytes[0] != version.toByte()) return error.WrongVersion;
        if (!std.mem.eql(u8, try pair.bob_session.decrypt(next.message_type, next.bytes, &out), "next")) return error.WrongPlaintext;
        return pair;
    }
};

/// Messages that one setup encrypts and the measured loop decrypts.
const Messages = struct {
    bytes: []u8,
    ends: []usize,

    fn init(gpa: std.mem.Allocator, count: usize, each: usize) !Messages {
        return .{ .bytes = try gpa.alloc(u8, count * each), .ends = try gpa.alloc(usize, count) };
    }

    fn get(m: Messages, i: usize) []const u8 {
        const start = if (i == 0) 0 else m.ends[i - 1];
        return m.bytes[start..m.ends[i]];
    }
};

/// Both ends of `olm.ecies`'s secure channel of a QR login as one
/// establishment opens them: device G's key pair, whose public key the QR
/// code shows, device S's end to that key with the first message it sends,
/// and G's end from that message, which decrypts it.
const EciesChannels = struct {
    s: olm.ecies.Channel,
    g: olm.ecies.Channel,
    /// What G decrypted of S's first message.
    initiate: [login_initiate.len]u8,

    fn establish(io: Io) !EciesChannels {
        var g_key_pair: olm.ecies.KeyPair = .generate(io);
        defer g_key_pair.deinit();
        var channels: EciesChannels = undefined;
        channels.s = try .initOutbound(io, g_key_pair.public_key, .{});
        var initial: [olm.ecies.ciphertextLength(login_initiate.len)]u8 = undefined;
        const ciphertext = try channels.s.encrypt(login_initiate, &initial);
        channels.g = try .initInbound(&g_key_pair, channels.s.publicKey(), .{});
        _ = try channels.g.decrypt(ciphertext, &channels.initiate);
        return channels;
    }

    fn deinit(channels: *EciesChannels) void {
        channels.s.deinit();
        channels.g.deinit();
    }

    /// Fails unless G read S's first message, both ends show one check
    /// code, and G decrypts `m.login.secrets` from S back.
    fn check(channels: *EciesChannels) !void {
        if (!std.mem.eql(u8, &channels.initiate, login_initiate)) return error.WrongPlaintext;
        if (!std.meta.eql(channels.s.checkCode(), channels.g.checkCode())) return error.WrongCheckCode;
        var ciphertext: [olm.ecies.ciphertextLength(login_secrets.len)]u8 = undefined;
        var out: [login_secrets.len]u8 = undefined;
        const decrypted = try channels.g.decrypt(try channels.s.encrypt(&login_secrets, &ciphertext), &out);
        if (!std.mem.eql(u8, decrypted, &login_secrets)) return error.WrongPlaintext;
    }
};

/// Both ends of `olm.hpke`'s secure channel of a QR login as one
/// establishment opens them both ways: device G's key pair, device S's end
/// to its key with the first message it seals, G's end from that message,
/// which opens it and seals the answer, and S's acceptance of the answer,
/// which it opens. No message has associated data.
const HpkeChannels = struct {
    s: olm.hpke.Channel,
    g: olm.hpke.Channel,
    /// What G opened of S's first message, and S of G's answer.
    initiate: [login_initiate.len]u8,
    ok: [login_ok.len]u8,

    fn establish(io: Io) !HpkeChannels {
        var g_key_pair: olm.hpke.KeyPair = .generate(io);
        defer g_key_pair.deinit();
        var channels: HpkeChannels = undefined;
        channels.s = try .initSender(io, g_key_pair.public_key, .{});
        var initial: [olm.hpke.ciphertextLength(login_initiate.len)]u8 = undefined;
        const initial_ciphertext = try channels.s.seal(login_initiate, "", &initial);
        channels.g = try .initRecipient(io, &g_key_pair, channels.s.encapsulated_key, .{});
        _ = try channels.g.open(initial_ciphertext, "", &channels.initiate);
        var response: [olm.hpke.ciphertextLength(login_ok.len)]u8 = undefined;
        const response_ciphertext = try channels.g.seal(login_ok, "", &response);
        try channels.s.acceptResponse(channels.g.response_nonce);
        _ = try channels.s.open(response_ciphertext, "", &channels.ok);
        return channels;
    }

    fn deinit(channels: *HpkeChannels) void {
        channels.s.deinit();
        channels.g.deinit();
    }

    /// Fails unless each end read the other's first message, both show one
    /// check code, and G opens `m.login.secrets` from S back.
    fn check(channels: *HpkeChannels) !void {
        if (!std.mem.eql(u8, &channels.initiate, login_initiate)) return error.WrongPlaintext;
        if (!std.mem.eql(u8, &channels.ok, login_ok)) return error.WrongPlaintext;
        if (!std.meta.eql(channels.s.checkCode(), channels.g.checkCode())) return error.WrongCheckCode;
        var ciphertext: [olm.hpke.ciphertextLength(login_secrets.len)]u8 = undefined;
        var out: [login_secrets.len]u8 = undefined;
        const opened = try channels.g.open(try channels.s.seal(&login_secrets, "", &ciphertext), "", &out);
        if (!std.mem.eql(u8, opened, &login_secrets)) return error.WrongPlaintext;
    }
};

const measures = struct {
    fn account(b: *Bench) !?f64 {
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            var a: Account = .generate(b.io);
            std.mem.doNotOptimizeAway(&a);
            a.deinit();
        }
        return b.end();
    }

    fn otk50(b: *Bench) !?f64 {
        var a: Account = .generate(b.io);
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            a.generateOneTimeKeys(b.io, 50);
            std.mem.doNotOptimizeAway(&a);
        }
        return b.end();
    }

    fn outbound(b: *Bench) !?f64 {
        const alice: Account = .generate(b.io);
        var bob: Account = .generate(b.io);
        bob.generateOneTimeKeys(b.io, 1);
        var it = bob.unpublishedOneTimeKeys();
        const one_time_key = it.next().?.public_key;
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            var s: Session = try .createOutbound(b.io, &alice, bob.identityKeys().curve25519, one_time_key);
            std.mem.doNotOptimizeAway(&s);
            s.deinit();
        }
        return b.end();
    }

    /// A first message to each of `count` accounts, which each receives:
    /// it makes the session, decrypts the message and forgets the one-time
    /// key, as vodozemac's `create_inbound_session` does in one call.
    fn inbound(b: *Bench) !?f64 {
        const alice: Account = .generate(b.io);
        const bobs = try b.gpa.alloc(Account, b.count);
        const one_time_keys = try b.gpa.alloc([32]u8, b.count);
        const messages: Messages = try .init(b.gpa, b.count, 256);
        var end: usize = 0;
        for (bobs, one_time_keys, messages.ends) |*bob, *one_time_key, *message_end| {
            bob.* = .generate(b.io);
            bob.generateOneTimeKeys(b.io, 1);
            var it = bob.unpublishedOneTimeKeys();
            one_time_key.* = it.next().?.public_key;
            var s: Session = try .createOutbound(b.io, &alice, bob.identityKeys().curve25519, one_time_key.*);
            const sent = try s.encrypt(b.io, "hello", messages.bytes[end..]);
            end += sent.bytes.len;
            message_end.* = end;
        }
        const alice_key = alice.identityKeys().curve25519;
        var out: [256]u8 = undefined;
        if (!b.begin()) return null;
        for (bobs, one_time_keys, 0..) |*bob, one_time_key, i| {
            const message = messages.get(i);
            var s: Session = try .createInbound(bob, alice_key, message);
            std.mem.doNotOptimizeAway(try s.decrypt(.pre_key, message, &out));
            _ = bob.removeOneTimeKey(one_time_key) orelse return error.NoKey;
            s.deinit();
        }
        return b.end();
    }

    fn @"olm-encrypt"(b: *Bench) !?f64 {
        return encryptSession(b, .v1);
    }

    fn @"olm-encrypt-v2"(b: *Bench) !?f64 {
        return encryptSession(b, .v2);
    }

    fn encryptSession(b: *Bench, version: Version) !?f64 {
        var pair: Pair = try .init(b.io, version);
        var out: [2048]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(try pair.alice_session.encrypt(b.io, &plaintext, &out));
        return b.end();
    }

    fn @"olm-decrypt"(b: *Bench) !?f64 {
        return decryptSession(b, .v1);
    }

    fn @"olm-decrypt-v2"(b: *Bench) !?f64 {
        return decryptSession(b, .v2);
    }

    fn decryptSession(b: *Bench, version: Version) !?f64 {
        var pair: Pair = try .init(b.io, version);
        const messages: Messages = try .init(b.gpa, b.count, 2048);
        var end: usize = 0;
        for (messages.ends) |*message_end| {
            const sent = try pair.alice_session.encrypt(b.io, &plaintext, messages.bytes[end..]);
            end += sent.bytes.len;
            message_end.* = end;
        }
        var out: [2048]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |i| std.mem.doNotOptimizeAway(try pair.bob_session.decrypt(.message, messages.get(i), &out));
        return b.end();
    }

    fn @"megolm-encrypt"(b: *Bench) !?f64 {
        return encryptGroupSession(b, .v1);
    }

    fn @"megolm-encrypt-v2"(b: *Bench) !?f64 {
        return encryptGroupSession(b, .v2);
    }

    fn encryptGroupSession(b: *Bench, version: Version) !?f64 {
        var session: OutboundGroupSession = .generateWithVersion(b.io, version);
        var out: [2048]u8 = undefined;
        // A message of the version starts with its byte.
        if ((try session.encrypt(&plaintext, &out))[0] != version.toByte()) return error.WrongVersion;
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(try session.encrypt(&plaintext, &out));
        return b.end();
    }

    fn @"megolm-decrypt"(b: *Bench) !?f64 {
        return decryptGroupSession(b, .v1);
    }

    fn @"megolm-decrypt-v2"(b: *Bench) !?f64 {
        return decryptGroupSession(b, .v2);
    }

    fn decryptGroupSession(b: *Bench, version: Version) !?f64 {
        var outbound_session: OutboundGroupSession = .generateWithVersion(b.io, version);
        var session: InboundGroupSession = try .initWithVersion(&outbound_session.sessionKey(), version);
        const messages: Messages = try .init(b.gpa, b.count, 2048);
        var end: usize = 0;
        for (messages.ends) |*message_end| {
            end += (try outbound_session.encrypt(&plaintext, messages.bytes[end..])).len;
            message_end.* = end;
        }
        var out: [2048]u8 = undefined;
        // A copy of the session, so that the measured one starts where it
        // did, decrypts the first message back.
        var copy = session;
        if (!std.mem.eql(u8, (try copy.decrypt(messages.get(0), &out)).plaintext, &plaintext)) return error.WrongPlaintext;
        if (!b.begin()) return null;
        for (0..b.count) |i| std.mem.doNotOptimizeAway(try session.decrypt(messages.get(i), &out));
        return b.end();
    }

    /// `count` operations of `many.messages` messages each, all of one
    /// session, decrypted one by one or each operation's in one call to
    /// `decryptBatch`, which checks their signatures together.
    fn decryptMany(b: *Bench, many: Many) !?f64 {
        var outbound_session: OutboundGroupSession = .generate(b.io);
        var session: InboundGroupSession = try .init(&outbound_session.sessionKey());
        const total = b.count * many.messages;
        const messages: Messages = try .init(b.gpa, total, 2048);
        var end: usize = 0;
        for (messages.ends) |*message_end| {
            end += (try outbound_session.encrypt(&plaintext, messages.bytes[end..])).len;
            message_end.* = end;
        }
        const outs = try b.gpa.alloc([2048]u8, many.messages);
        const items = try b.gpa.alloc(InboundGroupSession.BatchItem, total);
        for (items, 0..) |*item, i| item.* = .{ .message = messages.get(i), .out = &outs[i % many.messages] };
        if (!b.begin()) return null;
        if (many.batch) {
            for (0..b.count) |k| {
                const batch = items[k * many.messages ..][0..many.messages];
                session.decryptBatch(batch);
                for (batch) |item| std.mem.doNotOptimizeAway(try item.result);
            }
        } else {
            for (items) |item| std.mem.doNotOptimizeAway(try session.decrypt(item.message, item.out));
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
        var outbound_session: OutboundGroupSession = .generate(b.io);
        const exported = try (try InboundGroupSession.init(&outbound_session.sessionKey())).exportAt(0);
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            var s: InboundGroupSession = try .import(&exported);
            std.mem.doNotOptimizeAway(try s.exportAt(index));
            s.deinit();
        }
        return b.end();
    }

    fn @"pickle-session"(b: *Bench) !?f64 {
        const pair: Pair = try .init(b.io, .v1);
        var out: [4096]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(try pair.alice_session.pickle(&pickle_key, &out));
        return b.end();
    }

    fn @"unpickle-session"(b: *Bench) !?f64 {
        const pair: Pair = try .init(b.io, .v1);
        var buffer: [4096]u8 = undefined;
        const pickled = try pair.alice_session.pickle(&pickle_key, &buffer);
        var copy: [4096]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            // Unpickling decodes in place, so each takes a fresh copy.
            @memcpy(copy[0..pickled.len], pickled);
            var s: Session = try .unpickle(&pickle_key, copy[0..pickled.len]);
            std.mem.doNotOptimizeAway(&s);
            s.deinit();
        }
        return b.end();
    }

    /// An account with fifty unpublished one-time keys.
    fn accountWithKeys(io: Io) Account {
        var a: Account = .generate(io);
        a.generateOneTimeKeys(io, 50);
        return a;
    }

    fn @"pickle-account"(b: *Bench) !?f64 {
        const a = accountWithKeys(b.io);
        var out: [16384]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(try a.pickle(&pickle_key, &out));
        return b.end();
    }

    fn @"unpickle-account"(b: *Bench) !?f64 {
        const a = accountWithKeys(b.io);
        var buffer: [16384]u8 = undefined;
        const pickled = try a.pickle(&pickle_key, &buffer);
        var copy: [16384]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            @memcpy(copy[0..pickled.len], pickled);
            var restored: Account = try .unpickle(&pickle_key, copy[0..pickled.len]);
            std.mem.doNotOptimizeAway(&restored);
            restored.deinit();
        }
        return b.end();
    }

    /// One side of a verification by emoji: its key pair, the secret it
    /// agrees with the other side's key, the six bytes of the emoji, and
    /// the MACs of its device key and of the key ids in
    /// hkdf-hmac-sha256.v2.
    fn sas(b: *Bench) !?f64 {
        const peer: olm.sas.KeyPair = .generate(b.io);
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            var pair: olm.sas.KeyPair = .generate(b.io);
            std.mem.doNotOptimizeAway(&pair.public_key);
            var established = try pair.establish(peer.public_key);
            var emoji: [6]u8 = undefined;
            established.generateBytes(sas_info, &emoji);
            std.mem.doNotOptimizeAway(&emoji);
            std.mem.doNotOptimizeAway(established.calculateMacBase64(sas_device_key, sas_key_info, .hkdf_hmac_sha256_v2));
            std.mem.doNotOptimizeAway(established.calculateMacBase64(sas_key_ids, sas_key_ids_info, .hkdf_hmac_sha256_v2));
            established.deinit();
            pair.deinit();
        }
        return b.end();
    }

    fn @"pk-encrypt"(b: *Bench) !?f64 {
        var recipient: olm.pk.Decryption = .generate(b.io);
        defer recipient.deinit();
        const encryption: olm.pk.Encryption = .init(recipient.key_pair.public_key);
        var ciphertext: [olm.pk.ciphertextLength(room_key.len)]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(try encryption.encrypt(b.io, &room_key, &ciphertext));
        return b.end();
    }

    fn @"pk-decrypt"(b: *Bench) !?f64 {
        var recipient: olm.pk.Decryption = .generate(b.io);
        defer recipient.deinit();
        const encryption: olm.pk.Encryption = .init(recipient.key_pair.public_key);
        const length = comptime olm.pk.ciphertextLength(room_key.len);
        const ciphertexts = try b.gpa.alloc(u8, b.count * length);
        const messages = try b.gpa.alloc(olm.pk.Message, b.count);
        for (messages, 0..) |*message, i| message.* = try encryption.encrypt(b.io, &room_key, ciphertexts[i * length ..][0..length]);
        var out: [length]u8 = undefined;
        if (!b.begin()) return null;
        for (messages) |message| std.mem.doNotOptimizeAway(try recipient.decrypt(message, &out));
        return b.end();
    }

    fn @"pk-sign"(b: *Bench) !?f64 {
        var seed: [olm.pk.Signing.seed_length]u8 = undefined;
        b.io.random(&seed);
        var signing: olm.pk.Signing = .fromSeed(seed);
        defer signing.deinit();
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(signing.sign(&signed));
        return b.end();
    }

    fn @"pickle-account-json"(b: *Bench) !?f64 {
        const a = accountWithKeys(b.io);
        return pickleJson(b, &a);
    }

    fn @"unpickle-account-json"(b: *Bench) !?f64 {
        const a = accountWithKeys(b.io);
        return unpickleJson(b, &a);
    }

    fn @"pickle-megolm-outbound-json"(b: *Bench) !?f64 {
        const session: OutboundGroupSession = .generate(b.io);
        return pickleJson(b, &session);
    }

    fn @"unpickle-megolm-outbound-json"(b: *Bench) !?f64 {
        const session: OutboundGroupSession = .generate(b.io);
        return unpickleJson(b, &session);
    }

    fn @"pickle-megolm-inbound-json"(b: *Bench) !?f64 {
        const session = try inboundGroupSession(b.io);
        return pickleJson(b, &session);
    }

    fn @"unpickle-megolm-inbound-json"(b: *Bench) !?f64 {
        const session = try inboundGroupSession(b.io);
        return unpickleJson(b, &session);
    }

    fn @"pickle-session-json"(b: *Bench) !?f64 {
        const pair: Pair = try .init(b.io, .v1);
        return pickleJson(b, &pair.alice_session);
    }

    fn @"unpickle-session-json"(b: *Bench) !?f64 {
        const pair: Pair = try .init(b.io, .v1);
        return unpickleJson(b, &pair.alice_session);
    }

    /// A session from a new outbound session's key, verified.
    fn inboundGroupSession(io: Io) !InboundGroupSession {
        var outbound_session: OutboundGroupSession = .generate(io);
        return .init(&outbound_session.sessionKey());
    }

    /// Pickles `value` in vodozemac's format `count` times, once it has
    /// checked that the pickle reads back.
    fn pickleJson(b: *Bench, value: anytype) !?f64 {
        const out = try b.gpa.alloc(u8, value.pickledJsonLength());
        try expectJsonRoundTrip(b.gpa, value);
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(try value.pickleJson(&pickle_key, out));
        return b.end();
    }

    /// Reads `value`'s pickle in vodozemac's format back `count` times, each
    /// from a fresh copy, since unpickling decrypts in place.
    fn unpickleJson(b: *Bench, value: anytype) !?f64 {
        const T = @TypeOf(value.*);
        const buffer = try b.gpa.alloc(u8, value.pickledJsonLength());
        const pickled = try value.pickleJson(&pickle_key, buffer);
        const copy = try b.gpa.alloc(u8, pickled.len);
        try expectJsonRoundTrip(b.gpa, value);
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            @memcpy(copy, pickled);
            var restored: T = try .unpickleJson(&pickle_key, copy);
            std.mem.doNotOptimizeAway(&restored);
            restored.deinit();
        }
        return b.end();
    }

    /// Fails unless `value`'s pickle in vodozemac's format reads back as
    /// `value`, as far as its public calls show.
    fn expectJsonRoundTrip(gpa: std.mem.Allocator, value: anytype) !void {
        const T = @TypeOf(value.*);
        const buffer = try gpa.alloc(u8, value.pickledJsonLength());
        defer gpa.free(buffer);
        var restored: T = try .unpickleJson(&pickle_key, try value.pickleJson(&pickle_key, buffer));
        defer restored.deinit();
        const same = switch (T) {
            Account => std.meta.eql(value.identityKeys(), restored.identityKeys()) and
                value.one_time_key_count == restored.one_time_key_count,
            OutboundGroupSession => std.mem.eql(u8, &value.sessionKey(), &restored.sessionKey()),
            InboundGroupSession => value.is_verified == restored.is_verified and
                std.mem.eql(u8, &try value.exportAt(value.firstKnownIndex()), &try restored.exportAt(restored.firstKnownIndex())),
            Session => std.mem.eql(u8, &value.id(), &restored.id()),
            else => @compileError("no check for " ++ @typeName(T)),
        };
        if (!same) return error.WrongPickle;
    }

    fn dehydrate(b: *Bench) !?f64 {
        const a = accountWithKeys(b.io);
        const out = try b.gpa.alloc(u8, a.dehydratedLength());
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(try a.dehydrate(b.io, &dehydration_key, out));
        return b.end();
    }

    /// Reads the device back `count` times, each from a fresh copy, since
    /// rehydrating decrypts in place.
    fn rehydrate(b: *Bench) !?f64 {
        const a = accountWithKeys(b.io);
        const buffer = try b.gpa.alloc(u8, a.dehydratedLength());
        const device = try a.dehydrate(b.io, &dehydration_key, buffer);
        const copy = try b.gpa.alloc(u8, device.ciphertext.len);
        @memcpy(copy, device.ciphertext);
        {
            // The device holds the account's identity and its one-time keys.
            var restored: Account = try .rehydrate(&dehydration_key, copy, &device.nonce);
            defer restored.deinit();
            if (!std.meta.eql(a.identityKeys(), restored.identityKeys()) or
                restored.one_time_key_count != a.one_time_key_count) return error.WrongDevice;
        }
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            @memcpy(copy, device.ciphertext);
            var restored: Account = try .rehydrate(&dehydration_key, copy, &device.nonce);
            std.mem.doNotOptimizeAway(&restored);
            restored.deinit();
        }
        return b.end();
    }

    /// Merges a copy of one session from its key at index `merge_gap`,
    /// verified, with each of `count` copies imported at index 0, which are
    /// not, so that each merge moves a ratchet on by `merge_gap` to compare
    /// them and keeps the imported ratchet, now verified. vodozemac's merge
    /// moves the imported copy's latest ratchet on, so each is merged once.
    fn @"megolm-merge"(b: *Bench) !?f64 {
        var outbound_session: OutboundGroupSession = .generate(b.io);
        const exported = try (try InboundGroupSession.init(&outbound_session.sessionKey())).exportAt(0);
        var out: [2048]u8 = undefined;
        for (0..merge_gap) |_| _ = try outbound_session.encrypt(&plaintext, &out);
        const verified: InboundGroupSession = try .init(&outbound_session.sessionKey());
        const imported = try b.gpa.alloc(InboundGroupSession, b.count);
        @memset(imported, try .import(&exported));
        {
            var merged = verified.merge(&imported[0]) orelse return error.NotMerged;
            defer merged.deinit();
            if (merged.firstKnownIndex() != 0 or !merged.is_verified) return error.WrongMerge;
        }
        if (!b.begin()) return null;
        for (imported) |*copy| {
            var merged = verified.merge(copy) orelse return error.NotMerged;
            std.mem.doNotOptimizeAway(&merged);
            merged.deinit();
        }
        return b.end();
    }

    fn @"ecies-establish"(b: *Bench) !?f64 {
        var first: EciesChannels = try .establish(b.io);
        try first.check();
        first.deinit();
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            var channels: EciesChannels = try .establish(b.io);
            std.mem.doNotOptimizeAway(&channels);
            channels.deinit();
        }
        return b.end();
    }

    fn @"ecies-encrypt"(b: *Bench) !?f64 {
        var channels: EciesChannels = try .establish(b.io);
        try channels.check();
        var ciphertext: [olm.ecies.ciphertextLength(login_secrets.len)]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(try channels.s.encrypt(&login_secrets, &ciphertext));
        return b.end();
    }

    fn @"ecies-decrypt"(b: *Bench) !?f64 {
        var channels: EciesChannels = try .establish(b.io);
        try channels.check();
        const length = comptime olm.ecies.ciphertextLength(login_secrets.len);
        const ciphertexts = try b.gpa.alloc([length]u8, b.count);
        for (ciphertexts) |*ciphertext| _ = try channels.s.encrypt(&login_secrets, ciphertext);
        var out: [login_secrets.len]u8 = undefined;
        if (!b.begin()) return null;
        for (ciphertexts) |*ciphertext| std.mem.doNotOptimizeAway(try channels.g.decrypt(ciphertext, &out));
        return b.end();
    }

    fn @"hpke-establish"(b: *Bench) !?f64 {
        var first: HpkeChannels = try .establish(b.io);
        try first.check();
        first.deinit();
        if (!b.begin()) return null;
        for (0..b.count) |_| {
            var channels: HpkeChannels = try .establish(b.io);
            std.mem.doNotOptimizeAway(&channels);
            channels.deinit();
        }
        return b.end();
    }

    fn @"hpke-seal"(b: *Bench) !?f64 {
        var channels: HpkeChannels = try .establish(b.io);
        try channels.check();
        var ciphertext: [olm.hpke.ciphertextLength(login_secrets.len)]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(try channels.s.seal(&login_secrets, "", &ciphertext));
        return b.end();
    }

    fn @"hpke-open"(b: *Bench) !?f64 {
        var channels: HpkeChannels = try .establish(b.io);
        try channels.check();
        const length = comptime olm.hpke.ciphertextLength(login_secrets.len);
        const ciphertexts = try b.gpa.alloc([length]u8, b.count);
        for (ciphertexts) |*ciphertext| _ = try channels.s.seal(&login_secrets, "", ciphertext);
        var out: [login_secrets.len]u8 = undefined;
        if (!b.begin()) return null;
        for (ciphertexts) |*ciphertext| std.mem.doNotOptimizeAway(try channels.g.open(ciphertext, "", &out));
        return b.end();
    }
};
