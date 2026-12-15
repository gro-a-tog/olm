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

/// Two devices, each with a session to the other, after one message each
/// way and one more from Alice, so that each has a sending and a receiving
/// chain.
const Pair = struct {
    alice: Account,
    bob: Account,
    alice_session: Session,
    bob_session: Session,

    fn init(io: Io) !Pair {
        var pair: Pair = .{ .alice = .generate(io), .bob = .generate(io), .alice_session = undefined, .bob_session = undefined };
        pair.bob.generateOneTimeKeys(io, 1);
        var it = pair.bob.unpublishedOneTimeKeys();
        const one_time_key = it.next().?.public_key;
        pair.alice_session = try .createOutbound(io, &pair.alice, pair.bob.identityKeys().curve25519, one_time_key);
        var buffer: [2048]u8 = undefined;
        var out: [2048]u8 = undefined;
        const first = try pair.alice_session.encrypt(io, "hello", &buffer);
        pair.bob_session = try .createInbound(&pair.bob, pair.alice.identityKeys().curve25519, first.bytes);
        _ = try pair.bob_session.decrypt(first.message_type, first.bytes, &out);
        const reply = try pair.bob_session.encrypt(io, "reply", &buffer);
        _ = try pair.alice_session.decrypt(reply.message_type, reply.bytes, &out);
        const next = try pair.alice_session.encrypt(io, "next", &buffer);
        _ = try pair.bob_session.decrypt(next.message_type, next.bytes, &out);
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
        var pair: Pair = try .init(b.io);
        var out: [2048]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(try pair.alice_session.encrypt(b.io, &plaintext, &out));
        return b.end();
    }

    fn @"olm-decrypt"(b: *Bench) !?f64 {
        var pair: Pair = try .init(b.io);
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
        var session: OutboundGroupSession = .generate(b.io);
        var out: [2048]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(try session.encrypt(&plaintext, &out));
        return b.end();
    }

    fn @"megolm-decrypt"(b: *Bench) !?f64 {
        var outbound_session: OutboundGroupSession = .generate(b.io);
        var session: InboundGroupSession = try .init(&outbound_session.sessionKey());
        const messages: Messages = try .init(b.gpa, b.count, 2048);
        var end: usize = 0;
        for (messages.ends) |*message_end| {
            end += (try outbound_session.encrypt(&plaintext, messages.bytes[end..])).len;
            message_end.* = end;
        }
        var out: [2048]u8 = undefined;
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
        const pair: Pair = try .init(b.io);
        var out: [4096]u8 = undefined;
        if (!b.begin()) return null;
        for (0..b.count) |_| std.mem.doNotOptimizeAway(try pair.alice_session.pickle(&pickle_key, &out));
        return b.end();
    }

    fn @"unpickle-session"(b: *Bench) !?f64 {
        const pair: Pair = try .init(b.io);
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
};
