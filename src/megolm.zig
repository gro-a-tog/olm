//! Megolm, the group ratchet that encrypts messages in a Matrix room. A sender
//! shares its ratchet and signing key once; a recipient can then decrypt every
//! message from the index it was given on.

pub const Ratchet = @import("megolm/Ratchet.zig");
pub const OutboundSession = @import("megolm/OutboundSession.zig");
pub const InboundSession = @import("megolm/InboundSession.zig");
const ed25519 = @import("crypto/ed25519.zig").With(.caller);
const base64 = @import("base64.zig").With(.caller);

/// A message of a batch across sessions, for `decryptBatch`.
pub const BatchItem = struct {
    /// The session the message belongs to.
    session: *InboundSession,
    /// The message, before base64.
    message: []const u8,
    /// Where its plaintext goes: `InboundSession.maxPlaintextLength(message)` bytes.
    out: []u8,
    /// What `session.decrypt` would have returned. Set by `decryptBatch`.
    result: InboundSession.DecryptError!InboundSession.Decrypted = undefined,
};

/// `InboundSession.decryptBatch` for messages of many sessions, in any order.
/// Each session's signatures are checked as one batch. Every result and every
/// session ends as one `decrypt` after another would leave it.
pub inline fn decryptBatch(items: []BatchItem) void {
    const Each = struct {
        pub fn sessionOf(_: @This(), item: *const BatchItem) *InboundSession {
            return item.session;
        }
    };
    InboundSession.decryptItems(BatchItem, items, Each{});
}

test {
    _ = Ratchet;
    _ = OutboundSession;
    _ = InboundSession;
}

const std = @import("std");
const testing = std.testing;
const vodozemac = @import("pickle/vectors.zig");

/// A message and the buffer it lives in.
const Sent = struct {
    buffer: [256]u8 = undefined,
    length: usize = 0,

    fn bytes(sent: *const Sent) []const u8 {
        return sent.buffer[0..sent.length];
    }
};

fn send(session: *OutboundSession, plaintext: []const u8) !Sent {
    var sent: Sent = .{};
    sent.length = (try session.encrypt(plaintext, &sent.buffer)).len;
    return sent;
}

fn expectReceived(session: *InboundSession, sent: *const Sent, index: u32, plaintext: []const u8) !void {
    var out: [256]u8 = undefined;
    try testing.expect(try InboundSession.maxPlaintextLength(sent.bytes()) >= plaintext.len);
    const decrypted = try session.decrypt(sent.bytes(), &out);
    try testing.expectEqual(index, decrypted.message_index);
    try testing.expectEqualStrings(plaintext, decrypted.plaintext);
}

test "a group session's messages decrypt at any index from its session key" {
    var outbound: OutboundSession = .generateDeterministic(@splat(1));
    defer outbound.deinit();
    const key = outbound.sessionKey();
    var sent: [5]Sent = undefined;
    const texts = [_][]const u8{ "zero", "one", "two", "three", "four" };
    for (&sent, texts) |*s, text| s.* = try send(&outbound, text);
    try testing.expectEqual(5, outbound.messageIndex());

    var inbound: InboundSession = try .init(&key);
    defer inbound.deinit();
    try testing.expect(inbound.is_verified);
    try testing.expectEqual(outbound.id(), inbound.id());
    for ([_]u32{ 3, 0, 4, 1, 1, 2 }) |i| try expectReceived(&inbound, &sent[i], i, texts[i]);
    try testing.expectEqual(0, inbound.firstKnownIndex());
}

test "a session key from a later index refuses earlier messages" {
    var outbound: OutboundSession = .generateDeterministic(@splat(2));
    defer outbound.deinit();
    const early = try send(&outbound, "early");
    const key = outbound.sessionKey();
    const later = try send(&outbound, "later");
    var inbound: InboundSession = try .init(&key);
    defer inbound.deinit();
    try testing.expectEqual(1, inbound.firstKnownIndex());
    var out: [256]u8 = undefined;
    try testing.expectError(error.UnknownMessageIndex, inbound.decrypt(early.bytes(), &out));
    try expectReceived(&inbound, &later, 1, "later");
}

test "an exported key imports as a session from its index, unverified" {
    var outbound: OutboundSession = .generateDeterministic(@splat(3));
    defer outbound.deinit();
    var inbound: InboundSession = try .init(&outbound.sessionKey());
    defer inbound.deinit();
    var sent: [4]Sent = undefined;
    for (&sent) |*s| s.* = try send(&outbound, "message");
    try expectReceived(&inbound, &sent[3], 3, "message");

    const exported = try inbound.exportAt(2);
    try testing.expectEqual(InboundSession.export_version, exported[0]);
    var imported: InboundSession = try .import(&exported);
    defer imported.deinit();
    try testing.expect(!imported.is_verified);
    try testing.expectEqual(2, imported.firstKnownIndex());
    var out: [256]u8 = undefined;
    try testing.expectError(error.UnknownMessageIndex, imported.decrypt(sent[1].bytes(), &out));
    try expectReceived(&imported, &sent[2], 2, "message");
    try testing.expect(imported.is_verified);
    try testing.expectEqualSlices(u8, &exported, &(try imported.exportAt(2)));
    try testing.expectError(error.UnknownMessageIndex, imported.exportAt(1));

    var wrong = exported;
    wrong[0] = 2;
    try testing.expectError(error.BadSessionKey, InboundSession.import(&wrong));
}

test "a session key or message that was changed is refused" {
    var outbound: OutboundSession = .generateDeterministic(@splat(4));
    defer outbound.deinit();
    var key = outbound.sessionKey();
    key[10] ^= 1;
    try testing.expectError(error.SignatureVerificationFailed, InboundSession.init(&key));
    key[10] ^= 1;
    key[0] = 3;
    try testing.expectError(error.BadSessionKey, InboundSession.init(&key));
    key[0] = OutboundSession.session_key_version;

    var inbound: InboundSession = try .init(&key);
    defer inbound.deinit();
    var sent = try send(&outbound, "message");
    var out: [256]u8 = undefined;
    sent.buffer[5] ^= 1;
    try testing.expectError(error.SignatureVerificationFailed, inbound.decrypt(sent.bytes(), &out));
    sent.buffer[5] ^= 1;
    sent.buffer[0] = 4;
    try testing.expectError(error.BadMessageVersion, inbound.decrypt(sent.bytes(), &out));
    sent.buffer[0] = 3;
    try testing.expectError(error.NoSpaceLeft, inbound.decrypt(sent.bytes(), out[0..8]));
    try expectReceived(&inbound, &sent, 0, "message");
}

test "a changed MAC under a valid signature is refused" {
    var outbound: OutboundSession = .generateDeterministic(@splat(5));
    defer outbound.deinit();
    var inbound: InboundSession = try .init(&outbound.sessionKey());
    defer inbound.deinit();
    var sent = try send(&outbound, "message");
    const signed_length = sent.length - ed25519.signature_length;
    sent.buffer[signed_length - 1] ^= 1;
    sent.buffer[signed_length..][0..ed25519.signature_length].* = outbound.signing_key.sign(sent.buffer[0..signed_length]);
    var out: [256]u8 = undefined;
    try testing.expectError(error.AuthenticationFailed, inbound.decrypt(sent.bytes(), &out));
    try testing.expectEqual(0, inbound.latest_ratchet.counter);
}

test "a session advanced far decrypts from a key at index zero" {
    var outbound: OutboundSession = .generateDeterministic(@splat(6));
    defer outbound.deinit();
    var inbound: InboundSession = try .init(&outbound.sessionKey());
    defer inbound.deinit();
    for ([_]u32{ 1 << 20, (1 << 24) + 5, (1 << 24) + 0x10203 }) |index| {
        outbound.ratchet.advanceTo(index);
        const sent = try send(&outbound, "far");
        try expectReceived(&inbound, &sent, index, "far");
    }
}

test "group sessions survive their pickles" {
    var outbound: OutboundSession = .generateDeterministic(@splat(7));
    defer outbound.deinit();
    var inbound: InboundSession = try .init(&outbound.sessionKey());
    defer inbound.deinit();
    const sent = try send(&outbound, "before");
    try expectReceived(&inbound, &sent, 0, "before");

    var buffer: [1024]u8 = undefined;
    var copy: [1024]u8 = undefined;
    const outbound_pickle = try outbound.pickle("key", &buffer);
    try testing.expectEqual(OutboundSession.pickled_length, outbound_pickle.len);
    @memcpy(copy[0..outbound_pickle.len], outbound_pickle);
    var outbound_restored = try OutboundSession.unpickle("key", copy[0..outbound_pickle.len]);
    defer outbound_restored.deinit();
    var again: [1024]u8 = undefined;
    try testing.expectEqualStrings(outbound_pickle, try outbound_restored.pickle("key", &again));

    const inbound_pickle = try inbound.pickle("key", &buffer);
    try testing.expectEqual(InboundSession.pickled_length, inbound_pickle.len);
    @memcpy(copy[0..inbound_pickle.len], inbound_pickle);
    var inbound_restored = try InboundSession.unpickle("key", copy[0..inbound_pickle.len]);
    defer inbound_restored.deinit();
    try testing.expectEqualStrings(inbound_pickle, try inbound_restored.pickle("key", &again));

    const after = try send(&outbound_restored, "after");
    try expectReceived(&inbound_restored, &after, 1, "after");
    @memcpy(copy[0..inbound_pickle.len], inbound_pickle);
    try testing.expectError(error.AuthenticationFailed, InboundSession.unpickle("other", copy[0..inbound_pickle.len]));
}

/// Messages of one or more outbound sessions, and inbound sessions to
/// decrypt them with, for the tests of batches.
const BatchCase = struct {
    outbound: []OutboundSession,
    /// Per outbound session, one inbound session that decrypts one by one
    /// and one that decrypts as a batch.
    singles: []InboundSession,
    batched: []InboundSession,
    /// The messages and the index of each one's session.
    buffers: [][300]u8,
    lengths: []usize,
    senders: []usize,

    fn init(gpa: std.mem.Allocator, session_count: usize, n: usize, seed: u8) !BatchCase {
        var case: BatchCase = .{
            .outbound = try gpa.alloc(OutboundSession, session_count),
            .singles = try gpa.alloc(InboundSession, session_count),
            .batched = try gpa.alloc(InboundSession, session_count),
            .buffers = try gpa.alloc([300]u8, n),
            .lengths = try gpa.alloc(usize, n),
            .senders = try gpa.alloc(usize, n),
        };
        for (case.outbound, case.singles, case.batched, 0..) |*outbound, *single, *batched, k| {
            outbound.* = .generateDeterministic(@splat(seed +% @as(u8, @truncate(k))));
            single.* = try .init(&outbound.sessionKey());
            batched.* = single.*;
        }
        var prng: std.Random.DefaultPrng = .init(seed);
        const random = prng.random();
        var text: [200]u8 = undefined;
        for (case.buffers, case.lengths, case.senders, 0..) |*buffer, *length, *sender, i| {
            sender.* = random.uintLessThan(usize, session_count);
            random.bytes(&text);
            length.* = (try case.outbound[sender.*].encrypt(text[0 .. i % 200], buffer)).len;
        }
        return case;
    }

    fn deinit(case: *BatchCase, gpa: std.mem.Allocator) void {
        gpa.free(case.outbound);
        gpa.free(case.singles);
        gpa.free(case.batched);
        gpa.free(case.buffers);
        gpa.free(case.lengths);
        gpa.free(case.senders);
    }

    fn message(case: *const BatchCase, i: usize) []const u8 {
        return case.buffers[i][0..case.lengths[i]];
    }

    /// Changes one bit of message `i`'s signature.
    fn spoilSignature(case: *BatchCase, i: usize, bit: usize) void {
        const signature = case.buffers[i][case.lengths[i] - ed25519.signature_length ..][0..ed25519.signature_length];
        signature[(bit / 8) % 64] ^= @as(u8, 1) << @intCast(bit % 8);
    }

    /// Decrypts every message one by one with `singles` and as one batch
    /// with `batched`, and expects the same plaintexts, the same errors
    /// and the same sessions after.
    fn expectBatchMatches(case: *BatchCase, gpa: std.mem.Allocator, across_sessions: bool) !void {
        const n = case.buffers.len;
        const single_out = try gpa.alloc([300]u8, n);
        defer gpa.free(single_out);
        const batch_out = try gpa.alloc([300]u8, n);
        defer gpa.free(batch_out);
        const expected = try gpa.alloc(InboundSession.DecryptError!InboundSession.Decrypted, n);
        defer gpa.free(expected);
        for (expected, single_out, case.senders, 0..) |*result, *out, sender, i| {
            result.* = case.singles[sender].decrypt(case.message(i), out);
        }
        if (across_sessions) {
            const items = try gpa.alloc(BatchItem, n);
            defer gpa.free(items);
            for (items, batch_out, case.senders, 0..) |*item, *out, sender, i| {
                item.* = .{ .session = &case.batched[sender], .message = case.message(i), .out = out };
            }
            decryptBatch(items);
            for (items, expected) |item, want| try expectSameResult(want, item.result);
        } else {
            for (case.senders) |sender| try testing.expectEqual(0, sender);
            const items = try gpa.alloc(InboundSession.BatchItem, n);
            defer gpa.free(items);
            for (items, batch_out, 0..) |*item, *out, i| item.* = .{ .message = case.message(i), .out = out };
            case.batched[0].decryptBatch(items);
            for (items, expected) |item, want| try expectSameResult(want, item.result);
        }
        var buffer: [1024]u8 = undefined;
        var again: [1024]u8 = undefined;
        for (case.singles, case.batched) |*single, *batched| {
            try testing.expectEqualStrings(try single.pickle("k", &buffer), try batched.pickle("k", &again));
            try testing.expectEqual(single.verifying_key != null, batched.verifying_key != null);
        }
    }
};

fn expectSameResult(
    expected: InboundSession.DecryptError!InboundSession.Decrypted,
    actual: InboundSession.DecryptError!InboundSession.Decrypted,
) !void {
    const want = expected catch |err| return testing.expectError(err, actual);
    const got = try actual;
    try testing.expectEqual(want.message_index, got.message_index);
    try testing.expectEqualStrings(want.plaintext, got.plaintext);
}

test "a batch of 1, 2, 64 and 1000 messages gives what decrypting each alone gives, with a bad signature at the start, the middle or the end" {
    const gpa = testing.allocator;
    for ([_]usize{ 1, 2, 64, 1000 }, 0..) |n, k| {
        for ([_]?usize{ null, 0, n / 2, n - 1 }, 0..) |bad, j| {
            var case: BatchCase = try .init(gpa, 1, n, @truncate(k * 16 + j));
            defer case.deinit(gpa);
            if (bad) |i| case.spoilSignature(i, 7 * n + j);
            try case.expectBatchMatches(gpa, false);
        }
    }
}

test "a batch that accepts a message whose signature has one bit changed fails this test" {
    const gpa = testing.allocator;
    for (0..512) |bit| {
        var case: BatchCase = try .init(gpa, 1, 64, @truncate(bit));
        defer case.deinit(gpa);
        case.spoilSignature(32, bit);
        try case.expectBatchMatches(gpa, false);
        var out: [300]u8 = undefined;
        try testing.expectError(error.SignatureVerificationFailed, case.batched[0].decrypt(case.message(32), &out));
    }
}

test "a batch across sessions, their messages mixed, gives what decrypting each alone gives" {
    const gpa = testing.allocator;
    for ([_]usize{ 1, 3, 10 }, [_]usize{ 5, 300, 1000 }, 0..) |session_count, n, k| {
        var case: BatchCase = try .init(gpa, session_count, n, @truncate(0x80 + k));
        defer case.deinit(gpa);
        case.spoilSignature(0, 3);
        case.spoilSignature(n / 3, 100);
        case.spoilSignature(n - 1, 511);
        try case.expectBatchMatches(gpa, true);
    }
}

test "a batch reports each kind of failure as decrypt does, and moves the ratchets as decrypt does" {
    const gpa = testing.allocator;
    var case: BatchCase = try .init(gpa, 2, 40, 0x51);
    defer case.deinit(gpa);
    // A bad version, a message cut short and a MAC changed under a valid
    // signature.
    case.buffers[3][0] = 4;
    case.lengths[5] = 80;
    {
        const sender = case.senders[7];
        const signed_length = case.lengths[7] - ed25519.signature_length;
        case.buffers[7][signed_length - 1] ^= 1;
        case.buffers[7][signed_length..][0..ed25519.signature_length].* = case.outbound[sender].signing_key.sign(case.buffers[7][0..signed_length]);
    }
    // Message 9's sessions start after it.
    const late_sender = case.senders[9];
    const late_key = case.outbound[late_sender].sessionKey();
    case.singles[late_sender] = try .init(&late_key);
    case.batched[late_sender] = case.singles[late_sender];
    try case.expectBatchMatches(gpa, true);
    var out: [8]u8 = undefined;
    var items = [_]BatchItem{.{ .session = &case.batched[case.senders[0]], .message = case.message(0), .out = &out }};
    decryptBatch(&items);
    try testing.expectError(error.NoSpaceLeft, items[0].result);
}

test "a session of version 2 keeps its whole MAC, and a session of the other version refuses its messages" {
    var outbound: OutboundSession = .generateDeterministicWithVersion(@splat(9), .v2);
    defer outbound.deinit();
    const key = outbound.sessionKey();
    const sent = try send(&outbound, "whole MAC");
    try testing.expectEqual(4, sent.bytes()[0]);
    var v1_outbound: OutboundSession = .generateDeterministic(@splat(9));
    defer v1_outbound.deinit();
    try testing.expectEqual(v1_outbound.encryptedLength(9) + 24, outbound.encryptedLength(9));

    var inbound: InboundSession = try .initWithVersion(&key, .v2);
    defer inbound.deinit();
    try expectReceived(&inbound, &sent, 0, "whole MAC");

    var out: [256]u8 = undefined;
    var v1: InboundSession = try .init(&key);
    defer v1.deinit();
    try testing.expectError(error.BadMessageVersion, v1.decrypt(sent.bytes(), &out));
    var imported: InboundSession = try .importWithVersion(&(try inbound.exportAt(0)), .v2);
    defer imported.deinit();
    try expectReceived(&imported, &sent, 0, "whole MAC");

    var pickled: [InboundSession.pickled_length]u8 = undefined;
    try testing.expectError(error.UnsupportedVersion, inbound.pickle("key", &pickled));
    var outbound_pickled: [OutboundSession.pickled_length]u8 = undefined;
    try testing.expectError(error.UnsupportedVersion, outbound.pickle("key", &outbound_pickled));
}

test "two copies of one session order by their first index, and merge into the better" {
    var outbound: OutboundSession = .generateDeterministic(@splat(10));
    defer outbound.deinit();
    var full: InboundSession = try .init(&outbound.sessionKey());
    defer full.deinit();
    var sent: [5]Sent = undefined;
    for (&sent) |*s| s.* = try send(&outbound, "message");
    // Move the full copy's latest ratchet past the other's start.
    try expectReceived(&full, &sent[4], 4, "message");
    var later: InboundSession = try .import(&(try full.exportAt(3)));
    defer later.deinit();

    try testing.expectEqual(.lt, full.order(&later));
    try testing.expectEqual(.gt, later.order(&full));
    try testing.expectEqual(.eq, later.order(&later));

    var merged = later.merge(&full).?;
    defer merged.deinit();
    try testing.expectEqual(0, merged.firstKnownIndex());
    try testing.expect(merged.is_verified);
    try expectReceived(&merged, &sent[1], 1, "message");

    // Neither another session, another version nor a forged ratchet is a copy.
    var other_outbound: OutboundSession = .generateDeterministic(@splat(11));
    defer other_outbound.deinit();
    var other: InboundSession = try .init(&other_outbound.sessionKey());
    defer other.deinit();
    try testing.expectEqual(null, full.order(&other));
    try testing.expectEqual(null, full.merge(&other));
    var v2: InboundSession = try .importWithVersion(&(try full.exportAt(3)), .v2);
    defer v2.deinit();
    try testing.expectEqual(null, full.order(&v2));
    var forged_key = try full.exportAt(3);
    forged_key[5] ^= 1;
    var forged: InboundSession = try .import(&forged_key);
    defer forged.deinit();
    try testing.expectEqual(null, full.order(&forged));
    try testing.expectEqual(null, forged.order(&full));
}

test "a session advanced to an index no longer decrypts what came before it" {
    var outbound: OutboundSession = .generateDeterministic(@splat(12));
    defer outbound.deinit();
    var inbound: InboundSession = try .init(&outbound.sessionKey());
    defer inbound.deinit();
    var sent: [4]Sent = undefined;
    for (&sent) |*s| s.* = try send(&outbound, "message");
    inbound.advanceTo(2);
    try testing.expectEqual(2, inbound.firstKnownIndex());
    inbound.advanceTo(1);
    try testing.expectEqual(2, inbound.firstKnownIndex());
    var out: [256]u8 = undefined;
    try testing.expectError(error.UnknownMessageIndex, inbound.decrypt(sent[1].bytes(), &out));
    try expectReceived(&inbound, &sent[3], 3, "message");
    try expectReceived(&inbound, &sent[2], 2, "message");
}

test "a session whose index wraps past 2^32 still advances, orders and merges" {
    var outbound: OutboundSession = .generateDeterministic(@splat(13));
    defer outbound.deinit();
    outbound.ratchet.counter = 0xffff_fffe;
    var full: InboundSession = try .init(&outbound.sessionKey());
    defer full.deinit();
    var sent: [5]Sent = undefined;
    for (&sent) |*s| s.* = try send(&outbound, "message");
    var before_wrap: InboundSession = try .import(&(try full.exportAt(0xffff_ffff)));
    defer before_wrap.deinit();
    var after_wrap: InboundSession = try .import(&(try full.exportAt(1)));
    defer after_wrap.deinit();

    // With the latest ratchet at the start, then past the wrap.
    for (0..2) |_| {
        for ([_]*const InboundSession{ &before_wrap, &after_wrap }) |later| {
            try testing.expectEqual(.lt, full.order(later));
            try testing.expectEqual(.gt, later.order(&full));
            var merged = later.merge(&full).?;
            defer merged.deinit();
            try testing.expectEqual(0xffff_fffe, merged.firstKnownIndex());
        }
        try testing.expectEqual(.eq, full.order(&full));
        try expectReceived(&full, &sent[4], 2, "message");
    }

    // Before the wrap, the latest ratchet past it stays.
    full.advanceTo(0xffff_ffff);
    try testing.expectEqual(0xffff_ffff, full.firstKnownIndex());
    try testing.expectEqual(2, full.latest_ratchet.counter);
    // Past the wrap, the messages before it are out of reach.
    full.advanceTo(1);
    try testing.expectEqual(1, full.firstKnownIndex());
    var out: [256]u8 = undefined;
    for (sent[0..3]) |*s| try testing.expectError(error.UnknownMessageIndex, full.decrypt(s.bytes(), &out));
    try expectReceived(&full, &sent[3], 1, "message");
    // An index from before the wrap is an earlier one.
    full.advanceTo(0xffff_ffff);
    try testing.expectEqual(1, full.firstKnownIndex());
    try expectReceived(&full, &sent[3], 1, "message");
}

test "group sessions pickle in vodozemac's format as vodozemac does, byte for byte, and read its pickles" {
    var seed: [OutboundSession.seed_length]u8 = undefined;
    for (&seed, 0..) |*byte, i| byte.* = @truncate(i * 7 + 3);
    var buffer: [2048]u8 = undefined;

    var outbound: OutboundSession = .generateDeterministic(seed);
    defer outbound.deinit();
    for (0..3) |_| outbound.ratchet.advance();
    try expectPickleJson(OutboundSession, &outbound, vodozemac.group_v1);
    var outbound_v2: OutboundSession = .generateDeterministicWithVersion(seed, .v2);
    defer outbound_v2.deinit();
    for (0..3) |_| outbound_v2.ratchet.advance();
    try expectPickleJson(OutboundSession, &outbound_v2, vodozemac.group_v2);
    // libolm's pickle keeps no seed, so vodozemac's has the expansion.
    var outbound_from_libolm = try OutboundSession.unpickle(vodozemac.libolm_key, try outbound.pickle(vodozemac.libolm_key, &buffer));
    defer outbound_from_libolm.deinit();
    try expectPickleJson(OutboundSession, &outbound_from_libolm, vodozemac.group_from_libolm);

    var inbound: InboundSession = try .init(&outbound.sessionKey());
    defer inbound.deinit();
    try expectPickleJson(InboundSession, &inbound, vodozemac.inbound);
    var inbound_from_libolm = try InboundSession.unpickle(vodozemac.libolm_key, try inbound.pickle(vodozemac.libolm_key, &buffer));
    defer inbound_from_libolm.deinit();
    try expectPickleJson(InboundSession, &inbound_from_libolm, vodozemac.inbound_from_libolm);
    var imported: InboundSession = try .import(&try inbound.exportAt(5));
    defer imported.deinit();
    try expectPickleJson(InboundSession, &imported, vodozemac.inbound_imported);

    var copy: [2048]u8 = undefined;
    @memcpy(copy[0..vodozemac.group_v1.len], vodozemac.group_v1);
    var outbound_restored = try OutboundSession.unpickleJson(&vodozemac.key, copy[0..vodozemac.group_v1.len]);
    defer outbound_restored.deinit();
    try testing.expectEqual(outbound.sessionKey(), outbound_restored.sessionKey());
    @memcpy(copy[0..vodozemac.inbound.len], vodozemac.inbound);
    var inbound_restored = try InboundSession.unpickleJson(&vodozemac.key, copy[0..vodozemac.inbound.len]);
    defer inbound_restored.deinit();
    const sent = try send(&outbound_restored, "after the pickles");
    try expectReceived(&inbound_restored, &sent, 3, "after the pickles");

    @memcpy(copy[0..vodozemac.group_native.len], vodozemac.group_native);
    var native = try OutboundSession.unpickleJson(&vodozemac.key, copy[0..vodozemac.group_native.len]);
    defer native.deinit();
    var session_key: [OutboundSession.session_key_length]u8 = undefined;
    try testing.expectEqualSlices(u8, try base64.decode(&session_key, vodozemac.group_native_session_key), &native.sessionKey());
    try testing.expectEqual(2, native.messageIndex());
    try testing.expectEqualStrings(vodozemac.group_native, try native.pickleJson(&vodozemac.key, &buffer));
}

/// `session`'s pickle in vodozemac's format is `expected`, and reading
/// `expected` gives a session whose pickle is `expected` again.
fn expectPickleJson(comptime Session: type, session: *const Session, expected: []const u8) !void {
    var buffer: [2048]u8 = undefined;
    try testing.expectEqual(expected.len, session.pickledJsonLength());
    try testing.expectEqualStrings(expected, try session.pickleJson(&vodozemac.key, &buffer));
    var copy: [2048]u8 = undefined;
    @memcpy(copy[0..expected.len], expected);
    var restored = try Session.unpickleJson(&vodozemac.key, copy[0..expected.len]);
    defer restored.deinit();
    try testing.expectEqualStrings(expected, try restored.pickleJson(&vodozemac.key, &buffer));
}
