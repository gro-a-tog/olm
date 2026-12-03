//! Megolm, the group ratchet that encrypts messages in a Matrix room: one
//! sender's ratchet and signing key, shared with each recipient once, then
//! one message after another, each decryptable from any later index the
//! recipient was given.

pub const Ratchet = @import("megolm/Ratchet.zig");
pub const OutboundSession = @import("megolm/OutboundSession.zig");
pub const InboundSession = @import("megolm/InboundSession.zig");
const ed25519 = @import("crypto/ed25519.zig");

test {
    _ = Ratchet;
    _ = OutboundSession;
    _ = InboundSession;
}

const std = @import("std");
const testing = std.testing;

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
    // A sender who holds the signing key can sign a message whose MAC is
    // wrong; the MAC must still be checked.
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
    // The pickle is deterministic, so equal sessions give equal pickles.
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
