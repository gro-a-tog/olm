//! Olm and Megolm between this library's Zig API and libolm 3.2.16's C API,
//! each way: messages, keys and pickles that one writes, the other reads.
//! Where both take the same random bytes, they must also write the same
//! bytes, which shows the formats agree byte for byte.
//!
//! `zig build interop-libolm` runs it. Tests are named for the side that
//! writes and the side that reads.

const std = @import("std");
const olm = @import("olm");
const c = @import("libolm");

const testing = std.testing;
const gpa = testing.allocator;
const base64 = olm.base64;

/// Fails with libolm's error string when `result` is libolm's error value.
fn check(result: usize, last_error: [*c]const u8) !usize {
    if (result == c.olm_error()) {
        std.debug.print("libolm failed: {s}\n", .{last_error});
        return error.LibolmFailed;
    }
    return result;
}

/// Memory for a libolm object, aligned as malloc aligns it.
fn objectMemory(size: usize) ![]align(16) u8 {
    return gpa.alignedAlloc(u8, .@"16", size);
}

const LibAccount = struct {
    memory: []align(16) u8,
    ptr: *c.OlmAccount,

    fn init(seed: [olm.Account.seed_length]u8) !LibAccount {
        const memory = try objectMemory(c.olm_account_size());
        const account: LibAccount = .{ .memory = memory, .ptr = c.olm_account(memory.ptr).? };
        var random = seed;
        _ = try check(c.olm_create_account(account.ptr, &random, random.len), account.lastError());
        return account;
    }

    fn deinit(account: *LibAccount) void {
        _ = c.olm_clear_account(account.ptr);
        gpa.free(account.memory);
    }

    fn lastError(account: LibAccount) [*c]const u8 {
        return c.olm_account_last_error(account.ptr);
    }

    /// The account's Curve25519 identity key, decoded from its JSON.
    fn curve25519(account: LibAccount) ![32]u8 {
        var json: [256]u8 = undefined;
        const n = try check(c.olm_account_identity_keys(account.ptr, &json, json.len), account.lastError());
        return decodeKey(json[0..n], "{\"curve25519\":\"".len);
    }

    fn generateOneTimeKey(account: LibAccount, seed: [32]u8) ![32]u8 {
        var random = seed;
        _ = try check(c.olm_account_generate_one_time_keys(account.ptr, 1, &random, random.len), account.lastError());
        var json: [256]u8 = undefined;
        const n = try check(c.olm_account_one_time_keys(account.ptr, &json, json.len), account.lastError());
        return decodeKey(json[0..n], "{\"curve25519\":{\"AAAAAQ\":\"".len);
    }
};

const LibSession = struct {
    memory: []align(16) u8,
    ptr: *c.OlmSession,

    fn init() !LibSession {
        const memory = try objectMemory(c.olm_session_size());
        return .{ .memory = memory, .ptr = c.olm_session(memory.ptr).? };
    }

    fn deinit(session: *LibSession) void {
        _ = c.olm_clear_session(session.ptr);
        gpa.free(session.memory);
    }

    fn lastError(session: LibSession) [*c]const u8 {
        return c.olm_session_last_error(session.ptr);
    }

    /// Encrypts `plaintext` and returns the message type and the message in
    /// base64, which the caller frees.
    fn encrypt(session: LibSession, plaintext: []const u8, seed: [32]u8) !struct { usize, []u8 } {
        const message_type = c.olm_encrypt_message_type(session.ptr);
        const out = try gpa.alloc(u8, c.olm_encrypt_message_length(session.ptr, plaintext.len));
        errdefer gpa.free(out);
        var random = seed;
        const random_length = c.olm_encrypt_random_length(session.ptr);
        _ = try check(c.olm_encrypt(session.ptr, plaintext.ptr, plaintext.len, &random, random_length, out.ptr, out.len), session.lastError());
        return .{ message_type, out };
    }

    fn decrypt(session: LibSession, message_type: usize, encoded: []const u8, out: []u8) ![]u8 {
        const copy = try gpa.dupe(u8, encoded);
        defer gpa.free(copy);
        const n = try check(c.olm_decrypt(session.ptr, message_type, copy.ptr, copy.len, out.ptr, out.len), session.lastError());
        return out[0..n];
    }
};

fn decodeKey(json: []const u8, offset: usize) ![32]u8 {
    var key: [32]u8 = undefined;
    _ = try base64.decode(&key, json[offset..][0..43]);
    return key;
}

/// Encodes an Olm message of ours as the C API hands it over.
fn encodeMessage(raw: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, base64.encodedLength(raw.len));
    _ = base64.encode(out, raw);
    return out;
}

fn decodeMessage(encoded: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, try base64.decodedLength(encoded.len));
    errdefer gpa.free(out);
    return base64.decode(out, encoded);
}

fn seedOf(comptime n: usize, byte: u8) [n]u8 {
    return @splat(byte);
}

test "olm: our pre-key and normal messages decrypt in libolm, and libolm's in ours" {
    var alice = olm.Account.generateDeterministic(seedOf(64, 1));
    defer alice.deinit();
    var bob = try LibAccount.init(seedOf(64, 2));
    defer bob.deinit();
    const bob_one_time_key = try bob.generateOneTimeKey(seedOf(32, 3));

    var ours = try olm.Session.createOutboundDeterministic(&alice, try bob.curve25519(), bob_one_time_key, seedOf(64, 4));
    defer ours.deinit();
    var theirs = try LibSession.init();
    defer theirs.deinit();
    var buffer: [1024]u8 = undefined;
    var plaintext: [1024]u8 = undefined;

    for (0..3) |round| {
        // Ours to libolm: pre-key messages until the first reply.
        const text = try std.fmt.bufPrint(&plaintext, "from Zig, round {d}", .{round});
        const sent = try ours.encryptDeterministic(text, seedOf(32, @intCast(10 + round)), &buffer);
        try testing.expectEqual(@as(olm.Session.MessageType, if (round == 0) .pre_key else .message), sent.message_type);
        const encoded = try encodeMessage(sent.bytes);
        defer gpa.free(encoded);
        if (round == 0) {
            const copy = try gpa.dupe(u8, encoded);
            defer gpa.free(copy);
            _ = try check(c.olm_create_inbound_session(theirs.ptr, bob.ptr, copy.ptr, copy.len), theirs.lastError());
            _ = try check(c.olm_remove_one_time_keys(bob.ptr, theirs.ptr), bob.lastError());
        }
        var out: [1024]u8 = undefined;
        try testing.expectEqualStrings(text, try theirs.decrypt(@backingInt(sent.message_type), encoded, &out));

        // libolm to ours: normal messages.
        const reply_text = try std.fmt.bufPrint(&plaintext, "from libolm, round {d}", .{round});
        const message_type, const reply = try theirs.encrypt(reply_text, seedOf(32, @intCast(20 + round)));
        defer gpa.free(reply);
        try testing.expectEqual(c.OLM_MESSAGE_TYPE_MESSAGE, message_type);
        const raw = try decodeMessage(reply);
        defer gpa.free(raw);
        try testing.expectEqualStrings(reply_text, try ours.decrypt(.message, raw, &out));
    }

    var their_id: [64]u8 = undefined;
    const n = try check(c.olm_session_id(theirs.ptr, &their_id, their_id.len), theirs.lastError());
    var our_id: [64]u8 = undefined;
    try testing.expectEqualStrings(base64.encode(&our_id, &ours.id()), their_id[0..n]);
}

test "olm: libolm's pre-key messages start a session in ours, and our replies decrypt in libolm" {
    var alice = try LibAccount.init(seedOf(64, 5));
    defer alice.deinit();
    var bob = olm.Account.generateDeterministic(seedOf(64, 6));
    defer bob.deinit();
    bob.generateOneTimeKeysDeterministic(&.{seedOf(32, 7)});
    const one_time_key = bob.one_time_keys[0].key_pair.public_key;

    var theirs = try LibSession.init();
    defer theirs.deinit();
    var identity_b64: [43]u8 = undefined;
    var one_time_b64: [43]u8 = undefined;
    _ = base64.encode(&identity_b64, &bob.curve25519_key.public_key);
    _ = base64.encode(&one_time_b64, &one_time_key);
    var random = seedOf(64, 8);
    _ = try check(c.olm_create_outbound_session(theirs.ptr, alice.ptr, &identity_b64, 43, &one_time_b64, 43, &random, 64), theirs.lastError());

    var out: [1024]u8 = undefined;
    var buffer: [1024]u8 = undefined;
    // Two pre-key messages, the second delivered first.
    const first_type, const first = try theirs.encrypt("first", seedOf(32, 0));
    defer gpa.free(first);
    const second_type, const second = try theirs.encrypt("second", seedOf(32, 0));
    defer gpa.free(second);
    try testing.expectEqual(c.OLM_MESSAGE_TYPE_PRE_KEY, first_type);
    const second_raw = try decodeMessage(second);
    defer gpa.free(second_raw);
    var ours = try olm.Session.createInbound(&bob, try alice.curve25519(), second_raw);
    defer ours.deinit();
    try testing.expectEqualStrings("second", try ours.decrypt(@fromBackingInt(@intCast(second_type)), second_raw, &out));
    const first_raw = try decodeMessage(first);
    defer gpa.free(first_raw);
    try testing.expect(ours.matchesInbound(null, first_raw));
    try testing.expectEqualStrings("first", try ours.decrypt(.pre_key, first_raw, &out));
    try testing.expect(bob.removeOneTimeKey(one_time_key) != null);

    for (0..3) |round| {
        const sent = try ours.encryptDeterministic("reply", seedOf(32, @intCast(30 + round)), &buffer);
        const encoded = try encodeMessage(sent.bytes);
        defer gpa.free(encoded);
        try testing.expectEqualStrings("reply", try theirs.decrypt(@backingInt(sent.message_type), encoded, &out));
        const message_type, const next = try theirs.encrypt("next", seedOf(32, @intCast(40 + round)));
        defer gpa.free(next);
        const raw = try decodeMessage(next);
        defer gpa.free(raw);
        try testing.expectEqualStrings("next", try ours.decrypt(@fromBackingInt(@intCast(message_type)), raw, &out));
    }
}

test "olm: from the same random bytes, ours and libolm write the same keys, messages and pickles" {
    var ours = olm.Account.generateDeterministic(seedOf(64, 9));
    defer ours.deinit();
    var theirs = try LibAccount.init(seedOf(64, 9));
    defer theirs.deinit();
    ours.generateOneTimeKeysDeterministic(&.{ seedOf(32, 10), seedOf(32, 11) });
    var random = seedOf(32, 10) ++ seedOf(32, 11);
    _ = try check(c.olm_account_generate_one_time_keys(theirs.ptr, 2, &random, random.len), theirs.lastError());
    ours.generateFallbackKeyDeterministic(seedOf(32, 12));
    var fallback_random = seedOf(32, 12);
    _ = try check(c.olm_account_generate_fallback_key(theirs.ptr, &fallback_random, 32), theirs.lastError());

    var a: [2048]u8 = undefined;
    var b: [2048]u8 = undefined;
    try testing.expectEqualStrings(try ours.identityKeysJson(&a), b[0..try check(c.olm_account_identity_keys(theirs.ptr, &b, b.len), theirs.lastError())]);
    try testing.expectEqualStrings(try ours.oneTimeKeysJson(&a), b[0..try check(c.olm_account_one_time_keys(theirs.ptr, &b, b.len), theirs.lastError())]);
    try testing.expectEqualStrings(
        try olm.Account.fallbackKeyJson(ours.unpublishedFallbackKey(), &a),
        b[0..try check(c.olm_account_unpublished_fallback_key(theirs.ptr, &b, b.len), theirs.lastError())],
    );
    var signature: [128]u8 = undefined;
    const signed = ours.sign("a message");
    try testing.expectEqualStrings(
        base64.encode(&a, &signed),
        signature[0..try check(c.olm_account_sign(theirs.ptr, "a message", 9, &signature, signature.len), theirs.lastError())],
    );
    try testing.expectEqualStrings(try ours.pickle("pickle key", &a), b[0..try check(c.olm_pickle_account(theirs.ptr, "pickle key", 10, &b, b.len), theirs.lastError())]);

    // Two sessions to the same peer from the same random bytes.
    const peer = olm.Account.generateDeterministic(seedOf(64, 13));
    var peer_identity: [43]u8 = undefined;
    _ = base64.encode(&peer_identity, &peer.curve25519_key.public_key);
    const peer_one_time_key = seedOf(32, 0x42);
    var peer_one_time: [43]u8 = undefined;
    _ = base64.encode(&peer_one_time, &peer_one_time_key);
    var our_session = try olm.Session.createOutboundDeterministic(&ours, peer.curve25519_key.public_key, peer_one_time_key, seedOf(64, 14));
    defer our_session.deinit();
    var their_session = try LibSession.init();
    defer their_session.deinit();
    var session_random = seedOf(64, 14);
    _ = try check(c.olm_create_outbound_session(their_session.ptr, theirs.ptr, &peer_identity, 43, &peer_one_time, 43, &session_random, 64), their_session.lastError());
    for ([_][]const u8{ "one", "two, a little longer than one block of AES" }) |text| {
        const sent = try our_session.encryptDeterministic(text, seedOf(32, 0), &a);
        const encoded = try encodeMessage(sent.bytes);
        defer gpa.free(encoded);
        _, const their_message = try their_session.encrypt(text, seedOf(32, 0));
        defer gpa.free(their_message);
        try testing.expectEqualStrings(their_message, encoded);
    }
    try testing.expectEqualStrings(
        try our_session.pickle("pickle key", &a),
        b[0..try check(c.olm_pickle_session(their_session.ptr, "pickle key", 10, &b, b.len), their_session.lastError())],
    );
}

test "olm: pickles move between ours and libolm, and the sessions go on" {
    var alice = olm.Account.generateDeterministic(seedOf(64, 15));
    defer alice.deinit();
    var bob = try LibAccount.init(seedOf(64, 16));
    defer bob.deinit();
    const bob_one_time_key = try bob.generateOneTimeKey(seedOf(32, 17));
    var ours = try olm.Session.createOutboundDeterministic(&alice, try bob.curve25519(), bob_one_time_key, seedOf(64, 18));
    defer ours.deinit();
    var buffer: [1024]u8 = undefined;
    var out: [1024]u8 = undefined;

    // Three messages; libolm reads the third first, keeping two skipped keys.
    var sent: [3][]u8 = undefined;
    for (&sent) |*s| s.* = try encodeMessage((try ours.encryptDeterministic("skipped", seedOf(32, 0), &buffer)).bytes);
    defer for (sent) |s| gpa.free(s);
    var theirs = try LibSession.init();
    defer theirs.deinit();
    const copy = try gpa.dupe(u8, sent[2]);
    defer gpa.free(copy);
    _ = try check(c.olm_create_inbound_session(theirs.ptr, bob.ptr, copy.ptr, copy.len), theirs.lastError());
    try testing.expectEqualStrings("skipped", try theirs.decrypt(0, sent[2], &out));

    // libolm's session, skipped keys and all, into ours; ours back.
    var pickled: [4096]u8 = undefined;
    const n = try check(c.olm_pickle_session(theirs.ptr, "key", 3, &pickled, pickled.len), theirs.lastError());
    var bob_ours = try olm.Session.unpickle("key", pickled[0..n]);
    defer bob_ours.deinit();
    try testing.expectEqualStrings("skipped", try bob_ours.decrypt(.pre_key, try decodeMessageInto(sent[0], &buffer), &out));
    const repickled = try bob_ours.pickle("key", &pickled);
    var restored = try LibSession.init();
    defer restored.deinit();
    _ = try check(c.olm_unpickle_session(restored.ptr, "key", 3, repickled.ptr, repickled.len), restored.lastError());
    try testing.expectEqualStrings("skipped", try restored.decrypt(0, sent[1], &out));

    // Accounts both ways.
    var account_pickle: [16384]u8 = undefined;
    const m = try check(c.olm_pickle_account(bob.ptr, "key", 3, &account_pickle, account_pickle.len), bob.lastError());
    var bob_account = try olm.Account.unpickle("key", account_pickle[0..m]);
    defer bob_account.deinit();
    try testing.expectEqual(try bob.curve25519(), bob_account.curve25519_key.public_key);
    const ours_pickled = try alice.pickle("other key", &account_pickle);
    var alice_lib = try LibAccount.init(seedOf(64, 0));
    defer alice_lib.deinit();
    _ = try check(c.olm_unpickle_account(alice_lib.ptr, "other key", 9, ours_pickled.ptr, ours_pickled.len), alice_lib.lastError());
    try testing.expectEqual(alice.curve25519_key.public_key, try alice_lib.curve25519());
}

fn decodeMessageInto(encoded: []const u8, out: []u8) ![]u8 {
    return base64.decode(out, encoded);
}

const LibOutbound = struct {
    memory: []align(16) u8,
    ptr: *c.OlmOutboundGroupSession,

    fn init(seed: [olm.megolm.OutboundSession.seed_length]u8) !LibOutbound {
        const memory = try objectMemory(c.olm_outbound_group_session_size());
        const session: LibOutbound = .{ .memory = memory, .ptr = c.olm_outbound_group_session(memory.ptr).? };
        var random = seed;
        _ = try check(c.olm_init_outbound_group_session(session.ptr, &random, random.len), c.olm_outbound_group_session_last_error(session.ptr));
        return session;
    }

    fn deinit(session: *LibOutbound) void {
        _ = c.olm_clear_outbound_group_session(session.ptr);
        gpa.free(session.memory);
    }

    fn encrypt(session: LibOutbound, plaintext: []const u8) ![]u8 {
        const out = try gpa.alloc(u8, c.olm_group_encrypt_message_length(session.ptr, plaintext.len));
        _ = try check(c.olm_group_encrypt(session.ptr, plaintext.ptr, plaintext.len, out.ptr, out.len), c.olm_outbound_group_session_last_error(session.ptr));
        return out;
    }

    fn sessionKey(session: LibOutbound, out: []u8) ![]u8 {
        const n = try check(c.olm_outbound_group_session_key(session.ptr, out.ptr, out.len), c.olm_outbound_group_session_last_error(session.ptr));
        return out[0..n];
    }
};

const LibInbound = struct {
    memory: []align(16) u8,
    ptr: *c.OlmInboundGroupSession,

    fn init() !LibInbound {
        const memory = try objectMemory(c.olm_inbound_group_session_size());
        return .{ .memory = memory, .ptr = c.olm_inbound_group_session(memory.ptr).? };
    }

    fn deinit(session: *LibInbound) void {
        _ = c.olm_clear_inbound_group_session(session.ptr);
        gpa.free(session.memory);
    }

    fn lastError(session: LibInbound) [*c]const u8 {
        return c.olm_inbound_group_session_last_error(session.ptr);
    }

    fn decrypt(session: LibInbound, encoded: []const u8, out: []u8) !struct { []u8, u32 } {
        const copy = try gpa.dupe(u8, encoded);
        defer gpa.free(copy);
        var index: u32 = undefined;
        const n = try check(c.olm_group_decrypt(session.ptr, copy.ptr, copy.len, out.ptr, out.len, &index), session.lastError());
        return .{ out[0..n], index };
    }
};

test "megolm: our messages decrypt in libolm at several indexes, from its session key and an exported key" {
    var ours = olm.megolm.OutboundSession.generateDeterministic(seedOf(160, 20));
    defer ours.deinit();
    var key_b64: [512]u8 = undefined;
    const session_key = base64.encode(&key_b64, &ours.sessionKey());
    var theirs = try LibInbound.init();
    defer theirs.deinit();
    _ = try check(c.olm_init_inbound_group_session(theirs.ptr, session_key.ptr, session_key.len), theirs.lastError());

    var messages: [6][]u8 = undefined;
    var buffer: [512]u8 = undefined;
    for (&messages, 0..) |*m, i| {
        const text = try std.fmt.bufPrint(&buffer, "group message {d}", .{i});
        var raw: [512]u8 = undefined;
        m.* = try encodeMessage(try ours.encrypt(text, &raw));
    }
    defer for (messages) |m| gpa.free(m);
    var out: [512]u8 = undefined;
    for ([_]u32{ 0, 4, 2, 5, 1 }) |i| {
        const plaintext, const index = try theirs.decrypt(messages[i], &out);
        try testing.expectEqual(i, index);
        try testing.expectEqualStrings(try std.fmt.bufPrint(&buffer, "group message {d}", .{i}), plaintext);
    }

    // libolm exports at 3; we import and decrypt from there.
    var exported: [512]u8 = undefined;
    const n = try check(c.olm_export_inbound_group_session(theirs.ptr, &exported, exported.len, 3), theirs.lastError());
    var raw_export: [olm.megolm.InboundSession.export_length]u8 = undefined;
    _ = try base64.decode(&raw_export, exported[0..n]);
    var imported: olm.megolm.InboundSession = try .import(&raw_export);
    defer imported.deinit();
    var raw: [512]u8 = undefined;
    const decrypted = try imported.decrypt(try base64.decode(&raw, messages[3]), &out);
    try testing.expectEqual(3, decrypted.message_index);
    try testing.expectError(error.UnknownMessageIndex, imported.decrypt(try base64.decode(&raw, messages[2]), &out));
}

test "megolm: libolm's messages decrypt in ours at several indexes and far ahead, and our export imports in libolm" {
    var theirs = try LibOutbound.init(seedOf(160, 21));
    defer theirs.deinit();
    var key_buffer: [512]u8 = undefined;
    const encoded_key = try theirs.sessionKey(&key_buffer);
    var session_key: [olm.megolm.InboundSession.session_key_length]u8 = undefined;
    _ = try base64.decode(&session_key, encoded_key);
    var ours: olm.megolm.InboundSession = try .init(&session_key);
    defer ours.deinit();

    var messages: [5][]u8 = undefined;
    for (&messages) |*m| m.* = try theirs.encrypt("from libolm");
    defer for (messages) |m| gpa.free(m);
    var raw: [512]u8 = undefined;
    var out: [512]u8 = undefined;
    for ([_]u32{ 3, 0, 4, 1 }) |i| {
        const decrypted = try ours.decrypt(try base64.decode(&raw, messages[i]), &out);
        try testing.expectEqual(i, decrypted.message_index);
        try testing.expectEqualStrings("from libolm", decrypted.plaintext);
    }

    // Our export at 2 imports in libolm, which then decrypts 2 but not 1.
    var exported: [512]u8 = undefined;
    const encoded_export = base64.encode(&exported, &try ours.exportAt(2));
    var imported = try LibInbound.init();
    defer imported.deinit();
    _ = try check(c.olm_import_inbound_group_session(imported.ptr, encoded_export.ptr, encoded_export.len), imported.lastError());
    _, const index = try imported.decrypt(messages[2], &out);
    try testing.expectEqual(2, index);
    try testing.expect(c.olm_inbound_group_session_is_verified(imported.ptr) == 1);
}

test "megolm: from the same random bytes, ours and libolm write the same session keys, messages and pickles" {
    var ours = olm.megolm.OutboundSession.generateDeterministic(seedOf(160, 22));
    defer ours.deinit();
    var theirs = try LibOutbound.init(seedOf(160, 22));
    defer theirs.deinit();
    var a: [1024]u8 = undefined;
    var b: [1024]u8 = undefined;
    try testing.expectEqualStrings(base64.encode(&a, &ours.sessionKey()), try theirs.sessionKey(&b));
    for ([_][]const u8{ "one", "two", "three, which is longer than a block" }) |text| {
        var raw: [512]u8 = undefined;
        const encoded = try encodeMessage(try ours.encrypt(text, &raw));
        defer gpa.free(encoded);
        const their_message = try theirs.encrypt(text);
        defer gpa.free(their_message);
        try testing.expectEqualStrings(their_message, encoded);
    }
    const n = try check(c.olm_pickle_outbound_group_session(theirs.ptr, "k", 1, &b, b.len), c.olm_outbound_group_session_last_error(theirs.ptr));
    try testing.expectEqualStrings(b[0..n], try ours.pickle("k", &a));

    var session_key: [olm.megolm.InboundSession.session_key_length]u8 = undefined;
    _ = try base64.decode(&session_key, try theirs.sessionKey(&b));
    var our_inbound: olm.megolm.InboundSession = try .init(&session_key);
    defer our_inbound.deinit();
    var their_inbound = try LibInbound.init();
    defer their_inbound.deinit();
    const key = try theirs.sessionKey(&b);
    _ = try check(c.olm_init_inbound_group_session(their_inbound.ptr, key.ptr, key.len), their_inbound.lastError());
    const m = try check(c.olm_pickle_inbound_group_session(their_inbound.ptr, "k", 1, &b, b.len), their_inbound.lastError());
    try testing.expectEqualStrings(b[0..m], try our_inbound.pickle("k", &a));
}
