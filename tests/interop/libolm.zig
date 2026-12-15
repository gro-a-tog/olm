//! Olm and Megolm between this library's Zig API and libolm 3.2.16's C API,
//! each way: messages, keys and pickles that one writes, the other reads.
//! Where both take the same random bytes, they must also write the same
//! bytes, which shows the formats agree byte for byte.
//!
//! `zig build interop-libolm` runs it. Tests are named for the side that
//! writes and the side that reads.

// zlinter-disable no_c_outside_ffi - calls libolm's C API, whose objects are memory the caller passes untyped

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
        const text = try std.mem.print(&plaintext, "from Zig, round {d}", .{round});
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
        const reply_text = try std.mem.print(&plaintext, "from libolm, round {d}", .{round});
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
        const text = try std.mem.print(&buffer, "group message {d}", .{i});
        var raw: [512]u8 = undefined;
        m.* = try encodeMessage(try ours.encrypt(text, &raw));
    }
    defer for (messages) |m| gpa.free(m);
    var out: [512]u8 = undefined;
    for ([_]u32{ 0, 4, 2, 5, 1 }) |i| {
        const plaintext, const index = try theirs.decrypt(messages[i], &out);
        try testing.expectEqual(i, index);
        try testing.expectEqualStrings(try std.mem.print(&buffer, "group message {d}", .{i}), plaintext);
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

// SAS, PK encryption and PK signing.

const LibSas = struct {
    memory: []align(16) u8,
    ptr: *c.OlmSAS,

    fn init(seed: [32]u8) !LibSas {
        const memory = try objectMemory(c.olm_sas_size());
        const sas: LibSas = .{ .memory = memory, .ptr = c.olm_sas(memory.ptr).? };
        var random = seed;
        _ = try check(c.olm_create_sas(sas.ptr, &random, random.len), sas.lastError());
        return sas;
    }

    fn deinit(sas: *LibSas) void {
        _ = c.olm_clear_sas(sas.ptr);
        gpa.free(sas.memory);
    }

    fn lastError(sas: LibSas) [*c]const u8 {
        return c.olm_sas_last_error(sas.ptr);
    }

    fn publicKey(sas: LibSas) ![32]u8 {
        var encoded: [43]u8 = undefined;
        _ = try check(c.olm_sas_get_pubkey(sas.ptr, &encoded, encoded.len), sas.lastError());
        var key: [32]u8 = undefined;
        _ = try base64.decode(&key, &encoded);
        return key;
    }

    fn setTheirKey(sas: LibSas, key: [32]u8) !void {
        var encoded: [43]u8 = undefined;
        _ = base64.encode(&encoded, &key);
        _ = try check(c.olm_sas_set_their_key(sas.ptr, &encoded, encoded.len), sas.lastError());
    }

    fn generateBytes(sas: LibSas, info: []const u8, out: []u8) !void {
        _ = try check(c.olm_sas_generate_bytes(sas.ptr, info.ptr, info.len, out.ptr, out.len), sas.lastError());
    }

    fn mac(sas: LibSas, method: olm.sas.MacMethod, input: []const u8, info: []const u8) ![43]u8 {
        var out: [43]u8 = undefined;
        const calculate = switch (method) {
            .hkdf_hmac_sha256 => &c.olm_sas_calculate_mac,
            .hkdf_hmac_sha256_v2 => &c.olm_sas_calculate_mac_fixed_base64,
            .long_kdf => &c.olm_sas_calculate_mac_long_kdf,
        };
        _ = try check(calculate(sas.ptr, input.ptr, input.len, info.ptr, info.len, &out, out.len), sas.lastError());
        return out;
    }
};

/// The private keys of libolm's own SAS and PK tests.
const libolm_test_alice: [32]u8 = .{
    0x77, 0x07, 0x6D, 0x0A, 0x73, 0x18, 0xA5, 0x7D, 0x3C, 0x16, 0xC1, 0x72, 0x51, 0xB2, 0x66, 0x45,
    0xDF, 0x4C, 0x2F, 0x87, 0xEB, 0xC0, 0x99, 0x2A, 0xB1, 0x77, 0xFB, 0xA5, 0x1D, 0xB9, 0x2C, 0x2A,
};
const libolm_test_bob: [32]u8 = .{
    0x5D, 0xAB, 0x08, 0x7E, 0x62, 0x4A, 0x8A, 0x4B, 0x79, 0xE1, 0x7F, 0x8B, 0x83, 0x80, 0x0E, 0xE6,
    0x6F, 0x3B, 0xB1, 0x29, 0x26, 0x18, 0xB6, 0xFD, 0x1C, 0x2F, 0x8B, 0x27, 0xFF, 0x88, 0xE0, 0xEB,
};

test "sas: ours and libolm, one on each side, agree the bytes and every form of MAC" {
    for ([_][2][32]u8{
        .{ libolm_test_alice, libolm_test_bob },
        .{ seedOf(32, 0x31), seedOf(32, 0x32) },
        .{ seedOf(32, 0xfe), seedOf(32, 0x01) },
    }) |seeds| {
        var ours: olm.sas.KeyPair = .generateDeterministic(seeds[0]);
        defer ours.deinit();
        var theirs = try LibSas.init(seeds[1]);
        defer theirs.deinit();
        try testing.expectEqual(0, c.olm_sas_is_their_key_set(theirs.ptr));
        try theirs.setTheirKey(ours.public_key);
        try testing.expectEqual(1, c.olm_sas_is_their_key_set(theirs.ptr));
        var established = try ours.establish(try theirs.publicKey());
        defer established.deinit();

        const infos = [_][]const u8{ "", "SAS", "MAC", "MATRIX_KEY_VERIFICATION_SAS|@alice:example.org|ALICEDEVICE|" ++ @as([43]u8, @splat('A')) ++ "|@bob:example.org|BOBDEVICE|" ++ @as([43]u8, @splat('B')) ++ "|txn" };
        for (infos) |info| {
            for ([_]usize{ 0, 5, 6, 32, 33, 300 }) |n| {
                var a: [300]u8 = undefined;
                var b: [300]u8 = undefined;
                established.generateBytes(info, a[0..n]);
                try theirs.generateBytes(info, b[0..n]);
                try testing.expectEqualSlices(u8, b[0..n], a[0..n]);
            }
            for ([_][]const u8{ "", "Hello world!", "ed25519:ALICEDEVICE,ed25519:" ++ @as([43]u8, @splat('K')) }) |input| {
                for (std.enums.values(olm.sas.MacMethod)) |method| {
                    const want = try theirs.mac(method, input, info);
                    try testing.expectEqualStrings(&want, &established.calculateMacBase64(input, info, method));
                    try established.verifyMacBase64(input, info, method, &want);
                }
            }
        }
    }
}

test "sas: libolm's bytes and MACs for the keys of its own tests are those src/sas.zig pins" {
    var alice = try LibSas.init(libolm_test_alice);
    defer alice.deinit();
    try alice.setTheirKey(olm.sas.KeyPair.generateDeterministic(libolm_test_bob).public_key);
    var bytes: [6]u8 = undefined;
    try alice.generateBytes("SAS", &bytes);
    const legacy = try alice.mac(.hkdf_hmac_sha256, "Hello world!", "MAC");
    const fixed = try alice.mac(.hkdf_hmac_sha256_v2, "Hello world!", "MAC");
    const long_kdf = try alice.mac(.long_kdf, "Hello world!", "MAC");
    try testing.expectEqualSlices(u8, &.{ 0x39, 0x87, 0xa8, 0x72, 0xe7, 0xb9 }, &bytes);
    try testing.expectEqualStrings("2nSMTXM+TStTU3RUVTNSVVZUTlNWVlpVVGxOV1ZscFY", &legacy);
    try testing.expectEqualStrings("2nSMU3M+FMBTCWQg5IoIUoEErFZOjniAZTdqNhf+Dmo", &fixed);
    try testing.expectEqualStrings("aYtxeF31MzG4ekc0ZWtjMFpXdGpNRnBYZEdwTlJuQlk", &long_kdf);
}

const LibPkDecryption = struct {
    memory: []align(16) u8,
    ptr: *c.OlmPkDecryption,

    fn init(secret_key: [32]u8) !LibPkDecryption {
        const memory = try objectMemory(c.olm_pk_decryption_size());
        const decryption: LibPkDecryption = .{ .memory = memory, .ptr = c.olm_pk_decryption(memory.ptr).? };
        var public_key: [43]u8 = undefined;
        _ = try check(c.olm_pk_key_from_private(decryption.ptr, &public_key, public_key.len, &secret_key, secret_key.len), decryption.lastError());
        return decryption;
    }

    fn deinit(decryption: *LibPkDecryption) void {
        _ = c.olm_clear_pk_decryption(decryption.ptr);
        gpa.free(decryption.memory);
    }

    fn lastError(decryption: LibPkDecryption) [*c]const u8 {
        return c.olm_pk_decryption_last_error(decryption.ptr);
    }

    /// Decrypts a message whose fields are in base64.
    fn decrypt(decryption: LibPkDecryption, msg: EncodedPkMessage, out: []u8) ![]u8 {
        const copy = try gpa.dupe(u8, msg.ciphertext);
        defer gpa.free(copy);
        const n = try check(c.olm_pk_decrypt(
            decryption.ptr,
            &msg.ephemeral_key,
            msg.ephemeral_key.len,
            &msg.mac,
            msg.mac.len,
            copy.ptr,
            copy.len,
            out.ptr,
            out.len,
        ), decryption.lastError());
        return out[0..n];
    }
};

/// A PK message as libolm's API hands it over: each field in base64.
const EncodedPkMessage = struct {
    ciphertext: []u8,
    mac: [11]u8,
    ephemeral_key: [43]u8,

    fn fromOurs(msg: olm.pk.Message) !EncodedPkMessage {
        var encoded: EncodedPkMessage = .{ .ciphertext = try gpa.alloc(u8, base64.encodedLength(msg.ciphertext.len)), .mac = undefined, .ephemeral_key = undefined };
        _ = base64.encode(encoded.ciphertext, msg.ciphertext);
        _ = base64.encode(&encoded.mac, &msg.mac);
        _ = base64.encode(&encoded.ephemeral_key, &msg.ephemeral_key);
        return encoded;
    }

    /// Decodes the fields into `ciphertext`, which holds the raw bytes.
    fn toOurs(encoded: EncodedPkMessage, ciphertext: []u8) !olm.pk.Message {
        var msg: olm.pk.Message = .{ .ciphertext = try base64.decode(ciphertext, encoded.ciphertext), .mac = undefined, .ephemeral_key = undefined };
        _ = try base64.decode(&msg.mac, &encoded.mac);
        _ = try base64.decode(&msg.ephemeral_key, &encoded.ephemeral_key);
        return msg;
    }
};

/// Encrypts with libolm's `olm_pk_encrypt` to `recipient_key`.
fn libPkEncrypt(recipient_key: [32]u8, plaintext: []const u8, seed: [32]u8) !EncodedPkMessage {
    const memory = try objectMemory(c.olm_pk_encryption_size());
    defer gpa.free(memory);
    const encryption = c.olm_pk_encryption(memory.ptr).?;
    var key: [43]u8 = undefined;
    _ = base64.encode(&key, &recipient_key);
    _ = try check(c.olm_pk_encryption_set_recipient_key(encryption, &key, key.len), c.olm_pk_encryption_last_error(encryption));
    var encoded: EncodedPkMessage = .{ .ciphertext = try gpa.alloc(u8, c.olm_pk_ciphertext_length(encryption, plaintext.len)), .mac = undefined, .ephemeral_key = undefined };
    errdefer gpa.free(encoded.ciphertext);
    try testing.expectEqual(encoded.mac.len, c.olm_pk_mac_length(encryption));
    const result = try check(c.olm_pk_encrypt(
        encryption,
        plaintext.ptr,
        plaintext.len,
        encoded.ciphertext.ptr,
        encoded.ciphertext.len,
        &encoded.mac,
        encoded.mac.len,
        &encoded.ephemeral_key,
        encoded.ephemeral_key.len,
        &seed,
        seed.len,
    ), c.olm_pk_encryption_last_error(encryption));
    // libolm returns the length of the MAC before base64.
    try testing.expectEqual(8, result);
    return encoded;
}

const pk_plaintext_lengths = [_]usize{ 0, 1, 15, 16, 17, 449, 1000 };

fn pkPlaintext(buffer: []u8, n: usize) []u8 {
    for (buffer[0..n], 0..) |*b, i| b.* = @truncate(i *% 7 + 3);
    return buffer[0..n];
}

test "pk: our messages decrypt in libolm, and libolm's in ours" {
    var ours: olm.pk.Decryption = .fromSecretKey(seedOf(32, 0x41));
    defer ours.deinit();
    var theirs = try LibPkDecryption.init(seedOf(32, 0x42));
    defer theirs.deinit();
    const their_public_key = olm.pk.Decryption.fromSecretKey(seedOf(32, 0x42)).key_pair.public_key;
    var text: [1000]u8 = undefined;
    var ciphertext: [1024]u8 = undefined;
    var out: [1400]u8 = undefined;
    for (pk_plaintext_lengths, 0..) |n, i| {
        const plaintext = pkPlaintext(&text, n);
        // Ours to libolm's.
        const encryption: olm.pk.Encryption = .init(their_public_key);
        const sent = try encryption.encryptDeterministic(plaintext, seedOf(32, @truncate(0x50 + i)), &ciphertext);
        const encoded = try EncodedPkMessage.fromOurs(sent);
        defer gpa.free(encoded.ciphertext);
        try testing.expectEqualSlices(u8, plaintext, try theirs.decrypt(encoded, &out));
        // libolm's to ours.
        const from_libolm = try libPkEncrypt(ours.key_pair.public_key, plaintext, seedOf(32, @truncate(0x60 + i)));
        defer gpa.free(from_libolm.ciphertext);
        var raw: [1024]u8 = undefined;
        try testing.expectEqualSlices(u8, plaintext, try ours.decrypt(try from_libolm.toOurs(&raw), &out));
    }
}

test "pk: from the same random bytes, ours and libolm write the same ciphertext, MAC and ephemeral key" {
    const recipient = olm.pk.Decryption.fromSecretKey(seedOf(32, 0x43)).key_pair.public_key;
    var text: [1000]u8 = undefined;
    var ciphertext: [1024]u8 = undefined;
    for (pk_plaintext_lengths, 0..) |n, i| {
        const plaintext = pkPlaintext(&text, n);
        const seed = seedOf(32, @truncate(0x70 + i));
        const theirs = try libPkEncrypt(recipient, plaintext, seed);
        defer gpa.free(theirs.ciphertext);
        const encryption: olm.pk.Encryption = .init(recipient);
        const ours = try EncodedPkMessage.fromOurs(try encryption.encryptDeterministic(plaintext, seed, &ciphertext));
        defer gpa.free(ours.ciphertext);
        try testing.expectEqualStrings(theirs.ciphertext, ours.ciphertext);
        try testing.expectEqualStrings(&theirs.mac, &ours.mac);
        try testing.expectEqualStrings(&theirs.ephemeral_key, &ours.ephemeral_key);
    }
}

test "pk: a decryption's pickle moves between ours and libolm, byte for byte, and decrypts after" {
    // libolm's pickle into ours.
    var theirs = try LibPkDecryption.init(seedOf(32, 0x44));
    defer theirs.deinit();
    var their_pickle: [256]u8 = undefined;
    const n = try check(c.olm_pickle_pk_decryption(theirs.ptr, "pickle key", 10, &their_pickle, their_pickle.len), theirs.lastError());
    try testing.expectEqual(c.olm_pickle_pk_decryption_length(theirs.ptr), n);
    var copy = their_pickle;
    var ours: olm.pk.Decryption = try .unpickle("pickle key", copy[0..n]);
    defer ours.deinit();
    try testing.expectEqualSlices(u8, &seedOf(32, 0x44), &ours.key_pair.secret_key);
    var buffer: [olm.pk.Decryption.pickled_length]u8 = undefined;
    try testing.expectEqualStrings(their_pickle[0..n], try ours.pickle("pickle key", &buffer));

    // Ours into libolm, which writes back the public key.
    var mine: olm.pk.Decryption = .fromSecretKey(seedOf(32, 0x45));
    defer mine.deinit();
    const pickled = try mine.pickle("other key", &buffer);
    const restored_memory = try objectMemory(c.olm_pk_decryption_size());
    defer gpa.free(restored_memory);
    const restored = c.olm_pk_decryption(restored_memory.ptr).?;
    var public_key: [43]u8 = undefined;
    _ = try check(c.olm_unpickle_pk_decryption(restored, "other key", 9, pickled.ptr, pickled.len, &public_key, public_key.len), c.olm_pk_decryption_last_error(restored));
    var expected: [43]u8 = undefined;
    try testing.expectEqualStrings(base64.encode(&expected, &mine.key_pair.public_key), &public_key);
    var private_key: [32]u8 = undefined;
    _ = try check(c.olm_pk_get_private_key(restored, &private_key, private_key.len), c.olm_pk_decryption_last_error(restored));
    try testing.expectEqualSlices(u8, &mine.key_pair.secret_key, &private_key);
    const encoded = try libPkEncrypt(mine.key_pair.public_key, "after the pickle", seedOf(32, 0x46));
    defer gpa.free(encoded.ciphertext);
    var out: [64]u8 = undefined;
    const ciphertext = try gpa.dupe(u8, encoded.ciphertext);
    defer gpa.free(ciphertext);
    const m = try check(c.olm_pk_decrypt(restored, &encoded.ephemeral_key, 43, &encoded.mac, 11, ciphertext.ptr, ciphertext.len, &out, out.len), c.olm_pk_decryption_last_error(restored));
    try testing.expectEqualStrings("after the pickle", out[0..m]);
}

test "pk: our signatures verify in libolm, and libolm's in ours, and from one seed both sign alike" {
    const memory = try objectMemory(c.olm_pk_signing_size());
    defer gpa.free(memory);
    const theirs = c.olm_pk_signing(memory.ptr).?;
    const utility_memory = try objectMemory(c.olm_utility_size());
    defer gpa.free(utility_memory);
    const utility = c.olm_utility(utility_memory.ptr).?;
    for ([_]u8{ 0x01, 0x47, 0xff }) |byte| {
        const seed = seedOf(32, byte);
        var their_public: [43]u8 = undefined;
        _ = try check(c.olm_pk_signing_key_from_seed(theirs, &their_public, their_public.len, &seed, seed.len), c.olm_pk_signing_last_error(theirs));
        var ours: olm.pk.Signing = .fromSeed(seed);
        defer ours.deinit();
        var our_public: [43]u8 = undefined;
        try testing.expectEqualStrings(&their_public, base64.encode(&our_public, &ours.publicKey()));
        for ([_][]const u8{ "", "a message", "{\"keys\":{\"ed25519:" ++ @as([43]u8, @splat('K')) ++ "\":\"" ++ @as([43]u8, @splat('K')) ++ "\"},\"usage\":[\"master\"],\"user_id\":\"@alice:example.org\"}" }) |msg| {
            var their_signature: [86]u8 = undefined;
            const n = try check(c.olm_pk_sign(theirs, msg.ptr, msg.len, &their_signature, their_signature.len), c.olm_pk_signing_last_error(theirs));
            try testing.expectEqual(86, n);
            var our_signature: [86]u8 = undefined;
            _ = base64.encode(&our_signature, &ours.sign(msg));
            try testing.expectEqualStrings(&their_signature, &our_signature);
            // libolm checks ours, and ours libolm's.
            var copy = our_signature;
            _ = try check(c.olm_ed25519_verify(utility, &our_public, 43, msg.ptr, msg.len, &copy, copy.len), c.olm_utility_last_error(utility));
            var raw: [64]u8 = undefined;
            _ = try base64.decode(&raw, &their_signature);
            var public_key: [32]u8 = undefined;
            _ = try base64.decode(&public_key, &their_public);
            try olm.ed25519.verify(public_key, msg, raw);
            raw[5] ^= 1;
            try testing.expectError(error.SignatureVerificationFailed, olm.ed25519.verify(public_key, msg, raw));
        }
    }
}
