//! The binary formats of Olm and Megolm messages, before base64.
//!
//! Each is a version byte and then fields in the encoding of Protocol
//! Buffers: a one-byte tag, then a varint or a length and that many bytes.
//! The specification fixes the tags. Decoding follows libolm's
//! `message.cpp` exactly, since a drop-in must reject and accept the same
//! bytes: a field may come in any order or more than once (the last wins),
//! an unknown field of type 0 or 2 is skipped, any other type ends the
//! parse, and a length that runs past the end drops the field.
//!
//! A decoded message holds slices of its input; nothing here copies.

const std = @import("std");

/// The version of Olm or Megolm that a session speaks, which sets the
/// first byte of each of its messages and the length of the MAC that ends
/// them. `v1` is libolm's: a MAC of HMAC-SHA-256 cut to 8 bytes, in
/// messages that start with 3. `v2` keeps the whole MAC, in messages that
/// start with 4, as vodozemac's `version_2` session configurations do. A
/// pre-key message starts with 3 under either, around a message of the
/// session's version. Both use AES-256-CBC, and Megolm's session keys are
/// the same under both.
///
/// The zero value is `v1`, so a session that `std.mem.zeroes` makes, or
/// that `deinit` leaves, is libolm's.
pub const Version = enum {
    v1,
    v2,

    /// The byte that starts each message of the version.
    pub fn toByte(v: Version) u8 {
        return switch (v) {
            .v1 => 3,
            .v2 => 4,
        };
    }

    /// The version whose messages start with `byte`, if any.
    pub fn fromByte(byte: u8) ?Version {
        return switch (byte) {
            3 => .v1,
            4 => .v2,
            else => null,
        };
    }

    /// The version a message says it is of, by its first byte.
    pub fn of(bytes: []const u8) ?Version {
        if (bytes.len == 0) return null;
        return fromByte(bytes[0]);
    }

    /// The length of the MAC that ends each message of the version.
    pub fn macLength(v: Version) usize {
        return switch (v) {
            .v1 => 8,
            .v2 => 32,
        };
    }
};

/// An Olm message: the ratchet key and counter of its chain and the
/// ciphertext, then a MAC over all that precedes it.
pub const Message = struct {
    version: u8 = 0,
    ratchet_key: ?[]const u8 = null,
    counter: ?u32 = null,
    ciphertext: ?[]const u8 = null,
    /// The bytes the MAC covers: the message without its MAC.
    authenticated: []const u8 = &.{},
    /// The MAC, when the input was long enough to hold one.
    mac: ?[]const u8 = null,

    const ratchet_key_tag = 0o12;
    const counter_tag = 0o20;
    const ciphertext_tag = 0o42;

    /// The length of a message whose fields have these lengths.
    pub fn encodedLength(counter: u32, ratchet_key_length: usize, ciphertext_length: usize, mac_length: usize) usize {
        return 1 + 1 + varstringLength(ratchet_key_length) + 1 + varintLength(counter) +
            1 + varstringLength(ciphertext_length) + mac_length;
    }

    /// Writes `message_version`, the ratchet key and the counter, and the
    /// tag and length of a ciphertext of `ciphertext_length` bytes, into
    /// `out`. Returns where the ciphertext goes; the MAC goes after it.
    pub fn encode(out: []u8, message_version: u8, counter: u32, ratchet_key: []const u8, ciphertext_length: usize) []u8 {
        var pos: usize = 0;
        out[pos] = message_version;
        pos += 1;
        pos = writeBytes(out, pos, ratchet_key_tag, ratchet_key);
        pos = writeVarintField(out, pos, counter_tag, counter);
        pos = writeLength(out, pos, ciphertext_tag, ciphertext_length);
        return out[pos..][0..ciphertext_length];
    }

    /// Reads a message whose last `mac_length` bytes are its MAC.
    pub fn decode(input: []const u8, mac_length: usize) Message {
        var m: Message = .{ .authenticated = input };
        if (input.len < mac_length) return m;
        const body = input[0 .. input.len - mac_length];
        m.authenticated = body;
        m.mac = input[body.len..];
        if (body.len == 0) return m;
        m.version = body[0];
        var r: FieldReader = .{ .bytes = body, .pos = 1 };
        while (r.pos != body.len) {
            const start = r.pos;
            r.bytesField(ratchet_key_tag, &m.ratchet_key);
            r.varintField(counter_tag, &m.counter);
            r.bytesField(ciphertext_tag, &m.ciphertext);
            if (r.pos == start) r.skipUnknown();
        }
        return m;
    }
};

/// A pre-key message: the keys that begin an Olm session, around the
/// session's first message.
pub const PreKeyMessage = struct {
    version: u8 = 0,
    one_time_key: ?[]const u8 = null,
    base_key: ?[]const u8 = null,
    identity_key: ?[]const u8 = null,
    message: ?[]const u8 = null,

    const one_time_key_tag = 0o12;
    const base_key_tag = 0o22;
    const identity_key_tag = 0o32;
    const message_tag = 0o42;

    pub fn encodedLength(key_length: usize, message_length: usize) usize {
        return 1 + 3 * (1 + varstringLength(key_length)) + 1 + varstringLength(message_length);
    }

    /// Writes the version, the three keys, and the tag and length of a
    /// message of `message_length` bytes. Returns where the message goes.
    pub fn encode(
        out: []u8,
        one_time_key: []const u8,
        base_key: []const u8,
        identity_key: []const u8,
        message_length: usize,
    ) []u8 {
        var pos: usize = 0;
        out[pos] = Version.v1.toByte();
        pos += 1;
        pos = writeBytes(out, pos, one_time_key_tag, one_time_key);
        pos = writeBytes(out, pos, base_key_tag, base_key);
        pos = writeBytes(out, pos, identity_key_tag, identity_key);
        pos = writeLength(out, pos, message_tag, message_length);
        return out[pos..][0..message_length];
    }

    pub fn decode(input: []const u8) PreKeyMessage {
        var m: PreKeyMessage = .{};
        if (input.len == 0) return m;
        m.version = input[0];
        var r: FieldReader = .{ .bytes = input, .pos = 1 };
        while (r.pos != input.len) {
            const start = r.pos;
            r.bytesField(one_time_key_tag, &m.one_time_key);
            r.bytesField(base_key_tag, &m.base_key);
            r.bytesField(identity_key_tag, &m.identity_key);
            r.bytesField(message_tag, &m.message);
            if (r.pos == start) r.skipUnknown();
        }
        return m;
    }
};

/// A Megolm message: its index and ciphertext, then a MAC over those, then
/// an Ed25519 signature over all that precedes it.
pub const GroupMessage = struct {
    version: u8 = 0,
    message_index: ?u32 = null,
    ciphertext: ?[]const u8 = null,

    const message_index_tag = 0o10;
    const ciphertext_tag = 0o22;

    pub fn encodedLength(message_index: u32, ciphertext_length: usize, mac_length: usize, signature_length: usize) usize {
        return 1 + 1 + varintLength(message_index) + 1 + varstringLength(ciphertext_length) +
            mac_length + signature_length;
    }

    /// Writes `message_version`, the index, and the tag and length of the
    /// ciphertext. Returns where the ciphertext goes.
    pub fn encode(out: []u8, message_version: u8, message_index: u32, ciphertext_length: usize) []u8 {
        var pos: usize = 0;
        out[pos] = message_version;
        pos += 1;
        pos = writeVarintField(out, pos, message_index_tag, message_index);
        pos = writeLength(out, pos, ciphertext_tag, ciphertext_length);
        return out[pos..][0..ciphertext_length];
    }

    /// Reads a message that ends in `trailer_length` bytes of MAC and
    /// signature.
    pub fn decode(input: []const u8, trailer_length: usize) GroupMessage {
        var m: GroupMessage = .{};
        if (input.len < trailer_length) return m;
        const body = input[0 .. input.len - trailer_length];
        if (body.len == 0) return m;
        m.version = body[0];
        var r: FieldReader = .{ .bytes = body, .pos = 1 };
        while (r.pos != body.len) {
            const start = r.pos;
            r.varintField(message_index_tag, &m.message_index);
            r.bytesField(ciphertext_tag, &m.ciphertext);
            if (r.pos == start) r.skipUnknown();
        }
        return m;
    }
};

fn varintLength(value: usize) usize {
    var n: usize = 1;
    var v = value;
    while (v >= 128) : (v >>= 7) n += 1;
    return n;
}

fn varstringLength(length: usize) usize {
    return varintLength(length) + length;
}

fn writeVarint(out: []u8, pos: usize, value: usize) usize {
    var p = pos;
    var v = value;
    while (v >= 128) : (v >>= 7) {
        out[p] = @as(u8, @truncate(v)) | 0x80;
        p += 1;
    }
    out[p] = @truncate(v);
    return p + 1;
}

fn writeVarintField(out: []u8, pos: usize, tag: u8, value: u32) usize {
    out[pos] = tag;
    return writeVarint(out, pos + 1, value);
}

fn writeLength(out: []u8, pos: usize, tag: u8, length: usize) usize {
    out[pos] = tag;
    return writeVarint(out, pos + 1, length);
}

fn writeBytes(out: []u8, pos: usize, tag: u8, bytes: []const u8) usize {
    const p = writeLength(out, pos, tag, bytes.len);
    @memcpy(out[p..][0..bytes.len], bytes);
    return p + bytes.len;
}

/// Reads fields the way libolm's `decode` and `skip_unknown` do.
const FieldReader = struct {
    bytes: []const u8,
    pos: usize,

    /// Moves past a varint, or to the end if it never ends.
    fn skipVarint(r: *FieldReader) void {
        while (r.pos != r.bytes.len) {
            const b = r.bytes[r.pos];
            r.pos += 1;
            if (b & 0x80 == 0) return;
        }
    }

    /// The value of the varint in `bytes`, wrapping as libolm's does.
    fn varintValue(comptime T: type, bytes: []const u8) T {
        var value: T = 0;
        var i = bytes.len;
        while (i != 0) {
            i -= 1;
            value = (value << 7) | (bytes[i] & 0x7f);
        }
        return value;
    }

    fn varintField(r: *FieldReader, tag: u8, value: *?u32) void {
        if (r.pos == r.bytes.len or r.bytes[r.pos] != tag) return;
        r.pos += 1;
        const start = r.pos;
        r.skipVarint();
        value.* = varintValue(u32, r.bytes[start..r.pos]);
    }

    fn bytesField(r: *FieldReader, tag: u8, value: *?[]const u8) void {
        if (r.pos == r.bytes.len or r.bytes[r.pos] != tag) return;
        r.pos += 1;
        const start = r.pos;
        r.skipVarint();
        const len = varintValue(usize, r.bytes[start..r.pos]);
        if (len > r.bytes.len - r.pos) {
            r.pos = r.bytes.len;
            return;
        }
        value.* = r.bytes[r.pos..][0..len];
        r.pos += len;
    }

    fn skipUnknown(r: *FieldReader) void {
        if (r.pos == r.bytes.len) return;
        const tag = r.bytes[r.pos];
        switch (tag & 7) {
            0 => {
                r.skipVarint();
                r.skipVarint();
            },
            2 => {
                r.skipVarint();
                const start = r.pos;
                r.skipVarint();
                const len = varintValue(usize, r.bytes[start..r.pos]);
                if (len > r.bytes.len - r.pos) {
                    r.pos = r.bytes.len;
                    return;
                }
                r.pos += len;
            },
            else => r.pos = r.bytes.len,
        }
    }
};

const testing = std.testing;

test Message {
    const ratchet_key: [32]u8 = @splat(0xab);
    var buffer: [Message.encodedLength(300, 32, 40, 8)]u8 = undefined;
    const ciphertext = Message.encode(&buffer, Version.v1.toByte(), 300, &ratchet_key, 40);
    @memset(ciphertext, 0xcc);
    @memset(buffer[buffer.len - 8 ..], 0xdd);
    const m = Message.decode(&buffer, 8);
    try testing.expectEqual(Version.v1.toByte(), m.version);
    try testing.expectEqual(300, m.counter.?);
    try testing.expectEqualSlices(u8, &ratchet_key, m.ratchet_key.?);
    try testing.expectEqualSlices(u8, ciphertext, m.ciphertext.?);
    try testing.expectEqual(buffer.len - 8, m.authenticated.len);
    // The counter 300 takes two bytes of varint.
    try testing.expectEqual(1 + 34 + 3 + 42 + 8, buffer.len);
}

test "decoding skips unknown fields and drops one that runs past the end" {
    // Version, an unknown varint field 0x08 01, an unknown bytes field
    // 0x1a 02 xx xx, the counter, then a ciphertext field that claims more
    // bytes than remain.
    const input = [_]u8{ 3, 0x08, 0x01, 0x1a, 0x02, 0xee, 0xee, 0x10, 0x05, 0x22, 0x09, 0x01 };
    const m = Message.decode(&input, 0);
    try testing.expectEqual(5, m.counter.?);
    try testing.expectEqual(null, m.ciphertext);
    try testing.expectEqual(null, m.ratchet_key);
    // A field of type 5 ends the parse.
    const stop = [_]u8{ 3, 0x0d, 0x10, 0x05 };
    try testing.expectEqual(null, Message.decode(&stop, 0).counter);
}

test PreKeyMessage {
    const otk: [32]u8 = @splat(1);
    const base: [32]u8 = @splat(2);
    const identity: [32]u8 = @splat(3);
    var buffer: [PreKeyMessage.encodedLength(32, 200)]u8 = undefined;
    const inner = PreKeyMessage.encode(&buffer, &otk, &base, &identity, 200);
    @memset(inner, 9);
    const m = PreKeyMessage.decode(&buffer);
    try testing.expectEqualSlices(u8, &otk, m.one_time_key.?);
    try testing.expectEqualSlices(u8, &base, m.base_key.?);
    try testing.expectEqualSlices(u8, &identity, m.identity_key.?);
    try testing.expectEqualSlices(u8, inner, m.message.?);
}

test GroupMessage {
    var buffer: [GroupMessage.encodedLength(1 << 20, 32, 8, 64)]u8 = undefined;
    const ct = GroupMessage.encode(&buffer, Version.v1.toByte(), 1 << 20, 32);
    @memset(ct, 7);
    const m = GroupMessage.decode(&buffer, 72);
    try testing.expectEqual(1 << 20, m.message_index.?);
    try testing.expectEqualSlices(u8, ct, m.ciphertext.?);
}
