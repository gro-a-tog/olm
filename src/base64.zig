//! Unpadded standard base64, the encoding of every key, message and pickle Olm
//! hands a caller. Some of it is secret, so no branch or table index depends on
//! a byte. Strict decoding rejects characters outside the alphabet and stray
//! low bits, as std and vodozemac do; `decodeLax` decodes as libolm does, for
//! the C API. `With(.caller)` leaves clearing the stack to its caller.

const std = @import("std");
const dispatch = @import("crypto/dispatch.zig");
const stack = @import("crypto/stack.zig");

/// The codec with `clearing`. The calls are inline so that with `.callee` no
/// frame of theirs lies above the stack they clear.
pub fn With(comptime clearing: stack.Clearing) type {
    return struct {
        pub fn encodedLength(raw_length: usize) usize {
            return std.crypto.codecs.base64.encodedLen(raw_length, .standard_nopad);
        }

        pub const LengthError = error{
            /// The length leaves one character over.
            InvalidLength,
        };

        pub fn decodedLength(encoded_length: usize) LengthError!usize {
            if (encoded_length % 4 == 1) return error.InvalidLength;
            return encoded_length / 4 * 3 + (encoded_length % 4) * 3 / 4;
        }

        /// Encodes `src` at the start of `dst`, which holds
        /// `encodedLength(src.len)` bytes, and returns the encoding. `src` may
        /// lie at the end of `dst`, as libolm's API places it.
        pub inline fn encode(dst: []u8, src: []const u8) []u8 {
            const len = encodedLength(src.len);
            std.safety.assert(dst.len >= len);
            stack.call(clearing, .shallow, dispatch.base64Encode, .{ dst[0..len], src });
            return dst[0..len];
        }

        pub const DecodeError = LengthError || error{
            /// A character is outside the alphabet, or the last one has stray
            /// bits.
            InvalidCharacter,
        };

        /// Decodes `src` into the start of `dst`, which may be `src`.
        pub inline fn decode(dst: []u8, src: []const u8) DecodeError![]u8 {
            const len = try decodedLength(src.len);
            std.safety.assert(dst.len >= len);
            try stack.call(clearing, .shallow, dispatch.base64Decode, .{ dst[0..len], src });
            return dst[0..len];
        }

        pub const PaddingError = error{
            /// An '=' stands where no padding can: more of them than the last
            /// group of four lacks, or one before its second character.
            InvalidPadding,
        };

        /// `src` without the '=' that pad its last group, for input padded or
        /// not, as the base64 crate's `DecodePaddingMode::Indifferent` that
        /// vodozemac uses accepts it.
        pub fn trimPadding(src: []const u8) PaddingError![]const u8 {
            const unpadded = std.mem.trimEnd(u8, src, "=");
            const padding = src.len - unpadded.len;
            if (padding == 0) return src;
            const rest = unpadded.len % 4;
            if (rest < 2 or rest + padding > 4) return error.InvalidPadding;
            return unpadded;
        }

        /// Decodes `src` into the start of `dst`, which may be `src`, as
        /// libolm's `decode_base64` does: a character outside the alphabet
        /// ORs 0xff into the bits around it, and only the length is checked.
        pub inline fn decodeLax(dst: []u8, src: []const u8) LengthError![]u8 {
            const len = try decodedLength(src.len);
            std.safety.assert(dst.len >= len);
            stack.call(clearing, .shallow, dispatch.base64DecodeLax, .{ dst[0..len], src });
            return dst[0..len];
        }
    };
}

/// The codec as olm exports it.
const exported = With(.callee);

const testing = std.testing;

test "lengths follow libolm's formulas" {
    for (0..100) |n| {
        // libolm: 4 * ((n + 2) / 3) + (n + 2) % 3 - 2.
        try testing.expectEqual(4 * ((n + 2) / 3) + (n + 2) % 3 - 2, exported.encodedLength(n));
        if (n % 4 == 1) {
            try testing.expectError(error.InvalidLength, exported.decodedLength(n));
        } else {
            // libolm: 3 * ((n + 2) / 4) + (n + 2) % 4 - 2.
            try testing.expectEqual(3 * ((n + 2) / 4) + (n + 2) % 4 - 2, try exported.decodedLength(n));
        }
    }
}

test "encode and decode round trip, in place both ways" {
    var raw: [64]u8 = undefined;
    for (&raw, 0..) |*b, i| b.* = @truncate(i * 37 + 11);
    for (0..raw.len) |n| {
        var buffer: [exported.encodedLength(raw.len)]u8 = undefined;
        const len = exported.encodedLength(n);
        @memcpy(buffer[len - n .. len], raw[0..n]);
        const encoded = exported.encode(buffer[0..len], buffer[len - n .. len]);
        var expected: [exported.encodedLength(raw.len)]u8 = undefined;
        try testing.expectEqualStrings(std.base64.standard_no_pad.Encoder.encode(&expected, raw[0..n]), encoded);
        try testing.expectEqualSlices(u8, raw[0..n], try exported.decode(buffer[0..len], encoded));
        _ = exported.encode(buffer[0..len], raw[0..n]);
        try testing.expectEqualSlices(u8, raw[0..n], try exported.decodeLax(buffer[0..len], buffer[0..len]));
    }
}

test "a decoder that accepts a character outside the alphabet fails this test" {
    var out: [8]u8 = undefined;
    for (0..256) |char| {
        const in_alphabet = std.mem.findScalar(u8, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", @intCast(char)) != null;
        for (0..4) |position| {
            var encoded: [4]u8 = "QUFB".*;
            encoded[position] = @intCast(char);
            if (in_alphabet) {
                _ = try exported.decode(&out, &encoded);
            } else {
                try testing.expectError(error.InvalidCharacter, exported.decode(&out, &encoded));
            }
        }
    }
}

test "padding is trimmed where the base64 crate's indifferent mode accepts it, and refused where it does not" {
    for ([_][2][]const u8{
        .{ "", "" },
        .{ "QQ", "QQ" },
        .{ "QQ==", "QQ" },
        .{ "QQ=", "QQ" },
        .{ "QUE", "QUE" },
        .{ "QUE=", "QUE" },
        .{ "QUFB", "QUFB" },
        .{ "QUFBQQ==", "QUFBQQ" },
    }) |case| {
        const padded, const unpadded = case;
        try testing.expectEqualStrings(unpadded, try exported.trimPadding(padded));
        var out: [8]u8 = undefined;
        var expected: [8]u8 = undefined;
        const n = try std.base64.standard_no_pad.Decoder.calcSizeForSlice(unpadded);
        try std.base64.standard_no_pad.Decoder.decode(expected[0..n], unpadded);
        try testing.expectEqualSlices(u8, expected[0..n], try exported.decode(&out, try exported.trimPadding(padded)));
    }
    for ([_][]const u8{ "=", "==", "QUFB=", "QUFB==", "QQ===", "QUE==", "Q=", "QUFBQ=" }) |padded| {
        try testing.expectError(error.InvalidPadding, exported.trimPadding(padded));
    }
}

test "strict decoding refuses what lax decoding lets through" {
    var out: [8]u8 = undefined;
    try testing.expectError(error.InvalidCharacter, exported.decode(&out, "A*B="));
    try testing.expectError(error.InvalidCharacter, exported.decode(&out, "AB"));
    try testing.expectError(error.InvalidLength, exported.decode(&out, "ABCDE"));
    try testing.expectError(error.InvalidLength, exported.decodeLax(&out, "ABCDE"));
    // "A*" gives (0 << 6 | 0xff) >> 4 = 0x0f.
    try testing.expectEqualSlices(u8, &.{0x0f}, try exported.decodeLax(&out, "A*"));
    // A set top bit is masked off: 0xd1 reads as 'Q'.
    try testing.expectEqualSlices(u8, try exported.decodeLax(out[4..], "QUFB"), try exported.decodeLax(&out, "\xd1UFB"));
}

test "each call stays within the stack it overwrites" {
    // Long enough for the widest vectors of every kernel build.
    const raw: [300]u8 = @splat(0xa5);
    var encoded: [exported.encodedLength(raw.len)]u8 = undefined;
    var decoded: [raw.len]u8 = undefined;
    try stack.expectWithin(.shallow, dispatch.base64Encode, .{ &encoded, &raw });
    _ = exported.encode(&encoded, &raw);
    try stack.expectWithin(.shallow, dispatch.base64Decode, .{ &decoded, &encoded });
    try stack.expectWithin(.shallow, dispatch.base64DecodeLax, .{ &decoded, &encoded });
}
