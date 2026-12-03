//! Unpadded standard base64, the encoding of every key, message and pickle
//! that Olm hands to a caller.
//!
//! Some of what passes through it is secret, such as a Megolm session key,
//! so every function here runs without a branch or a table index on the
//! bytes. One codec serves every caller, the kernel's
//! (`crypto/kernel/base64.zig`, by way of `crypto/dispatch.zig`), which
//! maps a vector of characters at a time with comparisons and masks: about
//! a fortieth of the instructions of std's constant-time codec
//! (std/crypto/codecs/base64_hex_ct.zig), whose interface it keeps.
//! Strict decoding rejects a character outside the alphabet and stray low
//! bits, as std's and vodozemac's decoders do.
//!
//! `decodeLax` decodes as libolm does, for the C API: libolm never rejects a
//! character, it ORs the 0xff its table holds for one into the bits it
//! assembles, and a program built on libolm may depend on the error that
//! garbage then produces further on, as libolm's own tests do.

const std = @import("std");
const dispatch = @import("crypto/dispatch.zig");

/// The length of the encoding of `raw_length` bytes.
pub fn encodedLength(raw_length: usize) usize {
    return std.crypto.codecs.base64.encodedLen(raw_length, .standard_nopad);
}

pub const LengthError = error{
    /// No unpadded encoding has this length: it leaves one character over.
    InvalidLength,
};

/// The length of the bytes that `encoded_length` characters encode.
pub fn decodedLength(encoded_length: usize) LengthError!usize {
    if (encoded_length % 4 == 1) return error.InvalidLength;
    return encoded_length / 4 * 3 + (encoded_length % 4) * 3 / 4;
}

/// Encodes `src` at the start of `dst`, which holds `encodedLength(src.len)`
/// bytes, and returns the encoding. `src` may lie at the end of `dst`, as
/// libolm's API places a raw message before encoding it in place.
pub fn encode(dst: []u8, src: []const u8) []u8 {
    const len = encodedLength(src.len);
    std.debug.assert(dst.len >= len);
    dispatch.base64Encode(dst[0..len], src);
    return dst[0..len];
}

pub const DecodeError = LengthError || error{
    /// A character is outside the alphabet, or the last one has stray bits.
    InvalidCharacter,
};

/// Decodes `src` into the start of `dst`, which may be `src`, and returns
/// the bytes.
pub fn decode(dst: []u8, src: []const u8) DecodeError![]u8 {
    const len = try decodedLength(src.len);
    std.debug.assert(dst.len >= len);
    try dispatch.base64Decode(dst[0..len], src);
    return dst[0..len];
}

/// Decodes `src` into the start of `dst`, which may be `src`, exactly as
/// libolm's `decode_base64` does: a character outside the alphabet counts as
/// 0xff, ORed into the bits around it, and only a length that leaves one
/// character over is an error.
pub fn decodeLax(dst: []u8, src: []const u8) LengthError![]u8 {
    const len = try decodedLength(src.len);
    std.debug.assert(dst.len >= len);
    dispatch.base64DecodeLax(dst[0..len], src);
    return dst[0..len];
}

const testing = std.testing;

test "lengths follow libolm's formulas" {
    for (0..100) |n| {
        // libolm: 4 * ((n + 2) / 3) + (n + 2) % 3 - 2.
        try testing.expectEqual(4 * ((n + 2) / 3) + (n + 2) % 3 - 2, encodedLength(n));
        if (n % 4 == 1) {
            try testing.expectError(error.InvalidLength, decodedLength(n));
        } else {
            // libolm: 3 * ((n + 2) / 4) + (n + 2) % 4 - 2.
            try testing.expectEqual(3 * ((n + 2) / 4) + (n + 2) % 4 - 2, try decodedLength(n));
        }
    }
}

test "encode and decode round trip, in place both ways" {
    var raw: [64]u8 = undefined;
    for (&raw, 0..) |*b, i| b.* = @truncate(i * 37 + 11);
    for (0..raw.len) |n| {
        var buffer: [encodedLength(raw.len)]u8 = undefined;
        const len = encodedLength(n);
        @memcpy(buffer[len - n .. len], raw[0..n]);
        const encoded = encode(buffer[0..len], buffer[len - n .. len]);
        var expected: [encodedLength(raw.len)]u8 = undefined;
        try testing.expectEqualStrings(std.base64.standard_no_pad.Encoder.encode(&expected, raw[0..n]), encoded);
        try testing.expectEqualSlices(u8, raw[0..n], try decode(buffer[0..len], encoded));
        // Lax decoding agrees on every valid encoding.
        _ = encode(buffer[0..len], raw[0..n]);
        try testing.expectEqualSlices(u8, raw[0..n], try decodeLax(buffer[0..len], buffer[0..len]));
    }
}

test "a decoder that accepts a character outside the alphabet fails this test" {
    var out: [8]u8 = undefined;
    for (0..256) |char| {
        const in_alphabet = std.mem.indexOfScalar(u8, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", @intCast(char)) != null;
        for (0..4) |position| {
            var encoded: [4]u8 = "QUFB".*;
            encoded[position] = @intCast(char);
            if (in_alphabet) {
                _ = try decode(&out, &encoded);
            } else {
                try testing.expectError(error.InvalidCharacter, decode(&out, &encoded));
            }
        }
    }
}

test "strict decoding refuses what lax decoding lets through" {
    var out: [8]u8 = undefined;
    try testing.expectError(error.InvalidCharacter, decode(&out, "A*B="));
    try testing.expectError(error.InvalidCharacter, decode(&out, "AB"));
    try testing.expectError(error.InvalidLength, decode(&out, "ABCDE"));
    try testing.expectError(error.InvalidLength, decodeLax(&out, "ABCDE"));
    // libolm reads the 0xff of a bad character into the neighbouring bits:
    // "A*" gives (0 << 6 | 0xff) >> 4 = 0x0f.
    try testing.expectEqualSlices(u8, &.{0x0f}, try decodeLax(&out, "A*"));
    // A set top bit is masked off: 0xc1 reads as 'A'.
    try testing.expectEqualSlices(u8, try decodeLax(out[4..], "QUFB"), try decodeLax(&out, "\xd1UFB"));
}
