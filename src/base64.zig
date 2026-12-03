//! Unpadded standard base64, the encoding of every key, message and pickle
//! that Olm hands to a caller.
//!
//! Some of what passes through it is secret, such as a Megolm session key,
//! so every function here runs without a branch or a table index on the
//! bytes. Encoding and strict decoding are std's constant-time codec
//! (std/crypto/codecs/base64_hex_ct.zig), which rejects a character outside
//! the alphabet and stray low bits, as vodozemac's decoder does.
//!
//! `decodeLax` decodes as libolm does, for the C API: libolm never rejects a
//! character, it ORs the 0xff its table holds for one into the bits it
//! assembles, and a program built on libolm may depend on the error that
//! garbage then produces further on, as libolm's own tests do.

const std = @import("std");
const ct = std.crypto.codecs.base64;

/// The length of the encoding of `raw_length` bytes.
pub fn encodedLength(raw_length: usize) usize {
    return ct.encodedLen(raw_length, .standard_nopad);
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
    std.debug.assert(dst.len >= encodedLength(src.len));
    // std's encoder writes each character after reading the bytes it
    // encodes, and never catches up with a source at the end of `dst`.
    const encoded = ct.encode(dst, src, .standard_nopad) catch unreachable;
    return dst[0..encoded.len];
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
    const decoded = ct.decode(dst, src, .standard_nopad) catch return error.InvalidCharacter;
    return dst[0..decoded.len];
}

/// Decodes `src` into the start of `dst`, which may be `src`, exactly as
/// libolm's `decode_base64` does: a character outside the alphabet counts as
/// 0xff, ORed into the bits around it, and only a length that leaves one
/// character over is an error.
pub fn decodeLax(dst: []u8, src: []const u8) LengthError![]u8 {
    const len = try decodedLength(src.len);
    std.debug.assert(dst.len >= len);
    var i: usize = 0;
    var o: usize = 0;
    while (i + 4 <= src.len) : (i += 4) {
        var value: u32 = sextet(src[i]);
        value = (value << 6) | sextet(src[i + 1]);
        value = (value << 6) | sextet(src[i + 2]);
        value = (value << 6) | sextet(src[i + 3]);
        dst[o + 2] = @truncate(value);
        dst[o + 1] = @truncate(value >> 8);
        dst[o] = @truncate(value >> 16);
        o += 3;
    }
    switch (src.len - i) {
        0 => {},
        2 => {
            var value: u32 = sextet(src[i]);
            value = (value << 6) | sextet(src[i + 1]);
            dst[o] = @truncate(value >> 4);
        },
        3 => {
            var value: u32 = sextet(src[i]);
            value = (value << 6) | sextet(src[i + 1]);
            value = (value << 6) | sextet(src[i + 2]);
            value >>= 2;
            dst[o + 1] = @truncate(value);
            dst[o] = @truncate(value >> 8);
        },
        else => unreachable,
    }
    return dst[0..len];
}

/// libolm's table entry for `c`: its value in the alphabet, or 0xff, for
/// `c` with its top bit cleared, as libolm masks it. Computed without a
/// table, in the way std's `byteFromChar` does.
fn sextet(char: u8) u8 {
    const c = char & 0x7f;
    const x =
        (ge(c, 'A') & le(c, 'Z') & (c -% 'A')) |
        (ge(c, 'a') & le(c, 'z') & (c -% 'a' +% 26)) |
        (ge(c, '0') & le(c, '9') & (c -% '0' +% 52)) |
        (eq(c, '+') & 62) | (eq(c, '/') & 63);
    return x | (eq(x, 0) & ~eq(c, 'A'));
}

fn eq(x: u8, y: u8) u8 {
    return ~@as(u8, @truncate((0 -% (@as(u16, x) ^ @as(u16, y))) >> 8));
}

fn gt(x: u8, y: u8) u8 {
    return @truncate((@as(u16, y) -% @as(u16, x)) >> 8);
}

fn ge(x: u8, y: u8) u8 {
    return ~gt(y, x);
}

fn le(x: u8, y: u8) u8 {
    return ge(y, x);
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
