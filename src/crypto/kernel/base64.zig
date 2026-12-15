//! Unpadded standard base64 on vectors, in constant time, strict and as
//! lax as libolm's decoder.
//!
//! std's constant-time codec (std/crypto/codecs/base64_hex_ct.zig) maps
//! one character at a time with masks, about 60 instructions a byte, and
//! its decoder stops at the first character outside the alphabet. This
//! one maps a vector of characters at a time with the same comparisons
//! and selections: as wide as `std.simd.suggestVectorLengthForCpu` says
//! the vectors of the processor this build of the kernel is for are, 16
//! bytes on baseline x86-64 and 32 with AVX2. It asks for the kernel's own
//! processor, since `std.simd.suggestVectorLength` asks for the root
//! module's, which a library built for the baseline processor sets for
//! every build of the kernel in it.
//! It reads and writes every byte whatever the input, and gathers what is
//! wrong with the input into a mask that it tests once, at the end. A tail
//! shorter than a vector goes through the same code from a copy padded
//! with 'A', which stands for zero.
//!
//! The callers in `src/base64.zig` check the lengths first.

const std = @import("std");
const builtin = @import("builtin");

/// Characters a step reads or writes.
const lanes = @max(16, std.simd.suggestVectorLengthForCpu(u8, builtin.cpu) orelse 16);
/// Bytes a step writes or reads.
const block = lanes / 4 * 3;
const groups = lanes / 4;

const Chars = @Vector(lanes, u8);
const Words = @Vector(groups, u32);

fn splat(comptime x: u8) Chars {
    return @splat(x);
}

/// The length of the encoding of `raw_length` bytes.
pub fn encodedLength(raw_length: usize) usize {
    return raw_length / 3 * 4 + ((raw_length % 3) * 4 + 2) / 3;
}

/// The length of the bytes that `encoded_length` characters encode, for
/// a length that leaves no single character over.
pub fn decodedLength(encoded_length: usize) usize {
    return encoded_length / 4 * 3 + (encoded_length % 4) * 3 / 4;
}

/// Encodes `src` into `dst`, which is `encodedLength(src.len)` bytes long.
/// `src` may lie at the end of `dst`: a step writes only bytes whose
/// source it has read, and reads no further than a step ahead.
pub fn encode(dst: []u8, src: []const u8) void {
    std.lang.assert(dst.len == encodedLength(src.len));
    var i: usize = 0;
    var o: usize = 0;
    while (i + lanes <= src.len) : ({
        i += block;
        o += lanes;
    }) {
        dst[o..][0..lanes].* = encodeBlock(src[i..][0..lanes].*);
    }
    // The rest, fewer than a vector of bytes, from a copy padded with
    // zeros, which encode as the bits after the last byte should: in two
    // steps at most, since a step takes three quarters of a vector.
    var tail: [2 * lanes]u8 = @splat(0);
    const rest = src.len - i;
    @memcpy(tail[0..rest], src[i..]);
    var k: usize = 0;
    while (k < rest) : ({
        k += block;
        o += lanes;
    }) {
        const chars = encodeBlock(tail[k..][0..lanes].*);
        const n = @min(lanes, dst.len - o);
        @memcpy(dst[o..][0..n], chars[0..n]);
    }
}

/// Encodes the first `block` bytes of `bytes` into `lanes` characters.
fn encodeBlock(bytes: [lanes]u8) [lanes]u8 {
    // Each group of three bytes b0 b1 b2 into a word of its own as
    // b2 | b1 << 8 | b0 << 16, the 24-bit value they spell.
    const spread = comptime mask: {
        var m: [lanes]i32 = undefined;
        for (0..groups) |g| m[4 * g ..][0..4].* = .{ 3 * g + 2, 3 * g + 1, 3 * g, -1 };
        break :mask m;
    };
    const v: Words = @bitCast(@shuffle(u8, @as(Chars, bytes), splat(0), spread));
    const mask6: Words = @splat(0x3f);
    const sextets: Chars = @bitCast((v >> @splat(18)) |
        (((v >> @splat(12)) & mask6) << @splat(8)) |
        (((v >> @splat(6)) & mask6) << @splat(16)) |
        ((v & mask6) << @splat(24)));
    return charsFromSextets(sextets);
}

/// The characters of the alphabet for values from 0 to 63: 'A' plus the
/// value, moved on at 26 to 'a' (by 6), at 52 to '0' (by −75), at 62 to
/// '+' (by −15) and at 63 to '/' (by 3).
fn charsFromSextets(x: Chars) Chars {
    const signed: @Vector(lanes, i8) = @bitCast(x);
    var offset = splat('A');
    offset +%= maskOf(signed > @as(@Vector(lanes, i8), @splat(25))) & splat(6);
    offset +%= maskOf(signed > @as(@Vector(lanes, i8), @splat(51))) & splat(256 - 75);
    offset +%= maskOf(signed > @as(@Vector(lanes, i8), @splat(61))) & splat(256 - 15);
    offset +%= maskOf(signed > @as(@Vector(lanes, i8), @splat(62))) & splat(3);
    return x +% offset;
}

/// 0xff in each lane where `b` holds, 0 elsewhere, as a comparison
/// leaves it.
fn maskOf(b: @Vector(lanes, bool)) Chars {
    return @select(u8, b, splat(0xff), splat(0));
}

pub const DecodeError = error{
    /// A character is outside the alphabet, or the last one has stray bits.
    InvalidCharacter,
};

/// Decodes `src` into the start of `dst`, which may be `src`, refusing a
/// character outside the alphabet and a last character whose bits run
/// past the last byte, as std's codec does.
pub fn decode(dst: []u8, src: []const u8) DecodeError!void {
    // Whether the encoding is valid is public: the caller learns it.
    var invalid = decodeAny(dst, src, .strict);
    std.crypto.timing_safe.declassify(&invalid);
    if (invalid != 0) return error.InvalidCharacter;
}

/// Decodes `src` into the start of `dst`, which may be `src`, exactly as
/// libolm's `decode_base64` does: a character's top bit is cleared, and a
/// character outside the alphabet counts as 0xff, ORed into the bits
/// around it.
pub fn decodeLax(dst: []u8, src: []const u8) void {
    _ = decodeAny(dst, src, .lax);
}

const Mode = enum { strict, lax };

/// Decodes and returns a mask that is not zero when strict decoding
/// fails.
fn decodeAny(dst: []u8, src: []const u8, comptime mode: Mode) u8 {
    std.lang.assert(src.len % 4 != 1);
    const len = decodedLength(src.len);
    std.lang.assert(dst.len >= len);
    var bad = splat(0);
    var i: usize = 0;
    var o: usize = 0;
    while (i + lanes <= src.len) : ({
        i += lanes;
        o += block;
    }) {
        const bytes = decodeBlock(src[i..][0..lanes].*, mode, &bad);
        @memcpy(dst[o..][0..block], bytes[0..block]);
    }
    // The rest, fewer than a vector of characters, from a copy padded
    // with 'A', so that the padding decodes to zero and is valid.
    var tail: [lanes]u8 = @splat('A');
    const rest = src.len - i;
    @memcpy(tail[0..rest], src[i..]);
    const bytes = decodeBlock(tail, mode, &bad);
    @memcpy(dst[o..len], bytes[0 .. len - o]);
    var result = @reduce(.Or, bad);
    if (mode == .strict) {
        // The bits of the last character that fall past the last byte:
        // 4 of a pair, 2 of a triple. A padded tail is all 'A', which
        // has none, so this reads the copy wherever the input ends.
        const last = tail[if (rest == 0) 0 else rest - 1];
        const sextet = sextetFromChar(last);
        const stray: u8 = switch (src.len % 4) {
            2 => 0x0f,
            3 => 0x03,
            else => 0,
        };
        result |= sextet & stray;
    }
    return result;
}

/// Decodes `lanes` characters into the first `block` bytes, ORing into
/// `bad` a lane for each character outside the alphabet.
fn decodeBlock(chars: [lanes]u8, comptime mode: Mode, bad: *Chars) [lanes]u8 {
    var c: Chars = chars;
    if (mode == .lax) c &= splat(0x7f);
    const sextets = sextetsFromChars(c);
    if (mode == .strict) bad.* |= maskOf(sextets == splat(0xff));
    // The four sextets of a group, s0 first, into the 24-bit value
    // s0 << 18 | s1 << 12 | s2 << 6 | s3; in lax mode a sextet may be
    // 0xff, whose high bits land on its neighbours', as in libolm.
    const w: Words = @bitCast(sextets);
    const byte: Words = @splat(0xff);
    const v = ((w & byte) << @splat(18)) |
        (((w >> @splat(8)) & byte) << @splat(12)) |
        (((w >> @splat(16)) & byte) << @splat(6)) |
        (w >> @splat(24));
    // Each value's three bytes, high first, packed together.
    const pack = comptime mask: {
        var m: [lanes]i32 = undefined;
        for (0..groups) |g| m[3 * g ..][0..3].* = .{ 4 * g + 2, 4 * g + 1, 4 * g };
        for (block..lanes) |k| m[k] = -1;
        break :mask m;
    };
    return @shuffle(u8, @as(Chars, @bitCast(v)), splat(0), pack);
}

/// The values of characters in the alphabet, 0xff for any other, as
/// std's `byteFromChar` computes them, a vector at a time.
fn sextetsFromChars(c: Chars) Chars {
    const upper = maskOf((c -% splat('A')) < splat(26));
    const lower = maskOf((c -% splat('a')) < splat(26));
    const digit = maskOf((c -% splat('0')) < splat(10));
    const plus = maskOf(c == splat('+'));
    const slash = maskOf(c == splat('/'));
    const x = (upper & (c -% splat('A'))) |
        (lower & (c -% splat('a' - 26))) |
        (digit & (c +% splat(52 - '0'))) |
        (plus & splat(62)) | (slash & splat(63));
    return x | ~(upper | lower | digit | plus | slash);
}

fn sextetFromChar(c: u8) u8 {
    const v: Chars = sextetsFromChars(@splat(c));
    return v[0];
}

const testing = std.testing;

test "encode matches std's at every length, in place too" {
    var raw: [300]u8 = undefined;
    for (&raw, 0..) |*b, i| b.* = @truncate(i *% 151 +% 7);
    for (0..raw.len) |n| {
        var expected: [encodedLength(raw.len)]u8 = undefined;
        const want = std.base64.standard_no_pad.Encoder.encode(&expected, raw[0..n]);
        var out: [encodedLength(raw.len)]u8 = undefined;
        const len = encodedLength(n);
        encode(out[0..len], raw[0..n]);
        try testing.expectEqualStrings(want, out[0..len]);
        // The bytes at the end of the buffer they are encoded into.
        @memcpy(out[len - n .. len], raw[0..n]);
        encode(out[0..len], out[len - n .. len]);
        try testing.expectEqualStrings(want, out[0..len]);
    }
}

test "decode undoes encode at every length, in place, strict and lax" {
    var raw: [300]u8 = undefined;
    for (&raw, 0..) |*b, i| b.* = @truncate(i *% 89 +% 3);
    for (0..raw.len) |n| {
        var buffer: [encodedLength(raw.len)]u8 = undefined;
        const len = encodedLength(n);
        encode(buffer[0..len], raw[0..n]);
        var out: [raw.len]u8 = undefined;
        try decode(out[0..n], buffer[0..len]);
        try testing.expectEqualSlices(u8, raw[0..n], out[0..n]);
        decodeLax(out[0..n], buffer[0..len]);
        try testing.expectEqualSlices(u8, raw[0..n], out[0..n]);
        try decode(buffer[0..len], buffer[0..len]);
        try testing.expectEqualSlices(u8, raw[0..n], buffer[0..n]);
    }
}

/// libolm's decoder, a character at a time, as a reference.
fn decodeLaxReference(dst: []u8, src: []const u8) void {
    const table = comptime t: {
        var t: [128]u8 = @splat(0xff);
        for ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", 0..) |c, v| t[c] = v;
        break :t t;
    };
    var i: usize = 0;
    var o: usize = 0;
    while (i + 4 <= src.len) : (i += 4) {
        var value: u32 = 0;
        for (src[i..][0..4]) |c| value = (value << 6) | table[c & 0x7f];
        dst[o..][0..3].* = .{ @truncate(value >> 16), @truncate(value >> 8), @truncate(value) };
        o += 3;
    }
    var value: u32 = 0;
    switch (src.len - i) {
        2 => {
            for (src[i..][0..2]) |c| value = (value << 6) | table[c & 0x7f];
            dst[o] = @truncate(value >> 4);
        },
        3 => {
            for (src[i..][0..3]) |c| value = (value << 6) | table[c & 0x7f];
            value >>= 2;
            dst[o..][0..2].* = .{ @truncate(value >> 8), @truncate(value) };
        },
        else => {},
    }
}

test "every character, in every position: strict refuses what is outside the alphabet, lax decodes as libolm" {
    var prng: std.Random.DefaultPrng = .init(0xb64);
    const random = prng.random();
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for ([_]usize{ 2, 3, 4, 7, 8, 63, 64, 66, 67, 100, 131 }) |len| {
        var encoded: [131]u8 = undefined;
        for (encoded[0..len]) |*c| c.* = alphabet[random.uintLessThan(usize, 64)];
        // Clear the stray bits of the last character.
        switch (len % 4) {
            2 => encoded[len - 1] = alphabet[std.mem.findScalar(u8, alphabet, encoded[len - 1]).? & 0x30],
            3 => encoded[len - 1] = alphabet[std.mem.findScalar(u8, alphabet, encoded[len - 1]).? & 0x3c],
            else => {},
        }
        var out: [131]u8 = undefined;
        var expected: [131]u8 = undefined;
        const n = decodedLength(len);
        try decode(out[0..n], encoded[0..len]);
        var position: usize = 0;
        while (position < len) : (position += 1 + len / 5) {
            for (0..256) |char| {
                var changed = encoded;
                changed[position] = @intCast(char);
                const in_alphabet = std.mem.findScalar(u8, alphabet, @intCast(char)) != null;
                const result = decode(out[0..n], changed[0..len]);
                if (!in_alphabet) try testing.expectError(error.InvalidCharacter, result);
                decodeLax(out[0..n], changed[0..len]);
                decodeLaxReference(expected[0..n], changed[0..len]);
                try testing.expectEqualSlices(u8, expected[0..n], out[0..n]);
            }
        }
    }
}

test "strict decoding refuses stray bits in the last character, as std's does" {
    var out: [4]u8 = undefined;
    try decode(out[0..1], "AA");
    try testing.expectError(error.InvalidCharacter, decode(out[0..1], "AB"));
    try decode(out[0..1], "AQ");
    try decode(out[0..2], "AAE");
    try testing.expectError(error.InvalidCharacter, decode(out[0..2], "AAB"));
    try testing.expectError(error.InvalidCharacter, decode(out[0..3], "A*B="));
}
