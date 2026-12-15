//! Cipher block chaining (NIST SP 800-38A, section 6.2) with the padding of
//! PKCS #7 (RFC 5652, section 6.3), the one primitive of Olm that std lacks.
//!
//! It is in the kernel because std computes AES with AES-NI only when the
//! build's processor has it, so the build for those processors must hold
//! the cipher. `aes256` is Olm's, over keys rather than contexts, which
//! callers outside the kernel cannot share with it.
//!
//! The functions take a block cipher's context and a destination, as
//! `std.crypto.core.modes.ctr` does (std/crypto/modes.zig). Decryption
//! inverts several blocks at once with the context's `decryptWide`, as
//! counter mode in std encrypts several, since CBC chains only its
//! encryption.
//!
//! The owner's forge has `src/cbc.zig` in zig-omemo, a binding for
//! libomemo-c under the GPL; depending on that library for one file would put
//! its licence on this one, and its padding check branches on the plaintext,
//! so this file is written here.

const std = @import("std");
const builtin = @import("builtin");
const aes = @import("aes.zig");
const stack = @import("stack.zig");

pub const block_length = 16;

/// The length of the ciphertext of `plaintext_length` bytes. PKCS #7 always
/// pads, by a whole block when the plaintext fills its last one.
pub fn paddedLength(plaintext_length: usize) usize {
    return plaintext_length + block_length - plaintext_length % block_length;
}

/// Encrypts `src` into `dst`, which is `paddedLength(src.len)` bytes long.
/// `dst` may start at `src`, so a buffer can be encrypted in place.
/// `block_cipher` is an encryption context, such as the one
/// `std.crypto.core.aes.Aes256.initEnc` returns.
pub fn encrypt(
    comptime BlockCipher: anytype,
    block_cipher: BlockCipher,
    dst: []u8,
    src: []const u8,
    iv: [block_length]u8,
) void {
    comptime std.lang.assert(BlockCipher.block_length == block_length);
    std.lang.assert(dst.len == paddedLength(src.len));
    var chain = iv;
    var block: [block_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &block);

    var i: usize = 0;
    while (i + block_length <= src.len) : (i += block_length) {
        for (&block, src[i..][0..block_length], chain) |*b, s, c| b.* = s ^ c;
        block_cipher.encrypt(dst[i..][0..block_length], &block);
        chain = dst[i..][0..block_length].*;
    }
    const left = src.len - i;
    const pad: u8 = @intCast(block_length - left);
    for (&block, 0..) |*b, j| b.* = chain[j] ^ (if (j < left) src[i + j] else pad);
    block_cipher.encrypt(dst[i..][0..block_length], &block);
}

pub const DecryptError = error{
    /// The ciphertext does not fill whole blocks, or ends in padding that
    /// PKCS #7 does not allow.
    InvalidPadding,
};

/// Decrypts `src` into `dst`, which is at least `src.len` bytes long, and
/// returns the length of the plaintext at the start of `dst`. `dst` may
/// start at `src`. `block_cipher` is a decryption context, such as the one
/// `std.crypto.core.aes.Aes256.initDec` returns.
///
/// The padding is checked without a branch on its bytes. A caller checks a
/// MAC over the ciphertext first, so the error reveals nothing an attacker
/// could not compute.
pub fn decrypt(
    comptime BlockCipher: anytype,
    block_cipher: BlockCipher,
    dst: []u8,
    src: []const u8,
    iv: [block_length]u8,
) DecryptError!usize {
    comptime std.lang.assert(BlockCipher.block_length == block_length);
    if (src.len == 0 or src.len % block_length != 0) return error.InvalidPadding;
    std.lang.assert(dst.len >= src.len);

    const wide_count = BlockCipher.block.parallel.optimal_parallel_blocks;
    const wide_length = wide_count * block_length;
    var chain = iv;
    var i: usize = 0;
    // The ciphertext of a group of blocks is kept before it is decrypted,
    // since `dst` may be `src`, and each block's plaintext needs the
    // ciphertext before it.
    var saved: [wide_length]u8 = undefined;
    while (i + wide_length <= src.len) : (i += wide_length) {
        saved = src[i..][0..wide_length].*;
        const out = dst[i..][0..wide_length];
        block_cipher.decryptWide(wide_count, out, &saved);
        for (out[0..block_length], chain) |*b, c| b.* ^= c;
        for (out[block_length..], saved[0 .. wide_length - block_length]) |*b, c| b.* ^= c;
        chain = saved[wide_length - block_length ..][0..block_length].*;
    }
    while (i < src.len) : (i += block_length) {
        const in = src[i..][0..block_length].*;
        const out = dst[i..][0..block_length];
        block_cipher.decrypt(out, &in);
        for (out, chain) |*b, c| b.* ^= c;
        chain = in;
    }

    // Constant-time PKCS #7: the last byte p must be 1 to 16, and the p
    // bytes it ends must all equal it.
    const last = dst[src.len - block_length ..][0..block_length];
    var pad = last[block_length - 1];
    var bad: u8 = isZero(pad) | isGreater(pad, block_length);
    for (last, 0..) |b, j| {
        // Byte j is padding when j + pad >= 16.
        const in_pad = ~isLess(@as(u16, @intCast(j)) + pad, block_length);
        bad |= in_pad & ~isEqual(b, pad);
    }
    // The caller checked the MAC first, and learns the padding's length
    // from the plaintext's, so neither is a secret any longer.
    std.crypto.timing_safe.declassify(&bad);
    std.crypto.timing_safe.declassify(&pad);
    if (bad != 0) return error.InvalidPadding;
    return src.len - pad;
}

/// AES-256-CBC, the cipher of Olm's and Megolm's messages and of pickles.
pub const aes256 = struct {
    pub const key_length = aes.Aes256.key_bits / 8;
    /// Whether this build computes AES with the processor's instructions.
    /// Without them, it computes AES bitsliced (`aes_soft.zig`), in
    /// constant time and more slowly.
    pub const has_hardware_support = aes.has_hardware_support;

    /// `encrypt` under `key`, which then overwrites the stack it used,
    /// round keys and all (`stack.zig`).
    pub fn encrypt(key: [key_length]u8, dst: []u8, src: []const u8, iv: [block_length]u8) void {
        stack.callThenBurn(burn_length, encryptInner, .{ key, dst, src, iv });
    }

    /// `decrypt` under `key`, which then overwrites the stack it used.
    pub fn decrypt(key: [key_length]u8, dst: []u8, src: []const u8, iv: [block_length]u8) DecryptError!usize {
        return stack.callThenBurn(burn_length, decryptInner, .{ key, dst, src, iv });
    }

    fn encryptInner(key: [key_length]u8, dst: []u8, src: []const u8, iv: [block_length]u8) void {
        cbc.encrypt(aes.AesEncryptCtx(aes.Aes256), .init(key), dst, src, iv);
    }

    fn decryptInner(key: [key_length]u8, dst: []u8, src: []const u8, iv: [block_length]u8) DecryptError!usize {
        return cbc.decrypt(aes.AesDecryptCtx(aes.Aes256), .init(key), dst, src, iv);
    }

    /// How many bytes of stack below their caller `encryptInner` and
    /// `decryptInner` may write, which `encrypt` and `decrypt` overwrite
    /// after them: the deepest that the test "aes256 burns the stack its
    /// calls reach" measured in each optimize mode, on each build of the
    /// kernel for x86-64 and on the native processor, with room to spare.
    /// Software AES keeps a batch of sixteen blocks and fifteen packed
    /// round keys on the stack, and goes deeper than AES-NI by far. On
    /// 2026-12-15, with AES-NI the deepest was 11,345 bytes in Debug, 288
    /// in ReleaseSafe, 336 in ReleaseFast and 4,144 in ReleaseSmall; in
    /// software 56,185, 12,812, 12,768 and 9,208.
    const burn_length = if (has_hardware_support) switch (builtin.mode) {
        .debug => 16 * 1024,
        .safe => 512,
        .fast => 512,
        .small => 5 * 1024,
    } else switch (builtin.mode) {
        .debug => 64 * 1024,
        .safe => 16 * 1024,
        .fast => 16 * 1024,
        .small => 12 * 1024,
    };
};

// zlinter-disable-next-line declaration_naming - a namespace naming itself, as std/mem.zig does with `const mem = @This();`
const cbc = @This();

/// 0xff when `x` is zero, else 0, without a branch.
fn isZero(x: u8) u8 {
    return @truncate((@as(u16, x) -% 1) >> 8);
}

/// 0xff when `x == y`, else 0, without a branch.
fn isEqual(x: u8, y: u8) u8 {
    return isZero(x ^ y);
}

/// 0xff when `x < y`, else 0, for values under 2^15, without a branch.
fn isLess(x: u16, y: u16) u8 {
    return 0 -% @as(u8, @truncate((x -% y) >> 15));
}

/// 0xff when `x > y`, else 0, without a branch.
fn isGreater(x: u8, y: u8) u8 {
    return @truncate((@as(u16, y) -% @as(u16, x)) >> 8);
}

const testing = std.testing;

fn hexToBytes(comptime hex: []const u8) [hex.len / 2]u8 {
    var bytes: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, hex) catch unreachable;
    return bytes;
}

test "encrypt chains the blocks as NIST SP 800-38A, F.2.5, says for AES-256" {
    const key = hexToBytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    const iv = hexToBytes("000102030405060708090a0b0c0d0e0f");
    const plaintext = hexToBytes("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" ++
        "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
    const expected = hexToBytes("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d" ++
        "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b");

    var ciphertext: [paddedLength(plaintext.len)]u8 = undefined;
    try testing.expectEqual(80, ciphertext.len);
    encrypt(aes.AesEncryptCtx(aes.Aes256), .init(key), &ciphertext, &plaintext, iv);
    // The four blocks of the standard, then a block of padding alone.
    try testing.expectEqualSlices(u8, &expected, ciphertext[0..64]);

    var decrypted: [ciphertext.len]u8 = undefined;
    const n = try decrypt(aes.AesDecryptCtx(aes.Aes256), .init(key), &decrypted, &ciphertext, iv);
    try testing.expectEqualSlices(u8, &plaintext, decrypted[0..n]);
}

test "decrypt undoes encrypt at every length, in place, across the wide groups" {
    const key: [32]u8 = @splat(0x42);
    const iv: [16]u8 = @splat(0x24);
    var text: [300]u8 = undefined;
    for (&text, 0..) |*b, i| b.* = @truncate(i *% 7);
    for (0..text.len) |len| {
        var buffer: [paddedLength(text.len)]u8 = undefined;
        @memcpy(buffer[0..len], text[0..len]);
        const ciphertext = buffer[0..paddedLength(len)];
        encrypt(aes.AesEncryptCtx(aes.Aes256), .init(key), ciphertext, buffer[0..len], iv);
        var separate: [buffer.len]u8 = undefined;
        const n1 = try decrypt(aes.AesDecryptCtx(aes.Aes256), .init(key), &separate, ciphertext, iv);
        try testing.expectEqualSlices(u8, text[0..len], separate[0..n1]);
        const n2 = try decrypt(aes.AesDecryptCtx(aes.Aes256), .init(key), ciphertext, ciphertext, iv);
        try testing.expectEqualSlices(u8, text[0..len], ciphertext[0..n2]);
    }
}

fn zeros(comptime n: usize) [n]u8 {
    return @splat(0);
}

test "decrypt refuses padding that PKCS #7 does not allow" {
    const key: [32]u8 = @splat(1);
    const iv: [16]u8 = @splat(2);
    const enc = aes.AesEncryptCtx(aes.Aes256).init(key);
    const dec = aes.AesDecryptCtx(aes.Aes256).init(key);
    var out: [32]u8 = undefined;
    // Encrypt chosen last blocks raw, then ask decrypt to unpad them.
    const cases = [_]struct { block: [16]u8, valid: bool }{
        .{ .block = @splat(16), .valid = true },
        .{ .block = zeros(15) ++ [_]u8{1}, .valid = true },
        .{ .block = zeros(15) ++ [_]u8{0}, .valid = false },
        .{ .block = zeros(15) ++ [_]u8{17}, .valid = false },
        .{ .block = zeros(14) ++ [_]u8{ 3, 2 }, .valid = false },
        .{ .block = zeros(13) ++ [_]u8{ 3, 3, 3 }, .valid = true },
        .{ .block = zeros(13) ++ [_]u8{ 2, 3, 3 }, .valid = false },
    };
    for (cases) |c| {
        var block: [16]u8 = undefined;
        for (&block, c.block, iv) |*b, p, v| b.* = p ^ v;
        var ciphertext: [16]u8 = undefined;
        enc.encrypt(&ciphertext, &block);
        const result = decrypt(aes.AesDecryptCtx(aes.Aes256), dec, &out, &ciphertext, iv);
        if (c.valid) {
            try testing.expectEqual(16 - c.block[15], try result);
        } else {
            try testing.expectError(error.InvalidPadding, result);
        }
    }
    try testing.expectError(error.InvalidPadding, decrypt(aes.AesDecryptCtx(aes.Aes256), dec, &out, out[0..15], iv));
}

test "aes256 burns the stack its calls reach" {
    const key: [32]u8 = @splat(0x42);
    const iv: [16]u8 = @splat(0x24);
    // Long enough for the wide decryption of every build, and the narrow
    // one after it.
    const text: [300]u8 = @splat('t');
    var ciphertext: [paddedLength(text.len)]u8 = undefined;
    var plaintext: [ciphertext.len]u8 = undefined;
    try stack.expectWithin(aes256.burn_length, aes256.encryptInner, .{ key, &ciphertext, &text, iv });
    try stack.expectWithin(aes256.burn_length, aes256.decryptInner, .{ key, &plaintext, &ciphertext, iv });
    try testing.expectEqualSlices(u8, &text, plaintext[0..text.len]);
}

test "aes256 is the cipher over its contexts" {
    const key: [32]u8 = @splat(0x42);
    const iv: [16]u8 = @splat(0x24);
    const text = "a message of more than one block, in place and not";
    var ours: [paddedLength(text.len)]u8 = undefined;
    var theirs: [paddedLength(text.len)]u8 = undefined;
    aes256.encrypt(key, &ours, text, iv);
    encrypt(aes.AesEncryptCtx(aes.Aes256), .init(key), &theirs, text, iv);
    try testing.expectEqualSlices(u8, &theirs, &ours);
    const n = try aes256.decrypt(key, &ours, &ours, iv);
    try testing.expectEqualSlices(u8, text, ours[0..n]);
}
