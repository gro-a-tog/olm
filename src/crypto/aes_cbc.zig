//! AES-256 in cipher block chaining mode with the padding of PKCS #7, the
//! cipher of Olm's and Megolm's messages and of pickles, from the kernel
//! (`kernel/aes_cbc.zig`) by way of `dispatch.zig`, so that a processor with
//! AES-NI computes it with that even in a build for the baseline processor.
//! The functions take a key, as `std.crypto.core.aes.Aes256.initEnc` does,
//! since the kernel's builds cannot share a context.
//!
//! The calls are generic over who overwrites the stack after them
//! (`stack.Clearing`): olm exports `With(.callee)`, whose calls each
//! overwrite it, and its own code calls `With(.caller)`, whose calls leave
//! that to the public call that makes them.

const std = @import("std");
const dispatch = @import("dispatch.zig");
const stack = @import("stack.zig");

/// AES-256-CBC with `clearing`. Its calls are inline, so that with
/// `.callee` no frame of theirs lies above the stack they clear.
pub fn With(comptime clearing: stack.Clearing) type {
    return struct {
        pub const block_length = 16;
        pub const key_length = 32;

        /// The length of the ciphertext of `plaintext_length` bytes. PKCS #7
        /// always pads, by a whole block when the plaintext fills its last
        /// one.
        pub fn paddedLength(plaintext_length: usize) usize {
            return plaintext_length + block_length - plaintext_length % block_length;
        }

        /// Encrypts `src` into `dst`, which is `paddedLength(src.len)` bytes
        /// long. `dst` may start at `src`, so a buffer can be encrypted in
        /// place.
        pub inline fn encrypt(key: [key_length]u8, dst: []u8, src: []const u8, iv: [block_length]u8) void {
            stack.call(clearing, .symmetric, dispatch.aes256CbcEncrypt, .{ key, dst, src, iv });
        }

        pub const DecryptError = dispatch.AesCbcDecryptError;

        /// Decrypts `src` into `dst`, which is at least `src.len` bytes
        /// long, and returns the length of the plaintext at the start of
        /// `dst`. `dst` may start at `src`. The padding is checked without a
        /// branch on its bytes; check a MAC over the ciphertext first.
        pub inline fn decrypt(key: [key_length]u8, dst: []u8, src: []const u8, iv: [block_length]u8) DecryptError!usize {
            return stack.call(clearing, .symmetric, dispatch.aes256CbcDecrypt, .{ key, dst, src, iv });
        }
    };
}

/// The calls as olm exports them, which the tests check.
const exported = With(.callee);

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

    var ciphertext: [exported.paddedLength(plaintext.len)]u8 = undefined;
    exported.encrypt(key, &ciphertext, &plaintext, iv);
    try testing.expectEqualSlices(u8, &expected, ciphertext[0..64]);
    const n = try exported.decrypt(key, &ciphertext, &ciphertext, iv);
    try testing.expectEqualSlices(u8, &plaintext, ciphertext[0..n]);
    try testing.expectError(error.InvalidPadding, exported.decrypt(key, &ciphertext, ciphertext[0..15], iv));
}

test "encrypting and decrypting stay within the stack they overwrite" {
    const key: [32]u8 = @splat(0x42);
    const iv: [16]u8 = @splat(0x24);
    // Long enough for the wide decryption of every build, and the narrow
    // one after it.
    const text: [300]u8 = @splat('t');
    var ciphertext: [exported.paddedLength(text.len)]u8 = undefined;
    var plaintext: [ciphertext.len]u8 = undefined;
    try stack.expectWithin(.symmetric, dispatch.aes256CbcEncrypt, .{ key, &ciphertext, &text, iv });
    try stack.expectWithin(.symmetric, dispatch.aes256CbcDecrypt, .{ key, &plaintext, &ciphertext, iv });
    try testing.expectEqualSlices(u8, &text, plaintext[0..text.len]);
}
