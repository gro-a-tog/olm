//! The cipher that Olm messages, Megolm messages and pickles share:
//! AES-256 in CBC mode with PKCS #7 padding, and HMAC-SHA-256 truncated to
//! eight bytes, under keys that HKDF-SHA-256 derives from one secret, as
//! the specification's "Olm Authenticated Encryption" says and libolm's
//! `_olm_cipher_aes_sha_256` does.
//!
//! The MAC covers what the caller asks it to, since each format puts its
//! own header before the ciphertext.
//!
//! The calls are generic over who overwrites the stack after them
//! (`stack.Clearing`): olm exports `With(.callee)`, whose calls each
//! overwrite it once for all their primitives, and its own code calls
//! `With(.caller)`, whose calls leave that to the public call that makes
//! them.

const std = @import("std");
const stack = @import("crypto/stack.zig");
const aes_cbc = @import("crypto/aes_cbc.zig").With(.caller);
const HmacSha256 = @import("crypto/hmac.zig").Hmac(.caller);
const HkdfSha256 = @import("crypto/hmac.zig").Hkdf(.caller);

/// The cipher with `clearing`. Its calls are inline, so that with `.callee`
/// no frame of theirs holds a key above the stack they clear.
pub fn With(comptime clearing: stack.Clearing) type {
    return struct {
        /// The length of the truncated MAC that ends each message and
        /// pickle.
        pub const mac_length = 8;
        /// The length of the whole MAC, which ends a message of version
        /// `v2` (`message.Version`).
        pub const full_mac_length = HmacSha256.mac_length;

        /// The HKDF info of each use of the cipher.
        pub const info = struct {
            pub const olm = "OLM_KEYS";
            pub const megolm = "MEGOLM_KEYS";
            pub const pickle = "Pickle";
        };

        pub const DecryptError = aes_cbc.DecryptError;

        /// The three keys one secret gives.
        pub const Keys = struct {
            aes_key: [32]u8,
            mac_key: [32]u8,
            iv: [16]u8,

            /// Derives the keys with HKDF-SHA-256, an empty salt and
            /// `context` as its info.
            pub inline fn derive(secret: []const u8, context: []const u8) Keys {
                return stack.call(clearing, .hash, deriveInner, .{ secret, context });
            }

            fn deriveInner(secret: []const u8, context: []const u8) Keys {
                var okm: [80]u8 = undefined;
                defer std.crypto.secureZero(u8, &okm);
                HkdfSha256.derive(okm.len, &okm, "", secret, context);
                return .{ .aes_key = okm[0..32].*, .mac_key = okm[32..64].*, .iv = okm[64..80].* };
            }

            /// Encrypts `plaintext` into `ciphertext`, which holds
            /// `ciphertextLength(plaintext.len)` bytes and may start at
            /// `plaintext`.
            pub inline fn encrypt(keys: *const Keys, ciphertext: []u8, plaintext: []const u8) void {
                stack.call(clearing, .symmetric, encryptInner, .{ keys, ciphertext, plaintext });
            }

            fn encryptInner(keys: *const Keys, ciphertext: []u8, plaintext: []const u8) void {
                aes_cbc.encrypt(keys.aes_key, ciphertext, plaintext, keys.iv);
            }

            /// The truncated MAC of `data`.
            pub inline fn authenticate(keys: *const Keys, data: []const u8) [mac_length]u8 {
                return stack.call(clearing, .hash, authenticateInner, .{ keys, data });
            }

            fn authenticateInner(keys: *const Keys, data: []const u8) [mac_length]u8 {
                return authenticateFullInner(keys, data)[0..mac_length].*;
            }

            /// The whole MAC of `data`.
            pub inline fn authenticateFull(keys: *const Keys, data: []const u8) [full_mac_length]u8 {
                return stack.call(clearing, .hash, authenticateFullInner, .{ keys, data });
            }

            fn authenticateFullInner(keys: *const Keys, data: []const u8) [full_mac_length]u8 {
                var full: [full_mac_length]u8 = undefined;
                HmacSha256.create(&full, data, &keys.mac_key);
                return full;
            }

            /// Whether `mac` is the truncated MAC of `data`, compared in
            /// constant time.
            pub inline fn isAuthentic(keys: *const Keys, data: []const u8, mac: *const [mac_length]u8) bool {
                return stack.call(clearing, .hash, isAuthenticInner, .{ keys, data, mac });
            }

            fn isAuthenticInner(keys: *const Keys, data: []const u8, mac: *const [mac_length]u8) bool {
                return std.crypto.timing_safe.eql([mac_length]u8, authenticateInner(keys, data), mac.*);
            }

            /// Whether `mac`, `mac_length` or `full_mac_length` bytes, is
            /// the MAC of `data` of its length, compared in constant time.
            /// Its length is public: the message's version fixes it.
            pub inline fn isAuthenticOfLength(keys: *const Keys, data: []const u8, mac: []const u8) bool {
                return stack.call(clearing, .hash, isAuthenticOfLengthInner, .{ keys, data, mac });
            }

            fn isAuthenticOfLengthInner(keys: *const Keys, data: []const u8, mac: []const u8) bool {
                const expected = authenticateFullInner(keys, data);
                return switch (mac.len) {
                    mac_length => std.crypto.timing_safe.eql([mac_length]u8, expected[0..mac_length].*, mac[0..mac_length].*),
                    full_mac_length => std.crypto.timing_safe.eql([full_mac_length]u8, expected, mac[0..full_mac_length].*),
                    else => false,
                };
            }

            /// Decrypts `ciphertext` into `plaintext`, which holds at least
            /// as many bytes and may start at `ciphertext`, and returns the
            /// plaintext's length. Check the MAC first.
            pub inline fn decrypt(keys: *const Keys, plaintext: []u8, ciphertext: []const u8) DecryptError!usize {
                return stack.call(clearing, .symmetric, decryptInner, .{ keys, plaintext, ciphertext });
            }

            fn decryptInner(keys: *const Keys, plaintext: []u8, ciphertext: []const u8) DecryptError!usize {
                return aes_cbc.decrypt(keys.aes_key, plaintext, ciphertext, keys.iv);
            }

            pub fn deinit(keys: *Keys) void {
                std.crypto.secureZero(u8, std.mem.asBytes(keys));
            }
        };

        /// The length of the ciphertext of `plaintext_length` bytes.
        pub fn ciphertextLength(plaintext_length: usize) usize {
            return aes_cbc.paddedLength(plaintext_length);
        }

        /// The most bytes of plaintext a ciphertext of this length can
        /// hold.
        pub fn maxPlaintextLength(ciphertext_length: usize) usize {
            return ciphertext_length;
        }
    };
}

/// The cipher as olm exports it, which the tests check.
const exported = With(.callee);

test "Keys" {
    const Keys = exported.Keys;
    var keys: Keys = .derive("a message key", exported.info.olm);
    defer keys.deinit();
    const plaintext = "Hello, World";
    var ciphertext: [exported.ciphertextLength(plaintext.len)]u8 = undefined;
    keys.encrypt(&ciphertext, plaintext);
    const mac = keys.authenticate(&ciphertext);
    try std.testing.expect(keys.isAuthentic(&ciphertext, &mac));
    var tampered = ciphertext;
    tampered[0] ^= 1;
    try std.testing.expect(!keys.isAuthentic(&tampered, &mac));
    var out: [ciphertext.len]u8 = undefined;
    const n = try keys.decrypt(&out, &ciphertext);
    try std.testing.expectEqualStrings(plaintext, out[0..n]);
}

test "each call with the keys stays within the stack it overwrites" {
    const Keys = exported.Keys;
    try stack.expectWithin(.hash, Keys.deriveInner, .{ "a message key", exported.info.megolm });
    var keys: Keys = .derive("a message key", exported.info.megolm);
    defer keys.deinit();
    // Long enough for the wide decryption of every build of the kernel.
    const plaintext: [300]u8 = @splat('p');
    var ciphertext: [exported.ciphertextLength(plaintext.len)]u8 = undefined;
    try stack.expectWithin(.symmetric, Keys.encryptInner, .{ &keys, &ciphertext, &plaintext });
    keys.encrypt(&ciphertext, &plaintext);
    const mac = keys.authenticate(&ciphertext);
    const full_mac = keys.authenticateFull(&ciphertext);
    try stack.expectWithin(.hash, Keys.authenticateInner, .{ &keys, &ciphertext });
    try stack.expectWithin(.hash, Keys.authenticateFullInner, .{ &keys, &ciphertext });
    try stack.expectWithin(.hash, Keys.isAuthenticInner, .{ &keys, &ciphertext, &mac });
    try stack.expectWithin(.hash, Keys.isAuthenticOfLengthInner, .{ &keys, &ciphertext, &full_mac });
    var out: [ciphertext.len]u8 = undefined;
    try stack.expectWithin(.symmetric, Keys.decryptInner, .{ &keys, &out, &ciphertext });
}
