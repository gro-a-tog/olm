//! The short authentication string of Matrix's device verification,
//! `m.sas.v1`, as libolm's `olm_sas_*` and vodozemac's `sas` module compute
//! it.
//!
//! Each side makes a `KeyPair` and sends its public key. With the other's
//! key it `establish`es a shared secret by X25519, from which HKDF-SHA-256
//! with an empty salt derives the bytes that both show as emoji or numbers
//! (`generateBytes`) and the keys of the MACs that each sends over its own
//! keys (`calculateMac`). Matrix names the MAC methods by how the MAC is put
//! in base64 (`MacMethod`): `hkdf-hmac-sha256.v2` in standard base64, and
//! `hkdf-hmac-sha256` in libolm's, which encodes the MAC in the buffer that
//! holds it, from the start, and so reads back characters it has written.
//!
//! An `Established` keeps HMAC-SHA-256 keyed with HKDF's pseudorandom key,
//! where libolm keeps the shared secret and vodozemac extracts again at
//! each call: every derivation then starts at the expansion. The shapes are
//! std's: `KeyPair` as `std.crypto.dh.X25519.KeyPair`
//! (std/crypto/25519/x25519.zig), and the expansion as `Hkdf.expand`
//! (std/crypto/hkdf.zig).
//!
//! It refuses a public key of small order, which would make the shared
//! secret known to anyone, as vodozemac does; libolm accepts one.
//!
//! Each call that handles a secret overwrites the stack after it
//! (`crypto/stack.zig`): it is inline, and does its work in a function of
//! the same name ending in `Inner`, which the other calls here call. The C
//! functions call the forms in `KeyPair.With(.caller)`, which leave that to
//! them.

const std = @import("std");
const stack = @import("crypto/stack.zig");
const base64 = @import("base64.zig").With(.caller);
const x25519 = @import("crypto/x25519.zig").With(.caller);
const hmac = @import("crypto/hmac.zig");
const HmacSha256 = hmac.Hmac(.caller);
const HkdfSha256 = hmac.Hkdf(.caller);

pub const public_length = x25519.public_length;
pub const seed_length = x25519.seed_length;
pub const mac_length = HmacSha256.mac_length;
/// The length of a MAC in base64, in either of Matrix's forms.
pub const mac_base64_length = base64.encodedLength(mac_length);
/// The length of the public key in base64, as it is sent.
pub const public_base64_length = base64.encodedLength(public_length);

pub const IdentityElementError = std.crypto.errors.IdentityElementError;
pub const AuthenticationError = std.crypto.errors.AuthenticationError;

/// One side's key pair, made for one verification.
pub const KeyPair = struct {
    public_key: [public_length]u8,
    secret_key: [x25519.secret_length]u8,

    /// The key pair whose secret key is `seed`, as libolm's
    /// `olm_create_sas` makes it from its random bytes.
    pub inline fn generateDeterministic(seed: [seed_length]u8) KeyPair {
        return With(.callee).generateDeterministic(seed);
    }

    fn generateDeterministicInner(seed: [seed_length]u8) KeyPair {
        const pair = x25519.generateDeterministic(seed);
        return .{ .public_key = pair.public_key, .secret_key = pair.secret_key };
    }

    pub inline fn generate(io: std.Io) KeyPair {
        return stack.callThenBurn(.curve, generateInner, .{io});
    }

    fn generateInner(io: std.Io) KeyPair {
        var seed: [seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        io.random(&seed);
        return generateDeterministicInner(seed);
    }

    /// Agrees the secret with the other side's public key. Fails for a key
    /// of small order.
    pub inline fn establish(pair: *const KeyPair, their_public_key: [public_length]u8) IdentityElementError!Established {
        return With(.callee).establish(pair, their_public_key);
    }

    fn establishInner(pair: *const KeyPair, their_public_key: [public_length]u8) IdentityElementError!Established {
        var shared = try x25519.scalarmult(pair.secret_key, their_public_key);
        defer std.crypto.secureZero(u8, &shared);
        var prk = HkdfSha256.extract("", &shared);
        defer std.crypto.secureZero(u8, &prk);
        return .{ .prk = .init(&prk) };
    }

    /// Overwrites the secret key.
    pub fn deinit(pair: *KeyPair) void {
        std.crypto.secureZero(u8, std.mem.asBytes(pair));
    }

    /// The calls of a key pair that libolm's C functions make, with
    /// `clearing` (`stack.Clearing`). `With(.callee)`'s are the calls here
    /// of the same names. A C function that holds random bytes or a secret
    /// in its own frame (`c.zig`) calls `With(.caller)`'s, which leave the
    /// stack to it, and overwrites the stack once, below its own frame and
    /// theirs.
    pub fn With(comptime clearing: stack.Clearing) type {
        return struct {
            pub inline fn generateDeterministic(seed: [seed_length]u8) KeyPair {
                return stack.call(clearing, .curve, generateDeterministicInner, .{seed});
            }

            pub inline fn establish(pair: *const KeyPair, their_public_key: [public_length]u8) IdentityElementError!Established {
                return stack.call(clearing, .curve, establishInner, .{ pair, their_public_key });
            }
        };
    }
};

/// How a MAC goes into base64, by the names Matrix gives the methods.
pub const MacMethod = enum {
    /// `hkdf-hmac-sha256.v2`: standard unpadded base64.
    hkdf_hmac_sha256_v2,
    /// `hkdf-hmac-sha256`: libolm's `olm_sas_calculate_mac`, which writes
    /// the MAC into the caller's buffer and then encodes that buffer into
    /// itself from its start, so that each group of three bytes after the
    /// first reads characters that earlier groups wrote. Six of the MAC's
    /// 32 bytes survive, and the rest of the string follows from them.
    hkdf_hmac_sha256,
    /// libolm's `olm_sas_calculate_mac_long_kdf`, kept for an old version of
    /// Riot: HKDF expands 256 bytes, all of which key the MAC, and the MAC
    /// goes into base64 as `hkdf_hmac_sha256` puts it.
    long_kdf,
};

/// The secret both sides agreed.
pub const Established = struct {
    /// HMAC-SHA-256 keyed with HKDF's pseudorandom key of the shared
    /// secret, from which each expansion starts.
    prk: HmacSha256,

    /// Fills `out` with HKDF's expansion of the secret under `info`: the
    /// bytes of the short authentication string, six for emoji and five
    /// for numbers. Past 255 blocks the counter wraps, as libolm's does,
    /// where std's `Hkdf.expand` asserts that it stops.
    pub inline fn generateBytes(established: *const Established, info: []const u8, out: []u8) void {
        return stack.callThenBurn(.hash, generateBytesInner, .{ established, info, out });
    }

    fn generateBytesInner(established: *const Established, info: []const u8, out: []u8) void {
        var block: [HkdfSha256.prk_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &block);
        var counter: u8 = 1;
        var i: usize = 0;
        while (i < out.len) : (i += block.len) {
            var state = established.prk;
            defer state.deinit();
            if (i != 0) state.update(&block);
            state.update(info);
            state.update(&.{counter});
            state.final(&block);
            const n = @min(block.len, out.len - i);
            @memcpy(out[i..][0..n], block[0..n]);
            counter +%= 1;
        }
    }

    /// HMAC-SHA-256 of `input` under the 32 bytes that `generateBytes`
    /// derives from `info`, as `hkdf-hmac-sha256` and its `.v2` compute it.
    pub inline fn calculateMac(established: *const Established, input: []const u8, info: []const u8) [mac_length]u8 {
        return stack.callThenBurn(.hash, macUnder, .{ established, 32, input, info });
    }

    /// HMAC-SHA-256 of `input` under 256 bytes that `generateBytes` derives
    /// from `info`, as `MacMethod.long_kdf` computes it.
    pub inline fn calculateMacLongKdf(established: *const Established, input: []const u8, info: []const u8) [mac_length]u8 {
        return stack.callThenBurn(.hash, macUnder, .{ established, 256, input, info });
    }

    fn macUnder(established: *const Established, comptime key_length: usize, input: []const u8, info: []const u8) [mac_length]u8 {
        var key: [key_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        established.generateBytesInner(info, &key);
        var mac: [mac_length]u8 = undefined;
        HmacSha256.create(&mac, input, &key);
        return mac;
    }

    /// The MAC of `input` under `info` in base64, as `method` computes it.
    pub inline fn calculateMacBase64(established: *const Established, input: []const u8, info: []const u8, method: MacMethod) [mac_base64_length]u8 {
        return stack.callThenBurn(.hash, calculateMacBase64Inner, .{ established, input, info, method });
    }

    fn calculateMacBase64Inner(established: *const Established, input: []const u8, info: []const u8, method: MacMethod) [mac_base64_length]u8 {
        return switch (method) {
            .hkdf_hmac_sha256_v2 => encodeMac(established.macUnder(32, input, info)),
            .hkdf_hmac_sha256 => encodeMacInPlace(established.macUnder(32, input, info)),
            .long_kdf => encodeMacInPlace(established.macUnder(256, input, info)),
        };
    }

    /// Checks the other side's MAC of `input` under `info`, in constant
    /// time.
    pub inline fn verifyMac(established: *const Established, input: []const u8, info: []const u8, mac: [mac_length]u8) AuthenticationError!void {
        return stack.callThenBurn(.hash, verifyMacInner, .{ established, input, info, mac });
    }

    fn verifyMacInner(established: *const Established, input: []const u8, info: []const u8, mac: [mac_length]u8) AuthenticationError!void {
        var is_equal = std.crypto.timing_safe.eql([mac_length]u8, established.macUnder(32, input, info), mac);
        // The caller learns whether the MACs matched, so it is no secret.
        std.crypto.timing_safe.declassify(&is_equal);
        if (!is_equal) return error.AuthenticationFailed;
    }

    /// Checks the other side's MAC in base64 as `method` writes it, in
    /// constant time. libolm's form cannot be decoded back to the MAC, so
    /// the strings are compared.
    pub inline fn verifyMacBase64(established: *const Established, input: []const u8, info: []const u8, method: MacMethod, mac: []const u8) AuthenticationError!void {
        return stack.callThenBurn(.hash, verifyMacBase64Inner, .{ established, input, info, method, mac });
    }

    fn verifyMacBase64Inner(established: *const Established, input: []const u8, info: []const u8, method: MacMethod, mac: []const u8) AuthenticationError!void {
        if (mac.len != mac_base64_length) return error.AuthenticationFailed;
        const expected = established.calculateMacBase64Inner(input, info, method);
        var is_equal = std.crypto.timing_safe.eql([mac_base64_length]u8, expected, mac[0..mac_base64_length].*);
        std.crypto.timing_safe.declassify(&is_equal);
        if (!is_equal) return error.AuthenticationFailed;
    }

    /// Overwrites the keyed state, which is as secret as the shared secret.
    pub fn deinit(established: *Established) void {
        established.prk.deinit();
    }
};

/// A MAC in standard unpadded base64, as `hkdf-hmac-sha256.v2` sends it.
pub fn encodeMac(mac: [mac_length]u8) [mac_base64_length]u8 {
    var out: [mac_base64_length]u8 = undefined;
    _ = base64.encode(&out, &mac);
    return out;
}

/// A MAC in libolm's base64, as `hkdf-hmac-sha256` sends it: the MAC sits
/// at the start of the buffer, and each group of three bytes is read before
/// its four characters are written over it and what follows, as libolm's
/// `encode_base64` reads and writes when its input and output are one
/// buffer.
pub fn encodeMacInPlace(mac: [mac_length]u8) [mac_base64_length]u8 {
    var buffer: [mac_base64_length]u8 = undefined;
    buffer[0..mac_length].* = mac;
    const groups = mac_length / 3;
    for (0..groups) |i| {
        const group: [3]u8 = buffer[3 * i ..][0..3].*;
        _ = base64.encode(buffer[4 * i ..][0..4], &group);
    }
    const rest: [mac_length % 3]u8 = buffer[3 * groups ..][0 .. mac_length % 3].*;
    _ = base64.encode(buffer[4 * groups ..], &rest);
    return buffer;
}

/// The seven emoji of the short authentication string, each an index into
/// Matrix's table of 64, from the first 42 bits of six bytes.
pub fn emojiIndices(bytes: [6]u8) [7]u6 {
    const bits = std.mem.readInt(u48, &bytes, .big);
    var indices: [7]u6 = undefined;
    for (&indices, 0..) |*index, i| index.* = @truncate(bits >> @intCast(42 - 6 * i));
    return indices;
}

/// The three numbers of the short authentication string, each from 1000 to
/// 9191, from the first 39 bits of five bytes.
pub fn decimals(bytes: [5]u8) [3]u16 {
    const bits = std.mem.readInt(u40, &bytes, .big);
    var numbers: [3]u16 = undefined;
    for (&numbers, 0..) |*number, i| number.* = @as(u13, @truncate(bits >> @intCast(27 - 13 * i))) + @as(u16, 1000);
    return numbers;
}

const testing = std.testing;

fn hexToBytes(comptime hex: []const u8) [hex.len / 2]u8 {
    var bytes: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, hex) catch unreachable;
    return bytes;
}

/// The private keys of libolm's own SAS tests, and their public keys.
const alice_seed = hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
const bob_seed = hexToBytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");

test "each call that handles a secret stays within the stack it overwrites" {
    try stack.expectWithin(.curve, KeyPair.generateDeterministicInner, .{alice_seed});
    try stack.expectWithin(.curve, KeyPair.generateInner, .{testing.io});
    const alice: KeyPair = .generateDeterministic(alice_seed);
    const bob: KeyPair = .generateDeterministic(bob_seed);
    try stack.expectWithin(.curve, KeyPair.establishInner, .{ &alice, bob.public_key });
    var established = try alice.establish(bob.public_key);
    defer established.deinit();

    // Past one block, so that each block feeds the next.
    var bytes: [100]u8 = undefined;
    try stack.expectWithin(.hash, Established.generateBytesInner, .{ &established, "info", &bytes });
    try stack.expectWithin(.hash, Established.macUnder, .{ &established, 256, "input", "info" });
    try stack.expectWithin(.hash, Established.calculateMacBase64Inner, .{ &established, "input", "info", MacMethod.long_kdf });
    const mac = established.calculateMac("input", "info");
    try stack.expectWithin(.hash, Established.verifyMacInner, .{ &established, "input", "info", mac });
    const mac_base64 = established.calculateMacBase64("input", "info", .long_kdf);
    try stack.expectWithin(.hash, Established.verifyMacBase64Inner, .{ &established, "input", "info", MacMethod.long_kdf, &mac_base64 });
}

test "both sides agree the bytes and MACs, and the public keys are libolm's" {
    var alice: KeyPair = .generateDeterministic(alice_seed);
    defer alice.deinit();
    var bob: KeyPair = .generateDeterministic(bob_seed);
    defer bob.deinit();
    var encoded: [public_base64_length]u8 = undefined;
    try testing.expectEqualStrings("hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo", base64.encode(&encoded, &alice.public_key));
    try testing.expectEqualStrings("3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08", base64.encode(&encoded, &bob.public_key));

    var alice_established = try alice.establish(bob.public_key);
    defer alice_established.deinit();
    var bob_established = try bob.establish(alice.public_key);
    defer bob_established.deinit();
    var a: [40]u8 = undefined;
    var b: [40]u8 = undefined;
    alice_established.generateBytes("SAS", &a);
    bob_established.generateBytes("SAS", &b);
    try testing.expectEqualSlices(u8, &a, &b);
    for (std.enums.values(MacMethod)) |method| {
        const mac = alice_established.calculateMacBase64("Hello world!", "MAC", method);
        try testing.expectEqualStrings(&mac, &bob_established.calculateMacBase64("Hello world!", "MAC", method));
        try bob_established.verifyMacBase64("Hello world!", "MAC", method, &mac);
        try testing.expectError(error.AuthenticationFailed, bob_established.verifyMacBase64("Hello world?", "MAC", method, &mac));
        try testing.expectError(error.AuthenticationFailed, bob_established.verifyMacBase64("Hello world!", "MAC", method, mac[1..]));
    }
    try bob_established.verifyMac("Hello world!", "MAC", alice_established.calculateMac("Hello world!", "MAC"));
}

test "the bytes are HKDF-SHA-256 of the shared secret with an empty salt, as std computes it" {
    const alice: KeyPair = .generateDeterministic(alice_seed);
    const established = try alice.establish(KeyPair.generateDeterministic(bob_seed).public_key);
    const shared = try std.crypto.dh.X25519.scalarmult(alice_seed, KeyPair.generateDeterministic(bob_seed).public_key);
    const prk = std.crypto.kdf.hkdf.HkdfSha256.extract("", &shared);
    for ([_]usize{ 0, 5, 6, 32, 33, 64, 256, 1000 }) |n| {
        var ours: [1000]u8 = undefined;
        var theirs: [1000]u8 = undefined;
        established.generateBytes("MATRIX_KEY_VERIFICATION_SAS|info", ours[0..n]);
        std.crypto.kdf.hkdf.HkdfSha256.expand(theirs[0..n], "MATRIX_KEY_VERIFICATION_SAS|info", prk);
        try testing.expectEqualSlices(u8, theirs[0..n], ours[0..n]);
    }
    var key: [32]u8 = undefined;
    std.crypto.kdf.hkdf.HkdfSha256.expand(&key, "MAC", prk);
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, "input", &key);
    try testing.expectEqualSlices(u8, &mac, &established.calculateMac("input", "MAC"));
    var long_key: [256]u8 = undefined;
    std.crypto.kdf.hkdf.HkdfSha256.expand(&long_key, "MAC", prk);
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, "input", &long_key);
    try testing.expectEqualSlices(u8, &mac, &established.calculateMacLongKdf("input", "MAC"));
}

/// libolm's `encode_base64` as it runs when its input is the start of its
/// output: a byte at a time, with its table, for the test to compare with.
fn encodeLikeLibolm(buffer: *[mac_base64_length]u8) void {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var pos: usize = 0;
    var out: usize = 0;
    while (pos + 3 <= mac_length) : (pos += 3) {
        var value: u32 = buffer[pos];
        value = (value << 8) | buffer[pos + 1];
        value = (value << 8) | buffer[pos + 2];
        buffer[out + 3] = alphabet[value & 0x3f];
        value >>= 6;
        buffer[out + 2] = alphabet[value & 0x3f];
        value >>= 6;
        buffer[out + 1] = alphabet[value & 0x3f];
        value >>= 6;
        buffer[out] = alphabet[value];
        out += 4;
    }
    var value: u32 = buffer[pos];
    value = (value << 8) | buffer[pos + 1];
    value <<= 2;
    buffer[out + 2] = alphabet[value & 0x3f];
    value >>= 6;
    buffer[out + 1] = alphabet[value & 0x3f];
    value >>= 6;
    buffer[out] = alphabet[value];
}

test "libolm's base64 of a MAC is what its encoder writes over its own input, and depends on six of its bytes" {
    var prng: std.Random.DefaultPrng = .init(0x5a5);
    for (0..200) |_| {
        var mac: [mac_length]u8 = undefined;
        prng.random().bytes(&mac);
        var buffer: [mac_base64_length]u8 = undefined;
        buffer[0..mac_length].* = mac;
        encodeLikeLibolm(&buffer);
        const legacy = encodeMacInPlace(mac);
        try testing.expectEqualStrings(&buffer, &legacy);
        // Only bytes 0, 1, 2, 4, 5 and 8 are read before they are written.
        var changed = mac;
        for ([_]usize{ 3, 6, 7, 9, 10, 20, 31 }) |i| changed[i] ^= 0xff;
        try testing.expectEqualStrings(&legacy, &encodeMacInPlace(changed));
        changed[8] ^= 1;
        try testing.expect(!std.mem.eql(u8, &legacy, &encodeMacInPlace(changed)));
        // Its first four characters are the standard encoding's.
        try testing.expectEqualStrings(encodeMac(mac)[0..4], legacy[0..4]);
    }
}

test "the bytes and MACs are libolm 3.2.16's for the keys of its own tests" {
    // Alice's side, with Bob's key: six bytes under the info "SAS", and the
    // MAC of "Hello world!" under the info "MAC" in each form. The test
    // "sas: libolm's bytes and MACs for the keys of its own tests are those
    // src/sas.zig pins" in `tests/interop/libolm.zig` gets the same from
    // libolm itself.
    const alice: KeyPair = .generateDeterministic(alice_seed);
    const established = try alice.establish(KeyPair.generateDeterministic(bob_seed).public_key);
    var bytes: [6]u8 = undefined;
    established.generateBytes("SAS", &bytes);
    try testing.expectEqualSlices(u8, &hexToBytes(libolm_sas_bytes), &bytes);
    try testing.expectEqualStrings(libolm_mac, &established.calculateMacBase64("Hello world!", "MAC", .hkdf_hmac_sha256));
    try testing.expectEqualStrings(libolm_mac_fixed, &established.calculateMacBase64("Hello world!", "MAC", .hkdf_hmac_sha256_v2));
    try testing.expectEqualStrings(libolm_mac_long_kdf, &established.calculateMacBase64("Hello world!", "MAC", .long_kdf));
}

const libolm_sas_bytes = "3987a872e7b9";
const libolm_mac = "2nSMTXM+TStTU3RUVTNSVVZUTlNWVlpVVGxOV1ZscFY";
const libolm_mac_fixed = "2nSMU3M+FMBTCWQg5IoIUoEErFZOjniAZTdqNhf+Dmo";
const libolm_mac_long_kdf = "aYtxeF31MzG4ekc0ZWtjMFpXdGpNRnBYZEdwTlJuQlk";

test "a public key of small order is refused" {
    const alice: KeyPair = .generateDeterministic(alice_seed);
    try testing.expectError(error.IdentityElement, alice.establish(@splat(0)));
    var one: [32]u8 = @splat(0);
    one[0] = 1;
    try testing.expectError(error.IdentityElement, alice.establish(one));
}

test "emoji and numbers follow the specification's bits" {
    try testing.expectEqual([7]u6{ 0, 0, 0, 0, 0, 0, 0 }, emojiIndices(@splat(0)));
    try testing.expectEqual([7]u6{ 63, 63, 63, 63, 63, 63, 63 }, emojiIndices(@splat(0xff)));
    // 0b000001_000010_000011_000100_000101_000110_000111_000000.
    try testing.expectEqual([7]u6{ 1, 2, 3, 4, 5, 6, 7 }, emojiIndices(.{ 0x04, 0x20, 0xc4, 0x14, 0x61, 0xc0 }));
    try testing.expectEqual([3]u16{ 1000, 1000, 1000 }, decimals(@splat(0)));
    try testing.expectEqual([3]u16{ 9191, 9191, 9191 }, decimals(@splat(0xff)));
    // 1, 2 and 3 in 13 bits each, then a bit that is dropped.
    try testing.expectEqual([3]u16{ 1001, 1002, 1003 }, decimals(.{ 0x00, 0x08, 0x00, 0x80, 0x07 }));
}
