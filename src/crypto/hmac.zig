//! HMAC-SHA-256 that keeps the states of both padded keys, and HKDF-SHA-256
//! built on it, from the kernel (`kernel/hmac.zig`) by way of
//! `dispatch.zig`, so that a processor with the SHA extensions computes
//! them with those even in a build for the baseline processor. The names
//! and the shape of the API are std's (std/crypto/hmac.zig and
//! std/crypto/hkdf.zig); `kernel/hmac.zig` says why the keyed state is kept.
//!
//! Each is generic over who overwrites the stack after a call
//! (`stack.Clearing`). olm exports `HmacSha256` and `HkdfSha256`, whose
//! calls each overwrite it, and its own code calls `Hmac(.caller)` and
//! `Hkdf(.caller)`, whose calls leave that to the public call that makes
//! them: a ratchet's steps make a MAC each.

const std = @import("std");
const dispatch = @import("dispatch.zig");
const stack = @import("stack.zig");

/// HMAC-SHA-256 as olm exports it.
pub const HmacSha256 = Hmac(.callee);
/// HKDF-SHA-256 as olm exports it.
pub const HkdfSha256 = Hkdf(.callee);

/// HMAC-SHA-256 (RFC 2104). Its calls are inline, so that with `.callee`
/// no frame of theirs holds a state or a MAC above the stack they clear.
pub fn Hmac(comptime clearing: stack.Clearing) type {
    return struct {
        const Self = @This();

        /// The kernel's state, as bytes.
        state: [dispatch.hmac_state_length]u8 align(dispatch.hmac_state_alignment),

        pub const mac_length = 32;
        pub const key_length = mac_length;

        /// Computes the MAC of `msg` under `key` into `out`, which may be
        /// `key`, and overwrites the states after.
        pub inline fn create(out: *[mac_length]u8, msg: []const u8, key: []const u8) void {
            stack.call(clearing, .hash, dispatch.hmacCreate, .{ out, msg, key });
        }

        /// Hashes the padded keys. A copy of the result starts another MAC
        /// under the same key without hashing them again.
        pub inline fn init(key: []const u8) Self {
            var ctx: Self = undefined;
            stack.call(clearing, .hash, dispatch.hmacInit, .{ &ctx.state, key });
            return ctx;
        }

        pub inline fn update(ctx: *Self, msg: []const u8) void {
            stack.call(clearing, .hash, dispatch.hmacUpdate, .{ &ctx.state, msg });
        }

        pub inline fn final(ctx: *Self, out: *[mac_length]u8) void {
            stack.call(clearing, .hash, dispatch.hmacFinal, .{ &ctx.state, out });
        }

        pub inline fn finalResult(ctx: *Self) [mac_length]u8 {
            var result: [mac_length]u8 = undefined;
            ctx.final(&result);
            return result;
        }

        /// The MAC of `msg` under the key `ctx` was made with. `ctx` is
        /// left as it was, ready for another message.
        pub inline fn mac(ctx: *const Self, msg: []const u8) [mac_length]u8 {
            return stack.call(clearing, .hash, dispatch.hmacMac, .{ &ctx.state, msg });
        }

        /// Overwrites the states, which are as secret as the key.
        pub fn deinit(ctx: *Self) void {
            std.crypto.secureZero(u8, &ctx.state);
        }
    };
}

/// HKDF-SHA-256 (RFC 5869), as std/crypto/hkdf.zig shapes it.
pub fn Hkdf(comptime clearing: stack.Clearing) type {
    return struct {
        pub const prk_length = Hmac(clearing).mac_length;

        /// Returns a pseudorandom key from a salt and the input keying
        /// material.
        pub inline fn extract(salt: []const u8, ikm: []const u8) [prk_length]u8 {
            return stack.call(clearing, .hash, dispatch.hkdfExtract, .{ salt, ikm });
        }

        /// The longest output of an expansion: 255 blocks, since RFC 5869
        /// counts them in a byte.
        pub const max_length = 255 * prk_length;

        /// Fills `out` with key material derived from `prk` and the context
        /// `ctx`. The output's length is a parameter of its own, as in
        /// `std.leb128.writeUnsignedFixed`, so that a length over
        /// `max_length` fails to compile, where std's `Hkdf.expand` asserts
        /// at run time.
        pub inline fn expand(comptime length: usize, out: *[length]u8, ctx: []const u8, prk: [prk_length]u8) void {
            stack.call(clearing, .hash, Sized(length).expand, .{ out, ctx, prk });
        }

        /// Extract and expand in one call.
        pub inline fn derive(comptime length: usize, out: *[length]u8, salt: []const u8, ikm: []const u8, ctx: []const u8) void {
            stack.call(clearing, .hash, Sized(length).derive, .{ out, salt, ikm, ctx });
        }

        /// The kernel's calls for one output length, with no parameter
        /// known only at compile time, so that `stack.call` can pass their
        /// arguments on.
        fn Sized(comptime length: usize) type {
            return struct {
                fn expand(out: *[length]u8, ctx: []const u8, prk: [prk_length]u8) void {
                    dispatch.hkdfExpand(length, out, ctx, prk);
                }

                fn derive(out: *[length]u8, salt: []const u8, ikm: []const u8, ctx: []const u8) void {
                    dispatch.hkdfDerive(length, out, salt, ikm, ctx);
                }
            };
        }
    };
}

const testing = std.testing;

fn hexToBytes(comptime hex: []const u8) [hex.len / 2]u8 {
    var bytes: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, hex) catch unreachable;
    return bytes;
}

test HmacSha256 {
    // RFC 4231, test case 2.
    var out: [32]u8 = undefined;
    HmacSha256.create(&out, "what do ya want for nothing?", "Jefe");
    try testing.expectEqualSlices(u8, &hexToBytes("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"), &out);

    // A copy starts a new MAC under the same key, as std's `Hmac` does.
    const keyed: HmacSha256 = .init("Jefe");
    var std_out: [32]u8 = undefined;
    for ([_][]const u8{ "a", "what do ya want for nothing?", "" }) |msg| {
        std.crypto.auth.hmac.sha2.HmacSha256.create(&std_out, msg, "Jefe");
        try testing.expectEqualSlices(u8, &std_out, &keyed.mac(msg));
        var copy = keyed;
        copy.update(msg);
        try testing.expectEqualSlices(u8, &std_out, &copy.finalResult());
    }
}

test HkdfSha256 {
    // RFC 5869, test case 1, and test case 3, whose salt is empty.
    const ikm: [22]u8 = @splat(0x0b);
    const salt = hexToBytes("000102030405060708090a0b0c");
    const info = hexToBytes("f0f1f2f3f4f5f6f7f8f9");
    var okm: [42]u8 = undefined;
    HkdfSha256.derive(okm.len, &okm, &salt, &ikm, &info);
    try testing.expectEqualSlices(u8, &hexToBytes("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"), &okm);
    HkdfSha256.derive(okm.len, &okm, "", &ikm, "");
    try testing.expectEqualSlices(u8, &hexToBytes("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"), &okm);
}

test "each call stays within the stack it overwrites" {
    // A key longer than a block, which is hashed first, and messages that
    // cross blocks.
    const key: [131]u8 = @splat(0xaa);
    const msg: [200]u8 = @splat('m');
    var out: [32]u8 = undefined;
    try stack.expectWithin(.hash, dispatch.hmacCreate, .{ &out, &msg, &key });
    var ctx: HmacSha256 = undefined;
    try stack.expectWithin(.hash, dispatch.hmacInit, .{ &ctx.state, &key });
    try stack.expectWithin(.hash, dispatch.hmacMac, .{ &ctx.state, &msg });
    try stack.expectWithinRestoring(.hash, dispatch.hmacUpdate, .{ &ctx.state, &msg }, &ctx);
    try stack.expectWithinRestoring(.hash, dispatch.hmacFinal, .{ &ctx.state, &out }, &ctx);
    var okm: [80]u8 = undefined;
    try stack.expectWithin(.hash, dispatch.hkdfExtract, .{ &key, &msg });
    try stack.expectWithin(.hash, HkdfSha256.Sized(okm.len).expand, .{ &okm, &msg, out });
    try stack.expectWithin(.hash, HkdfSha256.Sized(okm.len).derive, .{ &okm, &key, &msg, &msg });
}
