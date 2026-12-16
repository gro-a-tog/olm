//! HMAC-SHA-256 that keeps the states of both padded keys, and HKDF-SHA-256
//! built on it.
//!
//! Olm derives every key with HMAC-SHA-256, often several from one key: a
//! chain key gives a message key and the next chain key, and HKDF expands one
//! pseudorandom key into three blocks. std's `Hmac` (std/crypto/hmac.zig)
//! hashes the outer padded key again at each `final`, and std's
//! `Hkdf.expand` (std/crypto/hkdf.zig) starts a new `Hmac` for each block, so
//! each use of a key costs two compressions of SHA-256 more than it must.
//! `HmacSha256` here hashes both padded keys once, in `init`, and a copy of
//! it starts a new MAC under the same key. The construction, the names and
//! the shape of the API are std's.
//!
//! It is in the kernel because std computes SHA-256 with the SHA extensions
//! only when the build's processor has them, and its compression function
//! is private, so the build for those processors must hold the MAC itself.
//! Callers outside the kernel keep a MAC's state as `state_bytes`.

const std = @import("std");
const builtin = @import("builtin");
const Sha256 = @import("sha256.zig").Sha256;
const stack = @import("stack.zig");

/// How many bytes of stack below their caller the calls of this file that
/// hash a key (`HmacSha256.create`, `HkdfSha256`'s calls and
/// `state_bytes.init`) may write, which each of them overwrites after it
/// (`stack.zig`): the deepest that the test "each call that takes a key
/// burns the stack it reaches" measured in each optimize mode, on each build
/// of the kernel for x86-64 and on the native processor, with room to spare.
/// On 2026-12-15 the deepest was `HkdfSha256.derive`'s: 7,985 bytes in
/// Debug, 1,920 in ReleaseSafe, 1,584 in ReleaseFast and 1,728 in
/// ReleaseSmall.
const keying_burn_length = switch (builtin.mode) {
    .debug => 10 * 1024,
    .safe => 2560,
    .fast => 2048,
    .small => 2560,
};

/// The same for the calls that only go on from a keyed state
/// (`state_bytes.update`, `final` and `mac`), which reach less deep, so that
/// a ratchet's step, which makes two MACs under one key, overwrites less. On
/// 2026-12-15 the deepest was `state_bytes.mac`'s: 5,937 bytes in Debug, 688
/// in ReleaseSafe, 704 in ReleaseFast and 832 in ReleaseSmall.
const keyed_burn_length = switch (builtin.mode) {
    .debug => 8 * 1024,
    .safe => 1024,
    .fast => 1024,
    .small => 1280,
};

/// HMAC-SHA-256 (RFC 2104).
pub const HmacSha256 = struct {
    /// SHA-256 after the inner padded key, ready for the message.
    inner: Sha256,
    /// SHA-256 after the outer padded key, ready for the inner digest.
    outer: Sha256,

    pub const mac_length = Sha256.digest_length;
    pub const key_length = mac_length;

    /// Computes the MAC of `msg` under `key` into `out`, which may be
    /// `key`, as a ratchet's step replaces its key, and overwrites the
    /// states after, and the stack the call used.
    pub fn create(out: *[mac_length]u8, msg: []const u8, key: []const u8) void {
        stack.callThenBurn(keying_burn_length, createInner, .{ out, msg, key });
    }

    fn createInner(out: *[mac_length]u8, msg: []const u8, key: []const u8) void {
        var ctx: HmacSha256 = .init(key);
        defer ctx.deinit();
        ctx.update(msg);
        ctx.final(out);
    }

    /// Hashes the padded keys. A copy of the result starts another MAC under
    /// the same key without hashing them again.
    pub fn init(key: []const u8) HmacSha256 {
        var scratch: [Sha256.block_length]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &scratch);
        if (key.len > Sha256.block_length) {
            Sha256.hash(key, scratch[0..mac_length], .{});
        } else {
            @memcpy(scratch[0..key.len], key);
        }

        var ctx: HmacSha256 = .{ .inner = .init(.{}), .outer = .init(.{}) };
        var pad: [Sha256.block_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &pad);
        for (&pad, scratch) |*b, k| b.* = k ^ 0x36;
        ctx.inner.update(&pad);
        for (&pad, scratch) |*b, k| b.* = k ^ 0x5c;
        ctx.outer.update(&pad);
        return ctx;
    }

    pub fn update(ctx: *HmacSha256, msg: []const u8) void {
        ctx.inner.update(msg);
    }

    pub fn final(ctx: *HmacSha256, out: *[mac_length]u8) void {
        var digest: [mac_length]u8 = undefined;
        ctx.inner.final(&digest);
        ctx.outer.update(&digest);
        ctx.outer.final(out);
    }

    pub fn finalResult(ctx: *HmacSha256) [mac_length]u8 {
        var result: [mac_length]u8 = undefined;
        ctx.final(&result);
        return result;
    }

    /// The MAC of `msg` under the key `ctx` was made with. `ctx` is left
    /// as it was, ready for another message.
    pub fn mac(ctx: *const HmacSha256, msg: []const u8) [mac_length]u8 {
        var copy = ctx.*;
        defer copy.deinit();
        copy.update(msg);
        return copy.finalResult();
    }

    /// Overwrites the states, which are as secret as the key.
    pub fn deinit(ctx: *HmacSha256) void {
        std.crypto.secureZero(u8, std.mem.asBytes(ctx));
    }
};

/// HKDF-SHA-256 (RFC 5869), as std/crypto/hkdf.zig shapes it.
pub const HkdfSha256 = struct {
    pub const prk_length = HmacSha256.mac_length;

    /// The keys of an extract with an empty salt, or with 32 zero bytes,
    /// which RFC 5869 makes the same salt. Olm extracts with it everywhere
    /// but in the ratchet, so its padded keys are hashed while compiling.
    const zero_salt: HmacSha256 = blk: {
        @setEvalBranchQuota(200_000);
        break :blk .init("");
    };

    /// Returns a pseudorandom key from a salt and the input keying material.
    pub fn extract(salt: []const u8, ikm: []const u8) [prk_length]u8 {
        return stack.callThenBurn(keying_burn_length, extractInner, .{ salt, ikm });
    }

    /// The longest output of an expansion: 255 blocks, since RFC 5869
    /// counts them in a byte.
    pub const max_length = 255 * prk_length;

    /// Fills `out` with key material derived from `prk` and the context
    /// `ctx`. The output's length is a parameter of its own, as in
    /// `std.leb128.writeUnsignedFixed`, so that a length over `max_length`
    /// fails to compile, where std's `Hkdf.expand` asserts at run time.
    /// Every caller in olm knows its length while compiling.
    pub fn expand(comptime length: usize, out: *[length]u8, ctx: []const u8, prk: [prk_length]u8) void {
        comptime checkLength(length);
        stack.callThenBurn(keying_burn_length, expandInner, .{ out, ctx, prk });
    }

    /// Extract and expand in one call.
    pub fn derive(comptime length: usize, out: *[length]u8, salt: []const u8, ikm: []const u8, ctx: []const u8) void {
        comptime checkLength(length);
        stack.callThenBurn(keying_burn_length, deriveInner, .{ out, salt, ikm, ctx });
    }

    fn checkLength(comptime length: usize) void {
        if (length > max_length) @compileError("HKDF-SHA-256 gives at most 8160 bytes, 255 blocks of 32");
    }

    fn extractInner(salt: []const u8, ikm: []const u8) [prk_length]u8 {
        var ctx: HmacSha256 = if (salt.len == 0) zero_salt else .init(salt);
        defer ctx.deinit();
        ctx.update(ikm);
        return ctx.finalResult();
    }

    fn expandInner(out: []u8, ctx: []const u8, prk: [prk_length]u8) void {
        std.lang.assert(out.len <= max_length);
        var keyed: HmacSha256 = .init(&prk);
        defer keyed.deinit();
        var block: [prk_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &block);
        var counter: u8 = 1;
        var i: usize = 0;
        while (i < out.len) : (i += prk_length) {
            var st = keyed;
            defer st.deinit();
            if (i != 0) st.update(&block);
            st.update(ctx);
            st.update(&.{counter});
            st.final(&block);
            const n = @min(prk_length, out.len - i);
            @memcpy(out[i..][0..n], block[0..n]);
            counter +%= 1;
        }
    }

    fn deriveInner(out: []u8, salt: []const u8, ikm: []const u8, ctx: []const u8) void {
        var prk = extractInner(salt, ikm);
        defer std.crypto.secureZero(u8, &prk);
        expandInner(out, ctx, prk);
    }
};

/// An `HmacSha256` as bytes, which callers outside the kernel keep, since
/// its builds share no types. A state stays with the build that made it,
/// as `src/crypto/dispatch.zig` chooses one build for good, and the builds
/// agree on its size, which that file checks. Each call overwrites the
/// stack it used after it.
pub const state_bytes = struct {
    pub const length = @sizeOf(HmacSha256);
    pub const alignment = @alignOf(HmacSha256);

    pub fn init(state: *align(alignment) [length]u8, key: []const u8) void {
        stack.callThenBurn(keying_burn_length, initInner, .{ state, key });
    }

    pub fn update(state: *align(alignment) [length]u8, msg: []const u8) void {
        stack.callThenBurn(keyed_burn_length, updateInner, .{ state, msg });
    }

    pub fn final(state: *align(alignment) [length]u8, out: *[HmacSha256.mac_length]u8) void {
        stack.callThenBurn(keyed_burn_length, finalInner, .{ state, out });
    }

    pub fn mac(state: *align(alignment) const [length]u8, msg: []const u8) [HmacSha256.mac_length]u8 {
        return stack.callThenBurn(keyed_burn_length, macInner, .{ state, msg });
    }

    fn initInner(state: *align(alignment) [length]u8, key: []const u8) void {
        std.mem.bytesAsValue(HmacSha256, state).* = .init(key);
    }

    fn updateInner(state: *align(alignment) [length]u8, msg: []const u8) void {
        std.mem.bytesAsValue(HmacSha256, state).update(msg);
    }

    fn finalInner(state: *align(alignment) [length]u8, out: *[HmacSha256.mac_length]u8) void {
        std.mem.bytesAsValue(HmacSha256, state).final(out);
    }

    fn macInner(state: *align(alignment) const [length]u8, msg: []const u8) [HmacSha256.mac_length]u8 {
        return std.mem.bytesAsValue(HmacSha256, state).mac(msg);
    }
};

/// SHA-256 of `input`, as std's `Sha256.hash` computes it.
pub fn sha256(input: []const u8) [Sha256.digest_length]u8 {
    var out: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(input, &out, .{});
    return out;
}

const testing = std.testing;

test "a state kept as bytes gives the MAC of the state itself" {
    var state: [state_bytes.length]u8 align(state_bytes.alignment) = undefined;
    state_bytes.init(&state, "Jefe");
    const keyed: HmacSha256 = .init("Jefe");
    try testing.expectEqual(keyed.mac("message"), state_bytes.mac(&state, "message"));
    state_bytes.update(&state, "mess");
    state_bytes.update(&state, "age");
    var out: [HmacSha256.mac_length]u8 = undefined;
    state_bytes.final(&state, &out);
    try testing.expectEqual(keyed.mac("message"), out);
}

test "each call that takes a key burns the stack it reaches" {
    // A key longer than a block, which is hashed first, and messages that
    // cross blocks.
    const key: [131]u8 = @splat(0xaa);
    const msg: [200]u8 = @splat('m');
    var out: [32]u8 = undefined;
    try stack.expectWithin(keying_burn_length, HmacSha256.createInner, .{ &out, &msg, &key });
    var okm: [80]u8 = undefined;
    try stack.expectWithin(keying_burn_length, HkdfSha256.extractInner, .{ &key, &msg });
    try stack.expectWithin(keying_burn_length, HkdfSha256.expandInner, .{ &okm, &msg, out });
    try stack.expectWithin(keying_burn_length, HkdfSha256.deriveInner, .{ &okm, &key, &msg, &msg });
    var state: [state_bytes.length]u8 align(state_bytes.alignment) = undefined;
    try stack.expectWithin(keying_burn_length, state_bytes.initInner, .{ &state, &key });
    try stack.expectWithin(keyed_burn_length, state_bytes.macInner, .{ &state, &msg });
    try stack.expectWithin(keyed_burn_length, state_bytes.updateInner, .{ &state, &msg });
    try stack.expectWithin(keyed_burn_length, state_bytes.finalInner, .{ &state, &out });
}

test HmacSha256 {
    // RFC 4231, test case 2.
    var out: [32]u8 = undefined;
    HmacSha256.create(&out, "what do ya want for nothing?", "Jefe");
    try testing.expectEqualSlices(u8, &hexToBytes("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"), &out);

    // A key longer than a block, RFC 4231 test case 6.
    const long_key: [131]u8 = @splat(0xaa);
    HmacSha256.create(&out, "Test Using Larger Than Block-Size Key - Hash Key First", &long_key);
    try testing.expectEqualSlices(u8, &hexToBytes("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"), &out);

    // A copy starts a new MAC under the same key, as std's `Hmac` does.
    const keyed: HmacSha256 = .init("Jefe");
    var std_out: [32]u8 = undefined;
    for ([_][]const u8{ "a", "what do ya want for nothing?", "" }) |msg| {
        std.crypto.auth.hmac.sha2.HmacSha256.create(&std_out, msg, "Jefe");
        try testing.expectEqualSlices(u8, &std_out, &keyed.mac(msg));
    }
}

test HkdfSha256 {
    // RFC 5869, test case 1.
    const ikm: [22]u8 = @splat(0x0b);
    const salt = hexToBytes("000102030405060708090a0b0c");
    const info = hexToBytes("f0f1f2f3f4f5f6f7f8f9");
    var okm: [42]u8 = undefined;
    HkdfSha256.derive(okm.len, &okm, &salt, &ikm, &info);
    try testing.expectEqualSlices(u8, &hexToBytes("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"), &okm);

    // RFC 5869, test case 3: an empty salt, which the precomputed keys serve.
    HkdfSha256.derive(okm.len, &okm, "", &ikm, "");
    try testing.expectEqualSlices(u8, &hexToBytes("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"), &okm);

    // 32 zero bytes of salt are the same salt as none.
    var okm_zero: [42]u8 = undefined;
    HkdfSha256.derive(okm_zero.len, &okm_zero, &@as([32]u8, @splat(0)), &ikm, "");
    try testing.expectEqualSlices(u8, &okm, &okm_zero);

    // std's HKDF agrees for an output of several blocks.
    var ours: [80]u8 = undefined;
    var theirs: [80]u8 = undefined;
    HkdfSha256.derive(ours.len, &ours, "salt", "input", "OLM_KEYS");
    const std_hkdf = std.crypto.kdf.hkdf.HkdfSha256;
    std_hkdf.expand(&theirs, "OLM_KEYS", std_hkdf.extract("salt", "input"));
    try testing.expectEqualSlices(u8, &theirs, &ours);

    // And at the longest output, whose last block's counter is 255.
    var longest_ours: [HkdfSha256.max_length]u8 = undefined;
    var longest_theirs: [HkdfSha256.max_length]u8 = undefined;
    const prk = HkdfSha256.extract("salt", "input");
    HkdfSha256.expand(longest_ours.len, &longest_ours, "OLM_KEYS", prk);
    std_hkdf.expand(&longest_theirs, "OLM_KEYS", prk);
    try testing.expectEqualSlices(u8, &longest_theirs, &longest_ours);
}

fn hexToBytes(comptime hex: []const u8) [hex.len / 2]u8 {
    var bytes: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, hex) catch unreachable;
    return bytes;
}
