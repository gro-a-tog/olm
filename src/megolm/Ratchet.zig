//! The Megolm ratchet: four values of 32 bytes, R(0) to R(3), and a counter
//! i of 32 bits whose bytes, from the top, say how many times each value has
//! been rehashed.
//!
//! Advancing by one rehashes R(3) at each step, R(2) every 2^8 steps, R(1)
//! every 2^16 and R(0) every 2^24, and a value rehashed resets those after
//! it from itself. Advancing to any index therefore costs at most 4 × 255
//! rehashes, as the specification's `megolm.md` says and libolm's
//! `megolm.c` does.
//!
//! Each rehash is HMAC-SHA-256 of one byte, the target part's number, under
//! the value. When one value resets several, they share a key, so this
//! hashes its padded key once for all of them, where libolm hashes it again
//! for each.

const std = @import("std");
const HmacSha256 = @import("../crypto/hmac.zig").HmacSha256;
const json = @import("../pickle/json.zig");

const Ratchet = @This();

data: [part_count][part_length]u8,
counter: u32,

pub const part_count = 4;
pub const part_length = 32;
pub const length = part_count * part_length;

pub fn init(data: *const [length]u8, counter: u32) Ratchet {
    // A copy through a pointer, as `std.mem.bytesToValue` makes one: a
    // `@bitCast` of the array compiles to a shift for each byte, which cost
    // nineteen thousand instructions where a copy costs a dozen.
    return .{ .data = std.mem.bytesToValue([part_count][part_length]u8, data), .counter = counter };
}

pub fn deinit(ratchet: *Ratchet) void {
    std.crypto.secureZero(u8, std.mem.asBytes(ratchet));
}

/// The four values in a row, the key material of a message.
pub fn bytes(ratchet: *const Ratchet) *const [length]u8 {
    return std.mem.asBytes(&ratchet.data);
}

/// The ratchet as vodozemac pickles it: `{"inner":[...],"counter":n}`.
pub const JsonPickle = struct {
    inner: json.Bytes(length),
    counter: json.Unsigned(u32),
};

pub fn jsonPickle(ratchet: *const Ratchet) JsonPickle {
    return .{ .inner = .{ .bytes = ratchet.bytes().* }, .counter = .{ .value = ratchet.counter } };
}

pub fn fromJsonPickle(pickled: *const JsonPickle) Ratchet {
    return .init(&pickled.inner.bytes, pickled.counter.value);
}

/// Sets R(to) to the hash of R(from), for each `to` from 3 down to
/// `lowest`, from the value R(from) had before any of them.
fn rehash(ratchet: *Ratchet, from: usize, lowest: usize) void {
    var keyed: HmacSha256 = .init(&ratchet.data[from]);
    defer keyed.deinit();
    var to: usize = part_count;
    while (to > lowest) {
        to -= 1;
        ratchet.data[to] = keyed.mac(&.{@intCast(to)});
    }
}

/// Advances the ratchet by one.
pub fn advance(ratchet: *Ratchet) void {
    ratchet.counter +%= 1;
    // The highest part whose byte of the counter rolled over to zero, or
    // R(3) when none did.
    var h: usize = 0;
    var mask: u32 = 0x00ff_ffff;
    while (h < part_count) : (h += 1) {
        if (ratchet.counter & mask == 0) break;
        mask >>= 8;
    }
    ratchet.rehash(@min(h, part_count - 1), @min(h, part_count - 1));
}

/// Advances the ratchet to `index`, which wraps around past 2^32 as the
/// counter does, as libolm's `megolm_advance_to` does.
pub fn advanceTo(ratchet: *Ratchet, index: u32) void {
    for (0..part_count) |j| {
        const shift: u5 = @intCast((part_count - j - 1) * 8);
        const mask: u32 = @as(u32, std.math.maxInt(u32)) << shift;
        // How many times R(j) must be rehashed; the mask handles wrapping.
        var steps: u32 = ((index >> shift) -% (ratchet.counter >> shift)) & 0xff;
        if (steps == 0) {
            // Only R(0) can see this: the index wrapped around past the
            // counter, and R(0) goes round all 256 times.
            if (index < ratchet.counter) steps = 0x100 else continue;
        }
        // All but the last step touch R(j) alone.
        while (steps > 1) : (steps -= 1) {
            HmacSha256.create(&ratchet.data[j], &.{@intCast(j)}, &ratchet.data[j]);
        }
        // The last also resets the parts after it.
        ratchet.rehash(j, j);
        ratchet.counter = index & mask;
    }
}

const testing = std.testing;

/// The seed of libolm's test_megolm.cpp.
const libolm_seed = "0123456789ABCDEF0123456789ABCDEF" ++ "0123456789ABCDEF0123456789ABCDEF" ++
    "0123456789ABCDEF0123456789ABCDEF" ++ "0123456789ABCDEF0123456789ABCDEF";

fn hexToBytes(comptime hex: []const u8) [hex.len / 2]u8 {
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

test "advance and advanceTo give libolm's test_megolm.cpp values" {
    const expected1 = libolm_seed[0..96].* ++ hexToBytes("ba9cd955741d1c162323ec825e7c5ce889bbb423a18f23828fb2090d6e2af86a");
    var ratchet: Ratchet = .init(libolm_seed, 0);
    ratchet.advance();
    try testing.expectEqual(1, ratchet.counter);
    try testing.expectEqualSlices(u8, &expected1, ratchet.bytes());

    ratchet = .init(libolm_seed, 0);
    ratchet.advanceTo(1);
    try testing.expectEqual(1, ratchet.counter);
    try testing.expectEqualSlices(u8, &expected1, ratchet.bytes());

    ratchet.advanceTo(0x1000000);
    try testing.expectEqual(0x1000000, ratchet.counter);
    try testing.expectEqualSlices(u8, &hexToBytes(
        "54022d7dc0298e1637e21c97153092f933c056ff74fe1b922d971f2482c2859c" ++
            "7004c01ee49bd6efe0073525af9b1632c5be726d12349cc5bd472bdc2df6540f" ++
            "3112591194fda617e568c683101eaecd7eddd6de1fbc0767ae34da1a09a54eab" ++
            "ba9cd955741d1c162323ec825e7c5ce889bbb423a18f23828fb2090d6e2af86a",
    ), ratchet.bytes());

    ratchet.advanceTo(0x1041506);
    try testing.expectEqual(0x1041506, ratchet.counter);
    try testing.expectEqualSlices(u8, &hexToBytes(
        "54022d7dc0298e1637e21c97153092f933c056ff74fe1b922d971f2482c2859c" ++
            "55588df5b7a48878428927868164589f3663447b51edc3595b036ca604c46dcd" ++
            "5c54850bfa98a1fd79a9df1cbe8fc5681937d30c85c8c31f7bb828816cf9ff3b" ++
            "956cbf807e65126a49558d45c84a2e4cd56f03e24416b98e1cfd97c206aa907a",
    ), ratchet.bytes());
}

test "advanceTo agrees with single steps across each byte's rollover" {
    for ([_]u32{ 0xff, 0x100, 0x101, 0x1ffff, 0x20000 }) |target| {
        var stepped: Ratchet = .init(libolm_seed, 0);
        var jumped: Ratchet = .init(libolm_seed, 0);
        for (0..target) |_| stepped.advance();
        jumped.advanceTo(target);
        try testing.expectEqualSlices(u8, stepped.bytes(), jumped.bytes());
    }
}

test "advanceTo wraps around as libolm's test_megolm.cpp expects" {
    // "Megolm::advance wraparound".
    var a: Ratchet = .init(libolm_seed, 0xffffffff);
    a.advanceTo(0x1000000);
    var b: Ratchet = .init(libolm_seed, 0);
    b.advanceTo(0x2000000);
    try testing.expectEqual(0x1000000, a.counter);
    try testing.expectEqualSlices(u8, b.bytes(), a.bytes());

    // "Megolm::advance overflow by one".
    a = .init(libolm_seed, 0xffffffff);
    a.advanceTo(0);
    b = .init(libolm_seed, 0xffffffff);
    b.advance();
    try testing.expectEqual(0, b.counter);
    try testing.expectEqualSlices(u8, b.bytes(), a.bytes());

    // "Megolm::advance overflow".
    a = .init(libolm_seed, 1);
    a.advanceTo(0x80000000);
    a.advanceTo(0);
    b = .init(libolm_seed, 1);
    b.advanceTo(0);
    try testing.expectEqualSlices(u8, b.bytes(), a.bytes());
}
