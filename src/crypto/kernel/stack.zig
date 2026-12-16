//! Overwrites the stack that a call into the kernel used, once it has
//! returned, so that the round keys, keyed hash states and other secrets
//! that its frames held do not outlive it.
//!
//! Zeroing what the source owns does not reach them. They are register
//! spills and copies passed by value, which the compiler places in the
//! callee's own frames (`.audit/probes/crypto-review/symmetric/README.md`,
//! finding 2). So a public call does its work in a frame of its own, never
//! inlined, and then calls `burn`, whose frame starts where that one
//! started and reaches as deep as the work did, as libgcrypt's
//! `_gcry_burn_stack` does. A caller states how deep that is, and its tests
//! measure it with `depthOf` on each build, so that a call that grows deeper
//! fails a test rather than leaving secrets below the burn.

const std = @import("std");

/// Calls `function` with `args` in a frame of its own, then overwrites the
/// `length` bytes of stack below the caller's frame, where that frame and
/// those of its callees were. Inline, so that `function` and `burn` start
/// their frames at the same address, the caller's.
pub inline fn callThenBurn(
    comptime length: usize,
    comptime function: anytype,
    args: std.meta.ArgsTuple(@TypeOf(function)),
) @typeInfo(@TypeOf(function)).@"fn".return_type.? {
    const result = @call(.never_inline, function, args);
    burn(length);
    return result;
}

/// Overwrites `length` bytes of stack below the caller's frame with zeros.
/// Never inlined, so that its frame lies where the frames of the call
/// before it lay. `std.crypto.secureZero` writes through a volatile
/// pointer, so the compiler keeps the writes, although nothing reads them.
pub noinline fn burn(comptime length: usize) void {
    var region: [length]u8 = undefined;
    std.crypto.secureZero(u8, &region);
}

/// The bytes of stack that `burn`'s own frame may leave at its top, above
/// the bytes it zeroes: its return address, what it saves, and the padding
/// that aligns the region. A call may reach this much less deep than the
/// length its caller burns.
pub const burn_overhead = 64;

/// How far below the caller's frame `depthOf` looks. A call that reaches
/// further shows as this deep, which no burn in the kernel is.
const probe_length = 512 * 1024;

/// How many bytes of stack below its caller's frame `function` writes when
/// called with `args`. It fills that stack with a pattern, calls, and finds
/// the deepest byte that differs from the pattern; twice, with zeros and
/// with ones, so that a byte the call writes shows even when it equals one
/// of them. For tests: it reads the stack below its own frame.
pub fn depthOf(comptime function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) usize {
    var deepest: usize = 0;
    inline for (.{ 0x00, 0xff }) |pattern| {
        const top = @call(.never_inline, paint, .{pattern});
        const result = @call(.never_inline, function, args);
        std.mem.doNotOptimizeAway(&result);
        deepest = @max(deepest, @call(.never_inline, deepestChange, .{ top, pattern }));
    }
    return deepest;
}

/// Fails when `function`, called with `args`, writes deeper below its
/// caller than `length` bytes, less `burn_overhead`, so that a caller that
/// burns `length` bytes after it leaves none of its frames behind.
pub fn expectWithin(comptime length: usize, comptime function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) !void {
    const depth = depthOf(function, args);
    if (depth + burn_overhead > length) {
        std.debug.print("{s} wrote {d} bytes of stack below its caller; its caller burns {d}, {d} of which may be burn's own frame\n", .{
            @typeName(@TypeOf(function)), depth, length, burn_overhead,
        });
        return error.TestUnexpectedResult;
    }
}

/// Fills the `probe_length` bytes of stack below the caller's frame with
/// `pattern`, and returns the address just above them.
fn paint(pattern: u8) usize {
    var region: [probe_length]u8 = undefined;
    const volatile_region: []volatile u8 = &region;
    @memset(volatile_region, pattern);
    return @intFromPtr(&region) + region.len;
}

/// How far below `top` lies the deepest byte that is not `pattern`.
fn deepestChange(top: usize, pattern: u8) usize {
    const region: [*]const volatile u8 = @ptrFromInt(top - probe_length);
    for (0..probe_length) |i| {
        if (region[i] != pattern) return probe_length - i;
    }
    return 0;
}

const testing = std.testing;

/// A call that writes a pattern over `length` bytes of its own frame.
fn WriteDeep(comptime length: usize) type {
    return struct {
        fn call() void {
            var region: [length]u8 = undefined;
            const volatile_region: []volatile u8 = &region;
            @memset(volatile_region, 0x5a);
        }
    };
}

test depthOf {
    // A call reaches at least as deep as its own frame, and not much more.
    inline for (.{ 1024, 4096, 20000 }) |length| {
        const depth = depthOf(WriteDeep(length).call, .{});
        try testing.expect(depth >= length);
        try testing.expect(depth <= length + burn_overhead);
    }
}

test burn {
    // After a burn as long as the call was deep, the stack below the
    // caller holds no word of the call's pattern. Words, not bytes, since
    // a byte of a return address that `burn` leaves may equal it.
    const length = 8192;
    const top = @call(.never_inline, paint, .{0x00});
    @call(.never_inline, WriteDeep(length).call, .{});
    burn(length + burn_overhead);
    const bottom = std.mem.alignForward(usize, top - length - 2 * burn_overhead, @alignOf(usize));
    const words: [*]const volatile usize = @ptrFromInt(bottom);
    const count = (top - bottom) / @sizeOf(usize);
    const pattern: usize = @bitCast(@as([@sizeOf(usize)]u8, @splat(0x5a)));
    var left: usize = 0;
    for (0..count) |i| left += @intFromBool(words[i] == pattern);
    try testing.expectEqual(0, left);

    // Without the burn, the pattern is there, in all but the few words
    // that the call's frame does not fill whole or that its return
    // overwrites.
    @call(.never_inline, WriteDeep(length).call, .{});
    for (0..count) |i| left += @intFromBool(words[i] == pattern);
    try testing.expect(left >= length / @sizeOf(usize) - 8);
}
