//! Overwrites the stack that a public call of olm used, once it has
//! returned, so that the round keys, keyed hash states, ratchets and other
//! secrets that its frames held do not outlive it.
//!
//! Zeroing what the source owns does not reach them. They are register
//! spills, copies passed or returned by value, and locals that a frame
//! frees without zeroing, which the compiler places in the frames below
//! the caller: `.audit/probes/crypto-review/symmetric/README.md`, finding
//! 2, and the Megolm ratchet that `InboundSession.ratchetAt` returned by
//! value, which `.verify/rust-residue/` found whole after every decryption.
//! So a public call does its work in a frame of its own, never inlined,
//! and then calls `burn`, whose frame starts where that one started and
//! reaches as deep as the work did, as libgcrypt's `_gcry_burn_stack` does.
//! The public call is itself inline, so that no frame of its own lies
//! between its caller's and the work's, and its result goes straight to
//! the place its caller gave it.
//!
//! A public call overwrites the stack once, for all the work below it. The
//! calls that olm makes within it, of its symmetric primitives above all,
//! leave the stack to it (`Clearing`): overwriting after each of them cost
//! a Megolm ratchet's twenty steps 40% more instructions. Each public call
//! states how deep it reaches (`Depth`), and its tests measure that on
//! each build of the kernel (`expectWithin`), so that a call that grows
//! deeper fails a test rather than leaving secrets below the burn.

const std = @import("std");
const builtin = @import("builtin");
const dispatch = @import("dispatch.zig");

/// How deep below its caller a public call may write, by the work it does,
/// in each optimize mode: what `burn` overwrites after it. The lengths are
/// the deepest that the tests measured for the calls of each kind, with
/// room to spare, on every build of the kernel that x86-64 runs, for the
/// baseline processor and for this one. The deepest on 2026-12-16 follow
/// each kind, in Debug, ReleaseSafe, ReleaseFast and ReleaseSmall.
pub const Depth = enum {
    /// Copies and base64, and no hash: 6,881, 736, 752 and 868 bytes.
    shallow,
    /// HMAC, HKDF, SHA-256 and std's ChaCha20-Poly1305, as a Megolm
    /// ratchet's steps and the MACs of SAS do, and no AES and no curve:
    /// 15,537, 2,584, 2,544 and 2,672.
    hash,
    /// AES-CBC, with hashes beside it, as a pickle's encryption does, and
    /// no curve: 24,145, 4,856, 4,400 and 6,416 where AES runs on the
    /// processor's instructions, and 63,769, 15,076, 14,928 and 11,920
    /// where it runs in software (`software_aes`).
    symmetric,
    /// X25519 or Ed25519, with AES and hashes beside them: 269,217, 7,384,
    /// 6,656 and 6,816, and 15,412, 15,424 and 11,784 in the release modes
    /// where AES runs in software.
    curve,
    /// A call whose frames hold whole copies of an `Account` or a
    /// `Session`, 7.5 and 3 KiB, or of the JSON of their pickles, as
    /// making, reading or writing one does, or the 9 KiB in which the parse
    /// of a session's pickle in vodozemac's format keeps its lists:
    /// 235,153, 35,972, 35,888 and 32,456.
    large,
    /// `megolm.InboundSession.decryptBatch`, which keeps its batch's
    /// scratch on the stack, and the parse of an account's pickle in
    /// vodozemac's format, whose one-time keys std's parser copies whole
    /// from frame to frame: 414,289, 91,688, 91,512 and 92,176.
    deep,

    /// The bytes that `burn` overwrites after a call of `depth`.
    pub fn length(comptime depth: Depth) usize {
        return switch (depth) {
            .shallow => switch (builtin.mode) {
                .debug => 8 * 1024,
                .safe, .fast => 1024,
                .small => 1280,
            },
            .hash => switch (builtin.mode) {
                .debug => 20 * 1024,
                .safe, .fast, .small => 4 * 1024,
            },
            .symmetric => if (software_aes) switch (builtin.mode) {
                .debug => 80 * 1024,
                .safe, .fast => 20 * 1024,
                .small => 16 * 1024,
            } else switch (builtin.mode) {
                .debug => 32 * 1024,
                .safe, .fast => 6 * 1024,
                .small => 8 * 1024,
            },
            .curve => if (software_aes) switch (builtin.mode) {
                .debug => 320 * 1024,
                .safe, .fast => 20 * 1024,
                .small => 16 * 1024,
            } else switch (builtin.mode) {
                .debug => 320 * 1024,
                .safe, .fast => 10 * 1024,
                .small => 12 * 1024,
            },
            .large => switch (builtin.mode) {
                .debug => 512 * 1024,
                .safe, .fast, .small => 40 * 1024,
            },
            .deep => switch (builtin.mode) {
                .debug => 1024 * 1024,
                .safe, .fast, .small => 128 * 1024,
            },
        };
    }
};

/// Whether a build of the kernel that computes AES in software may run:
/// the target's, when the target has no AES instructions, as a build for
/// the baseline x86-64 has none. Software AES keeps sixteen blocks and the
/// round keys on its stack and reaches about 11 KiB deeper than AES-NI, so
/// a call that encrypts or decrypts burns that much more where it may run.
const software_aes = !dispatch.has_hardware_aes;

/// Calls `function` with `args`, a tuple, as `std.Thread.spawn` does, in a
/// frame of its own, then overwrites the stack below the caller's frame as
/// deep as `depth` reaches, where that frame and those of its callees
/// were. Inline, so that `function` and `burn` start their frames at the
/// same address, the caller's, and the result goes to the caller's place
/// for it with no copy in between.
pub inline fn callThenBurn(
    comptime depth: Depth,
    comptime function: anytype,
    args: anytype,
) @TypeOf(@call(.auto, function, args)) {
    defer burn(depth.length());
    return @call(.never_inline, function, args);
}

/// Who overwrites the stack after a call of the primitives that olm both
/// exports and calls itself: HMAC, HKDF, AES-CBC, `cipher`, X25519 and
/// base64. Each of those files is generic over it, and so are the calls of
/// the types that libolm's C functions make, in each type's `With`.
pub const Clearing = enum {
    /// The call itself, before it returns, as each call that olm exports
    /// does.
    callee,
    /// The public call of olm that made it, one of olm's own or a C
    /// function, which overwrites the stack once for all of its work.
    caller,
};

/// Calls `function` with `args`, overwriting the stack after it if
/// `clearing` is `.callee`, as `callThenBurn` does.
pub inline fn call(
    comptime clearing: Clearing,
    comptime depth: Depth,
    comptime function: anytype,
    args: anytype,
) @TypeOf(@call(.auto, function, args)) {
    switch (clearing) {
        .callee => return callThenBurn(depth, function, args),
        .caller => return @call(.auto, function, args),
    }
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
/// further shows as this deep, which no depth here is.
const probe_length = 2 * 1024 * 1024;

/// How many bytes of stack below its caller's frame `function` writes when
/// called with `args`. It fills that stack with a pattern, calls, and finds
/// the deepest byte that differs from the pattern; twice, with zeros and
/// with ones, so that a byte the call writes shows even when it equals one
/// of them. For tests: it reads the stack below its own frame.
pub fn depthOf(comptime function: anytype, args: anytype) usize {
    return @max(depthWith(0x00, function, args), depthWith(0xff, function, args));
}

/// `depthOf` with one `pattern`.
fn depthWith(pattern: u8, comptime function: anytype, args: anytype) usize {
    const top = @call(.never_inline, paint, .{pattern});
    const result = @call(.never_inline, function, args);
    std.mem.doNotOptimizeAway(&result);
    return @call(.never_inline, deepestChange, .{ top, pattern });
}

/// Fails when `function`, called with `args`, writes deeper below its
/// caller than `burn` overwrites after a call of `depth`, less
/// `burn_overhead`, on any build of the kernel that the processor runs.
/// It calls `function` twice on each build with the same `args`: a call
/// that changes them, as a decryption does, takes `expectEachWithin`.
pub fn expectWithin(comptime depth: Depth, comptime function: anytype, args: anytype) !void {
    const Same = struct {
        args: @TypeOf(args),
        pub fn next(same: *@This()) @TypeOf(args) {
            return same.args;
        }
    };
    var same: Same = .{ .args = args };
    return expectEachWithin(depth, function, &same);
}

/// `expectWithin` for a call that changes what `state` points at, such as
/// a buffer that it decrypts in place or a session that it advances: each
/// call finds `state` as it is now, and so does the caller afterwards.
pub fn expectWithinRestoring(comptime depth: Depth, comptime function: anytype, args: anytype, state: anytype) !void {
    const State = @typeInfo(@TypeOf(state)).pointer.child;
    const Restoring = struct {
        args: @TypeOf(args),
        saved: State,
        state: *State,
        pub fn next(restoring: *@This()) @TypeOf(args) {
            restoring.state.* = restoring.saved;
            return restoring.args;
        }
    };
    var restoring: Restoring = .{ .args = args, .saved = state.*, .state = state };
    defer state.* = restoring.saved;
    return expectEachWithin(depth, function, &restoring);
}

/// `expectWithin` for a call that needs fresh arguments each time:
/// `source.next()` gives them, before the stack is painted, so that making
/// them does not count toward the call's depth.
pub fn expectEachWithin(comptime depth: Depth, comptime function: anytype, source: anytype) !void {
    const length = depth.length();
    var levels: dispatch.LevelBuffer = undefined;
    defer dispatch.useLevel(null);
    for (dispatch.testedLevels(&levels)) |level| {
        dispatch.useLevel(level);
        inline for (.{ 0x00, 0xff }) |pattern| {
            const reached = depthWith(pattern, function, source.next());
            if (reached + burn_overhead > length) {
                std.debug.print("{s} wrote {d} bytes of stack below its caller on the kernel's {s} build; a call of depth .{s} burns {d}, {d} of which may be burn's own frame\n", .{
                    @typeName(@TypeOf(function)), reached, @tagName(level), @tagName(depth), length, burn_overhead,
                });
                return error.TestUnexpectedResult;
            }
        }
    }
}

/// How long each piece of a secret is that `expectNoCopyLeft` looks for.
const piece_length = 16;

/// How many pieces of `secrets`, the 16 bytes at each multiple of 16 in
/// each, `function` leaves below its caller's frame when called with
/// `args`, wherever they lie. Each secret is read after the call, so that
/// it may be one that the call makes. Where `depthOf` measures a public call's work, this
/// looks at what the public call leaves, the frames of its own and of the
/// inline calls it makes included, as a C function that holds a session by
/// value has. For tests: each secret must look random, since a piece that
/// repeats one byte may lie there by chance.
pub fn countCopiesLeft(secrets: []const []const u8, comptime function: anytype, args: anytype) error{ OutOfMemory, SecretRepeatsOneByte }!usize {
    // The stack is copied out before it is searched, since the search's
    // own frames would lie over the frames it searches.
    const below = try std.testing.allocator.alloc(u8, probe_length);
    defer std.testing.allocator.free(below);
    const top = @call(.never_inline, paint, .{0x00});
    const result = @call(.never_inline, function, args);
    const region: [*]const volatile u8 = @ptrFromInt(top - probe_length);
    for (below, 0..) |*byte, i| byte.* = region[i];
    std.mem.doNotOptimizeAway(&result);

    const written = below[std.mem.findNone(u8, below, &.{0x00}) orelse below.len ..];
    var copies: usize = 0;
    for (secrets) |secret| {
        var start: usize = 0;
        while (start + piece_length <= secret.len) : (start += piece_length) {
            const piece = secret[start..][0..piece_length];
            // A piece of one byte, as a field that nothing set holds, lies
            // anywhere, and a test that searches for it tests nothing.
            if (std.mem.allEqual(u8, piece, piece[0])) return error.SecretRepeatsOneByte;
            copies += std.mem.count(u8, written, piece);
        }
    }
    return copies;
}

/// Fails when `function`, called with `args`, leaves any piece of
/// `secrets` below its caller's frame, as `countCopiesLeft` counts them.
pub fn expectNoCopyLeft(secrets: []const []const u8, comptime function: anytype, args: anytype) !void {
    const copies = try countCopiesLeft(secrets, function, args);
    if (copies != 0) {
        std.debug.print("{s} left {d} pieces of its secrets below its caller\n", .{ @typeName(@TypeOf(function)), copies });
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

/// A secret that a call returns by value, and the call that copies it
/// through a frame of its own, as `ratchetAt` did.
const Returned = struct {
    const pattern: [64]u8 = @splat(0xa7);

    fn inner() [64]u8 {
        var local = pattern;
        std.mem.doNotOptimizeAway(&local);
        return local;
    }

    inline fn public() [64]u8 {
        return callThenBurn(.symmetric, inner, .{});
    }
};

test callThenBurn {
    // The result reaches the caller, and no copy of it is left below the
    // caller's frame.
    // The stack is read before `expectEqual`, which copies its arguments
    // below the caller.
    const top = @call(.never_inline, paint, .{0x00});
    const result = Returned.public();
    const bottom = std.mem.alignForward(usize, top - probe_length, @alignOf(usize));
    const words: [*]const volatile usize = @ptrFromInt(bottom);
    const word: usize = @bitCast(Returned.pattern[0..@sizeOf(usize)].*);
    var left: usize = 0;
    for (0..(top - bottom) / @sizeOf(usize)) |i| left += @intFromBool(words[i] == word);
    try testing.expectEqual(0, left);
    try testing.expectEqual(Returned.pattern, result);
}

/// A call that keeps a secret in its frame and returns, and the call that
/// makes it and then overwrites the stack.
const Kept = struct {
    /// RFC 8032, section 7.1, test 1's secret key, as bytes that look
    /// random.
    const secret = [32]u8{
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
    };

    fn keep() void {
        var local = secret;
        std.mem.doNotOptimizeAway(&local);
    }

    fn keepThenBurn() void {
        callThenBurn(.shallow, keep, .{});
    }
};

test countCopiesLeft {
    try testing.expect(try countCopiesLeft(&.{&Kept.secret}, Kept.keep, .{}) >= 1);
    try testing.expectEqual(0, try countCopiesLeft(&.{&Kept.secret}, Kept.keepThenBurn, .{}));
}
