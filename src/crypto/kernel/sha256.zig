//! SHA-256 for this build of the kernel: std's code (std/crypto/sha2.zig)
//! with the SHA extensions when this build's processor has them and AVX2,
//! and std's `Sha256` otherwise.
//!
//! std chooses how to compress once for the whole program, by the target of
//! the program's root module, so a library built for the baseline processor
//! compresses in software in every module, this kernel's build for the SHA
//! extensions included. That build needs the code in its own module, where
//! `builtin` is its own processor. The names, the fields and the shape of
//! the API are std's `Sha2x32` cut to SHA-256, and so is the compression
//! with the extensions; the one in plain arithmetic runs only while
//! compiling, as when HKDF hashes its empty salt.

const std = @import("std");
const builtin = @import("builtin");

const has_sha_ni = builtin.cpu.arch == .x86_64 and builtin.zig_backend != .stage2_c and
    builtin.cpu.hasAll(.x86, &.{ .sha, .avx2 });

pub const Sha256 = if (has_sha_ni) Sha256Ni else std.crypto.hash.sha2.Sha256;

const Sha256Ni = struct {
    pub const block_length = 64;
    pub const digest_length = 32;
    pub const Options = struct {};

    s: [8]u32 align(16),
    // Streaming Cache
    buf: [64]u8 = undefined,
    buf_len: u8 = 0,
    total_len: u64 = 0,

    const iv: [8]u32 = .{ 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19 };

    pub fn init(options: Options) Sha256Ni {
        _ = options;
        return .{ .s = iv };
    }

    pub fn hash(b: []const u8, out: *[digest_length]u8, options: Options) void {
        var d = Sha256Ni.init(options);
        d.update(b);
        d.final(out);
    }

    pub fn update(d: *Sha256Ni, b: []const u8) void {
        var off: usize = 0;

        // Partial buffer exists from previous update. Copy into buffer then hash.
        if (d.buf_len != 0 and d.buf_len + b.len >= 64) {
            off += 64 - d.buf_len;
            @memcpy(d.buf[d.buf_len..][0..off], b[0..off]);

            d.round(&d.buf);
            d.buf_len = 0;
        }

        // Full middle blocks.
        while (off + 64 <= b.len) : (off += 64) {
            d.round(b[off..][0..64]);
        }

        // Copy any remainder for next pass.
        const b_slice = b[off..];
        @memcpy(d.buf[d.buf_len..][0..b_slice.len], b_slice);
        d.buf_len += @as(u8, @intCast(b[off..].len));

        d.total_len += b.len;
    }

    pub fn final(d: *Sha256Ni, out: *[digest_length]u8) void {
        // The buffer here will never be completely full.
        @memset(d.buf[d.buf_len..], 0);

        // Append padding bits.
        d.buf[d.buf_len] = 0x80;
        d.buf_len += 1;

        // > 448 mod 512 so need to add an extra round to wrap around.
        if (64 - d.buf_len < 8) {
            d.round(&d.buf);
            @memset(d.buf[0..], 0);
        }

        // Append message length.
        var i: usize = 1;
        var len = d.total_len >> 5;
        d.buf[63] = @as(u8, @intCast(d.total_len & 0x1f)) << 3;
        while (i < 8) : (i += 1) {
            d.buf[63 - i] = @as(u8, @intCast(len & 0xff));
            len >>= 8;
        }

        d.round(&d.buf);

        for (d.s, 0..) |s, j| {
            std.mem.writeInt(u32, out[4 * j ..][0..4], s, .big);
        }
    }

    pub fn finalResult(d: *Sha256Ni) [digest_length]u8 {
        var result: [digest_length]u8 = undefined;
        d.final(&result);
        return result;
    }

    // zlinter-disable-next-line declaration_naming - the round constants, under the name std/crypto/sha2.zig gives them
    const W = [64]u32{
        0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
        0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
        0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
        0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
        0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
        0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
        0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
        0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
    };

    fn round(d: *Sha256Ni, b: *const [64]u8) void {
        var s: [64]u32 align(16) = undefined;
        for (0..16) |i| s[i] = std.mem.readInt(u32, b[4 * i ..][0..4], .big);

        if (@inComptime()) return d.roundArithmetic(&s);

        const V4u32 = @Vector(4, u32);
        var x: V4u32 = [_]u32{ d.s[5], d.s[4], d.s[1], d.s[0] };
        var y: V4u32 = [_]u32{ d.s[7], d.s[6], d.s[3], d.s[2] };
        // zlinter-disable-next-line no_c_outside_ffi - views the schedule as vectors, as std/crypto/sha2.zig does; no C is involved
        const s_v: *[16]V4u32 = @ptrCast(&s);

        comptime var k: u8 = 0;
        inline while (k < 16) : (k += 1) {
            if (k < 12) {
                var tmp = s_v[k];
                s_v[k + 4] = asm (
                    \\ sha256msg1 %[w4_7], %[tmp]
                    \\ vpalignr $0x4, %[w8_11], %[w12_15], %[result]
                    \\ paddd %[tmp], %[result]
                    \\ sha256msg2 %[w12_15], %[result]
                    : [tmp] "=&x" (tmp),
                      [result] "=&x" (-> V4u32),
                    : [_] "0" (tmp),
                      [w4_7] "x" (s_v[k + 1]),
                      [w8_11] "x" (s_v[k + 2]),
                      [w12_15] "x" (s_v[k + 3]),
                );
            }

            const w: V4u32 = s_v[k] +% @as(V4u32, W[4 * k ..][0..4].*);
            y = asm ("sha256rnds2 %[x], %[y]"
                : [y] "=x" (-> V4u32),
                : [_] "0" (y),
                  [x] "x" (x),
                  [_] "{xmm0}" (w),
            );

            x = asm ("sha256rnds2 %[y], %[x]"
                : [x] "=x" (-> V4u32),
                : [_] "0" (x),
                  [y] "x" (y),
                  [_] "{xmm0}" (@as(V4u32, @bitCast(@as(u128, @bitCast(w)) >> 64))),
            );
        }

        d.s[0] +%= x[3];
        d.s[1] +%= x[2];
        d.s[4] +%= x[1];
        d.s[5] +%= x[0];
        d.s[2] +%= y[3];
        d.s[3] +%= y[2];
        d.s[6] +%= y[1];
        d.s[7] +%= y[0];
    }

    /// FIPS 180-4, section 6.2.2, step by step, for compile time.
    fn roundArithmetic(d: *Sha256Ni, s: *[64]u32) void {
        const rotr = std.math.rotr;
        for (16..64) |i| {
            const s0 = rotr(u32, s[i - 15], 7) ^ rotr(u32, s[i - 15], 18) ^ (s[i - 15] >> 3);
            const s1 = rotr(u32, s[i - 2], 17) ^ rotr(u32, s[i - 2], 19) ^ (s[i - 2] >> 10);
            s[i] = s[i - 16] +% s0 +% s[i - 7] +% s1;
        }
        var v = d.s;
        for (0..64) |i| {
            const t1 = v[7] +% (rotr(u32, v[4], 6) ^ rotr(u32, v[4], 11) ^ rotr(u32, v[4], 25)) +%
                (v[6] ^ (v[4] & (v[5] ^ v[6]))) +% W[i] +% s[i];
            const t2 = (rotr(u32, v[0], 2) ^ rotr(u32, v[0], 13) ^ rotr(u32, v[0], 22)) +%
                ((v[0] & (v[1] | v[2])) | (v[1] & v[2]));
            // A literal assigned to `v` would be written into it while it
            // is read, so it goes through `next`.
            const next: [8]u32 = .{ t1 +% t2, v[0], v[1], v[2], v[3] +% t1, v[4], v[5], v[6] };
            v = next;
        }
        for (&d.s, v) |*dv, vv| dv.* +%= vv;
    }
};

const testing = std.testing;

test "SHA-256 gives std's digests, while compiling too" {
    const StdSha256 = std.crypto.hash.sha2.Sha256;
    var input: [200]u8 = undefined;
    for (&input, 0..) |*b, i| b.* = @truncate(i *% 31);
    for (0..input.len) |n| {
        var ours: [32]u8 = undefined;
        var theirs: [32]u8 = undefined;
        Sha256.hash(input[0..n], &ours, .{});
        StdSha256.hash(input[0..n], &theirs, .{});
        try testing.expectEqualSlices(u8, &theirs, &ours);
    }
    const at_compile_time = comptime blk: {
        @setEvalBranchQuota(100_000);
        var out: [32]u8 = undefined;
        Sha256Ni.hash("abc", &out, .{});
        break :blk out;
    };
    var expected: [32]u8 = undefined;
    StdSha256.hash("abc", &expected, .{});
    try testing.expectEqualSlices(u8, &expected, &at_compile_time);
}
