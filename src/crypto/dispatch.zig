//! The calls into the kernel (`src/crypto/kernel/`), each to the build of
//! it that suits the processor.
//!
//! The build compiles the kernel for the target, as the module `kernel`,
//! and on x86-64 a second time, from a copy of its sources, for
//! x86-64-v3, as `kernel_x86_64_v3`: Haswell's and Zen's AVX2, BMI2, FMA
//! and MOVBE, which the kernel's vectors and 64-bit products use. One
//! library then runs on every x86-64 and takes the faster code where the
//! processor has it. Which one is decided once, from CPUID, read as std's
//! detection of the native processor reads it (std/zig/system/x86.zig,
//! whose functions are private and need an `io` that these calls have
//! not), and kept. When the target already
//! has those features, as a build for `-Dcpu=native` on such a processor
//! has, the target's build is the faster one and nothing is decided at
//! run time. On other architectures the target's build is all there is.
//!
//! Both builds offer the same functions over arrays, slices and errors,
//! which mean the same in either.

const std = @import("std");
const builtin = @import("builtin");
const portable = @import("kernel");
const x86_64_v3 = if (builtin.cpu.arch == .x86_64) @import("kernel_x86_64_v3") else portable;

/// The features of x86-64-v3 that code generation may use, beyond those
/// of x86-64-v2 and the baseline.
const v3_features = .{ .avx, .avx2, .bmi, .bmi2, .cx16, .f16c, .fma, .lzcnt, .movbe, .popcnt, .sahf, .sse3, .sse4_1, .sse4_2, .ssse3, .xsave };

/// Whether the target has x86-64-v3 already, so that its build is the
/// faster one.
const target_has_v3 = builtin.cpu.arch == .x86_64 and
    std.Target.x86.featureSetHasAll(builtin.cpu.features, v3_features);

/// 0 until the processor has been asked, then 1 for the target's build
/// and 2 for x86-64-v3's. Threads that ask at once write the same answer.
var level: std.atomic.Value(u8) = .init(0);

/// Whether to call `x86_64_v3` rather than `portable`. Inline, so that a
/// target with x86-64-v3 already, or another architecture, compiles no
/// call to the second build.
inline fn useV3() bool {
    if (builtin.cpu.arch != .x86_64 or target_has_v3) return false;
    return switch (level.load(.monotonic)) {
        1 => false,
        2 => true,
        else => detect(),
    };
}

fn detect() bool {
    const has_v3 = hasX86_64V3();
    level.store(if (has_v3) 2 else 1, .monotonic);
    return has_v3;
}

/// Whether the processor has each of `v3_features`, and the operating
/// system saves the vector registers AVX uses, by the bits that std's
/// `detectNativeFeatures` reads for them.
fn hasX86_64V3() bool {
    if (cpuid(0, 0).eax < 7) return false;
    // SSE3 0, SSSE3 9, FMA 12, CX16 13, SSE4.1 19, SSE4.2 20, MOVBE 22,
    // POPCNT 23, XSAVE 26, OSXSAVE 27, AVX 28 and F16C 29.
    const leaf1: u32 = mask(&.{ 0, 9, 12, 13, 19, 20, 22, 23, 26, 27, 28, 29 });
    if (cpuid(1, 0).ecx & leaf1 != leaf1) return false;
    // The SSE and AVX state in XCR0, which XGETBV may read now that
    // OSXSAVE is known.
    if (getXcr0() & 0b110 != 0b110) return false;
    // BMI 3, AVX2 5 and BMI2 8.
    const leaf7: u32 = mask(&.{ 3, 5, 8 });
    if (cpuid(7, 0).ebx & leaf7 != leaf7) return false;
    if (cpuid(0x80000000, 0).eax < 0x80000001) return false;
    // LAHF/SAHF 0 and LZCNT 5.
    const extended: u32 = mask(&.{ 0, 5 });
    return cpuid(0x80000001, 0).ecx & extended == extended;
}

fn mask(comptime bits: []const u5) u32 {
    var m: u32 = 0;
    for (bits) |b| m |= @as(u32, 1) << b;
    return m;
}

const CpuidLeaf = struct { eax: u32, ebx: u32, ecx: u32, edx: u32 };

/// std's private `cpuid` (std/zig/system/x86.zig).
fn cpuid(leaf_id: u32, subid: u32) CpuidLeaf {
    var eax: u32 = undefined;
    var ebx: u32 = undefined;
    var ecx: u32 = undefined;
    var edx: u32 = undefined;
    asm volatile ("cpuid"
        : [_] "={eax}" (eax),
          [_] "={ebx}" (ebx),
          [_] "={ecx}" (ecx),
          [_] "={edx}" (edx),
        : [_] "{eax}" (leaf_id),
          [_] "{ecx}" (subid),
    );
    return .{ .eax = eax, .ebx = ebx, .ecx = ecx, .edx = edx };
}

/// std's private `getXCR0` (std/zig/system/x86.zig).
fn getXcr0() u32 {
    return asm volatile (
        \\ xor %%ecx, %%ecx
        \\ xgetbv
        : [_] "={eax}" (-> u32),
        :
        : .{ .edx = true, .ecx = true });
}

/// Which build the calls take, for the benchmark's report and the tests.
pub fn levelName() []const u8 {
    if (target_has_v3) return "the target's (x86-64-v3 or better)";
    return if (useV3()) "x86-64-v3" else "the target's";
}

pub const IdentityElementError = std.crypto.errors.IdentityElementError;
pub const VerifyError = error{SignatureVerificationFailed};
pub const DecodeError = error{InvalidCharacter};

/// The Ed25519 public key of a clamped or reduced scalar.
pub fn ed25519PublicKey(secret_scalar: [32]u8) [32]u8 {
    if (useV3()) return x86_64_v3.ed25519.publicKey(secret_scalar);
    return portable.ed25519.publicKey(secret_scalar);
}

/// An Ed25519 signature with libolm's expanded secret key.
pub fn ed25519Sign(secret_key: *const [64]u8, public_key: [32]u8, msg: []const u8) [64]u8 {
    if (useV3()) return x86_64_v3.ed25519.sign(secret_key, public_key, msg);
    return portable.ed25519.sign(secret_key, public_key, msg);
}

/// Strict Ed25519 verification, as std's `verifyStrict`.
pub fn ed25519Verify(public_key: [32]u8, msg: []const u8, signature: [64]u8) VerifyError!void {
    if (useV3()) return x86_64_v3.ed25519.verify(public_key, msg, signature);
    return portable.ed25519.verify(public_key, msg, signature);
}

/// The bytes of a public key decoded for verification, the same in both
/// builds.
pub const decoded_key_length = portable.ed25519.PublicKey.decoded_length;

comptime {
    std.debug.assert(decoded_key_length == x86_64_v3.ed25519.PublicKey.decoded_length);
}

/// Decodes an Ed25519 public key for `ed25519VerifyDecoded`.
pub fn ed25519Decode(public_key: [32]u8) VerifyError![decoded_key_length]u8 {
    if (useV3()) return x86_64_v3.ed25519.decode(public_key);
    return portable.ed25519.decode(public_key);
}

/// `ed25519Verify` with a key that `ed25519Decode` gave.
pub fn ed25519VerifyDecoded(public_key: *const [decoded_key_length]u8, msg: []const u8, signature: [64]u8) VerifyError!void {
    if (useV3()) return x86_64_v3.ed25519.verifyDecoded(public_key, msg, signature);
    return portable.ed25519.verifyDecoded(public_key, msg, signature);
}

/// X25519's shared secret, as std's `X25519.scalarmult`.
pub fn x25519(secret_key: [32]u8, public_key: [32]u8) IdentityElementError![32]u8 {
    if (useV3()) return x86_64_v3.x25519.scalarmult(secret_key, public_key);
    return portable.x25519.scalarmult(secret_key, public_key);
}

/// X25519's public key, as std's `X25519.recoverPublicKey`.
pub fn x25519PublicKey(secret_key: [32]u8) [32]u8 {
    if (useV3()) return x86_64_v3.x25519.recoverPublicKey(secret_key);
    return portable.x25519.recoverPublicKey(secret_key);
}

/// Unpadded base64 of `src` into `dst`, which holds exactly its encoding.
pub fn base64Encode(dst: []u8, src: []const u8) void {
    if (useV3()) return x86_64_v3.base64.encode(dst, src);
    return portable.base64.encode(dst, src);
}

/// Strict unpadded base64 decoding.
pub fn base64Decode(dst: []u8, src: []const u8) DecodeError!void {
    if (useV3()) return x86_64_v3.base64.decode(dst, src);
    return portable.base64.decode(dst, src);
}

/// libolm's lax base64 decoding.
pub fn base64DecodeLax(dst: []u8, src: []const u8) void {
    if (useV3()) return x86_64_v3.base64.decodeLax(dst, src);
    return portable.base64.decodeLax(dst, src);
}

test "the processor's build and the target's agree" {
    if (builtin.cpu.arch != .x86_64 or target_has_v3 or !useV3()) return error.SkipZigTest;
    var prng: std.Random.DefaultPrng = .init(0xd15);
    const random = prng.random();
    for (0..16) |_| {
        var secret: [32]u8 = undefined;
        random.bytes(&secret);
        var expanded: [64]u8 = undefined;
        random.bytes(&expanded);
        std.crypto.ecc.Edwards25519.scalar.clamp(expanded[0..32]);
        const public_key = portable.ed25519.publicKey(expanded[0..32].*);
        try std.testing.expectEqual(public_key, x86_64_v3.ed25519.publicKey(expanded[0..32].*));
        const signature = portable.ed25519.sign(&expanded, public_key, &secret);
        try std.testing.expectEqual(signature, x86_64_v3.ed25519.sign(&expanded, public_key, &secret));
        try x86_64_v3.ed25519.verify(public_key, &secret, signature);
        const other = portable.x25519.recoverPublicKey(secret);
        try std.testing.expectEqual(other, x86_64_v3.x25519.recoverPublicKey(secret));
        try std.testing.expectEqual(try portable.x25519.scalarmult(secret, other), try x86_64_v3.x25519.scalarmult(secret, other));
        var raw: [100]u8 = undefined;
        random.bytes(&raw);
        var a: [portable.base64.encodedLength(100)]u8 = undefined;
        var b: [portable.base64.encodedLength(100)]u8 = undefined;
        portable.base64.encode(&a, &raw);
        x86_64_v3.base64.encode(&b, &raw);
        try std.testing.expectEqualSlices(u8, &a, &b);
    }
}
