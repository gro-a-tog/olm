//! The calls into the kernel (`src/crypto/kernel/`), each to the build of
//! it that suits the processor.
//!
//! The build compiles the kernel for the target, as the module `kernel`,
//! and on x86-64 three times more, each from a copy of its sources: for
//! x86-64-v2 with AES-NI and PCLMUL, as `kernel_x86_64_v2_aes`, which every
//! x86-64 with AES-NI has, from Westmere, Sandy Bridge and Ivy Bridge to
//! the Atom cores, and whose AES the kernel's AES (`kernel/aes.zig`) then
//! uses; for x86-64-v3 with AES-NI, as `kernel_x86_64_v3`, the AVX2, BMI2,
//! FMA, MOVBE and AES of every Haswell and Zen, which the kernel's vectors,
//! 64-bit products and AES use; and for that with the SHA extensions, as
//! `kernel_x86_64_v3_sha`, which Zen and Intel's cores from Ice Lake have
//! and the kernel's SHA-256 (`kernel/sha256.zig`) uses.
//! std's own AES and SHA-256 follow the program's root module, so the
//! kernel holds copies of them that follow its build. One library then
//! runs on every x86-64 and takes the fastest code the processor can run.
//! Which one is decided once, from CPUID, read as std's detection of the
//! native processor reads it (std/zig/system/x86.zig, whose functions are
//! private and need an `io` that these calls have not), and kept. A build
//! that is never faster than the target's is never called: a target with
//! x86-64-v3, AES and SHA, as `-Dcpu=native` gives on such a processor,
//! decides nothing at run time. On other architectures the target's build
//! is all there is.
//!
//! The builds offer the same functions over arrays, slices and errors,
//! which mean the same in each. The state of a MAC is kept as bytes, and
//! stays with the build that made it, since the choice never changes.

const std = @import("std");
const builtin = @import("builtin");
const portable = @import("kernel");
const is_x86_64 = builtin.cpu.arch == .x86_64;
const x86_64_v2_aes = if (is_x86_64) @import("kernel_x86_64_v2_aes") else portable;
const x86_64_v3 = if (is_x86_64) @import("kernel_x86_64_v3") else portable;
const x86_64_v3_sha = if (is_x86_64) @import("kernel_x86_64_v3_sha") else portable;

/// The builds, each needing more of the processor than the one before.
/// With four of them, each call's switch on the level is a jump through a
/// table, so the levels count from 0 and fill a word: the table is then
/// indexed by the level as it was loaded, with no subtraction and no
/// widening, and a call costs no more than it did with three levels.
pub const Level = enum(usize) {
    target = 0,
    x86_64_v2_aes = 1,
    x86_64_v3 = 2,
    x86_64_v3_sha = 3,
};

/// The features of x86-64-v2 that code generation may use, beyond the
/// baseline's, and AES and PCLMUL.
const v2_aes_features = .{ .aes, .cx16, .pclmul, .popcnt, .sahf, .sse3, .sse4_1, .sse4_2, .ssse3 };

/// The features of x86-64-v3 that code generation may use, beyond those
/// of x86-64-v2 and the baseline, and AES.
const v3_features = .{ .aes, .avx, .avx2, .bmi, .bmi2, .cx16, .f16c, .fma, .lzcnt, .movbe, .popcnt, .sahf, .sse3, .sse4_1, .sse4_2, .ssse3, .xsave };

/// The highest level whose features the target has already, so that its
/// build is at least as fast as that level's. On other architectures it
/// is the highest, so that no call leaves the target's build. A target
/// with x86-64-v3 but not PCLMUL counts as having the v2 build's level,
/// since its own build is faster than that one in all but PCLMUL, which
/// nothing here uses.
const target_level: Level = if (!is_x86_64)
    .x86_64_v3_sha
else if (std.Target.x86.featureSetHasAll(builtin.cpu.features, v3_features))
    if (std.Target.x86.featureSetHas(builtin.cpu.features, .sha)) .x86_64_v3_sha else .x86_64_v3
else if (std.Target.x86.featureSetHasAll(builtin.cpu.features, v2_aes_features))
    .x86_64_v2_aes
else
    .target;

/// Whether every build of the kernel that may run computes AES with the
/// processor's instructions: the target's does when the target has them,
/// and the builds above it all do.
pub const has_hardware_aes = portable.aes_cbc.aes256.has_hardware_support;

/// The build that serves `wanted`: the target's for every level the target
/// has already.
fn Kernel(comptime wanted: Level) type {
    if (@backingInt(wanted) <= @backingInt(target_level)) return portable;
    return switch (wanted) {
        .target => portable,
        .x86_64_v2_aes => x86_64_v2_aes,
        .x86_64_v3 => x86_64_v3,
        .x86_64_v3_sha => x86_64_v3_sha,
    };
}

/// `unknown` until the processor has been asked, then its `Level`.
/// Threads that ask at once write the same answer.
var detected: std.atomic.Value(usize) = .init(unknown);

/// What `detected` holds before the processor has been asked, which no
/// `Level` is.
const unknown = std.math.maxInt(usize);

/// The level the calls take. Inline, so that a target with every level
/// already compiles no detection and calls only its own build.
inline fn level() Level {
    if (target_level == .x86_64_v3_sha) return .x86_64_v3_sha;
    const known = detected.load(.monotonic);
    if (known != unknown) return @fromBackingInt(known);
    return detect();
}

fn detect() Level {
    const found = processorLevel();
    detected.store(@backingInt(found), .monotonic);
    return found;
}

/// Room for every level, for `testedLevels`.
pub const LevelBuffer = [@typeInfo(Level).@"enum".field_names.len]Level;

/// For tests that must hold on each build of the kernel, as the depth of
/// each public call must (`stack.expectWithin`): the levels whose builds
/// the processor runs, lowest first. The target's own build serves every
/// level the target has, so it comes once, as the target's level.
pub fn testedLevels(buffer: *LevelBuffer) []const Level {
    if (!builtin.is_test) @compileError("not testing");
    buffer[0] = target_level;
    if (target_level == .x86_64_v3_sha) return buffer[0..1];
    const runnable = processorLevel();
    var count: usize = 1;
    for (@backingInt(target_level) + 1..@backingInt(runnable) + 1) |above| {
        buffer[count] = @fromBackingInt(above);
        count += 1;
    }
    return buffer[0..count];
}

/// For tests: makes the calls take the build of `wanted`, one of
/// `testedLevels`, or for null the processor's own again.
pub fn useLevel(wanted: ?Level) void {
    if (!builtin.is_test) @compileError("not testing");
    const chosen = wanted orelse processorLevel();
    detected.store(@backingInt(chosen), .monotonic);
}

/// The highest level whose features the processor has, and whose vector
/// registers the operating system saves, by the bits that std's
/// `detectNativeFeatures` reads for them.
fn processorLevel() Level {
    const max_leaf = cpuid(0, 0).eax;
    if (max_leaf < 1) return .target;
    if (cpuid(0x80000000, 0).eax < 0x80000001) return .target;
    const extended_ecx = cpuid(0x80000001, 0).ecx;
    const leaf1_ecx = cpuid(1, 0).ecx;
    // SSE3 0, PCLMULQDQ 1, SSSE3 9, CX16 13, SSE4.1 19, SSE4.2 20,
    // POPCNT 23 and AES 25, and LAHF/SAHF 0 of the extended leaf.
    const v2_aes: u32 = mask(&.{ 0, 1, 9, 13, 19, 20, 23, 25 });
    if (leaf1_ecx & v2_aes != v2_aes or extended_ecx & mask(&.{0}) == 0) return .target;
    if (max_leaf < 7) return .x86_64_v2_aes;
    // FMA 12, MOVBE 22, XSAVE 26, OSXSAVE 27, AVX 28 and F16C 29.
    const leaf1: u32 = mask(&.{ 12, 22, 26, 27, 28, 29 });
    if (leaf1_ecx & leaf1 != leaf1) return .x86_64_v2_aes;
    // The SSE and AVX state in XCR0, which XGETBV may read now that
    // OSXSAVE is known.
    if (getXcr0() & 0b110 != 0b110) return .x86_64_v2_aes;
    // BMI 3, AVX2 5 and BMI2 8.
    const leaf7: u32 = mask(&.{ 3, 5, 8 });
    const leaf7_ebx = cpuid(7, 0).ebx;
    if (leaf7_ebx & leaf7 != leaf7) return .x86_64_v2_aes;
    // LZCNT 5 of the extended leaf.
    if (extended_ecx & mask(&.{5}) == 0) return .x86_64_v2_aes;
    // SHA 29.
    if (leaf7_ebx & mask(&.{29}) == 0) return .x86_64_v3;
    return .x86_64_v3_sha;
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
    const chosen = level();
    if (@backingInt(chosen) <= @backingInt(target_level)) return "the target's";
    return @tagName(chosen);
}

pub const IdentityElementError = std.crypto.errors.IdentityElementError;
pub const VerifyError = error{SignatureVerificationFailed};
pub const DecodeError = error{InvalidCharacter};

/// The Ed25519 public key of a clamped or reduced scalar, which comes by
/// pointer so that no frame here holds a copy of it.
pub fn ed25519PublicKey(secret_scalar: *const [32]u8) [32]u8 {
    return switch (level()) {
        inline else => |l| Kernel(l).ed25519.publicKey(secret_scalar),
    };
}

/// An Ed25519 signature with libolm's expanded secret key.
pub fn ed25519Sign(secret_key: *const [64]u8, public_key: [32]u8, msg: []const u8) [64]u8 {
    return switch (level()) {
        inline else => |l| Kernel(l).ed25519.sign(secret_key, public_key, msg),
    };
}

/// Strict Ed25519 verification, as ed25519-dalek's `verify_strict`, which
/// vodozemac calls.
pub fn ed25519Verify(public_key: [32]u8, msg: []const u8, signature: [64]u8) VerifyError!void {
    return switch (level()) {
        inline else => |l| Kernel(l).ed25519.verify(public_key, msg, signature),
    };
}

/// The bytes of a public key decoded for verification, the same in each
/// build.
pub const decoded_key_length = portable.ed25519.PublicKey.decoded_length;

/// The bytes of the state of an HMAC, the same in each build.
pub const hmac_state_length = portable.hmac.state_bytes.length;
pub const hmac_state_alignment = portable.hmac.state_bytes.alignment;

/// The bytes of a public key prepared for checking a batch of signatures,
/// the same in each build.
pub const batch_key_length = portable.ed25519.batch_key_bytes.length;
pub const batch_key_alignment = portable.ed25519.batch_key_bytes.alignment;

comptime {
    for ([_]type{ x86_64_v2_aes, x86_64_v3, x86_64_v3_sha }) |kernel| {
        std.lang.assert(kernel.ed25519.PublicKey.decoded_length == decoded_key_length);
        std.lang.assert(kernel.hmac.state_bytes.length == hmac_state_length);
        std.lang.assert(kernel.hmac.state_bytes.alignment == hmac_state_alignment);
        std.lang.assert(kernel.ed25519.batch_key_bytes.length == batch_key_length);
        std.lang.assert(kernel.ed25519.batch_key_bytes.alignment == batch_key_alignment);
    }
}

/// Decodes an Ed25519 public key for `ed25519VerifyDecoded`.
pub fn ed25519Decode(public_key: [32]u8) VerifyError![decoded_key_length]u8 {
    return switch (level()) {
        inline else => |l| Kernel(l).ed25519.decode(public_key),
    };
}

/// `ed25519Verify` with a key that `ed25519Decode` gave.
pub fn ed25519VerifyDecoded(public_key: *const [decoded_key_length]u8, msg: []const u8, signature: [64]u8) VerifyError!void {
    return switch (level()) {
        inline else => |l| Kernel(l).ed25519.verifyDecoded(public_key, msg, signature),
    };
}

/// Prepares a key that `ed25519Decode` gave for `ed25519VerifyBatch`.
pub fn ed25519PrepareBatch(key: *align(batch_key_alignment) [batch_key_length]u8, public_key: *const [decoded_key_length]u8) void {
    return switch (level()) {
        inline else => |l| Kernel(l).ed25519.batch_key_bytes.init(key, public_key),
    };
}

/// Sets `valid[i]` to whether `signatures[i]` over `msgs[i]` holds under
/// the key, as `ed25519VerifyDecoded` decides it.
pub fn ed25519VerifyBatch(
    key: *align(batch_key_alignment) const [batch_key_length]u8,
    msgs: []const []const u8,
    signatures: []const *const [64]u8,
    valid: []bool,
) void {
    return switch (level()) {
        inline else => |l| Kernel(l).ed25519.batch_key_bytes.verify(key, msgs, signatures, valid),
    };
}

/// X25519's shared secret, as std's `X25519.scalarmult`.
pub fn x25519(secret_key: [32]u8, public_key: [32]u8) IdentityElementError![32]u8 {
    return switch (level()) {
        inline else => |l| Kernel(l).x25519.scalarmult(secret_key, public_key),
    };
}

/// X25519's public key, as std's `X25519.recoverPublicKey`.
pub fn x25519PublicKey(secret_key: [32]u8) [32]u8 {
    return switch (level()) {
        inline else => |l| Kernel(l).x25519.recoverPublicKey(secret_key),
    };
}

/// Unpadded base64 of `src` into `dst`, which holds exactly its encoding.
pub fn base64Encode(dst: []u8, src: []const u8) void {
    return switch (level()) {
        inline else => |l| Kernel(l).base64.encode(dst, src),
    };
}

/// Strict unpadded base64 decoding.
pub fn base64Decode(dst: []u8, src: []const u8) DecodeError!void {
    return switch (level()) {
        inline else => |l| Kernel(l).base64.decode(dst, src),
    };
}

/// libolm's lax base64 decoding.
pub fn base64DecodeLax(dst: []u8, src: []const u8) void {
    return switch (level()) {
        inline else => |l| Kernel(l).base64.decodeLax(dst, src),
    };
}

/// HMAC-SHA-256 of `msg` under `key`.
pub fn hmacCreate(out: *[32]u8, msg: []const u8, key: []const u8) void {
    return switch (level()) {
        inline else => |l| Kernel(l).hmac.HmacSha256.create(out, msg, key),
    };
}

/// Sets `state` to an HMAC under `key`, ready for a message.
pub fn hmacInit(state: *align(hmac_state_alignment) [hmac_state_length]u8, key: []const u8) void {
    return switch (level()) {
        inline else => |l| Kernel(l).hmac.state_bytes.init(state, key),
    };
}

pub fn hmacUpdate(state: *align(hmac_state_alignment) [hmac_state_length]u8, msg: []const u8) void {
    return switch (level()) {
        inline else => |l| Kernel(l).hmac.state_bytes.update(state, msg),
    };
}

pub fn hmacFinal(state: *align(hmac_state_alignment) [hmac_state_length]u8, out: *[32]u8) void {
    return switch (level()) {
        inline else => |l| Kernel(l).hmac.state_bytes.final(state, out),
    };
}

/// The MAC of `msg` under the state's key, which leaves the state as it was.
pub fn hmacMac(state: *align(hmac_state_alignment) const [hmac_state_length]u8, msg: []const u8) [32]u8 {
    return switch (level()) {
        inline else => |l| Kernel(l).hmac.state_bytes.mac(state, msg),
    };
}

pub fn hkdfExtract(salt: []const u8, ikm: []const u8) [32]u8 {
    return switch (level()) {
        inline else => |l| Kernel(l).hmac.HkdfSha256.extract(salt, ikm),
    };
}

pub fn hkdfExpand(comptime length: usize, out: *[length]u8, ctx: []const u8, prk: [32]u8) void {
    return switch (level()) {
        inline else => |l| Kernel(l).hmac.HkdfSha256.expand(length, out, ctx, prk),
    };
}

pub fn hkdfDerive(comptime length: usize, out: *[length]u8, salt: []const u8, ikm: []const u8, ctx: []const u8) void {
    return switch (level()) {
        inline else => |l| Kernel(l).hmac.HkdfSha256.derive(length, out, salt, ikm, ctx),
    };
}

/// SHA-256 of `input`.
pub fn sha256(input: []const u8) [32]u8 {
    return switch (level()) {
        inline else => |l| Kernel(l).hmac.sha256(input),
    };
}

pub const AesCbcDecryptError = error{InvalidPadding};

/// AES-256-CBC with PKCS #7 padding.
pub fn aes256CbcEncrypt(key: [32]u8, dst: []u8, src: []const u8, iv: [16]u8) void {
    return switch (level()) {
        inline else => |l| Kernel(l).aes_cbc.aes256.encrypt(key, dst, src, iv),
    };
}

pub fn aes256CbcDecrypt(key: [32]u8, dst: []u8, src: []const u8, iv: [16]u8) AesCbcDecryptError!usize {
    return switch (level()) {
        inline else => |l| Kernel(l).aes_cbc.aes256.decrypt(key, dst, src, iv),
    };
}

test "each build the processor can run agrees with the target's" {
    // The builds themselves, not `Kernel`'s choice among them, which is the
    // target's own build for each level the target has: on a target with
    // the SHA extensions that would compare the target's build with
    // itself. Other architectures have only the target's build.
    if (!is_x86_64) return error.SkipZigTest;
    const runnable = processorLevel();
    var compared: usize = 0;
    inline for (.{
        .{ Level.x86_64_v2_aes, x86_64_v2_aes },
        .{ Level.x86_64_v3, x86_64_v3 },
        .{ Level.x86_64_v3_sha, x86_64_v3_sha },
    }) |build| {
        if (@backingInt(build[0]) <= @backingInt(runnable)) {
            try expectSameAsTarget(build[1]);
            compared += 1;
        }
    }
    // A processor without AES-NI runs no build but the target's.
    if (compared == 0) return error.SkipZigTest;
}

fn expectSameAsTarget(comptime Candidate: type) !void {
    const testing = std.testing;
    var prng: std.Random.DefaultPrng = .init(0xd15);
    const random = prng.random();
    for (0..16) |_| {
        var secret: [32]u8 = undefined;
        random.bytes(&secret);
        var expanded: [64]u8 = undefined;
        random.bytes(&expanded);
        std.crypto.ecc.Edwards25519.scalar.clamp(expanded[0..32]);
        const public_key = portable.ed25519.publicKey(expanded[0..32]);
        try testing.expectEqual(public_key, Candidate.ed25519.publicKey(expanded[0..32]));
        const signature = portable.ed25519.sign(&expanded, public_key, &secret);
        try testing.expectEqual(signature, Candidate.ed25519.sign(&expanded, public_key, &secret));
        try Candidate.ed25519.verify(public_key, &secret, signature);
        const other = portable.x25519.recoverPublicKey(secret);
        try testing.expectEqual(other, Candidate.x25519.recoverPublicKey(secret));
        try testing.expectEqual(try portable.x25519.scalarmult(secret, other), try Candidate.x25519.scalarmult(secret, other));

        var raw: [100]u8 = undefined;
        random.bytes(&raw);
        var a: [portable.base64.encodedLength(100)]u8 = undefined;
        var b: [portable.base64.encodedLength(100)]u8 = undefined;
        portable.base64.encode(&a, &raw);
        Candidate.base64.encode(&b, &raw);
        try testing.expectEqualSlices(u8, &a, &b);

        try testing.expectEqual(portable.hmac.sha256(&raw), Candidate.hmac.sha256(&raw));
        var mac_a: [32]u8 = undefined;
        var mac_b: [32]u8 = undefined;
        portable.hmac.HmacSha256.create(&mac_a, &raw, &secret);
        Candidate.hmac.HmacSha256.create(&mac_b, &raw, &secret);
        try testing.expectEqual(mac_a, mac_b);
        var okm_a: [80]u8 = undefined;
        var okm_b: [80]u8 = undefined;
        portable.hmac.HkdfSha256.derive(okm_a.len, &okm_a, "", &secret, "OLM_KEYS");
        Candidate.hmac.HkdfSha256.derive(okm_b.len, &okm_b, "", &secret, "OLM_KEYS");
        try testing.expectEqual(okm_a, okm_b);

        // Long enough for the wide decryption of every build: groups of 16
        // blocks in software and of 8 with AES-NI.
        var long: [300]u8 = undefined;
        random.bytes(&long);
        var cipher_a: [portable.aes_cbc.paddedLength(long.len)]u8 = undefined;
        var cipher_b: [portable.aes_cbc.paddedLength(long.len)]u8 = undefined;
        portable.aes_cbc.aes256.encrypt(secret, &cipher_a, &long, okm_a[0..16].*);
        Candidate.aes_cbc.aes256.encrypt(secret, &cipher_b, &long, okm_a[0..16].*);
        try testing.expectEqualSlices(u8, &cipher_a, &cipher_b);
        const n = try Candidate.aes_cbc.aes256.decrypt(secret, &cipher_b, &cipher_b, okm_a[0..16].*);
        try testing.expectEqualSlices(u8, &long, cipher_b[0..n]);
        const m = try portable.aes_cbc.aes256.decrypt(secret, &cipher_a, &cipher_a, okm_a[0..16].*);
        try testing.expectEqualSlices(u8, &long, cipher_a[0..m]);
    }
}
