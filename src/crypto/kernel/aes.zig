//! AES-256 for this build of the kernel: std's AES-NI code
//! (std/crypto/aes/aesni.zig), cut to AES-256, when this build's processor
//! has AES; std's AES (std/crypto/aes.zig) when std computes it with the
//! processor's instructions, as on AArch64 with its AES; and otherwise the
//! kernel's copy of std's software AES (`aes_soft.zig`), which sets a key
//! up in constant time where std's does not.
//!
//! std chooses its AES once for the whole program, by the target of the
//! program's root module, so a library built for the baseline processor
//! gets std's software AES in every module, this kernel's builds for newer
//! processors included. Those builds need the AES-NI code in their own
//! module, where `builtin` is their own processor. The names and the shape
//! of the API are std's, and the code is std's but for AES-128 and the
//! encryption of several blocks, which nothing here uses.
//!
//! std's AES-NI code is written in the VEX encoding, which needs AVX, and
//! std takes it only when the processor has AVX. Westmere, and the Atom
//! cores from Silvermont to Tremont, have AES-NI without AVX, as the
//! kernel's build for x86-64-v2 does; for them each instruction is also
//! written in its older SSE encoding, which reads the same and overwrites
//! its first operand. This departs from std, which leaves those processors
//! to software AES.

const std = @import("std");
const builtin = @import("builtin");
const soft = @import("aes_soft.zig");

/// Whether this build computes AES with the processor's instructions.
pub const has_hardware_support = has_aesni or std.crypto.core.aes.has_hardware_support;

const has_aesni = builtin.cpu.arch == .x86_64 and builtin.zig_backend != .stage2_c and
    builtin.cpu.has(.x86, .aes);

/// Whether this build writes AES-NI in the VEX encoding, as std does, or
/// in the SSE one.
const has_avx = builtin.cpu.has(.x86, .avx);

/// The AES of the other builds: std's when std's is in hardware, and the
/// kernel's constant-time copy of std's software AES otherwise.
const fallback = if (std.crypto.core.aes.has_hardware_support) std.crypto.core.aes else soft;

// zlinter-disable-next-line declaration_naming - a type that comptime chooses, which the rule takes for a value
pub const Aes256 = if (has_aesni) aesni.Aes256 else fallback.Aes256;
// zlinter-disable-next-line declaration_naming - a type that comptime chooses, which the rule takes for a value
pub const AesEncryptCtx = if (has_aesni) aesni.AesEncryptCtx else fallback.AesEncryptCtx;
// zlinter-disable-next-line declaration_naming - a type that comptime chooses, which the rule takes for a value
pub const AesDecryptCtx = if (has_aesni) aesni.AesDecryptCtx else fallback.AesDecryptCtx;

const aesni = struct {
    /// A single AES block.
    pub const Block = struct {
        const Repr = @Vector(2, u64);

        /// The length of an AES block in bytes.
        pub const block_length: usize = 16;

        /// Internal representation of a block.
        repr: Repr,

        /// Convert a byte sequence into an internal representation.
        pub fn fromBytes(bytes: *const [16]u8) Block {
            return .{ .repr = std.mem.bytesToValue(Repr, bytes) };
        }

        /// Convert the internal representation of a block into a byte sequence.
        pub fn toBytes(block: Block) [16]u8 {
            return std.mem.toBytes(block.repr);
        }

        /// Apply the bitwise XOR operation to the content of two blocks.
        pub fn xorBlocks(block1: Block, block2: Block) Block {
            return .{ .repr = block1.repr ^ block2.repr };
        }

        /// Encrypt a block with a round key.
        pub fn encrypt(block: Block, round_key: Block) Block {
            return .{
                .repr = if (has_avx) asm (
                    \\ vaesenc %[rk], %[in], %[out]
                    : [out] "=x" (-> Repr),
                    : [in] "x" (block.repr),
                      [rk] "x" (round_key.repr),
                ) else asm (
                    \\ aesenc %[rk], %[out]
                    : [out] "=x" (-> Repr),
                    : [in] "0" (block.repr),
                      [rk] "x" (round_key.repr),
                ),
            };
        }

        /// Encrypt a block with the last round key.
        pub fn encryptLast(block: Block, round_key: Block) Block {
            return .{
                .repr = if (has_avx) asm (
                    \\ vaesenclast %[rk], %[in], %[out]
                    : [out] "=x" (-> Repr),
                    : [in] "x" (block.repr),
                      [rk] "x" (round_key.repr),
                ) else asm (
                    \\ aesenclast %[rk], %[out]
                    : [out] "=x" (-> Repr),
                    : [in] "0" (block.repr),
                      [rk] "x" (round_key.repr),
                ),
            };
        }

        /// Decrypt a block with a round key.
        pub fn decrypt(block: Block, inv_round_key: Block) Block {
            return .{
                .repr = if (has_avx) asm (
                    \\ vaesdec %[rk], %[in], %[out]
                    : [out] "=x" (-> Repr),
                    : [in] "x" (block.repr),
                      [rk] "x" (inv_round_key.repr),
                ) else asm (
                    \\ aesdec %[rk], %[out]
                    : [out] "=x" (-> Repr),
                    : [in] "0" (block.repr),
                      [rk] "x" (inv_round_key.repr),
                ),
            };
        }

        /// Decrypt a block with the last round key.
        pub fn decryptLast(block: Block, inv_round_key: Block) Block {
            return .{
                .repr = if (has_avx) asm (
                    \\ vaesdeclast %[rk], %[in], %[out]
                    : [out] "=x" (-> Repr),
                    : [in] "x" (block.repr),
                      [rk] "x" (inv_round_key.repr),
                ) else asm (
                    \\ aesdeclast %[rk], %[out]
                    : [out] "=x" (-> Repr),
                    : [in] "0" (block.repr),
                      [rk] "x" (inv_round_key.repr),
                ),
            };
        }

        /// Perform operations on multiple blocks in parallel.
        pub const parallel = struct {
            const cpu = std.Target.x86.cpu;

            /// The recommended number of AES encryption/decryption to perform in parallel for the chosen implementation.
            pub const optimal_parallel_blocks = switch (builtin.cpu.model) {
                &cpu.westmere, &cpu.goldmont => 3,
                &cpu.cannonlake, &cpu.skylake, &cpu.skylake_avx512, &cpu.tremont, &cpu.goldmont_plus, &cpu.cascadelake => 4,
                &cpu.icelake_client, &cpu.icelake_server, &cpu.tigerlake, &cpu.rocketlake, &cpu.alderlake => 6,
                &cpu.haswell, &cpu.broadwell => 7,
                &cpu.sandybridge, &cpu.ivybridge => 8,
                &cpu.znver1, &cpu.znver2, &cpu.znver3, &cpu.znver4 => 8,
                else => 8,
            };

            /// Decrypt multiple blocks in parallel with the same round key.
            pub fn decryptWide(comptime count: usize, blocks: [count]Block, round_key: Block) [count]Block {
                var out: [count]Block = undefined;
                inline for (&out, blocks) |*o, b| o.* = b.decrypt(round_key);
                return out;
            }

            /// Decrypt multiple blocks in parallel with the same last round key.
            pub fn decryptLastWide(comptime count: usize, blocks: [count]Block, round_key: Block) [count]Block {
                var out: [count]Block = undefined;
                inline for (&out, blocks) |*o, b| o.* = b.decryptLast(round_key);
                return out;
            }
        };
    };

    const KeySchedule = struct {
        const rounds = aesni.Aes256.rounds;
        const Repr = Block.Repr;

        round_keys: [rounds + 1]Block,

        fn drc(comptime second: bool, comptime rc: u8, t: Repr, tx: Repr) Repr {
            var s: Repr = undefined;
            var ts: Repr = undefined;
            if (!has_avx) return asm (
                \\ aeskeygenassist %[rc], %[t], %[s]
                \\ movdqa  %[tx], %[r]
                \\ movdqa  %[tx], %[ts]
                \\ pslldq  $4, %[ts]
                \\ pxor    %[ts], %[r]
                \\ movdqa  %[r], %[ts]
                \\ pslldq  $8, %[ts]
                \\ pxor    %[ts], %[r]
                \\ pshufd  %[mask], %[s], %[ts]
                \\ pxor    %[ts], %[r]
                : [r] "=&x" (-> Repr),
                  [s] "=&x" (s),
                  [ts] "=&x" (ts),
                : [rc] "n" (rc),
                  [t] "x" (t),
                  [tx] "x" (tx),
                  [mask] "n" (@as(u8, if (second) 0xaa else 0xff)),
            );
            return asm (
                \\ vaeskeygenassist %[rc], %[t], %[s]
                \\ vpslldq $4, %[tx], %[ts]
                \\ vpxor   %[ts], %[tx], %[r]
                \\ vpslldq $8, %[r], %[ts]
                \\ vpxor   %[ts], %[r], %[r]
                \\ vpshufd %[mask], %[s], %[ts]
                \\ vpxor   %[ts], %[r], %[r]
                : [r] "=&x" (-> Repr),
                  [s] "=&x" (s),
                  [ts] "=&x" (ts),
                : [rc] "n" (rc),
                  [t] "x" (t),
                  [tx] "x" (tx),
                  [mask] "n" (@as(u8, if (second) 0xaa else 0xff)),
            );
        }

        fn expand256(t1: *Block, t2: *Block) KeySchedule {
            var round_keys: [15]Block = undefined;
            const rcs = [_]u8{ 1, 2, 4, 8, 16, 32 };
            round_keys[0] = t1.*;
            inline for (rcs, 0..) |rc, round| {
                round_keys[round * 2 + 1] = t2.*;
                t1.repr = drc(false, rc, t2.repr, t1.repr);
                round_keys[round * 2 + 2] = t1.*;
                t2.repr = drc(true, rc, t1.repr, t2.repr);
            }
            round_keys[rcs.len * 2 + 1] = t2.*;
            t1.repr = drc(false, 64, t2.repr, t1.repr);
            round_keys[rcs.len * 2 + 2] = t1.*;
            return .{ .round_keys = round_keys };
        }

        /// Invert the key schedule.
        fn invert(key_schedule: KeySchedule) KeySchedule {
            const round_keys = &key_schedule.round_keys;
            var inv_round_keys: [rounds + 1]Block = undefined;
            inv_round_keys[0] = round_keys[rounds];
            inline for (1..rounds) |i| {
                inv_round_keys[i] = .{
                    .repr = if (has_avx) asm (
                        \\ vaesimc %[rk], %[inv_rk]
                        : [inv_rk] "=x" (-> Repr),
                        : [rk] "x" (round_keys[rounds - i].repr),
                    ) else asm (
                        \\ aesimc %[rk], %[inv_rk]
                        : [inv_rk] "=x" (-> Repr),
                        : [rk] "x" (round_keys[rounds - i].repr),
                    ),
                };
            }
            inv_round_keys[rounds] = round_keys[0];
            return .{ .round_keys = inv_round_keys };
        }
    };

    /// A context to perform encryption using the standard AES key schedule.
    pub fn AesEncryptCtx(comptime Aes: type) type {
        comptime std.lang.assert(Aes == aesni.Aes256);
        const rounds = Aes.rounds;

        return struct {
            const Self = @This();
            pub const block = Aes.block;
            pub const block_length = block.block_length;
            key_schedule: KeySchedule,

            /// Create a new encryption context with the given key.
            pub fn init(key: [Aes.key_bits / 8]u8) Self {
                var t1 = Block.fromBytes(key[0..16]);
                var t2 = Block.fromBytes(key[16..32]);
                return .{ .key_schedule = KeySchedule.expand256(&t1, &t2) };
            }

            /// Encrypt a single block.
            pub fn encrypt(ctx: Self, dst: *[16]u8, src: *const [16]u8) void {
                const round_keys = ctx.key_schedule.round_keys;
                var t = Block.fromBytes(src).xorBlocks(round_keys[0]);
                inline for (1..rounds) |i| t = t.encrypt(round_keys[i]);
                t = t.encryptLast(round_keys[rounds]);
                dst.* = t.toBytes();
            }
        };
    }

    /// A context to perform decryption using the standard AES key schedule.
    pub fn AesDecryptCtx(comptime Aes: type) type {
        comptime std.lang.assert(Aes == aesni.Aes256);
        const rounds = Aes.rounds;

        return struct {
            const Self = @This();
            pub const block = Aes.block;
            pub const block_length = block.block_length;
            key_schedule: KeySchedule,

            /// Create a decryption context from an existing encryption context.
            pub fn initFromEnc(ctx: aesni.AesEncryptCtx(Aes)) Self {
                return .{ .key_schedule = ctx.key_schedule.invert() };
            }

            /// Create a new decryption context with the given key.
            pub fn init(key: [Aes.key_bits / 8]u8) Self {
                return initFromEnc(.init(key));
            }

            /// Decrypt a single block.
            pub fn decrypt(ctx: Self, dst: *[16]u8, src: *const [16]u8) void {
                const inv_round_keys = ctx.key_schedule.round_keys;
                var t = Block.fromBytes(src).xorBlocks(inv_round_keys[0]);
                inline for (1..rounds) |i| t = t.decrypt(inv_round_keys[i]);
                t = t.decryptLast(inv_round_keys[rounds]);
                dst.* = t.toBytes();
            }

            /// Decrypt multiple blocks, possibly leveraging parallelization.
            pub fn decryptWide(ctx: Self, comptime count: usize, dst: *[16 * count]u8, src: *const [16 * count]u8) void {
                const inv_round_keys = ctx.key_schedule.round_keys;
                var ts: [count]Block = undefined;
                inline for (&ts, 0..) |*t, j| t.* = Block.fromBytes(src[16 * j ..][0..16]).xorBlocks(inv_round_keys[0]);
                inline for (1..rounds) |i| ts = Block.parallel.decryptWide(count, ts, inv_round_keys[i]);
                ts = Block.parallel.decryptLastWide(count, ts, inv_round_keys[rounds]);
                inline for (ts, 0..) |t, j| dst[16 * j ..][0..16].* = t.toBytes();
            }
        };
    }

    /// AES-256 with the standard key schedule.
    pub const Aes256 = struct {
        pub const key_bits: usize = 256;
        pub const rounds = ((key_bits - 64) / 32 + 8);
        // zlinter-disable-next-line declaration_naming - std's block modes read `block`, as std/crypto/aes/aesni.zig names it
        pub const block = Block;

        /// Create a new context for encryption.
        pub fn initEnc(key: [key_bits / 8]u8) aesni.AesEncryptCtx(aesni.Aes256) {
            return .init(key);
        }

        /// Create a new context for decryption.
        pub fn initDec(key: [key_bits / 8]u8) aesni.AesDecryptCtx(aesni.Aes256) {
            return .init(key);
        }
    };
};

const testing = std.testing;

test "AES-256 encrypts and decrypts as FIPS 197, appendix C.3, says" {
    var key: [32]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = @intCast(i);
    var plaintext: [16]u8 = undefined;
    for (&plaintext, 0..) |*b, i| b.* = @intCast(i * 0x11);
    var expected: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, "8ea2b7ca516745bfeafc49904b496089");

    var ciphertext: [16]u8 = undefined;
    Aes256.initEnc(key).encrypt(&ciphertext, &plaintext);
    try testing.expectEqualSlices(u8, &expected, &ciphertext);
    var decrypted: [16]u8 = undefined;
    Aes256.initDec(key).decrypt(&decrypted, &ciphertext);
    try testing.expectEqualSlices(u8, &plaintext, &decrypted);

    var wide: [32]u8 = ciphertext ++ ciphertext;
    Aes256.initDec(key).decryptWide(2, &wide, &wide);
    try testing.expectEqualSlices(u8, &(plaintext ++ plaintext), &wide);
}
