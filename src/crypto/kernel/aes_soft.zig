//! AES-256 in software and in constant time, for a build of the kernel
//! whose processor has no AES instructions: std's software AES
//! (std/crypto/aes/soft.zig) as it runs when std protects it, cut to
//! AES-256 and to its bitsliced blocks (`aes_bitsliced.zig`).
//!
//! std chooses that protection by the root module's
//! `std.options.side_channels_mitigations`, which a program that imports
//! olm sets for itself. Even under the default, `.medium`, std reads a
//! table at an address made from the key while it sets a key up: its key
//! expansion takes the S-box from `sbox_lookup`, which, with the 128-byte
//! cache line std assumes on x86-64 and AArch64, is one read of the whole
//! S-box at the key's index, and `AesDecryptCtx.initFromEnc` inverts the
//! expanded key with the S-box and the decryption tables, although the
//! protected decryption reads only the packed forward keys.
//!
//! So this copy departs from std in these places, and nowhere else:
//!
//! - It is always protected, whatever the root module's options: blocks go
//!   through the bitsliced rounds, and std's table rounds and unprotected
//!   paths are left out.
//! - `KeySchedule.expandKey` takes SubWord from `subWord`, which runs the
//!   bitsliced S-box's circuit over the four bytes of the word, where std
//!   reads `sbox_key_schedule` through `sbox_lookup`.
//! - The contexts hold only the packed keys, which is all the bitsliced
//!   rounds read, and `AesDecryptCtx.initFromEnc` copies them, where std
//!   also keeps the expanded key and inverts it.
//! - AES-128, `BlockVec`, `xor` and `xorWide` are left out, since nothing
//!   in the kernel uses them.

const std = @import("std");
const mem = std.mem;
const bitsliced = @import("aes_bitsliced.zig");

/// A single AES block.
pub const Block = struct {
    const Repr = [4]u32;

    pub const block_length: usize = 16;

    /// Internal representation of a block.
    repr: Repr align(16),

    /// Convert a byte sequence into an internal representation.
    pub fn fromBytes(bytes: *const [16]u8) Block {
        const s0 = mem.readInt(u32, bytes[0..4], .little);
        const s1 = mem.readInt(u32, bytes[4..8], .little);
        const s2 = mem.readInt(u32, bytes[8..12], .little);
        const s3 = mem.readInt(u32, bytes[12..16], .little);
        return Block{ .repr = Repr{ s0, s1, s2, s3 } };
    }

    /// Convert the internal representation of a block into a byte sequence.
    pub fn toBytes(block: Block) [16]u8 {
        var bytes: [16]u8 = undefined;
        mem.writeInt(u32, bytes[0..4], block.repr[0], .little);
        mem.writeInt(u32, bytes[4..8], block.repr[1], .little);
        mem.writeInt(u32, bytes[8..12], block.repr[2], .little);
        mem.writeInt(u32, bytes[12..16], block.repr[3], .little);
        return bytes;
    }

    /// Perform operations on multiple blocks in parallel.
    pub const parallel = struct {
        /// The recommended number of AES encryption/decryption to perform in parallel for the chosen implementation.
        pub const optimal_parallel_blocks = bitsliced.width;
    };
};

fn KeySchedule(comptime Aes: type) type {
    comptime std.lang.assert(Aes.rounds == 14);
    const key_length = Aes.key_bits / 8;
    const rounds = Aes.rounds;

    return struct {
        const Self = @This();
        const words_in_key = key_length / 4;

        round_keys: [rounds + 1]Block,

        // Key expansion algorithm. See FIPS-197, Figure 11.
        fn expandKey(key: [key_length]u8) Self {
            var round_keys: [rounds + 1]Block = undefined;
            comptime var i: usize = 0;
            inline while (i < words_in_key) : (i += 1) {
                round_keys[i / 4].repr[i % 4] = mem.readInt(u32, key[4 * i ..][0..4], .big);
            }
            inline while (i < round_keys.len * 4) : (i += 1) {
                var t = round_keys[(i - 1) / 4].repr[(i - 1) % 4];
                if (i % words_in_key == 0) {
                    t = subWord(std.math.rotl(u32, t, 8)) ^ (@as(u32, powx[i / words_in_key - 1]) << 24);
                } else if (words_in_key > 6 and i % words_in_key == 4) {
                    t = subWord(t);
                }
                round_keys[i / 4].repr[i % 4] = round_keys[(i - words_in_key) / 4].repr[(i - words_in_key) % 4] ^ t;
            }
            i = 0;
            inline while (i < round_keys.len * 4) : (i += 1) {
                round_keys[i / 4].repr[i % 4] = @byteSwap(round_keys[i / 4].repr[i % 4]);
            }
            return Self{ .round_keys = round_keys };
        }
    };
}

/// The S-box applied to each byte of `w`, what std's `subw` takes from
/// `sbox_lookup`, computed by the circuit of the bitsliced S-box, so that
/// no address depends on `w`. The circuit works on each bit of its eight
/// bit planes alike, so plane `j` holds bit `j` of each of the four bytes
/// at that byte's lowest bit, and the four go through it at once.
fn subWord(w: u32) u32 {
    const Batch = bitsliced.Batch(1);
    const low_bits: u32 = 0x01010101;
    var planes: Batch.Bitsliced = @splat(0);
    inline for (0..8) |j| planes[4 * (7 - j)] = (w >> j) & low_bits;
    Batch.sbox(&planes);
    var out: u32 = 0;
    inline for (0..8) |j| out |= (planes[4 * (7 - j)] & low_bits) << j;
    return out;
}

/// Packed forward round keys for the bitsliced implementation
fn PackedKeys(comptime rounds: usize) type {
    return [rounds + 1]bitsliced.State;
}

/// Bitsliced operation over `count` blocks
fn bitslicedOperation(
    comptime rounds: usize,
    comptime operation: enum { encrypt, decrypt },
    keys: *const [rounds + 1]bitsliced.State,
    comptime count: usize,
    dst: *[16 * count]u8,
    src: *const [16 * count]u8,
) void {
    const w = bitsliced.width;
    const chunks = (count + w - 1) / w;
    inline for (0..chunks) |c| {
        const off: usize = c * w;
        const n: usize = @min(w, count - off);
        const lo = off * 16;
        const hi = lo + n * 16;
        var buf: [w * 16]u8 = undefined;
        @memcpy(buf[0 .. n * 16], src[lo..hi]);
        @memset(buf[n * 16 ..], 0);
        if (operation == .decrypt) {
            bitsliced.Wide.decrypt(rounds, keys, &buf);
        } else {
            bitsliced.Wide.encrypt(rounds, keys, &buf);
        }
        @memcpy(dst[lo..hi], buf[0 .. n * 16]);
    }
}

/// A context to perform encryption using the standard AES key schedule.
pub fn AesEncryptCtx(comptime Aes: type) type {
    comptime std.lang.assert(Aes == Aes256);
    const rounds = Aes.rounds;

    return struct {
        const Self = @This();
        pub const block = Aes.block;
        pub const block_length = block.block_length;
        packed_keys: PackedKeys(rounds),

        /// Create a new encryption context with the given key.
        pub fn init(key: [Aes.key_bits / 8]u8) Self {
            const key_schedule = KeySchedule(Aes).expandKey(key);
            return Self{ .packed_keys = bitsliced.Wide.packKeys(key_schedule.round_keys[0..]) };
        }

        /// Encrypt a single block.
        pub fn encrypt(ctx: Self, dst: *[16]u8, src: *const [16]u8) void {
            ctx.encryptWide(1, dst, src);
        }

        /// Encrypt multiple blocks, possibly leveraging parallelization.
        pub fn encryptWide(ctx: Self, comptime count: usize, dst: *[16 * count]u8, src: *const [16 * count]u8) void {
            bitslicedOperation(rounds, .encrypt, &ctx.packed_keys, count, dst, src);
        }
    };
}

/// A context to perform decryption using the standard AES key schedule.
pub fn AesDecryptCtx(comptime Aes: type) type {
    comptime std.lang.assert(Aes == Aes256);
    const rounds = Aes.rounds;

    return struct {
        const Self = @This();
        pub const block = Aes.block;
        pub const block_length = block.block_length;
        packed_keys: PackedKeys(rounds),

        /// Create a decryption context from an existing encryption context.
        pub fn initFromEnc(ctx: AesEncryptCtx(Aes)) Self {
            return Self{ .packed_keys = ctx.packed_keys };
        }

        /// Create a new decryption context with the given key.
        pub fn init(key: [Aes.key_bits / 8]u8) Self {
            const enc_ctx = AesEncryptCtx(Aes).init(key);
            return initFromEnc(enc_ctx);
        }

        /// Decrypt a single block.
        pub fn decrypt(ctx: Self, dst: *[16]u8, src: *const [16]u8) void {
            ctx.decryptWide(1, dst, src);
        }

        /// Decrypt multiple blocks, possibly leveraging parallelization.
        pub fn decryptWide(ctx: Self, comptime count: usize, dst: *[16 * count]u8, src: *const [16 * count]u8) void {
            bitslicedOperation(rounds, .decrypt, &ctx.packed_keys, count, dst, src);
        }
    };
}

/// AES-256 with the standard key schedule.
pub const Aes256 = struct {
    pub const key_bits: usize = 256;
    pub const rounds = ((key_bits - 64) / 32 + 8);
    // zlinter-disable-next-line declaration_naming - std's block modes read `block`, as std/crypto/aes/soft.zig names it
    pub const block = Block;

    /// Create a new context for encryption.
    pub fn initEnc(key: [key_bits / 8]u8) AesEncryptCtx(Aes256) {
        return AesEncryptCtx(Aes256).init(key);
    }

    /// Create a new context for decryption.
    pub fn initDec(key: [key_bits / 8]u8) AesDecryptCtx(Aes256) {
        return AesDecryptCtx(Aes256).init(key);
    }
};

// constants

// Rijndael's irreducible polynomial.
const poly: u9 = (1 << 8) | (1 << 4) | (1 << 3) | (1 << 1) | (1 << 0); // x⁸ + x⁴ + x³ + x + 1

// Powers of x mod poly in GF(2).
const powx = init: {
    var array: [16]u8 = undefined;

    var value = 1;
    for (&array) |*power| {
        power.* = value;
        value = mul(value, 2);
    }

    break :init array;
};

// Multiply a and b as GF(2) polynomials modulo poly. Only `powx` and the
// tests call it, while compiling: it branches on its operands.
fn mul(a: u8, b: u8) u8 {
    @setEvalBranchQuota(30000);

    var i: u8 = a;
    var j: u9 = b;
    var s: u9 = 0;

    while (i > 0) : (i >>= 1) {
        if (i & 1 != 0) {
            s ^= j;
        }

        j *= 2;
        if (j & 0x100 != 0) {
            j ^= poly;
        }
    }

    return @as(u8, @truncate(s));
}

const testing = std.testing;

/// FIPS 197's S-box, as std's `generateSbox` makes it.
const reference_sbox = sbox: {
    @setEvalBranchQuota(100_000);
    var sbox: [256]u8 = undefined;
    var p: u8 = 1;
    var q: u8 = 1;
    for (sbox) |_| {
        p = mul(p, 3);
        q = mul(q, 0xf6); // divide by 3
        var value: u8 = q ^ 0x63;
        value ^= std.math.rotl(u8, q, 1);
        value ^= std.math.rotl(u8, q, 2);
        value ^= std.math.rotl(u8, q, 3);
        value ^= std.math.rotl(u8, q, 4);
        sbox[p] = value;
    }
    sbox[0x00] = 0x63;
    break :sbox sbox;
};

test "subWord is FIPS 197's S-box on every byte of the word" {
    try testing.expectEqual(0x63, reference_sbox[0x00]);
    try testing.expectEqual(0xed, reference_sbox[0x53]);
    for (0..256) |x| {
        const b: u8 = @intCast(x);
        const s: u32 = reference_sbox[b];
        // The byte at each place of the word, with a different byte beside
        // it, so that a mix-up of the places shows.
        const others: u32 = 0x5a_3c_f0_0f;
        inline for (0..4) |place| {
            const shift: u5 = 8 * place;
            const mask = @as(u32, 0xff) << shift;
            const w = (others & ~mask) | (@as(u32, b) << shift);
            var expected: u32 = 0;
            inline for (0..4) |k| {
                const kshift: u5 = 8 * k;
                expected |= @as(u32, reference_sbox[@as(u8, @truncate(w >> kshift))]) << kshift;
            }
            try testing.expectEqual(expected, subWord(w));
            try testing.expectEqual(s, (subWord(w) & mask) >> shift);
        }
    }
}

test "AES-256 encrypts and decrypts as FIPS 197, appendix C.3, says, and as std's AES" {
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

    // More blocks than a batch holds, under keys whose schedules reach
    // every byte of the S-box, against std's AES.
    var prng: std.Random.DefaultPrng = .init(0xae5);
    const random = prng.random();
    for (0..64) |_| {
        random.bytes(&key);
        const ours_enc = Aes256.initEnc(key);
        const ours_dec = Aes256.initDec(key);
        const theirs = std.crypto.core.aes.Aes256.initEnc(key);
        const count = 2 * bitsliced.width + 1;
        var blocks: [16 * count]u8 = undefined;
        random.bytes(&blocks);
        var want: [16 * count]u8 = undefined;
        for (0..count) |j| theirs.encrypt(want[16 * j ..][0..16], blocks[16 * j ..][0..16]);
        var got: [16 * count]u8 = undefined;
        ours_enc.encryptWide(count, &got, &blocks);
        try testing.expectEqualSlices(u8, &want, &got);
        ours_dec.decryptWide(count, &got, &got);
        try testing.expectEqualSlices(u8, &blocks, &got);
    }
}
