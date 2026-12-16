//! Ed25519 (RFC 8032) over the 64-byte expanded secret keys that libolm
//! stores: public keys, signatures and their verification, on
//! `edwards.zig`.
//!
//! Signing takes the steps of std's private `Signer`
//! (std/crypto/25519/ed25519.zig) with `edwards.mulBase`'s table.
//! Verification accepts what ed25519-dalek's `verify_strict`, which
//! vodozemac calls, accepts, and refuses the rest: a scalar s that is not
//! canonical, a public key that is not canonical, not on the curve or of
//! small order, an R of small order, and an R that is not the encoding of
//! [s]B − [k]A. Since R is compared with the encoding of a point that the
//! multiplication computed, which is canonical and on the curve, it needs
//! no decoding of its own, and it is of small order exactly when it is one
//! of the eight canonical encodings of such points.
//!
//! std's `Signature.verifyStrict` refuses only the two of those eight
//! whose x is zero, so it accepts what the owner of a key with a part of
//! small order can sign with an R of order 4 or 8, which dalek refuses.
//! dalek accepts a public key whose y is not canonical and that is not of
//! small order, which this refuses, as std does; no one can sign for such
//! a key, since no one knows its discrete logarithm.

const std = @import("std");
const builtin = @import("builtin");
const Sha512 = std.crypto.hash.sha2.Sha512;
const StdEdwards25519 = std.crypto.ecc.Edwards25519;
const scalar = StdEdwards25519.scalar;
const edwards = @import("edwards.zig");
const Edwards25519 = edwards.Edwards25519;
const Fe = @import("field.zig").Fe;
const stack = @import("stack.zig");

/// How many bytes of stack below their caller `signInner` and
/// `publicKeyInner` may write, which `sign` and `publicKey` overwrite after
/// them (`stack.zig`), so that no nonce outlives a signature: std's
/// `scalar.reduce64` and `scalar.mulAdd` leave it in their frames, and with
/// the signature it gives the secret scalar, and `edwards.mulBase` leaves
/// the multiples its scalar's digits selected. The test "signing and making
/// a public key burn the stack they reach" measures the depth in each
/// optimize mode and on each build of the kernel. On 2026-12-15, on each
/// build for x86-64 and for the native processor, the deepest was
/// `signInner`'s: 148,113 bytes in Debug, 3,168 in ReleaseSafe, 3,064 in
/// ReleaseFast and 3,440 in ReleaseSmall.
const burn_length = switch (builtin.mode) {
    .debug => 192 * 1024,
    .safe => 4096,
    .fast => 4096,
    .small => 5 * 1024,
};

/// The public key of a clamped scalar, or of one reduced modulo the order.
/// The scalar comes by pointer, as `sign`'s key does, so that no frame
/// above the stack that `stack.burn` overwrites holds a copy of it, as a
/// safe build's frame holds an array passed by value.
pub fn publicKey(secret_scalar: *const [32]u8) [32]u8 {
    return stack.callThenBurn(burn_length, publicKeyInner, .{secret_scalar});
}

fn publicKeyInner(secret_scalar: *const [32]u8) [32]u8 {
    return edwards.mulBase(secret_scalar.*).toBytes();
}

/// Signs `msg` with the expanded `secret_key`, the clamped scalar then the
/// prefix of each nonce, deterministically, as RFC 8032 and libolm do.
pub fn sign(secret_key: *const [64]u8, public_key: [32]u8, msg: []const u8) [64]u8 {
    return stack.callThenBurn(burn_length, signInner, .{ secret_key, &public_key, msg });
}

fn signInner(secret_key: *const [64]u8, public_key: *const [32]u8, msg: []const u8) [64]u8 {
    var h = Sha512.init(.{});
    h.update(secret_key[32..64]);
    h.update(msg);
    var nonce64: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &nonce64);
    h.final(&nonce64);
    var nonce = scalar.reduce64(nonce64);
    defer std.crypto.secureZero(u8, &nonce);

    const r = edwards.mulBase(nonce).toBytes();

    h = Sha512.init(.{});
    h.update(&r);
    h.update(public_key);
    h.update(msg);
    var hram64: [64]u8 = undefined;
    h.final(&hram64);
    const hram = scalar.reduce64(hram64);

    const s = scalar.mulAdd(hram, secret_key[0..32].*, nonce);
    return r ++ s;
}

pub const VerifyError = error{SignatureVerificationFailed};

/// The canonical encodings of the eight points of small order: the
/// identity, the point of order 2, and those of orders 4 and 8.
const small_order_encodings = [8][32]u8{
    .{ 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
    .{ 0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f },
    .{ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
    .{ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80 },
    .{ 0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a },
    .{ 0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa },
    .{ 0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05 },
    .{ 0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85 },
};

/// Whether `r`, an R that verification compares with the encoding of a
/// point it computed, names a point of small order, which dalek's
/// `verify_strict` refuses as R, as std's `rejectLowOrder` refuses such a
/// point.
fn isSmallOrder(r: *const [32]u8) bool {
    for (&small_order_encodings) |encoding| {
        if (std.mem.eql(u8, &encoding, r)) return true;
    }
    return false;
}

/// A public key decoded for verification: −A, which the verification
/// adds, after checking that A is canonical, on the curve and not of
/// small order, as std's `Signature.verifyStrict` checks it. Its layout is
/// fixed, so that a caller can keep it as `decoded_length` bytes.
pub const PublicKey = extern struct {
    bytes: [32]u8,
    neg_a: Edwards25519,

    pub const decoded_length = @sizeOf(PublicKey);

    pub fn fromBytes(bytes: [32]u8) VerifyError!PublicKey {
        StdEdwards25519.rejectNonCanonical(bytes) catch return error.SignatureVerificationFailed;
        const a = Edwards25519.fromBytes(bytes) catch return error.SignatureVerificationFailed;
        // std refuses a key whose x is zero, then one whose fourfold has an
        // x of zero, which with it are the eight points of small order.
        if (a.x.isZero() or a.dbl().dbl().x.isZero()) return error.SignatureVerificationFailed;
        return .{ .bytes = bytes, .neg_a = a.neg() };
    }
};

/// Checks `signature` over `msg` under `public_key` *IN VARIABLE TIME*:
/// everything it reads is public.
pub fn verify(public_key: [32]u8, msg: []const u8, signature: [64]u8) VerifyError!void {
    return verifyWithKey(try .fromBytes(public_key), msg, signature);
}

/// Decodes `public_key` for `verifyDecoded`.
pub fn decode(public_key: [32]u8) VerifyError![PublicKey.decoded_length]u8 {
    return std.mem.toBytes(try PublicKey.fromBytes(public_key));
}

/// `verify` with a key that `decode` gave.
pub fn verifyDecoded(public_key: *const [PublicKey.decoded_length]u8, msg: []const u8, signature: [64]u8) VerifyError!void {
    return verifyWithKey(std.mem.bytesToValue(PublicKey, public_key), msg, signature);
}

/// `verify` with the public key decoded already.
pub fn verifyWithKey(public_key: PublicKey, msg: []const u8, signature: [64]u8) VerifyError!void {
    const r = signature[0..32];
    const s = signature[32..64].*;
    scalar.rejectNonCanonical(s) catch return error.SignatureVerificationFailed;
    if (isSmallOrder(r)) return error.SignatureVerificationFailed;
    const hram = challenge(r, &public_key.bytes, msg);
    const expected_r = edwards.mulDoubleBaseVartime(hram, public_key.neg_a, s);
    if (!std.mem.eql(u8, &expected_r.toBytesPublic(), r)) return error.SignatureVerificationFailed;
}

/// k = SHA-512(R ‖ A ‖ M) reduced modulo the group's order.
fn challenge(r: *const [32]u8, public_key: *const [32]u8, msg: []const u8) [32]u8 {
    var h = Sha512.init(.{});
    h.update(r);
    h.update(public_key);
    h.update(msg);
    var hram64: [64]u8 = undefined;
    h.final(&hram64);
    return scalar.reduce64(hram64);
}

/// A public key prepared for checking a batch of signatures: its bytes,
/// and the comb of −A that `edwards.mulDoubleBaseComb` reads, so that each
/// signature costs additions and four doublings where `verifyWithKey`
/// doubles 253 times. The comb costs about as much to build as two
/// signatures cost to check one by one, so it pays from the third on. Its
/// layout is fixed, so that a caller can keep it as `batch_key_bytes`.
pub const BatchKey = extern struct {
    bytes: [32]u8,
    neg_a: edwards.Comb,

    /// Prepares `public_key` in place, as the comb is 24 KiB.
    pub fn init(key: *BatchKey, public_key: PublicKey) void {
        key.bytes = public_key.bytes;
        key.neg_a.init(public_key.neg_a);
    }
};

/// How many signatures `verifyBatchWithKey` normalizes with one inversion.
const chunk_length = 64;

/// Checks each signature of a batch under one key *IN VARIABLE TIME*, and
/// sets `valid[i]` to whether `signatures[i]` over `msgs[i]` holds. It
/// accepts and refuses exactly what `verifyWithKey` does, one by one: it
/// refuses an R of small order, computes the same point [s]B − [k]A for
/// each signature, and compares its encoding with R. Only the way
/// differs: the comb, and one inversion for each 64 points by Montgomery's
/// trick.
///
/// std's `Ed25519.verifyBatch` (std/crypto/25519/ed25519.zig) checks one
/// random combination of all the signatures' equations instead, which
/// costs less but cannot say which signature failed, and accepts a
/// signature whose R its signer moved by a point of small order, as the
/// cofactored equation it checks allows; a strict check, as vodozemac's,
/// refuses it. This one says which, and agrees with the strict check on
/// every input.
pub fn verifyBatchWithKey(key: *const BatchKey, msgs: []const []const u8, signatures: []const *const [64]u8, valid: []bool) void {
    std.lang.assert(msgs.len == signatures.len);
    std.lang.assert(msgs.len == valid.len);
    var start: usize = 0;
    while (start < msgs.len) : (start += chunk_length) {
        const end = @min(msgs.len, start + chunk_length);
        verifyChunk(key, msgs[start..end], signatures[start..end], valid[start..end]);
    }
}

fn verifyChunk(key: *const BatchKey, msgs: []const []const u8, signatures: []const *const [64]u8, valid: []bool) void {
    var points: [chunk_length]edwards.Projective = undefined;
    var products: [chunk_length]Fe = undefined;
    const n = msgs.len;
    for (msgs, signatures, valid, points[0..n]) |msg, signature, *ok, *point| {
        const s = signature[32..64].*;
        const is_canonical = if (scalar.rejectNonCanonical(s)) |_| true else |_| false;
        if (is_canonical and !isSmallOrder(signature[0..32])) {
            const hram = challenge(signature[0..32], &key.bytes, msg);
            point.* = edwards.mulDoubleBaseComb(hram, &key.neg_a, s).toProjective();
            ok.* = true;
        } else {
            point.* = .identityElement;
            ok.* = false;
        }
    }
    var product = Fe.one;
    for (points[0..n], products[0..n]) |p, *partial| {
        partial.* = product;
        product = product.mul(p.z);
    }
    var inverse = product.invertPublic();
    var k = n;
    while (k > 0) {
        k -= 1;
        const p = points[k];
        const z_inverse = inverse.mul(products[k]);
        inverse = inverse.mul(p.z);
        if (!valid[k]) continue;
        var encoded = p.y.mul(z_inverse).toBytes();
        encoded[31] ^= @as(u8, @intFromBool(p.x.mul(z_inverse).isNegative())) << 7;
        valid[k] = std.mem.eql(u8, &encoded, signatures[k][0..32]);
    }
}

/// `BatchKey` as bytes, for callers outside the kernel, as
/// `hmac.state_bytes` keeps a MAC's state.
pub const batch_key_bytes = struct {
    pub const length = @sizeOf(BatchKey);
    pub const alignment = @alignOf(BatchKey);

    /// Prepares the key that `decode` gave.
    pub fn init(key: *align(alignment) [length]u8, public_key: *const [PublicKey.decoded_length]u8) void {
        std.mem.bytesAsValue(BatchKey, key).init(std.mem.bytesToValue(PublicKey, public_key));
    }

    pub fn verify(key: *align(alignment) const [length]u8, msgs: []const []const u8, signatures: []const *const [64]u8, valid: []bool) void {
        verifyBatchWithKey(std.mem.bytesAsValue(BatchKey, key), msgs, signatures, valid);
    }
};

const testing = std.testing;
const Ed25519 = std.crypto.sign.Ed25519;

fn hexToBytes(comptime hex: []const u8) [hex.len / 2]u8 {
    var bytes: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, hex) catch unreachable;
    return bytes;
}

/// std's `verifyStrict`, which gives the kernel's verdict on every input
/// but a signature with an R of order 4 or 8 that holds, which only the
/// owner of a key with a part of small order can make.
fn stdVerify(public_key: [32]u8, msg: []const u8, signature: [64]u8) bool {
    const pk = Ed25519.PublicKey.fromBytes(public_key) catch return false;
    Ed25519.Signature.fromBytes(signature).verifyStrict(msg, pk) catch return false;
    return true;
}

fn expectSameVerdict(public_key: [32]u8, msg: []const u8, signature: [64]u8) !void {
    const theirs = stdVerify(public_key, msg, signature);
    const ours = if (verify(public_key, msg, signature)) |_| true else |_| false;
    try testing.expectEqual(theirs, ours);
}

test "signatures match std's, and verification agrees with std's verifyStrict" {
    var prng: std.Random.DefaultPrng = .init(0x8032);
    const random = prng.random();
    for (0..32) |round| {
        var seed: [32]u8 = undefined;
        random.bytes(&seed);
        const theirs = try Ed25519.KeyPair.generateDeterministic(seed);
        var expanded: [64]u8 = undefined;
        Sha512.hash(&seed, &expanded, .{});
        scalar.clamp(expanded[0..32]);
        const public_key = publicKey(expanded[0..32]);
        try testing.expectEqualSlices(u8, &theirs.public_key.toBytes(), &public_key);

        var msg: [100]u8 = undefined;
        random.bytes(&msg);
        const msg_len = round * 3;
        const signature = sign(&expanded, public_key, msg[0..msg_len]);
        try testing.expectEqualSlices(u8, &(try theirs.sign(msg[0..msg_len], null)).toBytes(), &signature);
        try verify(public_key, msg[0..msg_len], signature);

        // Each bit of the signature changed, in the first rounds, and the
        // message.
        if (round < 4) for (0..512) |bit| {
            var changed = signature;
            changed[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
            try expectSameVerdict(public_key, msg[0..msg_len], changed);
            try testing.expectError(error.SignatureVerificationFailed, verify(public_key, msg[0..msg_len], changed));
        };
        if (msg_len > 0) {
            var changed = msg;
            changed[random.uintLessThan(usize, msg_len)] ^= 1;
            try testing.expectError(error.SignatureVerificationFailed, verify(public_key, changed[0..msg_len], signature));
        }
        // s plus the group's order, which a lax verifier accepts.
        const s_plus_l = std.mem.readInt(u256, signature[32..64], .little) + scalar.field_order;
        var malleable = signature;
        std.mem.writeInt(u256, malleable[32..64], s_plus_l, .little);
        try expectSameVerdict(public_key, msg[0..msg_len], malleable);
    }
}

test "verification refuses what std's refuses: small orders and encodings out of range" {
    // The eight points of small order, canonical and not, as keys and as R.
    const small_order = [_][32]u8{
        hexToBytes("0100000000000000000000000000000000000000000000000000000000000000"),
        hexToBytes("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hexToBytes("0000000000000000000000000000000000000000000000000000000000000080"),
        hexToBytes("0000000000000000000000000000000000000000000000000000000000000000"),
        hexToBytes("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        hexToBytes("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
        hexToBytes("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
        hexToBytes("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
        hexToBytes("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hexToBytes("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hexToBytes("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    };
    var prng: std.Random.DefaultPrng = .init(0x5a11);
    const random = prng.random();
    var seed: [32]u8 = undefined;
    random.bytes(&seed);
    const kp = try Ed25519.KeyPair.generateDeterministic(seed);
    const signature = (try kp.sign("message", null)).toBytes();
    for (small_order) |point| {
        try expectSameVerdict(point, "message", signature);
        var with_r = signature;
        with_r[0..32].* = point;
        try expectSameVerdict(kp.public_key.toBytes(), "message", with_r);
        try expectSameVerdict(point, "message", with_r);
        // s = 0 with a small-order key and R: [0]B − [k]A is small too.
        with_r[32..64].* = @splat(0);
        try expectSameVerdict(point, "message", with_r);
    }
    // Keys and Rs at random: almost none are on the curve, half of those
    // that are have a sign bit the other way.
    for (0..200) |_| {
        var bytes: [32]u8 = undefined;
        random.bytes(&bytes);
        try expectSameVerdict(bytes, "message", signature);
        var with_r = signature;
        with_r[0..32].* = bytes;
        try expectSameVerdict(kp.public_key.toBytes(), "message", with_r);
    }
}

/// The verdicts of `verifyBatchWithKey` on `signatures`, against those of
/// `verifyWithKey` one by one.
fn expectBatchAgrees(public_key: [32]u8, msgs: []const []const u8, signatures: []const [64]u8) !void {
    const key = PublicKey.fromBytes(public_key) catch {
        // A key that `verify` refuses fails every signature; a batch never
        // gets one, since its caller decodes the key first.
        for (msgs, signatures) |msg, signature| try testing.expectError(error.SignatureVerificationFailed, verify(public_key, msg, signature));
        return;
    };
    const batch_key: *BatchKey = try testing.allocator.create(BatchKey);
    defer testing.allocator.destroy(batch_key);
    batch_key.init(key);
    var pointers: [200]*const [64]u8 = undefined;
    var valid: [200]bool = undefined;
    for (pointers[0..signatures.len], signatures) |*pointer, *signature| pointer.* = signature;
    verifyBatchWithKey(batch_key, msgs, pointers[0..signatures.len], valid[0..signatures.len]);
    for (msgs, signatures, valid[0..signatures.len]) |msg, signature, ok| {
        const single = if (verifyWithKey(key, msg, signature)) |_| true else |_| false;
        try testing.expectEqual(single, ok);
        try testing.expectEqual(stdVerify(public_key, msg, signature), ok);
    }
}

test "a batch accepts and refuses each signature as verifyWithKey and std's verifyStrict do" {
    var prng: std.Random.DefaultPrng = .init(0xba7c4);
    const random = prng.random();
    var seed: [32]u8 = undefined;
    random.bytes(&seed);
    var expanded: [64]u8 = undefined;
    Sha512.hash(&seed, &expanded, .{});
    scalar.clamp(expanded[0..32]);
    const public_key = publicKey(expanded[0..32]);

    // 150 messages, so that the batch spans three chunks, each signed, and
    // then spoiled in one way or another at random.
    var texts: [150][40]u8 = undefined;
    var msgs: [150][]const u8 = undefined;
    var signatures: [150][64]u8 = undefined;
    for (&texts, &msgs, &signatures, 0..) |*text, *msg, *signature, i| {
        random.bytes(text);
        msg.* = text[0 .. i % 41];
        signature.* = sign(&expanded, public_key, msg.*);
    }
    try expectBatchAgrees(public_key, &msgs, &signatures);
    for (&signatures, 0..) |*signature, i| switch (random.uintLessThan(u8, 6)) {
        0 => {}, // left as it is
        1 => { // one bit changed
            const bit = random.uintLessThan(usize, 512);
            signature[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        },
        2 => { // s plus the group's order, which is not canonical
            const s_plus_l = std.mem.readInt(u256, signature[32..64], .little) + scalar.field_order;
            std.mem.writeInt(u256, signature[32..64], s_plus_l, .little);
        },
        3 => signature[0..32].* = @splat(0), // R not on the curve
        4 => { // R the identity, with s = 0
            signature[0..32].* = hexToBytes("0100000000000000000000000000000000000000000000000000000000000000");
            signature[32..64].* = @splat(0);
        },
        5 => texts[i][0] ^= 1, // the message changed, or none to change
        else => unreachable,
    };
    try expectBatchAgrees(public_key, &msgs, &signatures);
}

test "a batch of one, two and none agrees, with each signature spoiled in turn" {
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x33));
    const public_key = kp.public_key.toBytes();
    const msgs = [_][]const u8{ "first", "second" };
    const good = [_][64]u8{ (try kp.sign(msgs[0], null)).toBytes(), (try kp.sign(msgs[1], null)).toBytes() };
    try expectBatchAgrees(public_key, msgs[0..0], good[0..0]);
    try expectBatchAgrees(public_key, msgs[0..1], good[0..1]);
    try expectBatchAgrees(public_key, &msgs, &good);
    for (0..512) |bit| {
        var spoiled = good;
        spoiled[bit % 2][bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        try expectBatchAgrees(public_key, &msgs, &spoiled);
    }
}

test "the encodings of small order are the eight canonical encodings of points whose eightfold is the identity" {
    for (small_order_encodings, 0..) |encoding, i| {
        try StdEdwards25519.rejectNonCanonical(encoding);
        const p = try StdEdwards25519.fromBytes(encoding);
        try testing.expectError(error.WeakPublicKey, p.rejectLowOrder());
        const eightfold = p.clearCofactor();
        try testing.expect(eightfold.x.isZero() and eightfold.y.equivalent(eightfold.z));
        for (small_order_encodings[0..i]) |before| try testing.expect(!std.mem.eql(u8, &before, &encoding));
    }
}

test "an R of small order is refused, one by one and in a batch, as vodozemac refuses it" {
    // Signatures that the owner of a key with a part of order 8, aB + T,
    // can make, from `craft` in `.audit/probes/crypto-review/ed25519/probe.zig`,
    // with vodozemac 0.12.0's verdict on each, which is ed25519-dalek's
    // `verify_strict`: an R of small order, [S]B − [k]A = −[k]T, which
    // vodozemac refuses and std's `verifyStrict` accepts unless x is zero;
    // an R with a part of small order that the equation without the
    // cofactor holds for; and an R of prime order, which holds only when
    // [k]T is the identity.
    const mixed_order_key = hexToBytes("70800703461b8dcbf9a4a6661ef74b8f946a38ccda26da8f3a8a8f5fcd945766");
    const mixed_order_cases = [_]struct { msg: []const u8, signature: [64]u8, is_valid: bool }{
        .{ .msg = "taming-2-2-1", .signature = hexToBytes("0000000000000000000000000000000000000000000000000000000000000000dada7190bfe9476adc8e57e688494821c317b0d59335e16eeaf0ffe8d2b02b02"), .is_valid = false },
        .{ .msg = "taming-2-3-26", .signature = hexToBytes("0000000000000000000000000000000000000000000000000000000000000080f05d09e6fe2a0f8684bae912896f04e43c1c10ef0db057d38be4f5540658e902"), .is_valid = false },
        .{ .msg = "taming-2-4-0", .signature = hexToBytes("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a176c97f22c7412f27d41cd353f20f9e523f8aec8c6d38e5c21c0dabec03d690a"), .is_valid = false },
        .{ .msg = "taming-2-5-0", .signature = hexToBytes("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa5e41e617d1a9946338d110a1b70756b644dccb12c67fe1c33d439a6161511004"), .is_valid = false },
        .{ .msg = "taming-2-6-0", .signature = hexToBytes("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05f41d51adef7fd97207317d8c58061fcb7f63569b9dd1ae745c9d4d683a45ff03"), .is_valid = false },
        .{ .msg = "taming-2-7-7", .signature = hexToBytes("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc852e5a7647b7616c114639bce0c3465117b58c6dcc2ae9d5d31e54d59a3efdd20d"), .is_valid = false },
        .{ .msg = "taming-3-1-2", .signature = hexToBytes("d6abb15d1aff06fd8e8e1a25f5dd79f84c729218561dda2200aaa582ddc9075342c4d437dc1e7ff36a9c69fdefaf8f1e62c0c60c78873b09fd216377b7b1310f"), .is_valid = true },
        .{ .msg = "taming-5-0", .signature = hexToBytes("17544ea2e500f9027171e5da0a228607b38d6de7a9e225ddff555a7d2236f8acbf0a47af120cd88acc62e08ac5d40b73a51142b7f05277a17fc60a1d5c057502"), .is_valid = false },
        .{ .msg = "taming-5-2", .signature = hexToBytes("17544ea2e500f9027171e5da0a228607b38d6de7a9e225ddff555a7d2236f8ac9b9a4619403a8e97ef65bc92e0d5be417b43233f26f05bdfc4a01ff429a32f04"), .is_valid = true },
    };
    const key = try PublicKey.fromBytes(mixed_order_key);
    const batch_key: *BatchKey = try testing.allocator.create(BatchKey);
    defer testing.allocator.destroy(batch_key);
    batch_key.init(key);
    var msgs: [mixed_order_cases.len][]const u8 = undefined;
    var signatures: [mixed_order_cases.len]*const [64]u8 = undefined;
    var valid: [mixed_order_cases.len]bool = undefined;
    for (&mixed_order_cases, &msgs, &signatures) |*case, *msg, *signature| {
        msg.* = case.msg;
        signature.* = &case.signature;
    }
    verifyBatchWithKey(batch_key, &msgs, &signatures, &valid);
    for (mixed_order_cases, valid) |case, is_valid_in_batch| {
        const is_valid = if (verify(mixed_order_key, case.msg, case.signature)) |_| true else |_| false;
        try testing.expectEqual(case.is_valid, is_valid);
        try testing.expectEqual(case.is_valid, is_valid_in_batch);
    }
}

test "RFC 8032, test 1 and test 3" {
    const sig1 = hexToBytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    const pk1 = hexToBytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    try verify(pk1, "", sig1);
    const sig3 = hexToBytes("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
    const pk3 = hexToBytes("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    try verify(pk3, &hexToBytes("af82"), sig3);
    try testing.expectError(error.SignatureVerificationFailed, verify(pk3, "af83", sig3));
}

/// The stack pointer of the function this is inlined into, below which
/// the functions it calls keep their frames, read as std/Thread.zig reads
/// a segment register.
inline fn stackPointer() usize {
    return asm volatile ("movq %%rsp, %[sp]"
        : [sp] "=r" (-> usize),
    );
}

/// How much of the stack below a test's frame it reads: more than three
/// times what signing writes in a debug build, whose frames hold every
/// temporary, and over a hundred times what it writes in a release build.
const window_length = 512 * 1024;

/// The `window_length` bytes below `sp`, through a volatile pointer, so
/// that the test reads and clears them from its own frame: a function
/// called to do it would cover the top of them with its own frame.
inline fn stackBelow(sp: usize) *volatile [window_length]u8 {
    return @ptrFromInt(sp - window_length);
}

fn expectNoCopy(saved: []const u8, secrets: []const []const u8) !void {
    for (secrets) |secret| try testing.expect(std.mem.find(u8, saved, secret) == null);
}

test "signing and making a public key leave no copy of a secret on the stack" {
    if (@import("builtin").cpu.arch != .x86_64) return error.SkipZigTest;
    const saved = try testing.allocator.create([window_length]u8);
    defer testing.allocator.destroy(saved);
    var expanded: [64]u8 = undefined;
    Sha512.hash("a key whose nonce must not outlive its signature", &expanded, .{});
    scalar.clamp(expanded[0..32]);
    const msg = "a message to sign";
    var nonce64: [64]u8 = undefined;
    var h = Sha512.init(.{});
    h.update(expanded[32..64]);
    h.update(msg);
    h.final(&nonce64);
    // The nonce as SHA-512's state holds it, in words of the machine's
    // order, and reduced: with the signature, any copy of it gives the
    // secret scalar.
    var nonce_state: [64]u8 = undefined;
    for (0..8) |i| std.mem.writeInt(u64, nonce_state[8 * i ..][0..8], std.mem.readInt(u64, nonce64[8 * i ..][0..8], .big), .native);
    const nonce = scalar.reduce64(nonce64);
    const public_key = publicKey(expanded[0..32]);

    const sp = stackPointer();
    for (stackBelow(sp)) |*byte| byte.* = 0;
    const signature = sign(&expanded, public_key, msg);
    for (saved, stackBelow(sp)) |*to, from| to.* = from;
    std.mem.doNotOptimizeAway(&signature);
    try expectNoCopy(saved, &.{ expanded[0..32], expanded[32..64], &nonce64, &nonce_state, &nonce });

    for (stackBelow(sp)) |*byte| byte.* = 0;
    const again = publicKey(expanded[0..32]);
    for (saved, stackBelow(sp)) |*to, from| to.* = from;
    std.mem.doNotOptimizeAway(&again);
    try expectNoCopy(saved, &.{expanded[0..32]});
}

test "signing and making a public key burn the stack they reach" {
    var expanded: [64]u8 = undefined;
    Sha512.hash("a key whose nonce must not outlive its signature", &expanded, .{});
    scalar.clamp(expanded[0..32]);
    const public_key = publicKey(expanded[0..32]);
    try stack.expectWithin(burn_length, signInner, .{ &expanded, &public_key, "a message to sign" });
    try stack.expectWithin(burn_length, publicKeyInner, .{expanded[0..32]});
}
