//! libolm's pickle format, so that an account or a session that a program
//! stored with libolm opens here, and the reverse.
//!
//! A pickle is a version number and the object's fields, written as libolm
//! writes them: integers of 32 bits big-endian, booleans and small counts as
//! one byte, keys as their raw bytes, lists as a count of 32 bits and their
//! items. It is then encrypted with the cipher in `cipher.zig` under keys
//! derived from the caller's pickle key with the info "Pickle", followed by
//! the MAC, and encoded in base64.
//!
//! `Writer` and `Reader` work over caller buffers, as `std.Io.Writer.fixed`
//! and `std.Io.Reader.fixed` do, and never allocate. They only move bytes
//! between an object and its pickle, and leave the stack to the call that
//! seals or opens the pickle.
//!
//! `seal` and `open` are generic over who overwrites the stack after them
//! (`crypto/stack.zig`'s `Clearing`), as `cipher.zig` is: olm exports
//! `With(.callee)`, whose calls each overwrite it, and its own pickles
//! call `With(.caller)`, whose calls leave that to the public call that
//! makes them.

const std = @import("std");
const stack = @import("crypto/stack.zig");
const base64 = @import("base64.zig").With(.caller);
const cipher = @import("cipher.zig").With(.caller);
const json = @import("pickle/json.zig");

// zlinter-disable-next-line declaration_naming - a namespace naming itself, as std/mem.zig does with `const mem = @This();`
const pickling = @This();

/// The format with `clearing`. Its calls are inline, so that with
/// `.callee` no frame of theirs holds a key above the stack they clear.
/// Every instance shares one `Writer` and one `Reader`, so that an
/// object's `writePickle` takes the writer of any.
pub fn With(comptime clearing: stack.Clearing) type {
    return struct {
        pub const Error = pickling.Error;
        pub const DecryptError = pickling.DecryptError;
        pub const Writer = pickling.Writer;
        pub const Reader = pickling.Reader;
        pub const Base64Mode = pickling.Base64Mode;
        pub const encodedLength = pickling.encodedLength;
        pub const rawOffset = pickling.rawOffset;

        /// vodozemac's pickle format: JSON, sealed as libolm's is, which
        /// each object's `pickleJson` writes and `unpickleJson` reads.
        pub const json = struct {
            /// The length of the key that seals a pickle in vodozemac's
            /// format.
            pub const key_length = pickling.json.key_length;
        };

        /// Encrypts the `raw_length` bytes of pickle at
        /// `rawOffset(raw_length)` in `buffer`, MACs them and encodes the
        /// result in place. Returns the pickle, which fills
        /// `encodedLength(raw_length)` bytes from the start of `buffer`.
        pub inline fn seal(key: []const u8, buffer: []u8, raw_length: usize) []u8 {
            return stack.call(clearing, .symmetric, sealInner, .{ key, buffer, raw_length });
        }

        /// Decodes, authenticates and decrypts a pickle in place, and
        /// returns the raw pickle, which starts at the start of `buffer`.
        pub inline fn open(key: []const u8, buffer: []u8, mode: pickling.Base64Mode) pickling.DecryptError![]u8 {
            return stack.call(clearing, .symmetric, openInner, .{ key, buffer, mode });
        }
    };
}

const Error = error{
    /// The pickle ended early or holds a value no object can have.
    CorruptedPickle,
    /// The pickle is of a version this library does not read.
    UnknownPickleVersion,
    /// The pickle decoded fully but bytes were left over.
    PickleExtraData,
};

const DecryptError = error{
    /// The pickle is not base64 of a length any pickle has.
    InvalidBase64,
    /// The MAC did not match: the key is wrong or the pickle was changed.
    AuthenticationFailed,
};

/// Writes the fields of a pickle into a buffer known to be large enough.
const Writer = struct {
    buffer: []u8,
    end: usize = 0,

    pub fn fixed(buffer: []u8) Writer {
        return .{ .buffer = buffer };
    }

    pub fn writeU32(w: *Writer, value: u32) void {
        std.mem.writeInt(u32, w.buffer[w.end..][0..4], value, .big);
        w.end += 4;
    }

    pub fn writeU8(w: *Writer, value: u8) void {
        w.buffer[w.end] = value;
        w.end += 1;
    }

    pub fn writeBool(w: *Writer, value: bool) void {
        w.writeU8(@intFromBool(value));
    }

    pub fn writeBytes(w: *Writer, bytes: []const u8) void {
        @memcpy(w.buffer[w.end..][0..bytes.len], bytes);
        w.end += bytes.len;
    }

    pub fn written(w: *const Writer) []u8 {
        return w.buffer[0..w.end];
    }
};

/// Reads the fields of a decrypted pickle.
const Reader = struct {
    bytes: []const u8,
    seek: usize = 0,

    pub fn fixed(bytes: []const u8) Reader {
        return .{ .bytes = bytes };
    }

    pub fn readU32(r: *Reader) Error!u32 {
        const b = try r.take(4);
        return std.mem.readInt(u32, b[0..4], .big);
    }

    pub fn readU8(r: *Reader) Error!u8 {
        return (try r.take(1))[0];
    }

    /// A boolean as libolm reads one: any byte but zero is true.
    pub fn readBool(r: *Reader) Error!bool {
        return try r.readU8() != 0;
    }

    pub fn readArray(r: *Reader, comptime n: usize) Error![n]u8 {
        return (try r.take(n))[0..n].*;
    }

    pub fn take(r: *Reader, n: usize) Error![]const u8 {
        if (r.bytes.len - r.seek < n) return error.CorruptedPickle;
        defer r.seek += n;
        return r.bytes[r.seek..][0..n];
    }

    pub fn isAtEnd(r: *const Reader) bool {
        return r.seek == r.bytes.len;
    }

    /// Fails with `PickleExtraData` unless every byte was read.
    pub fn finish(r: *const Reader) Error!void {
        if (!r.isAtEnd()) return error.PickleExtraData;
    }
};

/// The length of the encrypted, encoded pickle of `raw_length` bytes.
fn encodedLength(raw_length: usize) usize {
    return base64.encodedLength(cipher.ciphertextLength(raw_length) + cipher.mac_length);
}

/// Where in a buffer of `encodedLength(raw_length)` bytes to write the raw
/// pickle, so that `encrypt` can then work in place, as libolm's
/// `_olm_enc_output_pos` says.
fn rawOffset(raw_length: usize) usize {
    const sealed = cipher.ciphertextLength(raw_length) + cipher.mac_length;
    return base64.encodedLength(sealed) - sealed;
}

fn sealInner(key: []const u8, buffer: []u8, raw_length: usize) []u8 {
    const ciphertext_length = cipher.ciphertextLength(raw_length);
    const sealed_length = ciphertext_length + cipher.mac_length;
    const offset = rawOffset(raw_length);
    const sealed = buffer[offset..][0..sealed_length];
    var keys: cipher.Keys = .derive(key, cipher.info.pickle);
    defer keys.deinit();
    keys.encrypt(sealed[0..ciphertext_length], sealed[0..raw_length]);
    sealed[ciphertext_length..][0..cipher.mac_length].* = keys.authenticate(sealed[0..ciphertext_length]);
    return base64.encode(buffer, sealed);
}

/// How a pickle's base64 is decoded: strictly for Zig callers, or as
/// libolm decodes it, for the C API.
const Base64Mode = enum { strict, lax };

fn openInner(key: []const u8, buffer: []u8, mode: Base64Mode) DecryptError![]u8 {
    const sealed = switch (mode) {
        .strict => base64.decode(buffer, buffer) catch return error.InvalidBase64,
        .lax => base64.decodeLax(buffer, buffer) catch return error.InvalidBase64,
    };
    // libolm subtracts the MAC's length from whatever decoded, so a pickle
    // shorter than a MAC cannot open; nor can one that fills no block.
    if (sealed.len < cipher.mac_length) return error.AuthenticationFailed;
    const ciphertext = sealed[0 .. sealed.len - cipher.mac_length];
    var keys: cipher.Keys = .derive(key, cipher.info.pickle);
    defer keys.deinit();
    var is_authentic = keys.isAuthentic(ciphertext, sealed[ciphertext.len..][0..cipher.mac_length]);
    // The caller learns whether the MAC matched, so it is no secret.
    std.crypto.timing_safe.declassify(&is_authentic);
    if (!is_authentic) return error.AuthenticationFailed;
    const n = keys.decrypt(buffer, ciphertext) catch return error.AuthenticationFailed;
    return buffer[0..n];
}

test {
    _ = json;
}

/// The calls as olm exports them, which the tests check.
const exported = With(.callee);

test "a pickle seals and opens in place" {
    const raw = "the fields of some account";
    var buffer: [encodedLength(raw.len)]u8 = undefined;
    @memcpy(buffer[rawOffset(raw.len)..][0..raw.len], raw);
    const pickled = exported.seal("secret_key", &buffer, raw.len);
    try std.testing.expectEqual(buffer.len, pickled.len);
    var copy = buffer;
    try std.testing.expectEqualStrings(raw, try exported.open("secret_key", &copy, .strict));
    copy = buffer;
    try std.testing.expectError(error.AuthenticationFailed, exported.open("wrong", &copy, .strict));
    copy = buffer;
    try std.testing.expectEqualStrings(raw, try exported.open("secret_key", &copy, .lax));
}

test "sealing and opening stay within the stack they overwrite" {
    const raw = "the fields of some account";
    var buffer: [encodedLength(raw.len)]u8 = undefined;
    @memcpy(buffer[rawOffset(raw.len)..][0..raw.len], raw);
    try stack.expectWithinRestoring(.symmetric, sealInner, .{ "secret_key", &buffer, raw.len }, &buffer);
    _ = sealInner("secret_key", &buffer, raw.len);
    try stack.expectWithinRestoring(.symmetric, openInner, .{ "secret_key", &buffer, .strict }, &buffer);
}
