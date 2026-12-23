//! vodozemac's pickle format, which matrix-rust-sdk's stores hold: JSON as
//! serde_json writes it, sealed as libolm seals its pickles (`../pickle.zig`)
//! under a key of 32 bytes.
//!
//! serde writes a struct's fields in their order, with no space, a byte
//! array as an array of decimal numbers, a map keyed by number as an object
//! whose keys are the numbers in decimal, and an enum by its variant's
//! name. Each type that vodozemac pickles mirrors its pickle as a struct of
//! the types here, which `std.json` writes and parses: each type here gives
//! itself `jsonStringify` and `jsonParse`, as `std.json.ArrayHashMap` does in
//! `std/json/hashmap.zig`.
//!
//! The pickle is written into the caller's buffer, and parsed with the
//! caller's allocator, as `std.json.parseFromSliceLeaky` takes one, for the
//! scanner's nesting, the items of each `List` and the entries of each
//! `IdMap`: a fixed buffer on the caller's stack, so that nothing is
//! allocated on the heap.
//!
//! serde writes each byte of a secret as a decimal number of one to three
//! digits, so the length of the JSON, and where each byte's digits fall in
//! it, depend on the secret. vodozemac's pickles have this leak too, and no
//! writer of the format can avoid it. `Bytes` makes and reads the digits by
//! arithmetic, and declassifies how many there are of each byte, which the
//! length shows anyway; nothing else of a byte steers a branch or a table
//! index, and the constant-time check (`tests/ctgrind.zig`) holds it to
//! that. It reads the digits from the scanner's input itself, since the
//! scanner branches on whether a number's first digit is `0`, which would
//! show which bytes are zero.

const std = @import("std");
const pickling = @import("../pickle.zig").With(.caller);
const base64 = @import("../base64.zig").With(.caller);
const message = @import("../message.zig");
const ed25519 = @import("../crypto/ed25519.zig").With(.caller);

const Stringify = std.json.Stringify;
const Scanner = std.json.Scanner;
const ParseOptions = std.json.ParseOptions;
const ParseError = std.json.ParseError(Scanner);

/// The length of the key a pickle is sealed under, as vodozemac's
/// `encrypt(&[u8; 32])` takes it.
pub const key_length = 32;

pub const Error = error{
    /// The JSON is malformed, or holds a value no object can have.
    CorruptedPickle,
};

pub const UnpickleError = Error || pickling.DecryptError;

/// The length of the sealed pickle of `value`, a mirror of some object's
/// pickle.
pub fn pickledLength(value: anytype) usize {
    return pickling.encodedLength(jsonLength(value));
}

/// Writes `value` as JSON, sealed under `key`, into `out`, and returns the
/// pickle, which starts at the start of `out`. On `error.NoSpaceLeft`,
/// `out` holds nothing of the JSON.
pub fn pickle(value: anytype, key: *const [key_length]u8, out: []u8) error{NoSpaceLeft}![]u8 {
    // `seal` wants the JSON at an offset that its length sets, so it is
    // written at the start and then moved, where writing it twice, once to
    // count it, would cost as much again.
    var w: std.Io.Writer = .fixed(out);
    Stringify.value(value, .{}, &w) catch {
        std.crypto.secureZero(u8, out);
        return error.NoSpaceLeft;
    };
    const raw_length = w.end;
    if (out.len < pickling.encodedLength(raw_length)) {
        std.crypto.secureZero(u8, out[0..raw_length]);
        return error.NoSpaceLeft;
    }
    std.mem.copyBackwards(u8, out[pickling.rawOffset(raw_length)..][0..raw_length], out[0..raw_length]);
    // `seal` writes its base64 over the whole of `out[0..encodedLength]`,
    // where the JSON was.
    return pickling.seal(key, out, raw_length);
}

/// Opens a pickle sealed under `key`, decrypting `pickled` in place, and
/// parses its JSON as `T` with `allocator`, as `parse` does. The result,
/// and what `allocator` holds, hold the pickle's secrets; the caller zeroes
/// them.
pub fn unpickle(comptime T: type, allocator: std.mem.Allocator, key: *const [key_length]u8, pickled: []u8) UnpickleError!T {
    // vodozemac decodes base64 with or without its padding, and writes it
    // without.
    const unpadded = pickled[0..(base64.trimPadding(pickled) catch return error.InvalidBase64).len];
    const raw = try pickling.open(key, unpadded, .strict);
    defer std.crypto.secureZero(u8, raw);
    return parse(T, allocator, raw);
}

/// How many bytes the scanner's nesting takes of the allocator that `parse`
/// is given: it keeps one bit for each level of nesting, in a list whose
/// first growth takes a cache line, and a pickle has a few levels.
pub const nesting_length = 512;

/// Parses `raw`, the JSON of a pickle, as `T`, as `std.json.parseFromSliceLeaky`
/// does: `allocator` holds the scanner's nesting, `nesting_length` bytes,
/// and the items of each `List` and the entries of each `IdMap` in `T`, and
/// the caller frees it all at once. A fixed buffer too small for them fails
/// as `CorruptedPickle`.
pub fn parse(comptime T: type, allocator: std.mem.Allocator, raw: []const u8) Error!T {
    // serde ignores fields it does not know, and so does the parse.
    return std.json.parseFromSliceLeaky(T, allocator, raw, .{
        .ignore_unknown_fields = true,
    }) catch return error.CorruptedPickle;
}

/// Writes `value` as JSON into `out`, for tests and for callers that seal
/// the JSON themselves.
pub fn write(value: anytype, out: *std.Io.Writer) std.Io.Writer.Error!void {
    return Stringify.value(value, .{}, out);
}

fn jsonLength(value: anytype) usize {
    var buffer: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var counter: std.Io.Writer.Discarding = .init(&buffer);
    Stringify.value(value, .{}, &counter.writer) catch unreachable;
    return @intCast(counter.fullCount());
}

/// A byte array as serde writes one: a JSON array of decimal numbers.
pub fn Bytes(comptime length: usize) type {
    return struct {
        bytes: [length]u8,

        /// Writes the array as one raw value, as minified JSON has it, so
        /// that a byte costs a few stores rather than a value's round
        /// through `Stringify`.
        pub fn jsonStringify(b: @This(), jw: *Stringify) Stringify.Error!void {
            var text: [2 + 4 * length]u8 = undefined;
            defer std.crypto.secureZero(u8, &text);
            text[0] = '[';
            var end: usize = 1;
            for (b.bytes) |byte| end += writeDecimal(text[end..][0..4], byte);
            // The comma after the last byte closes the array.
            if (length == 0) end += 1;
            text[end - 1] = ']';
            try jw.beginWriteRaw();
            try jw.writer.writeAll(text[0..end]);
            jw.endWriteRaw();
        }

        /// Reads the array as serde_json writes it from the scanner's input,
        /// and anything else through the scanner. This departs from how
        /// `std.json` types parse themselves, through `next` alone: no
        /// other code in std reads the scanner's `input` and `cursor`. The
        /// scanner reads a number's first digit by a branch on whether it
        /// is `0` (`.number_leading_zero` in `std/json/Scanner.zig`), so a
        /// byte read through `next` shows whether it is zero.
        pub fn jsonParse(_: std.mem.Allocator, source: *Scanner, _: ParseOptions) ParseError!@This() {
            if (try source.next() != .array_begin) return error.UnexpectedToken;
            var b: @This() = undefined;
            errdefer std.crypto.secureZero(u8, &b.bytes);
            // `next` leaves the cursor after the `[`, and the scanner
            // waiting for a value or the `]`. Moved to the `]`, it reads
            // that as it would after the last value.
            if (readMinified(source.input[source.cursor..], &b.bytes)) |end| {
                source.cursor += end;
            } else {
                for (&b.bytes) |*byte| byte.* = try readByte(source);
            }
            if (try source.next() != .array_end) return error.LengthMismatch;
            return b;
        }
    };
}

/// Writes `byte` in decimal, with no leading zero, and a comma after it,
/// into `out`, and returns how many of its four bytes that took. The
/// digits come from division by constants, which compiles to
/// multiplication, the count from comparisons, which compile to flags, and
/// the leading zeros go by a shift, so no branch and no table index depends
/// on the byte. The count is declassified: it shows in the output's length,
/// and where the next byte goes depends on it.
fn writeDecimal(out: *[4]u8, byte: u8) usize {
    var count = 1 + @as(usize, @intFromBool(byte >= 10)) + @intFromBool(byte >= 100);
    std.crypto.timing_safe.declassify(&count);
    const word = @as(u32, '0' + byte / 100) | (@as(u32, '0' + (byte / 10) % 10) << 8) |
        (@as(u32, '0' + byte % 10) << 16) | (@as(u32, ',') << 24);
    std.mem.writeInt(u32, out, word >> @intCast(8 * (3 - count)), .little);
    return count + 1;
}

/// Reads the `out.len` bytes of a byte array from `text`, the JSON after
/// its `[`, when serde_json wrote it: each byte's digits with a comma after
/// them, and a `]` after the last. Returns the index of the `]` in `text`,
/// or null when `text` holds anything else, for the scanner to read.
///
/// It reads the digits by masks, as `std/crypto/codecs/base64_hex_ct.zig`
/// decodes, so that no branch and no table index depends on one. Each mask
/// comes from `std.crypto.timing_safe.mask`, which hides it from the
/// optimizer: a mask the optimizer could see is either 0 or all ones, and
/// it turned the check of a value above 255 back into a branch. The mask
/// is hidden unless the program sets std's `side_channels_mitigations` to
/// `.none`, the barrier that `isZero` in `crypto/kernel/field.zig` relies
/// on as well. How many digits a byte has is declassified, since the
/// JSON's length shows it, and where the next byte starts is found from
/// it. Whether the array was valid is declassified once, at the end.
fn readMinified(text: []const u8, out: []u8) ?usize {
    const mask = std.crypto.timing_safe.mask;
    var at: usize = 0;
    var invalid: u16 = 0;
    for (out, 1..) |*byte, n| {
        // The next three characters as digits, past the end of `text` as
        // a character that is none, and masks of which are digits.
        var digit: [3]u16 = undefined;
        var is_digit: [3]u16 = undefined;
        for (&digit, &is_digit, at..) |*d, *is, i| {
            const c = if (i < text.len) text[i] else 0;
            d.* = c -% '0';
            is.* = mask(u16, d.* < 10);
        }
        const two = is_digit[0] & is_digit[1];
        const three = two & is_digit[2];
        var count: usize = (is_digit[0] & 1) + (two & 1) + (three & 1);
        std.crypto.timing_safe.declassify(&count);
        const end = at + count;
        if (count == 0 or end >= text.len) return null;
        const one_digit = digit[0];
        const two_digits = one_digit * 10 + digit[1];
        const three_digits = two_digits * 10 + digit[2];
        const value = select(three, three_digits, select(two, two_digits, one_digit));
        // serde_json, as JSON, refuses a leading zero.
        invalid |= mask(u16, value > 255) | (two & mask(u16, one_digit == 0));
        invalid |= text[end] ^ @as(u8, if (n == out.len) ']' else ',');
        byte.* = @truncate(value);
        at = end + 1;
    }
    // Whether the array is serde's is no secret: every array in a pickle
    // that authenticated is.
    std.crypto.timing_safe.declassify(&invalid);
    if (invalid != 0) return null;
    return if (out.len == 0) 0 else at - 1;
}

/// `a` where `mask` is set, and `b` where it is clear, as
/// `std.crypto.timing_safe.select` chooses, from a mask rather than a
/// `Choice`.
fn select(mask: u16, a: u16, b: u16) u16 {
    return b ^ (mask & (a ^ b));
}

/// Reads a byte written in decimal, through the scanner, for an array that
/// `readMinified` does not read. Each digit is checked and added by
/// arithmetic, and the one branch is on whether the number was valid; the
/// scanner's own reading of the number branches on its first digit.
fn readByte(source: *Scanner) ParseError!u8 {
    const digits = switch (try source.next()) {
        .number => |digits| digits,
        else => return error.UnexpectedToken,
    };
    if (digits.len == 0 or digits.len > 3) return error.InvalidNumber;
    var value: u16 = 0;
    var invalid: u1 = 0;
    for (digits) |c| {
        const digit = c -% '0';
        invalid |= @intFromBool(digit > 9);
        value = value * 10 + digit;
    }
    invalid |= @intFromBool(value > 255);
    // serde_json, as JSON, refuses a leading zero.
    invalid |= @intFromBool(digits.len > 1) & @intFromBool(digits[0] == '0');
    // Whether the number is a byte is no secret: every number in a pickle
    // that authenticated is one.
    std.crypto.timing_safe.declassify(&invalid);
    if (invalid != 0) return error.InvalidNumber;
    return @truncate(value);
}

/// An unsigned integer as serde reads one: a JSON number of digits alone.
/// `std.json` also reads an integer from a string of digits, and from a
/// number with a fraction or an exponent whose value is whole, such as
/// `3.0` or `3e0` (`sliceToInt` in `std/json/static.zig`). serde refuses
/// both, and so does this.
pub fn Unsigned(comptime T: type) type {
    return struct {
        value: T,

        pub fn jsonStringify(n: @This(), jw: *Stringify) Stringify.Error!void {
            try jw.write(n.value);
        }

        pub fn jsonParse(_: std.mem.Allocator, source: *Scanner, _: ParseOptions) ParseError!@This() {
            return .{ .value = try innerParseUnsigned(T, source) };
        }
    };
}

/// Reads the next value of `source` as `Unsigned(T)` does, for a
/// `jsonParse` that reads an integer itself.
pub fn innerParseUnsigned(comptime T: type, source: *Scanner) ParseError!T {
    return switch (try source.next()) {
        .number => |digits| parseDigits(T, digits),
        else => error.UnexpectedToken,
    };
}

/// Reads `digits` as serde_json reads an unsigned integer, or a map's key
/// that stands for one: digits alone, with no leading zero.
fn parseDigits(comptime T: type, digits: []const u8) ParseError!T {
    if (digits.len == 0 or (digits.len > 1 and digits[0] == '0')) return error.InvalidNumber;
    for (digits) |c| if (!std.ascii.isDigit(c)) return error.InvalidNumber;
    return std.fmt.parseInt(T, digits, 10);
}

/// A session's `config`, which vodozemac writes as `{"version":"V1"}` and
/// takes to be version 1 when a pickle has none.
pub const SessionConfig = struct {
    version: Version,

    pub const v1: SessionConfig = .{ .version = .{ .version = .v1 } };

    pub fn of(version: message.Version) SessionConfig {
        return .{ .version = .{ .version = version } };
    }
};

/// A version as vodozemac's `Version` enum writes it: `"V1"` or `"V2"`.
pub const Version = struct {
    version: message.Version,

    pub fn jsonStringify(v: Version, jw: *Stringify) Stringify.Error!void {
        try jw.write(switch (v.version) {
            .v1 => "V1",
            .v2 => "V2",
        });
    }

    pub fn jsonParse(_: std.mem.Allocator, source: *Scanner, _: ParseOptions) ParseError!Version {
        const name = switch (try source.next()) {
            .string => |name| name,
            else => return error.UnexpectedToken,
        };
        if (std.mem.eql(u8, name, "V1")) return .{ .version = .v1 };
        if (std.mem.eql(u8, name, "V2")) return .{ .version = .v2 };
        return error.InvalidEnumTag;
    }
};

/// An Ed25519 secret as vodozemac's `SecretKeys` writes it: the 32-byte
/// seed of a key it made, `{"Normal":[...]}`, or the 64-byte expansion of a
/// key from libolm, which keeps no seed, `{"Expanded":[...]}`.
pub const SigningKey = union(enum) {
    normal: Bytes(ed25519.seed_length),
    expanded: Bytes(ed25519.secret_length),

    /// The seed of `key_pair`, or its expansion when it has no seed.
    pub fn of(key_pair: *const ed25519.KeyPair) SigningKey {
        if (key_pair.seed) |seed| return .{ .normal = .{ .bytes = seed } };
        return .{ .expanded = .{ .bytes = key_pair.secret_key } };
    }

    pub fn keyPair(key: *const SigningKey) ed25519.KeyPair {
        return switch (key.*) {
            .normal => |seed| ed25519.generateDeterministic(seed.bytes),
            .expanded => |expanded| ed25519.fromSecretKey(expanded.bytes),
        };
    }

    pub fn jsonStringify(key: SigningKey, jw: *Stringify) Stringify.Error!void {
        try jw.beginObject();
        switch (key) {
            .normal => |seed| {
                try jw.objectField("Normal");
                try jw.write(seed);
            },
            .expanded => |expanded| {
                try jw.objectField("Expanded");
                try jw.write(expanded);
            },
        }
        try jw.endObject();
    }

    pub fn jsonParse(allocator: std.mem.Allocator, source: *Scanner, options: ParseOptions) ParseError!SigningKey {
        if (try source.next() != .object_begin) return error.UnexpectedToken;
        const name = switch (try source.next()) {
            .string => |name| name,
            else => return error.UnexpectedToken,
        };
        const key: SigningKey = if (std.mem.eql(u8, name, "Normal"))
            .{ .normal = try Bytes(ed25519.seed_length).jsonParse(allocator, source, options) }
        else if (std.mem.eql(u8, name, "Expanded"))
            .{ .expanded = try Bytes(ed25519.secret_length).jsonParse(allocator, source, options) }
        else
            return error.InvalidEnumTag;
        if (try source.next() != .object_end) return error.UnexpectedToken;
        return key;
    }
};

/// A list of at most `capacity` items, as serde writes an `ArrayVec`: a
/// JSON array. Parsing refuses a longer one, as arrayvec does, and as
/// `std.json` refuses too many items for an array of fixed length
/// (`internalParseArray` in `std/json/static.zig`).
///
/// It wraps a `std.ArrayList`, as `std.json.ArrayHashMap` wraps a hash map
/// (`std/json/hashmap.zig`), whose items lie in a buffer of the caller's
/// (`initBuffer`) or, in a parsed list, of the parse's allocator, which
/// gives it room for `capacity` items. A list that held its items would be
/// copied with them at each level of the document as `std.json` returns
/// it, and a session's skipped keys, 8 KiB, made the parse 80 KiB deep.
pub fn List(comptime T: type, comptime capacity: usize) type {
    return struct {
        list: std.ArrayList(T),

        const Self = @This();

        /// An empty list whose items go in `buffer`, which holds no more
        /// than `capacity`, as `std.ArrayList.initBuffer` makes one.
        pub fn initBuffer(buffer: []T) Self {
            std.safety.assert(buffer.len <= capacity);
            return .{ .list = .initBuffer(buffer) };
        }

        pub fn jsonStringify(list: Self, jw: *Stringify) Stringify.Error!void {
            try jw.beginArray();
            for (list.list.items) |item| try jw.write(item);
            try jw.endArray();
        }

        pub fn jsonParse(allocator: std.mem.Allocator, source: *Scanner, options: ParseOptions) ParseError!Self {
            if (try source.next() != .array_begin) return error.UnexpectedToken;
            var list: Self = .initBuffer(try allocator.alloc(T, capacity));
            while (try source.peekNextTokenType() != .array_end) {
                if (list.list.items.len == capacity) return error.LengthMismatch;
                list.list.appendAssumeCapacity(try std.json.innerParse(T, allocator, source, options));
            }
            _ = try source.next();
            return list;
        }
    };
}

/// A map keyed by an ID, as serde writes a `BTreeMap<KeyId, V>`: an object
/// whose keys are the IDs in decimal, in rising order. It holds at most
/// `capacity` entries; parsing keeps those of the highest IDs, so that an
/// account from vodozemac, which may hold more one-time keys than ours,
/// keeps its newest.
///
/// It keeps its entries in a buffer, as a `List` keeps its items, and for
/// the same reason: the caller's (`initBuffer`) or, in a parsed map, the
/// parse's allocator's, which gives it room for `capacity` entries. An
/// account's two maps of one-time keys, 8 KiB, made the parse 92 KiB deep
/// when they held their entries.
pub fn IdMap(comptime V: type, comptime capacity: usize) type {
    return struct {
        entries: std.ArrayList(Entry),

        const Self = @This();

        pub const Entry = struct {
            id: u64,
            value: V,
        };

        /// An empty map whose entries go in `buffer`, which holds no more
        /// than `capacity`, as `std.ArrayList.initBuffer` makes a list.
        /// The map is full when `buffer` is.
        pub fn initBuffer(buffer: []Entry) Self {
            std.lang.assert(buffer.len <= capacity);
            return .{ .entries = .initBuffer(buffer) };
        }

        /// The value of the entry with `id`.
        pub fn get(map: *const Self, id: u64) ?*const V {
            const entries = map.entries.items;
            const i = std.sort.lowerBound(Entry, entries, id, orderId);
            if (i == entries.len or entries[i].id != id) return null;
            return &entries[i].value;
        }

        pub fn jsonStringify(map: Self, jw: *Stringify) Stringify.Error!void {
            try jw.beginObject();
            for (map.entries.items) |entry| {
                var digits: [20]u8 = undefined;
                try jw.objectField(std.mem.print(&digits, "{d}", .{entry.id}) catch unreachable);
                try jw.write(entry.value);
            }
            try jw.endObject();
        }

        pub fn jsonParse(allocator: std.mem.Allocator, source: *Scanner, options: ParseOptions) ParseError!Self {
            if (try source.next() != .object_begin) return error.UnexpectedToken;
            var map: Self = .initBuffer(try allocator.alloc(Entry, capacity));
            while (true) {
                const id = switch (try source.next()) {
                    .string => |digits| try parseDigits(u64, digits),
                    .object_end => return map,
                    else => return error.UnexpectedToken,
                };
                const value = try std.json.innerParse(V, allocator, source, options);
                map.put(id, value);
            }
        }

        /// Puts the entry in its place by ID, as a `BTreeMap` does, the
        /// later of two with one ID winning; when the map is full, the
        /// entry of the lowest ID drops out.
        pub fn put(map: *Self, id: u64, value: V) void {
            const entries = &map.entries;
            const i = std.sort.lowerBound(Entry, entries.items, id, orderId);
            if (i < entries.items.len and entries.items[i].id == id) {
                entries.items[i].value = value;
                return;
            }
            if (entries.items.len < entries.capacity) {
                entries.insertAssumeCapacity(i, .{ .id = id, .value = value });
                return;
            }
            if (i == 0) return;
            // Drop the lowest, and shift the lower ones down a place.
            std.mem.copyForwards(Entry, entries.items[0 .. i - 1], entries.items[1..i]);
            entries.items[i - 1] = .{ .id = id, .value = value };
        }

        fn orderId(id: u64, entry: Entry) std.math.Order {
            return std.math.order(id, entry.id);
        }
    };
}

test "a byte array is written as serde writes it, and read back" {
    var out: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    const b: Bytes(6) = .{ .bytes = .{ 0, 9, 10, 99, 100, 255 } };
    try write(b, &w);
    try std.testing.expectEqualStrings("[0,9,10,99,100,255]", w.buffered());
    try std.testing.expectEqualDeep(b, try parse(Bytes(6), std.testing.allocator, w.buffered()));
    try std.testing.expectEqualDeep(b, try parse(Bytes(6), std.testing.allocator, " [ 0 ,9, 10,99 ,100,255 ] "));
}

test "a byte array of the wrong length, or with no byte, is refused" {
    for ([_][]const u8{
        "[0,1,2,3,4]",      "[0,1,2,3,4,5,6]", "[0,1,2,3,4,256]", "[0,1,2,3,4,05]",
        "[0,1,2,3,4,-1]",   "[0,1,2,3,4,1.0]", "[0,1,2,3,4,1e2]", "[0,1,2,3,4,\"5\"]",
        "[0,1,2,3,4,1000]", "{}",              "[0,1,2,3,4,5]x",
    }) |bad| {
        try std.testing.expectError(error.CorruptedPickle, parse(Bytes(6), std.testing.allocator, bad));
    }
}

test "every byte is written in decimal and read back" {
    var b: Bytes(256) = undefined;
    for (&b.bytes, 0..) |*byte, i| byte.* = @intCast(i);
    var out: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    try write(b, &w);
    var expected: [1024]u8 = undefined;
    var e: std.Io.Writer = .fixed(&expected);
    try e.writeByte('[');
    for (0..256) |i| try e.print("{s}{d}", .{ if (i == 0) "" else ",", i });
    try e.writeByte(']');
    try std.testing.expectEqualStrings(e.buffered(), w.buffered());
    try std.testing.expectEqualDeep(b, try parse(Bytes(256), std.testing.allocator, w.buffered()));
    // The parse read them itself, not through the scanner.
    var read: [256]u8 = undefined;
    try std.testing.expectEqual(w.end - 2, readMinified(w.buffered()[1..], &read));
    try std.testing.expectEqualSlices(u8, &b.bytes, &read);
}

test "a byte array is read without the scanner only as serde writes it" {
    var out: [3]u8 = undefined;
    try std.testing.expectEqual(8, readMinified("0,10,255]", &out));
    try std.testing.expectEqualSlices(u8, &.{ 0, 10, 255 }, &out);
    try std.testing.expectEqual(1, readMinified("7]", out[0..1]));
    try std.testing.expectEqual(0, readMinified("]", out[0..0]));
    // Each of these goes to the scanner, which reads the first three, with
    // their whitespace, and refuses the rest.
    for ([_][]const u8{
        " 0,10,255]", "0 ,10,255]", "0,10,255 ]", "00,10,255]", "0,010,255]", "0,10,256]",
        "0,10,1000]", "0,-1,255]",  "0,1.0,25]",  "0,1e1,25]",  "0,10,255,]", "0,10,255}",
        "0,10,255",   "0,10,",      "0,10",       "",           "]",          ",0,10,255]",
    }) |text| try std.testing.expectEqual(null, readMinified(text, &out));
    const array: Bytes(3) = .{ .bytes = .{ 0, 10, 255 } };
    try std.testing.expectEqualDeep(array, try parse(Bytes(3), std.testing.allocator, "[ 0,10,255]"));
    try std.testing.expectEqualDeep(Bytes(0){ .bytes = .{} }, try parse(Bytes(0), std.testing.allocator, "[]"));
    try std.testing.expectError(error.CorruptedPickle, parse(Bytes(0), std.testing.allocator, "[0]"));
}

test "a list is written as an array, and one longer than its capacity is refused" {
    const Short = List(u8, 3);
    var buffer: [2]u8 = undefined;
    var list: Short = .initBuffer(&buffer);
    var out: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    try write(list, &w);
    try std.testing.expectEqualStrings("[]", w.buffered());
    list.list.appendAssumeCapacity(1);
    list.list.appendAssumeCapacity(2);
    w = .fixed(&out);
    try write(list, &w);
    try std.testing.expectEqualStrings("[1,2]", w.buffered());
    var scratch: [nesting_length + 3]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&scratch);
    const parsed = try parse(Short, fba.allocator(), "[1,2,3]");
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, parsed.list.items);
    for ([_][]const u8{ "[1,2,3,4]", "{}", "[1,2" }) |bad| {
        fba.reset();
        try std.testing.expectError(error.CorruptedPickle, parse(Short, fba.allocator(), bad));
    }
}

test "a map keeps its entries in rising order, and the highest IDs when full" {
    const Map = IdMap(u8, 3);
    var scratch: [nesting_length + @sizeOf([3]Map.Entry)]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&scratch);
    const parsed = try parse(Map, fba.allocator(), "{\"7\":7,\"2\":2,\"10\":10,\"5\":5,\"1\":1,\"5\":55}");
    try std.testing.expectEqualSlices(Map.Entry, &.{
        .{ .id = 5, .value = 55 },
        .{ .id = 7, .value = 7 },
        .{ .id = 10, .value = 10 },
    }, parsed.entries.items);
    try std.testing.expectEqual(55, parsed.get(5).?.*);
    try std.testing.expectEqual(null, parsed.get(1));
    try std.testing.expectEqual(null, parsed.get(11));
    var out: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    try write(parsed, &w);
    try std.testing.expectEqualStrings("{\"5\":55,\"7\":7,\"10\":10}", w.buffered());

    // A map in the caller's buffer is full when the buffer is, and takes
    // its entries in any order.
    var buffer: [2]Map.Entry = undefined;
    var map: Map = .initBuffer(&buffer);
    for ([_]u64{ 9, 4, 6 }) |id| map.put(id, @intCast(id));
    try std.testing.expectEqualSlices(Map.Entry, &.{ .{ .id = 6, .value = 6 }, .{ .id = 9, .value = 9 } }, map.entries.items);
}

test "an integer, and a map's key, is read only from digits, as serde reads one" {
    const Pickle = struct { n: Unsigned(u32) };
    try std.testing.expectEqual(7, (try parse(Pickle, std.testing.allocator, "{\"n\":7}")).n.value);
    try std.testing.expectEqual(std.math.maxInt(u32), (try parse(Pickle, std.testing.allocator, "{\"n\":4294967295}")).n.value);
    for ([_][]const u8{
        "{\"n\":7.0}",        "{\"n\":7e0}", "{\"n\":70E-1}", "{\"n\":\"7\"}",
        "{\"n\":-0}",         "{\"n\":-7}",  "{\"n\":null}",  "{\"n\":[7]}",
        "{\"n\":4294967296}",
    }) |bad| try std.testing.expectError(error.CorruptedPickle, parse(Pickle, std.testing.allocator, bad));

    var out: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    try write(Pickle{ .n = .{ .value = 42 } }, &w);
    try std.testing.expectEqualStrings("{\"n\":42}", w.buffered());

    const Map = IdMap(u8, 3);
    var scratch: [nesting_length + @sizeOf([3]Map.Entry)]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&scratch);
    try std.testing.expectEqual(1, (try parse(Map, fba.allocator(), "{\"0\":1}")).entries.items.len);
    for ([_][]const u8{ "{\"+5\":1}", "{\"05\":1}", "{\"1_0\":1}", "{\"\":1}", "{\" 5\":1}", "{\"5.0\":1}", "{\"-0\":1}" }) |bad| {
        fba.reset();
        try std.testing.expectError(error.CorruptedPickle, parse(Map, fba.allocator(), bad));
    }
}

test "a signing key and a version are written by their variant's name" {
    var out: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    const Pickle = struct { signing_key: SigningKey, config: SessionConfig };
    const p: Pickle = .{ .signing_key = .{ .normal = .{ .bytes = @splat(1) } }, .config = .of(.v2) };
    try write(p, &w);
    try std.testing.expectEqualStrings(
        "{\"signing_key\":{\"Normal\":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]}," ++
            "\"config\":{\"version\":\"V2\"}}",
        w.buffered(),
    );
    try std.testing.expectEqualDeep(p, try parse(Pickle, std.testing.allocator, w.buffered()));
    try std.testing.expectError(error.CorruptedPickle, parse(SessionConfig, std.testing.allocator, "{\"version\":\"V3\"}"));
}

test "a pickle seals and opens, with or without base64's padding" {
    const Pickle = struct { key: Bytes(3), counter: u32 };
    const p: Pickle = .{ .key = .{ .bytes = .{ 1, 2, 3 } }, .counter = 7 };
    const key: [key_length]u8 = @splat(9);
    var out: [128]u8 = undefined;
    // A buffer too short for the JSON, or for the sealed pickle, keeps
    // none of the JSON.
    const json_length = "{\"key\":[1,2,3],\"counter\":7}".len;
    for ([_]usize{ json_length - 1, pickledLength(p) - 1 }) |length| {
        @memset(&out, 0xaa);
        try std.testing.expectError(error.NoSpaceLeft, pickle(p, &key, out[0..length]));
        try std.testing.expect(std.mem.allEqual(u8, out[0..@min(length, json_length)], 0));
    }
    const pickled = try pickle(p, &key, &out);
    try std.testing.expectEqual(pickledLength(p), pickled.len);
    var copy: [128]u8 = undefined;
    @memcpy(copy[0..pickled.len], pickled);
    try std.testing.expectEqualDeep(p, try unpickle(Pickle, std.testing.allocator, &key, copy[0..pickled.len]));
    // Padded to a multiple of four, as some writers of base64 pad it.
    @memcpy(copy[0..pickled.len], pickled);
    const padded = std.mem.alignForward(usize, pickled.len, 4);
    @memset(copy[pickled.len..padded], '=');
    try std.testing.expectEqualDeep(p, try unpickle(Pickle, std.testing.allocator, &key, copy[0..padded]));
    @memcpy(copy[0..pickled.len], pickled);
    try std.testing.expectError(error.AuthenticationFailed, unpickle(Pickle, std.testing.allocator, &@as([key_length]u8, @splat(8)), copy[0..pickled.len]));
}
