//! An Olm account: a device's long-term identity and the one-time keys it
//! publishes so that others can start sessions with it.
//!
//! The identity is a Curve25519 key, which takes part in every session's
//! key agreement, and an Ed25519 key, which signs the device's keys for the
//! server. The account holds up to `max_one_time_keys` one-time keys and up
//! to two fallback keys, the current one and the one before, as libolm's
//! does, and its pickle is libolm's, version 4.
//!
//! The account has a fixed size and allocates nothing, so the C API can
//! place one in memory its caller provides, as libolm's does.
//!
//! Each call that handles the account's secrets overwrites the stack after
//! it (`crypto/stack.zig`): it is inline, and does its work in a function
//! of the same name ending in `Inner`, which the other calls here call.
//! The C functions call the forms in `With(.caller)`, which leave that to
//! them.

const std = @import("std");
const stack = @import("crypto/stack.zig");
const x25519 = @import("crypto/x25519.zig").With(.caller);
const ed25519 = @import("crypto/ed25519.zig").With(.caller);
const base64 = @import("base64.zig").With(.caller);
const pickling = @import("pickle.zig").With(.caller);
const json = @import("pickle/json.zig");
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

const Account = @This();

ed25519_key: ed25519.KeyPair,
curve25519_key: x25519.KeyPair,
/// The one-time keys, the newest first, as libolm orders them.
one_time_keys: [max_one_time_keys]OneTimeKey,
one_time_key_count: u8,
/// How many fallback keys the account holds: 0, 1 or 2.
fallback_key_count: u8,
fallback_key: OneTimeKey,
previous_fallback_key: OneTimeKey,
next_one_time_key_id: u32,

/// The most one-time keys an account keeps, as libolm keeps. Making more
/// drops the oldest.
pub const max_one_time_keys = 100;

/// The random bytes an account is made from: an Ed25519 seed, then a
/// Curve25519 secret.
pub const seed_length = ed25519.seed_length + x25519.secret_length;

/// The random bytes each one-time or fallback key is made from.
pub const key_seed_length = x25519.secret_length;

pub const OneTimeKey = struct {
    id: u32,
    is_published: bool,
    key_pair: x25519.KeyPair,
};

/// A one-time key's public half and the ID it is published under.
pub const PublicOneTimeKey = struct {
    id: u32,
    public_key: [x25519.public_length]u8,

    /// The key's ID as the server sees it: its four bytes big-endian, in
    /// base64.
    pub fn keyId(key: PublicOneTimeKey) [key_id_length]u8 {
        return encodeKeyId(key.id);
    }
};

pub const key_id_length = base64.encodedLength(4);

/// The public keys of the account's identity.
pub const IdentityKeys = struct {
    curve25519: [x25519.public_length]u8,
    ed25519: [ed25519.public_length]u8,
};

/// An account with no keys, as `olm_account` makes one.
pub const empty: Account = std.mem.zeroes(Account);

/// Makes an account from `seed_length` random bytes, as libolm's
/// `olm_create_account` does.
pub inline fn generateDeterministic(seed: [seed_length]u8) Account {
    return stack.callThenBurn(.large, generateDeterministicInner, .{seed});
}

fn generateDeterministicInner(seed: [seed_length]u8) Account {
    var account: Account = .empty;
    account.ed25519_key = ed25519.generateDeterministic(seed[0..ed25519.seed_length].*);
    account.curve25519_key = x25519.generateDeterministic(seed[ed25519.seed_length..].*);
    return account;
}

/// Makes an account with random keys from `io`.
pub inline fn generate(io: std.Io) Account {
    return stack.callThenBurn(.large, generateInner, .{io});
}

fn generateInner(io: std.Io) Account {
    var seed: [seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    io.random(&seed);
    return generateDeterministicInner(seed);
}

/// Overwrites every secret the account holds.
pub fn deinit(account: *Account) void {
    std.crypto.secureZero(u8, std.mem.asBytes(account));
}

/// The calls of an account that libolm's C functions make, with `clearing`
/// (`stack.Clearing`). `With(.callee)`'s are the calls here of the same
/// names. A C function that holds an account or random bytes in its own
/// frame (`c.zig`) calls `With(.caller)`'s, which leave the stack to it,
/// and overwrites the stack once, below its own frame and theirs.
pub fn With(comptime clearing: stack.Clearing) type {
    return struct {
        pub inline fn generateFallbackKeyDeterministic(account: *Account, seed: [key_seed_length]u8) void {
            stack.call(clearing, .curve, generateFallbackKeyDeterministicInner, .{ account, seed });
        }

        pub inline fn unpickleMode(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!Account {
            return stack.call(clearing, .large, unpickleModeInner, .{ key, pickled, mode });
        }
    };
}

pub fn identityKeys(account: *const Account) IdentityKeys {
    return .{ .curve25519 = account.curve25519_key.public_key, .ed25519 = account.ed25519_key.public_key };
}

/// Signs `message` with the account's Ed25519 key. `KeyPair.sign`
/// overwrites the stack after it.
pub inline fn sign(account: *const Account, message: []const u8) [ed25519.signature_length]u8 {
    return account.ed25519_key.sign(message);
}

/// The length of `identityKeysJson`'s output.
pub const identity_keys_json_length = "{\"curve25519\":\"\",\"ed25519\":\"\"}".len + 2 * base64.encodedLength(32);

/// Writes `{"curve25519":"…","ed25519":"…"}`, as libolm writes it.
pub fn identityKeysJson(account: *const Account, out: []u8) error{NoSpaceLeft}![]u8 {
    if (out.len < identity_keys_json_length) return error.NoSpaceLeft;
    var w: std.Io.Writer = .fixed(out);
    w.writeAll("{\"curve25519\":\"") catch unreachable;
    writeBase64(&w, &account.curve25519_key.public_key);
    w.writeAll("\",\"ed25519\":\"") catch unreachable;
    writeBase64(&w, &account.ed25519_key.public_key);
    w.writeAll("\"}") catch unreachable;
    return w.buffered();
}

/// Makes one one-time key from each seed of `key_seed_length` random
/// bytes, the newest first, as libolm's `olm_account_generate_one_time_keys`
/// does. When the account then holds more than `max_one_time_keys`, the
/// oldest go.
pub inline fn generateOneTimeKeysDeterministic(account: *Account, seeds: []const [key_seed_length]u8) void {
    stack.callThenBurn(.curve, generateOneTimeKeysDeterministicInner, .{ account, seeds });
}

fn generateOneTimeKeysDeterministicInner(account: *Account, seeds: []const [key_seed_length]u8) void {
    for (seeds) |seed| {
        account.next_one_time_key_id +%= 1;
        account.insertOneTimeKey(.{
            .id = account.next_one_time_key_id,
            .is_published = false,
            .key_pair = x25519.generateDeterministic(seed),
        });
    }
}

/// Makes `count` one-time keys with random bytes from `io`.
pub inline fn generateOneTimeKeys(account: *Account, io: std.Io, count: usize) void {
    stack.callThenBurn(.curve, generateOneTimeKeysInner, .{ account, io, count });
}

fn generateOneTimeKeysInner(account: *Account, io: std.Io, count: usize) void {
    for (0..count) |_| {
        var seed: [key_seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        io.random(&seed);
        account.generateOneTimeKeysDeterministicInner(&.{seed});
    }
}

/// Puts `key` first, shifting the others down and dropping the last when
/// the list is full, as libolm's `List::insert` does.
fn insertOneTimeKey(account: *Account, key: OneTimeKey) void {
    if (account.one_time_key_count < max_one_time_keys) account.one_time_key_count += 1;
    const keys = account.one_time_keys[0..account.one_time_key_count];
    var i = keys.len - 1;
    while (i > 0) : (i -= 1) keys[i] = keys[i - 1];
    keys[0] = key;
}

/// The one-time keys not yet marked as published, the newest first.
pub fn unpublishedOneTimeKeys(account: *const Account) UnpublishedIterator {
    return .{ .keys = account.one_time_keys[0..account.one_time_key_count] };
}

pub const UnpublishedIterator = struct {
    keys: []const OneTimeKey,
    index: usize = 0,

    pub fn next(it: *UnpublishedIterator) ?PublicOneTimeKey {
        while (it.index < it.keys.len) {
            const key = &it.keys[it.index];
            it.index += 1;
            if (!key.is_published) return .{ .id = key.id, .public_key = key.key_pair.public_key };
        }
        return null;
    }
};

/// The length of `oneTimeKeysJson`'s output.
pub fn oneTimeKeysJsonLength(account: *const Account) usize {
    var count: usize = 0;
    var it = account.unpublishedOneTimeKeys();
    while (it.next()) |_| count += 1;
    return keysJsonLength(count);
}

/// Writes the unpublished one-time keys as
/// `{"curve25519":{"<id>":"<key>",…}}`, as libolm writes them.
pub fn oneTimeKeysJson(account: *const Account, out: []u8) error{NoSpaceLeft}![]u8 {
    if (out.len < account.oneTimeKeysJsonLength()) return error.NoSpaceLeft;
    var w: std.Io.Writer = .fixed(out);
    var it = account.unpublishedOneTimeKeys();
    writeKeysJson(&w, &it);
    return w.buffered();
}

/// Marks every one-time key and the fallback key as published, and returns
/// how many one-time keys were not yet.
pub fn markKeysAsPublished(account: *Account) usize {
    var count: usize = 0;
    for (account.one_time_keys[0..account.one_time_key_count]) |*key| {
        if (!key.is_published) {
            key.is_published = true;
            count += 1;
        }
    }
    account.fallback_key.is_published = true;
    return count;
}

/// Makes a new fallback key from `key_seed_length` random bytes. The
/// current one becomes the previous one, which a session may still use.
pub inline fn generateFallbackKeyDeterministic(account: *Account, seed: [key_seed_length]u8) void {
    With(.callee).generateFallbackKeyDeterministic(account, seed);
}

fn generateFallbackKeyDeterministicInner(account: *Account, seed: [key_seed_length]u8) void {
    if (account.fallback_key_count < 2) account.fallback_key_count += 1;
    account.previous_fallback_key = account.fallback_key;
    account.next_one_time_key_id +%= 1;
    account.fallback_key = .{
        .id = account.next_one_time_key_id,
        .is_published = false,
        .key_pair = x25519.generateDeterministic(seed),
    };
}

/// `generateFallbackKeyDeterministic` with random bytes from `io`.
pub inline fn generateFallbackKey(account: *Account, io: std.Io) void {
    stack.callThenBurn(.curve, generateFallbackKeyInner, .{ account, io });
}

fn generateFallbackKeyInner(account: *Account, io: std.Io) void {
    var seed: [key_seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    io.random(&seed);
    account.generateFallbackKeyDeterministicInner(seed);
}

/// The current fallback key, if the account has made one.
pub fn fallbackKey(account: *const Account) ?PublicOneTimeKey {
    if (account.fallback_key_count == 0) return null;
    return .{ .id = account.fallback_key.id, .public_key = account.fallback_key.key_pair.public_key };
}

/// The current fallback key, if it has not been published.
pub fn unpublishedFallbackKey(account: *const Account) ?PublicOneTimeKey {
    if (account.fallback_key.is_published) return null;
    return account.fallbackKey();
}

/// The length of `fallbackKeyJson`'s and `unpublishedFallbackKeyJson`'s
/// output for `key`.
pub fn fallbackKeyJsonLength(key: ?PublicOneTimeKey) usize {
    return keysJsonLength(@intFromBool(key != null));
}

/// Writes `key` in the form of `oneTimeKeysJson`, or `{"curve25519":{}}`.
pub fn fallbackKeyJson(key: ?PublicOneTimeKey, out: []u8) error{NoSpaceLeft}![]u8 {
    if (out.len < fallbackKeyJsonLength(key)) return error.NoSpaceLeft;
    var w: std.Io.Writer = .fixed(out);
    var it: SingleIterator = .{ .key = key };
    writeKeysJson(&w, &it);
    return w.buffered();
}

/// Forgets the previous fallback key, once no session can need it.
pub fn forgetOldFallbackKey(account: *Account) void {
    if (account.fallback_key_count >= 2) {
        account.fallback_key_count = 1;
        std.crypto.secureZero(u8, std.mem.asBytes(&account.previous_fallback_key));
    }
}

/// The one-time or fallback key whose public half is `public_key`.
pub fn findOneTimeKey(account: *const Account, public_key: [x25519.public_length]u8) ?*const OneTimeKey {
    for (account.one_time_keys[0..account.one_time_key_count]) |*key| {
        if (std.mem.eql(u8, &key.key_pair.public_key, &public_key)) return key;
    }
    if (account.fallback_key_count >= 1 and std.mem.eql(u8, &account.fallback_key.key_pair.public_key, &public_key))
        return &account.fallback_key;
    if (account.fallback_key_count >= 2 and std.mem.eql(u8, &account.previous_fallback_key.key_pair.public_key, &public_key))
        return &account.previous_fallback_key;
    return null;
}

/// Removes the one-time key whose public half is `public_key`, once a
/// session has used it, and returns its ID. A fallback key stays, but its
/// ID is returned. Returns null when no key matches.
pub inline fn removeOneTimeKey(account: *Account, public_key: [x25519.public_length]u8) ?u32 {
    return stack.callThenBurn(.shallow, removeOneTimeKeyInner, .{ account, public_key });
}

fn removeOneTimeKeyInner(account: *Account, public_key: [x25519.public_length]u8) ?u32 {
    const keys = account.one_time_keys[0..account.one_time_key_count];
    for (keys, 0..) |*key, i| {
        if (std.mem.eql(u8, &key.key_pair.public_key, &public_key)) {
            const id = key.id;
            std.mem.copyForwards(OneTimeKey, keys[i .. keys.len - 1], keys[i + 1 ..]);
            std.crypto.secureZero(u8, std.mem.asBytes(&keys[keys.len - 1]));
            account.one_time_key_count -= 1;
            return id;
        }
    }
    if (account.fallback_key_count >= 1 and std.mem.eql(u8, &account.fallback_key.key_pair.public_key, &public_key))
        return account.fallback_key.id;
    if (account.fallback_key_count >= 2 and std.mem.eql(u8, &account.previous_fallback_key.key_pair.public_key, &public_key))
        return account.previous_fallback_key.id;
    return null;
}

// Pickling.

/// libolm's account pickle versions: 1 kept too little of the Ed25519
/// key, 2 had no fallback keys, 3 counted them by their published flags.
const pickle_version = 4;

fn oneTimeKeyPickleLength() usize {
    return 4 + 1 + 64;
}

/// The length of the raw pickle, before encryption.
pub fn rawPickleLength(account: *const Account) usize {
    return 4 + 32 + 64 + 32 + 32 + 4 + @as(usize, account.one_time_key_count) * oneTimeKeyPickleLength() +
        1 + @as(usize, account.fallback_key_count) * oneTimeKeyPickleLength() + 4;
}

/// Writes the account's fields into a pickle in libolm's format.
pub inline fn writePickle(account: *const Account, w: *pickling.Writer) void {
    stack.callThenBurn(.shallow, writePickleInner, .{ account, w });
}

fn writePickleInner(account: *const Account, w: *pickling.Writer) void {
    w.writeU32(pickle_version);
    w.writeBytes(&account.ed25519_key.public_key);
    w.writeBytes(&account.ed25519_key.secret_key);
    w.writeBytes(&account.curve25519_key.public_key);
    w.writeBytes(&account.curve25519_key.secret_key);
    w.writeU32(account.one_time_key_count);
    for (account.one_time_keys[0..account.one_time_key_count]) |*key| writeOneTimeKey(w, key);
    w.writeU8(account.fallback_key_count);
    if (account.fallback_key_count >= 1) writeOneTimeKey(w, &account.fallback_key);
    if (account.fallback_key_count >= 2) writeOneTimeKey(w, &account.previous_fallback_key);
    w.writeU32(account.next_one_time_key_id);
}

fn writeOneTimeKey(w: *pickling.Writer, key: *const OneTimeKey) void {
    w.writeU32(key.id);
    w.writeBool(key.is_published);
    w.writeBytes(&key.key_pair.public_key);
    w.writeBytes(&key.key_pair.secret_key);
}

pub const ReadPickleError = pickling.Error || error{
    /// A version 1 pickle, which kept half of the Ed25519 secret; libolm
    /// refuses it, as the key must be taken to be compromised.
    BadLegacyAccountPickle,
};

/// Reads a raw pickle of versions 2 to 4, as libolm reads them. Stops
/// where the account ends; the caller checks for bytes left over.
pub inline fn readPickle(r: *pickling.Reader) ReadPickleError!Account {
    return stack.callThenBurn(.large, readPickleInner, .{r});
}

fn readPickleInner(r: *pickling.Reader) ReadPickleError!Account {
    var account: Account = .empty;
    errdefer account.deinit();
    const version = try r.readU32();
    switch (version) {
        2, 3, 4 => {},
        1 => return error.BadLegacyAccountPickle,
        else => return error.UnknownPickleVersion,
    }
    account.ed25519_key.public_key = try r.readArray(32);
    account.ed25519_key.secret_key = try r.readArray(64);
    account.curve25519_key.public_key = try r.readArray(32);
    account.curve25519_key.secret_key = try r.readArray(32);
    const count = try r.readU32();
    var i: u32 = 0;
    // libolm stops at the end of the input, and past its hundredth key
    // overwrites the last one; a pickle of its own never has more.
    while (i < count and !r.isAtEnd()) : (i += 1) {
        const key = try readOneTimeKey(r);
        if (account.one_time_key_count < max_one_time_keys) {
            account.one_time_keys[account.one_time_key_count] = key;
            account.one_time_key_count += 1;
        } else {
            account.one_time_keys[max_one_time_keys - 1] = key;
        }
    }
    switch (version) {
        2 => account.fallback_key_count = 0,
        3 => {
            // Version 3 always kept two keys and told by their published
            // flags how many were real.
            account.fallback_key = try readOneTimeKey(r);
            account.previous_fallback_key = try readOneTimeKey(r);
            account.fallback_key_count = if (!account.fallback_key.is_published)
                0
            else if (account.previous_fallback_key.is_published) 2 else 1;
        },
        else => {
            account.fallback_key_count = try r.readU8();
            if (account.fallback_key_count >= 1) account.fallback_key = try readOneTimeKey(r);
            if (account.fallback_key_count >= 2) {
                account.previous_fallback_key = try readOneTimeKey(r);
                if (account.fallback_key_count >= 3) return error.CorruptedPickle;
            }
        },
    }
    account.next_one_time_key_id = try r.readU32();
    return account;
}

fn readOneTimeKey(r: *pickling.Reader) pickling.Error!OneTimeKey {
    return .{
        .id = try r.readU32(),
        .is_published = try r.readBool(),
        .key_pair = .{ .public_key = try r.readArray(32), .secret_key = try r.readArray(32) },
    };
}

/// The length of `pickle`'s output.
pub fn pickledLength(account: *const Account) usize {
    return pickling.encodedLength(account.rawPickleLength());
}

/// Writes the account's pickle, encrypted under `key`, into `out`.
pub inline fn pickle(account: *const Account, key: []const u8, out: []u8) error{NoSpaceLeft}![]u8 {
    return stack.callThenBurn(.symmetric, pickleInner, .{ account, key, out });
}

fn pickleInner(account: *const Account, key: []const u8, out: []u8) error{NoSpaceLeft}![]u8 {
    const raw_length = account.rawPickleLength();
    if (out.len < pickling.encodedLength(raw_length)) return error.NoSpaceLeft;
    var w: pickling.Writer = .fixed(out[pickling.rawOffset(raw_length)..][0..raw_length]);
    account.writePickleInner(&w);
    return pickling.seal(key, out, raw_length);
}

pub const UnpickleError = ReadPickleError || pickling.DecryptError;

/// Reads an account from a pickle encrypted under `key`. Decrypts
/// `pickled` in place, so its bytes are lost.
pub inline fn unpickle(key: []const u8, pickled: []u8) UnpickleError!Account {
    return With(.callee).unpickleMode(key, pickled, .strict);
}

/// `unpickle`, decoding base64 as `mode` says.
pub inline fn unpickleMode(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!Account {
    return With(.callee).unpickleMode(key, pickled, mode);
}

fn unpickleModeInner(key: []const u8, pickled: []u8, mode: pickling.Base64Mode) UnpickleError!Account {
    const raw = try pickling.open(key, pickled, mode);
    defer std.crypto.secureZero(u8, raw);
    var r: pickling.Reader = .fixed(raw);
    var account = try readPickleInner(&r);
    errdefer account.deinit();
    try r.finish();
    return account;
}

// Pickling, in vodozemac's format.

/// The account as vodozemac's `AccountPickle` writes it.
const JsonPickle = struct {
    signing_key: json.SigningKey,
    diffie_hellman_key: json.Bytes(x25519.secret_length),
    one_time_keys: OneTimeKeysJson,
    fallback_keys: FallbackKeysJson,
};

/// vodozemac's `OneTimeKeysPickle`: the ID the next key will have, the
/// public halves of the keys not yet published, and the secret halves of
/// all.
const OneTimeKeysJson = struct {
    next_key_id: u64,
    public_keys: KeyMap,
    private_keys: KeyMap,

    const KeyMap = json.IdMap(json.Bytes(x25519.public_length), max_one_time_keys);

    /// Parses the object as std's parse of a struct does, and takes the
    /// first field by its older name, `key_id`, too, as serde's alias does.
    /// A field given twice, under either name, is refused, as serde and
    /// std refuse it.
    pub fn jsonParse(
        allocator: std.mem.Allocator,
        source: *std.json.Scanner,
        options: std.json.ParseOptions,
    ) std.json.ParseError(std.json.Scanner)!OneTimeKeysJson {
        const Field = std.meta.FieldEnum(OneTimeKeysJson);
        if (try source.next() != .object_begin) return error.UnexpectedToken;
        // Each field is set once before the parse returns, as `seen` shows.
        var keys: OneTimeKeysJson = undefined;
        var seen: std.EnumSet(Field) = .empty;
        while (true) {
            const name = switch (try source.next()) {
                .string => |name| name,
                .object_end => break,
                else => return error.UnexpectedToken,
            };
            const field: Field = if (std.mem.eql(u8, name, "key_id"))
                .next_key_id
            else
                std.meta.stringToEnum(Field, name) orelse {
                    try source.skipValue();
                    continue;
                };
            if (seen.contains(field)) return error.DuplicateField;
            seen.insert(field);
            switch (field) {
                .next_key_id => keys.next_key_id = try json.innerParseUnsigned(u64, source),
                .public_keys => keys.public_keys = try std.json.innerParse(KeyMap, allocator, source, options),
                .private_keys => keys.private_keys = try std.json.innerParse(KeyMap, allocator, source, options),
            }
        }
        if (!seen.eql(.full)) return error.MissingField;
        return keys;
    }
};

/// vodozemac's `FallbackKeys`: the ID the next fallback key will have, and
/// the current and previous keys.
const FallbackKeysJson = struct {
    key_id: json.Unsigned(u64),
    fallback_key: ?FallbackKeyJson = null,
    previous_fallback_key: ?FallbackKeyJson = null,
};

const FallbackKeyJson = struct {
    key_id: json.Unsigned(u64),
    key: json.Bytes(x25519.secret_length),
    published: bool,

    fn of(key: *const OneTimeKey) FallbackKeyJson {
        return .{ .key_id = .{ .value = key.id }, .key = .{ .bytes = key.key_pair.secret_key }, .published = key.is_published };
    }
};

/// Where an account's mirror (`jsonPickle`) keeps the entries of its maps:
/// room for the public and the secret half of each one-time key.
const JsonStorage = struct {
    public_keys: [max_one_time_keys]OneTimeKeysJson.KeyMap.Entry,
    private_keys: [max_one_time_keys]OneTimeKeysJson.KeyMap.Entry,
};

/// The bytes that `unpickleJson` parses vodozemac's pickle with: the
/// scanner's nesting, and room for both maps of one-time keys, with what
/// aligning each may cost.
const json_scratch_length = json.nesting_length + 2 * (@sizeOf([max_one_time_keys]OneTimeKeysJson.KeyMap.Entry) + @alignOf(OneTimeKeysJson.KeyMap.Entry));

/// The account as vodozemac's `Account::from_libolm_pickle` turns
/// libolm's pickle of it into its own, except that a signing key this
/// library made keeps its seed, with the entries of its maps in `storage`.
/// The next ID is one past the last ID the shared counter gave, for
/// one-time and fallback keys alike, and the next fallback key's is one
/// past the current one's.
fn jsonPickle(account: *const Account, storage: *JsonStorage) JsonPickle {
    var pickled: JsonPickle = .{
        .signing_key = .of(&account.ed25519_key),
        .diffie_hellman_key = .{ .bytes = account.curve25519_key.secret_key },
        .one_time_keys = .{
            .next_key_id = account.next_one_time_key_id +% 1,
            .public_keys = .initBuffer(&storage.public_keys),
            .private_keys = .initBuffer(&storage.private_keys),
        },
        .fallback_keys = .{
            .key_id = .{ .value = if (account.fallback_key_count >= 1) account.fallback_key.id +% 1 else 0 },
            .fallback_key = if (account.fallback_key_count >= 1) .of(&account.fallback_key) else null,
            .previous_fallback_key = if (account.fallback_key_count >= 2) .of(&account.previous_fallback_key) else null,
        },
    };
    // The oldest first, which rising IDs put at the end of each map.
    var i = account.one_time_key_count;
    while (i > 0) {
        i -= 1;
        const key = &account.one_time_keys[i];
        pickled.one_time_keys.private_keys.put(key.id, .{ .bytes = key.key_pair.secret_key });
        if (!key.is_published) pickled.one_time_keys.public_keys.put(key.id, .{ .bytes = key.key_pair.public_key });
    }
    return pickled;
}

/// The length of the account's pickle in vodozemac's format, which depends
/// on its secrets.
pub inline fn pickledJsonLength(account: *const Account) usize {
    return stack.callThenBurn(.large, pickledJsonLengthInner, .{account});
}

fn pickledJsonLengthInner(account: *const Account) usize {
    var storage: JsonStorage = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&storage));
    var pickled = account.jsonPickle(&storage);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pickled));
    return json.pickledLength(pickled);
}

/// Writes the account's pickle in vodozemac's format, sealed under `key`,
/// into `out`.
pub inline fn pickleJson(account: *const Account, key: *const [json.key_length]u8, out: []u8) error{NoSpaceLeft}![]u8 {
    return stack.callThenBurn(.large, pickleJsonInner, .{ account, key, out });
}

fn pickleJsonInner(account: *const Account, key: *const [json.key_length]u8, out: []u8) error{NoSpaceLeft}![]u8 {
    var storage: JsonStorage = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&storage));
    var pickled = account.jsonPickle(&storage);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pickled));
    return json.pickle(pickled, key, out);
}

pub const UnpickleJsonError = json.UnpickleError || error{
    /// A key's ID needs more than the 32 bits that this account, as
    /// libolm's, keeps.
    KeyIdOutOfRange,
};

/// Reads an account from a pickle in vodozemac's format, sealed under
/// `key`, decrypting `pickled` in place. vodozemac keeps up to 5,000
/// one-time keys and this account `max_one_time_keys`, so of more it keeps
/// the newest. A fallback key with no current one beside it cannot be
/// held, and fails as `CorruptedPickle`.
pub inline fn unpickleJson(key: *const [json.key_length]u8, pickled: []u8) UnpickleJsonError!Account {
    return stack.callThenBurn(.large, unpickleJsonInner, .{ key, pickled });
}

fn unpickleJsonInner(key: *const [json.key_length]u8, pickled: []u8) UnpickleJsonError!Account {
    var scratch: [json_scratch_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &scratch);
    var fba: std.heap.FixedBufferAllocator = .init(&scratch);
    var p = try json.unpickle(JsonPickle, fba.allocator(), key, pickled);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&p));
    return fromJsonPickle(&p);
}

fn fromJsonPickle(p: *const JsonPickle) (json.Error || error{KeyIdOutOfRange})!Account {
    var account: Account = .empty;
    errdefer account.deinit();
    account.ed25519_key = p.signing_key.keyPair();
    account.curve25519_key = x25519.generateDeterministic(p.diffie_hellman_key.bytes);

    const keys = &p.one_time_keys;
    if (keys.next_key_id > std.math.maxInt(u32)) return error.KeyIdOutOfRange;
    account.next_one_time_key_id = @as(u32, @intCast(keys.next_key_id)) -% 1;
    // The newest first, as libolm orders them.
    const private_keys = keys.private_keys.entries.items;
    var i = private_keys.len;
    while (i > 0) {
        i -= 1;
        const entry = &private_keys[i];
        const id = std.math.cast(u32, entry.id) orelse return error.KeyIdOutOfRange;
        account.one_time_keys[account.one_time_key_count] = .{
            .id = id,
            .is_published = keys.public_keys.get(id) == null,
            .key_pair = x25519.generateDeterministic(entry.value.bytes),
        };
        account.one_time_key_count += 1;
    }

    const fallback = &p.fallback_keys;
    if (fallback.fallback_key) |*current| {
        account.fallback_key = try fallbackKeyFromJson(current);
        account.fallback_key_count = 1;
        if (fallback.previous_fallback_key) |*previous| {
            account.previous_fallback_key = try fallbackKeyFromJson(previous);
            account.fallback_key_count = 2;
        }
    } else if (fallback.previous_fallback_key != null) {
        return error.CorruptedPickle;
    }
    return account;
}

fn fallbackKeyFromJson(key: *const FallbackKeyJson) error{KeyIdOutOfRange}!OneTimeKey {
    return .{
        .id = std.math.cast(u32, key.key_id.value) orelse return error.KeyIdOutOfRange,
        .is_published = key.published,
        .key_pair = x25519.generateDeterministic(key.key.bytes),
    };
}

// Dehydrated devices, MSC3814.

/// The length of the key a dehydrated device is sealed under.
pub const dehydration_key_length = ChaCha20Poly1305.key_length;
/// The length of a dehydrated device's nonce, before base64.
pub const dehydration_nonce_length = ChaCha20Poly1305.nonce_length;
/// The version of the device's pickle, vodozemac's.
const dehydrated_pickle_version = 1;

/// The account's pickle as a dehydrated device holds it, in
/// matrix-pickle's binary form, which is libolm's: the version, the
/// Curve25519 secret, the Ed25519 seed, the count of one-time keys and
/// their secrets, and a flag and the secret of the current fallback key.
fn rawDehydratedLength(account: *const Account) usize {
    return 4 + x25519.secret_length + ed25519.seed_length + 4 +
        @as(usize, account.one_time_key_count) * x25519.secret_length +
        1 + @as(usize, if (account.fallback_key_count >= 1) x25519.secret_length else 0);
}

/// The length of `dehydrate`'s ciphertext in base64.
pub fn dehydratedLength(account: *const Account) usize {
    return base64.encodedLength(account.rawDehydratedLength() + ChaCha20Poly1305.tag_length);
}

/// A dehydrated device, as the server stores it: both parts in base64.
pub const Dehydrated = struct {
    /// In the caller's buffer.
    ciphertext: []u8,
    nonce: [base64.encodedLength(dehydration_nonce_length)]u8,
};

pub const DehydrateError = error{
    NoSpaceLeft,
    /// The account's Ed25519 key came from a libolm pickle, which keeps no
    /// seed, and a dehydrated device holds the seed, so vodozemac refuses
    /// such an account too.
    MissingSeed,
};

/// Writes the account as a dehydrated device, as vodozemac's
/// `Account::to_dehydrated_device` does: its identity keys, the secrets
/// of its one-time keys in the order of their IDs, and its current
/// fallback key, sealed with ChaCha20-Poly1305 under `key` and a random
/// nonce from `io`. The device holds no sessions.
pub inline fn dehydrate(account: *const Account, io: std.Io, key: *const [dehydration_key_length]u8, out: []u8) DehydrateError!Dehydrated {
    return stack.callThenBurn(.hash, dehydrateInner, .{ account, io, key, out });
}

fn dehydrateInner(account: *const Account, io: std.Io, key: *const [dehydration_key_length]u8, out: []u8) DehydrateError!Dehydrated {
    var nonce: [dehydration_nonce_length]u8 = undefined;
    io.random(&nonce);
    return account.dehydrateDeterministicInner(key, nonce, out);
}

/// `dehydrate` under the nonce given.
pub inline fn dehydrateDeterministic(
    account: *const Account,
    key: *const [dehydration_key_length]u8,
    nonce: [dehydration_nonce_length]u8,
    out: []u8,
) DehydrateError!Dehydrated {
    return stack.callThenBurn(.hash, dehydrateDeterministicInner, .{ account, key, nonce, out });
}

fn dehydrateDeterministicInner(
    account: *const Account,
    key: *const [dehydration_key_length]u8,
    nonce: [dehydration_nonce_length]u8,
    out: []u8,
) DehydrateError!Dehydrated {
    const seed = if (account.ed25519_key.seed) |*seed| seed else return error.MissingSeed;
    const raw_length = account.rawDehydratedLength();
    const sealed_length = raw_length + ChaCha20Poly1305.tag_length;
    const encoded_length = base64.encodedLength(sealed_length);
    if (out.len < encoded_length) return error.NoSpaceLeft;
    // The pickle is written at the end of `out`, sealed in place and
    // encoded in place, as libolm's pickles are.
    const sealed = out[encoded_length - sealed_length ..][0..sealed_length];
    const raw = sealed[0..raw_length];
    var w: pickling.Writer = .fixed(raw);
    w.writeU32(dehydrated_pickle_version);
    w.writeBytes(&account.curve25519_key.secret_key);
    w.writeBytes(seed);
    const keys = account.one_time_keys[0..account.one_time_key_count];
    w.writeU32(@intCast(keys.len));
    // vodozemac writes its keys from a map ordered by ID; ours are newest
    // first.
    var order: [max_one_time_keys]u8 = undefined;
    for (order[0..keys.len], 0..) |*i, j| i.* = @intCast(j);
    std.mem.sort(u8, order[0..keys.len], keys, lessById);
    for (order[0..keys.len]) |i| w.writeBytes(&keys[i].key_pair.secret_key);
    w.writeBool(account.fallback_key_count >= 1);
    if (account.fallback_key_count >= 1) w.writeBytes(&account.fallback_key.key_pair.secret_key);
    ChaCha20Poly1305.encrypt(raw, sealed[raw_length..][0..ChaCha20Poly1305.tag_length], raw, "", nonce, key.*);
    var dehydrated: Dehydrated = .{ .ciphertext = base64.encode(out, sealed), .nonce = undefined };
    _ = base64.encode(&dehydrated.nonce, &nonce);
    return dehydrated;
}

fn lessById(keys: []const OneTimeKey, a: u8, b: u8) bool {
    return keys[a].id < keys[b].id;
}

pub const RehydrateError = pickling.Error || error{
    /// The ciphertext is not base64.
    InvalidBase64,
    /// The nonce is not twelve bytes in base64.
    InvalidNonce,
    /// The key is wrong, or the device was changed.
    AuthenticationFailed,
};

/// Reads a dehydrated device, as vodozemac's
/// `Account::from_dehydrated_device` does, decrypting `ciphertext` in
/// place. Both parts may come with base64's padding or without. The
/// one-time keys take the IDs from 0 in the order the device lists them,
/// and are marked published, since the server holds them; the fallback
/// key takes the ID 0, published too. Of more than `max_one_time_keys`
/// keys, the account keeps the last. As in vodozemac, bytes after the
/// pickle are ignored.
pub inline fn rehydrate(key: *const [dehydration_key_length]u8, ciphertext: []u8, nonce: []const u8) RehydrateError!Account {
    return stack.callThenBurn(.large, rehydrateInner, .{ key, ciphertext, nonce });
}

fn rehydrateInner(key: *const [dehydration_key_length]u8, ciphertext: []u8, nonce: []const u8) RehydrateError!Account {
    const unpadded_nonce = base64.trimPadding(nonce) catch return error.InvalidNonce;
    var nonce_bytes: [dehydration_nonce_length]u8 = undefined;
    if ((base64.decodedLength(unpadded_nonce.len) catch return error.InvalidNonce) != nonce_bytes.len)
        return error.InvalidNonce;
    _ = base64.decode(&nonce_bytes, unpadded_nonce) catch return error.InvalidNonce;

    const unpadded = (base64.trimPadding(ciphertext) catch return error.InvalidBase64).len;
    const sealed = base64.decode(ciphertext, ciphertext[0..unpadded]) catch return error.InvalidBase64;
    if (sealed.len < ChaCha20Poly1305.tag_length) return error.AuthenticationFailed;
    const raw = sealed[0 .. sealed.len - ChaCha20Poly1305.tag_length];
    const tag = sealed[raw.len..][0..ChaCha20Poly1305.tag_length].*;
    ChaCha20Poly1305.decrypt(raw, raw, tag, "", nonce_bytes, key.*) catch return error.AuthenticationFailed;
    defer std.crypto.secureZero(u8, raw);

    var r: pickling.Reader = .fixed(raw);
    if (try r.readU32() != dehydrated_pickle_version) return error.UnknownPickleVersion;
    var account: Account = .empty;
    errdefer account.deinit();
    account.curve25519_key = x25519.generateDeterministic(try r.readArray(x25519.secret_length));
    account.ed25519_key = ed25519.generateDeterministic(try r.readArray(ed25519.seed_length));
    const count = try r.readU32();
    // matrix-pickle refuses a list longer than this.
    if (count > std.math.maxInt(u16)) return error.CorruptedPickle;
    for (0..count) |id| {
        account.insertOneTimeKey(.{
            .id = @intCast(id),
            .is_published = true,
            .key_pair = x25519.generateDeterministic(try r.readArray(x25519.secret_length)),
        });
    }
    account.next_one_time_key_id = count -% 1;
    if (try r.readBool()) {
        account.fallback_key = .{
            .id = 0,
            .is_published = true,
            .key_pair = x25519.generateDeterministic(try r.readArray(x25519.secret_length)),
        };
        account.fallback_key_count = 1;
    }
    return account;
}

// JSON helpers.

fn writeBase64(w: *std.Io.Writer, bytes: []const u8) void {
    var buf: [base64.encodedLength(64)]u8 = undefined;
    w.writeAll(base64.encode(&buf, bytes)) catch unreachable;
}

fn encodeKeyId(id: u32) [key_id_length]u8 {
    var raw: [4]u8 = undefined;
    std.mem.writeInt(u32, &raw, id, .big);
    var out: [key_id_length]u8 = undefined;
    _ = base64.encode(&out, &raw);
    return out;
}

/// The length of `{"curve25519":{…}}` holding `count` keys.
fn keysJsonLength(count: usize) usize {
    // Each key is "<id>":"<key>" and a separator, which the first key's
    // opening brace stands in for.
    const per_key = 1 + 1 + key_id_length + 3 + base64.encodedLength(32) + 1;
    return "{\"curve25519\":}}".len + (if (count == 0) 1 else count * per_key);
}

fn writeKeysJson(w: *std.Io.Writer, keys: anytype) void {
    w.writeAll("{\"curve25519\":") catch unreachable;
    var separator: u8 = '{';
    while (keys.next()) |key| {
        w.writeByte(separator) catch unreachable;
        w.writeByte('"') catch unreachable;
        w.writeAll(&key.keyId()) catch unreachable;
        w.writeAll("\":\"") catch unreachable;
        writeBase64(w, &key.public_key);
        w.writeByte('"') catch unreachable;
        separator = ',';
    }
    if (separator != ',') w.writeByte(separator) catch unreachable;
    w.writeAll("}}") catch unreachable;
}

const SingleIterator = struct {
    key: ?PublicOneTimeKey,

    fn next(it: *SingleIterator) ?PublicOneTimeKey {
        defer it.key = null;
        return it.key;
    }
};

const testing = std.testing;
const vodozemac = @import("pickle/vectors.zig");

test "each call that handles the account's secrets stays within the stack it overwrites" {
    const seed: [seed_length]u8 = @splat(8);
    try stack.expectWithin(.large, generateDeterministicInner, .{seed});
    try stack.expectWithin(.large, generateInner, .{testing.io});

    // A full account, whose calls copy the most.
    var account: Account = .generateDeterministic(seed);
    defer account.deinit();
    var seeds: [max_one_time_keys][key_seed_length]u8 = undefined;
    for (&seeds, 0..) |*key_seed, i| key_seed.* = @splat(@intCast(i));
    try stack.expectWithinRestoring(.curve, generateOneTimeKeysDeterministicInner, .{ &account, &seeds }, &account);
    try stack.expectWithinRestoring(.curve, generateOneTimeKeysInner, .{ &account, testing.io, 3 }, &account);
    account.generateOneTimeKeysDeterministic(&seeds);
    account.generateFallbackKeyDeterministic(@splat(0xf0));
    const fallback_seed: [key_seed_length]u8 = @splat(0xf1);
    try stack.expectWithinRestoring(.curve, generateFallbackKeyDeterministicInner, .{ &account, fallback_seed }, &account);
    try stack.expectWithinRestoring(.curve, generateFallbackKeyInner, .{ &account, testing.io }, &account);
    account.generateFallbackKeyDeterministic(fallback_seed);
    // The newest key, the first, so that every other key moves.
    try stack.expectWithinRestoring(.shallow, removeOneTimeKeyInner, .{ &account, account.one_time_keys[0].key_pair.public_key }, &account);

    var raw: [8192]u8 = undefined;
    const raw_length = account.rawPickleLength();
    var w: pickling.Writer = .fixed(raw[0..raw_length]);
    try stack.expectWithinRestoring(.shallow, writePickleInner, .{ &account, &w }, &w);
    account.writePickle(&w);
    var r: pickling.Reader = .fixed(raw[0..raw_length]);
    try stack.expectWithinRestoring(.large, readPickleInner, .{&r}, &r);

    var pickled: [16384]u8 = undefined;
    try stack.expectWithin(.symmetric, pickleInner, .{ &account, "key", &pickled });
    const sealed = try account.pickle("key", &pickled);
    try stack.expectWithinRestoring(.large, unpickleModeInner, .{ "key", sealed, .strict }, &pickled);

    const json_key: [json.key_length]u8 = @splat(5);
    var pickled_json: [64 * 1024]u8 = undefined;
    try stack.expectWithin(.large, pickledJsonLengthInner, .{&account});
    try stack.expectWithin(.large, pickleJsonInner, .{ &account, &json_key, &pickled_json });
    const sealed_json = try account.pickleJson(&json_key, &pickled_json);
    try stack.expectWithinRestoring(.large, unpickleJsonInner, .{ &json_key, sealed_json }, &pickled_json);

    const dehydration_key: [dehydration_key_length]u8 = @splat(9);
    const nonce: [dehydration_nonce_length]u8 = @splat(1);
    var dehydrated: [16384]u8 = undefined;
    try stack.expectWithin(.hash, dehydrateInner, .{ &account, testing.io, &dehydration_key, &dehydrated });
    try stack.expectWithin(.hash, dehydrateDeterministicInner, .{ &account, &dehydration_key, nonce, &dehydrated });
    const device = try account.dehydrateDeterministic(&dehydration_key, nonce, &dehydrated);
    try stack.expectWithinRestoring(.large, rehydrateInner, .{ &dehydration_key, device.ciphertext, &device.nonce }, &dehydrated);
}

test "an account keeps the newest hundred one-time keys, the newest first" {
    var account = generateDeterministic(@splat(7));
    defer account.deinit();
    var seeds: [120][32]u8 = undefined;
    for (&seeds, 0..) |*s, i| s.* = @splat(@intCast(i));
    account.generateOneTimeKeysDeterministic(&seeds);
    try testing.expectEqual(max_one_time_keys, account.one_time_key_count);
    try testing.expectEqual(120, account.one_time_keys[0].id);
    try testing.expectEqual(21, account.one_time_keys[99].id);

    const removed = account.removeOneTimeKey(account.one_time_keys[5].key_pair.public_key);
    try testing.expectEqual(115, removed.?);
    try testing.expectEqual(99, account.one_time_key_count);
    try testing.expectEqual(null, account.removeOneTimeKey(@splat(0)));

    try testing.expectEqual(99, account.markKeysAsPublished());
    try testing.expectEqual(0, account.markKeysAsPublished());
    var buffer: [64]u8 = undefined;
    try testing.expectEqualStrings("{\"curve25519\":{}}", try account.oneTimeKeysJson(&buffer));
}

test "fallback keys rotate through two" {
    var account = generateDeterministic(@splat(1));
    defer account.deinit();
    try testing.expectEqual(null, account.fallbackKey());
    var buffer: [128]u8 = undefined;
    try testing.expectEqualStrings("{\"curve25519\":{}}", try fallbackKeyJson(account.fallbackKey(), &buffer));
    account.generateFallbackKeyDeterministic(@splat(2));
    const first = account.fallbackKey().?;
    account.generateFallbackKeyDeterministic(@splat(3));
    try testing.expectEqual(2, account.fallback_key_count);
    try testing.expect(account.findOneTimeKey(first.public_key) != null);
    try testing.expectEqual(first.id, account.removeOneTimeKey(first.public_key).?);
    account.forgetOldFallbackKey();
    try testing.expectEqual(null, account.findOneTimeKey(first.public_key));
    const written = try fallbackKeyJson(account.fallbackKey(), &buffer);
    try testing.expectEqual(fallbackKeyJsonLength(account.fallbackKey()), written.len);
    _ = account.markKeysAsPublished();
    try testing.expectEqual(null, account.unpublishedFallbackKey());
}

test "an account survives its pickle" {
    var account = generateDeterministic(@splat(9));
    defer account.deinit();
    var seeds: [3][32]u8 = .{ @splat(1), @splat(2), @splat(3) };
    account.generateOneTimeKeysDeterministic(&seeds);
    account.generateFallbackKeyDeterministic(@splat(4));
    var buffer: [2048]u8 = undefined;
    const pickled = try account.pickle("key", &buffer);
    try testing.expectEqual(account.pickledLength(), pickled.len);
    var copy: [2048]u8 = undefined;
    @memcpy(copy[0..pickled.len], pickled);
    var restored = try unpickle("key", copy[0..pickled.len]);
    defer restored.deinit();
    // The pickle is deterministic, so equal accounts give equal pickles.
    var again: [2048]u8 = undefined;
    try testing.expectEqualStrings(pickled, try restored.pickle("key", &again));
    try testing.expectEqual(account.identityKeys(), restored.identityKeys());
    @memcpy(copy[0..pickled.len], pickled);
    try testing.expectError(error.AuthenticationFailed, unpickle("other", copy[0..pickled.len]));
}

test "signatures match the Matrix specification's test vectors" {
    // The appendix "Cryptographic test vectors" of the specification signs
    // canonical JSON with the key whose seed is SIGNING_KEY_SEED. The seed's
    // last character carries two bits past its 32 bytes, so only a lax
    // decoder, such as libolm's, reads it.
    var seed: [seed_length]u8 = @splat(0);
    _ = try base64.decodeLax(seed[0..ed25519.seed_length], "YJDBA9Xnr2sVqXD9Vj7XVUnmFZcZrlw8Md7kMW+3XA1");
    var account = generateDeterministic(seed);
    defer account.deinit();

    const vectors = [_]struct { json: []const u8, signature: []const u8 }{
        .{ .json = "{}", .signature = "K8280/U9SSy9IVtjBuVeLr+HpOB4BQFWbg+UZaADMtTdGYI7Geitb76LTrr5QV/7Xg4ahLwYGYZzuHGZKM5ZAQ" },
        .{ .json = "{\"one\":1,\"two\":\"Two\"}", .signature = "KqmLSbO39/Bzb0QIYE82zqLwsA+PDzYIpIRA2sRQ4sL53+sN6/fpNSoqE7BP7vBZhG6kYdD13EIMJpvhJI+6Bw" },
    };
    for (vectors) |vector| {
        const signature = account.sign(vector.json);
        var encoded: [base64.encodedLength(ed25519.signature_length)]u8 = undefined;
        try testing.expectEqualStrings(vector.signature, base64.encode(&encoded, &signature));
        try ed25519.verify(account.identityKeys().ed25519, vector.json, signature);
    }
}

/// The account of `vodozemac.account`: five one-time keys, three of them
/// published, and two fallback keys.
fn vodozemacTestAccount() Account {
    var seed: [seed_length]u8 = undefined;
    for (&seed, 0..) |*byte, i| byte.* = @truncate(i * 5 + 1);
    var account: Account = .generateDeterministic(seed);
    var key_seeds: [5][key_seed_length]u8 = undefined;
    for (&key_seeds, 0..) |*key_seed, i| key_seed.* = @splat(@intCast(i + 40));
    account.generateOneTimeKeysDeterministic(key_seeds[0..3]);
    _ = account.markKeysAsPublished();
    account.generateFallbackKeyDeterministic(@splat(90));
    _ = account.markKeysAsPublished();
    account.generateFallbackKeyDeterministic(@splat(91));
    account.generateOneTimeKeysDeterministic(key_seeds[3..5]);
    return account;
}

test "an account pickles in vodozemac's format as vodozemac does, byte for byte, and reads its pickles" {
    var account = vodozemacTestAccount();
    defer account.deinit();

    var buffer: [8192]u8 = undefined;
    var copy: [8192]u8 = undefined;
    var again: [8192]u8 = undefined;
    try testing.expectEqual(vodozemac.account.len, account.pickledJsonLength());
    try testing.expectEqualStrings(vodozemac.account, try account.pickleJson(&vodozemac.key, &buffer));
    @memcpy(copy[0..vodozemac.account.len], vodozemac.account);
    var restored = try unpickleJson(&vodozemac.key, copy[0..vodozemac.account.len]);
    defer restored.deinit();
    // libolm's pickle holds every field but the seed, which the JSON shows.
    try testing.expectEqualStrings(try account.pickle("key", &buffer), try restored.pickle("key", &again));
    try testing.expectEqualStrings(vodozemac.account, try restored.pickleJson(&vodozemac.key, &buffer));

    // libolm's pickle keeps no seed, so vodozemac's has the expansion.
    var from_libolm = try unpickle(vodozemac.libolm_key, try account.pickle(vodozemac.libolm_key, &buffer));
    defer from_libolm.deinit();
    try testing.expectEqualStrings(vodozemac.account_from_libolm, try from_libolm.pickleJson(&vodozemac.key, &buffer));
    @memcpy(copy[0..vodozemac.account_from_libolm.len], vodozemac.account_from_libolm);
    var from_libolm_restored = try unpickleJson(&vodozemac.key, copy[0..vodozemac.account_from_libolm.len]);
    defer from_libolm_restored.deinit();
    try testing.expectEqualStrings(vodozemac.account_from_libolm, try from_libolm_restored.pickleJson(&vodozemac.key, &buffer));
}

test "an account vodozemac made reads with the keys it reported, and makes its next key under the next ID" {
    var buffer: [8192]u8 = undefined;
    var copy: [8192]u8 = undefined;
    @memcpy(copy[0..vodozemac.account_native.len], vodozemac.account_native);
    var account = try unpickleJson(&vodozemac.key, copy[0..vodozemac.account_native.len]);
    defer account.deinit();
    var encoded: [base64.encodedLength(32)]u8 = undefined;
    const identity = account.identityKeys();
    try testing.expectEqualStrings(vodozemac.account_native_curve25519, base64.encode(&encoded, &identity.curve25519));
    try testing.expectEqualStrings(vodozemac.account_native_ed25519, base64.encode(&encoded, &identity.ed25519));

    var count: usize = 0;
    var it = account.unpublishedOneTimeKeys();
    while (it.next()) |key| : (count += 1) {
        for (vodozemac.account_native_one_time_keys) |expected| {
            if (expected.id == key.id) {
                try testing.expectEqualStrings(expected.public_key, base64.encode(&encoded, &key.public_key));
                break;
            }
        } else return error.TestUnexpectedResult;
    }
    try testing.expectEqual(vodozemac.account_native_one_time_keys.len, count);
    const fallback = account.unpublishedFallbackKey().?;
    try testing.expectEqual(vodozemac.account_native_fallback_key.id, fallback.id);
    try testing.expectEqualStrings(vodozemac.account_native_fallback_key.public_key, base64.encode(&encoded, &fallback.public_key));
    try testing.expectEqualStrings(vodozemac.account_native, try account.pickleJson(&vodozemac.key, &buffer));

    // vodozemac had made keys 0 to 3.
    account.generateOneTimeKeysDeterministic(&.{@splat(7)});
    try testing.expectEqual(4, account.one_time_keys[0].id);
}

test "an account's pickle in vodozemac's format refuses IDs past 32 bits, and keeps the newest of too many keys" {
    const Pickle = JsonPickle;
    var storage: JsonStorage = undefined;
    var pickled: Pickle = .{
        .signing_key = .{ .normal = .{ .bytes = @splat(1) } },
        .diffie_hellman_key = .{ .bytes = @splat(2) },
        .one_time_keys = .{
            .next_key_id = 0,
            .public_keys = .initBuffer(&storage.public_keys),
            .private_keys = .initBuffer(&storage.private_keys),
        },
        .fallback_keys = .{ .key_id = .{ .value = 0 } },
    };
    const key: [json.key_length]u8 = @splat(3);
    var buffer: [32768]u8 = undefined;

    pickled.one_time_keys.next_key_id = 1 << 32;
    try testing.expectError(error.KeyIdOutOfRange, unpickleJson(&key, try json.pickle(pickled, &key, &buffer)));
    pickled.one_time_keys.next_key_id = 0;
    pickled.fallback_keys.fallback_key = .{ .key_id = .{ .value = 1 << 32 }, .key = .{ .bytes = @splat(4) }, .published = false };
    try testing.expectError(error.KeyIdOutOfRange, unpickleJson(&key, try json.pickle(pickled, &key, &buffer)));
    pickled.fallback_keys = .{ .key_id = .{ .value = 0 }, .previous_fallback_key = .{ .key_id = .{ .value = 0 }, .key = .{ .bytes = @splat(4) }, .published = true } };
    try testing.expectError(error.CorruptedPickle, unpickleJson(&key, try json.pickle(pickled, &key, &buffer)));

    // 150 keys, as vodozemac may hold: the account keeps the newest 100.
    var raw: std.Io.Writer = .fixed(&buffer);
    try raw.writeAll("{\"signing_key\":{\"Normal\":[");
    for (0..32) |i| try raw.print("{s}1", .{if (i == 0) "" else ","});
    try raw.writeAll("]},\"diffie_hellman_key\":[");
    for (0..32) |i| try raw.print("{s}2", .{if (i == 0) "" else ","});
    try raw.writeAll("],\"one_time_keys\":{\"key_id\":150,\"public_keys\":{},\"private_keys\":{");
    for (0..150) |id| {
        try raw.print("{s}\"{d}\":[", .{ if (id == 0) "" else ",", id });
        for (0..32) |i| try raw.print("{s}{d}", .{ if (i == 0) "" else ",", id % 256 });
        try raw.writeAll("]");
    }
    try raw.writeAll("}},\"fallback_keys\":{\"key_id\":0,\"fallback_key\":null,\"previous_fallback_key\":null}}");
    var scratch: [json_scratch_length]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&scratch);
    var parsed = try json.parse(JsonPickle, fba.allocator(), raw.buffered());
    var many = try fromJsonPickle(&parsed);
    defer many.deinit();
    try testing.expectEqual(max_one_time_keys, many.one_time_key_count);
    try testing.expectEqual(149, many.one_time_keys[0].id);
    try testing.expectEqual(50, many.one_time_keys[max_one_time_keys - 1].id);
    try testing.expectEqual(149, many.next_one_time_key_id);
}

test "an account's one-time keys in vodozemac's format take the older name of the next ID, and refuse a field given twice or left out" {
    var scratch: [json_scratch_length]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&scratch);
    const keys = try json.parse(OneTimeKeysJson, fba.allocator(), "{\"key_id\":2,\"other\":[1],\"public_keys\":{},\"private_keys\":{}}");
    try testing.expectEqual(2, keys.next_key_id);
    for ([_][]const u8{
        "{\"next_key_id\":1,\"key_id\":2,\"public_keys\":{},\"private_keys\":{}}",
        "{\"next_key_id\":1,\"public_keys\":{},\"public_keys\":{},\"private_keys\":{}}",
        "{\"next_key_id\":1,\"public_keys\":{}}",
        "{\"next_key_id\":1.0,\"public_keys\":{},\"private_keys\":{}}",
    }) |bad| {
        fba.reset();
        try testing.expectError(error.CorruptedPickle, json.parse(OneTimeKeysJson, fba.allocator(), bad));
    }
}

test "an account dehydrates as vodozemac dehydrates it, byte for byte, and rehydrates what vodozemac wrote" {
    var account = vodozemacTestAccount();
    defer account.deinit();
    var nonce: [dehydration_nonce_length]u8 = undefined;
    _ = try base64.decode(&nonce, vodozemac.dehydrated_nonce);
    var buffer: [8192]u8 = undefined;
    try testing.expectEqual(vodozemac.dehydrated_ciphertext.len, account.dehydratedLength());
    const dehydrated = try account.dehydrateDeterministic(&vodozemac.key, nonce, &buffer);
    try testing.expectEqualStrings(vodozemac.dehydrated_ciphertext, dehydrated.ciphertext);
    try testing.expectEqualStrings(vodozemac.dehydrated_nonce, &dehydrated.nonce);

    var copy: [8192]u8 = undefined;
    @memcpy(copy[0..vodozemac.dehydrated_ciphertext.len], vodozemac.dehydrated_ciphertext);
    var rehydrated = try rehydrate(&vodozemac.key, copy[0..vodozemac.dehydrated_ciphertext.len], vodozemac.dehydrated_nonce);
    defer rehydrated.deinit();
    try testing.expectEqual(account.identityKeys(), rehydrated.identityKeys());
    try testing.expectEqualStrings(vodozemac.rehydrated, try rehydrated.pickleJson(&vodozemac.key, &buffer));
    // vodozemac's IDs went 0 to 4, so the next key is 5.
    rehydrated.generateOneTimeKeysDeterministic(&.{@splat(7)});
    try testing.expectEqual(5, rehydrated.one_time_keys[0].id);
}

test "a dehydrated device refuses a wrong key, a changed byte and a bad nonce, and an account with no seed makes none" {
    var account = vodozemacTestAccount();
    defer account.deinit();
    const key: [dehydration_key_length]u8 = @splat(5);
    var buffer: [8192]u8 = undefined;
    var copy: [8192]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, account.dehydrate(testing.io, &key, buffer[0 .. account.dehydratedLength() - 1]));
    const dehydrated = try account.dehydrate(testing.io, &key, &buffer);
    const n = dehydrated.ciphertext.len;

    @memcpy(copy[0..n], dehydrated.ciphertext);
    var restored = try rehydrate(&key, copy[0..n], &dehydrated.nonce);
    try testing.expectEqual(account.identityKeys(), restored.identityKeys());
    restored.deinit();
    // Padded base64, as some writers pad it, reads the same.
    @memcpy(copy[0..n], dehydrated.ciphertext);
    const padded = std.mem.alignForward(usize, n, 4);
    @memset(copy[n..padded], '=');
    var nonce_padded: [dehydrated.nonce.len + 4]u8 = undefined;
    @memcpy(nonce_padded[0..dehydrated.nonce.len], &dehydrated.nonce);
    const nonce_padded_length = std.mem.alignForward(usize, dehydrated.nonce.len, 4);
    @memset(nonce_padded[dehydrated.nonce.len..nonce_padded_length], '=');
    restored = try rehydrate(&key, copy[0..padded], nonce_padded[0..nonce_padded_length]);
    restored.deinit();

    @memcpy(copy[0..n], dehydrated.ciphertext);
    try testing.expectError(error.AuthenticationFailed, rehydrate(&@as([dehydration_key_length]u8, @splat(6)), copy[0..n], &dehydrated.nonce));
    @memcpy(copy[0..n], dehydrated.ciphertext);
    copy[n / 2] = if (copy[n / 2] == 'A') 'B' else 'A';
    try testing.expectError(error.AuthenticationFailed, rehydrate(&key, copy[0..n], &dehydrated.nonce));
    @memcpy(copy[0..n], dehydrated.ciphertext);
    try testing.expectError(error.InvalidNonce, rehydrate(&key, copy[0..n], dehydrated.nonce[0..15]));
    // A character outside the alphabet, which no nonce makes valid, where a
    // character cut from the end leaves valid base64 when the bits it frees
    // happen to be zero.
    @memcpy(copy[0..n], dehydrated.ciphertext);
    copy[n / 2] = '*';
    try testing.expectError(error.InvalidBase64, rehydrate(&key, copy[0..n], &dehydrated.nonce));

    var from_libolm = try unpickle("key", try account.pickle("key", &buffer));
    defer from_libolm.deinit();
    try testing.expectError(error.MissingSeed, from_libolm.dehydrate(testing.io, &key, &copy));
}
