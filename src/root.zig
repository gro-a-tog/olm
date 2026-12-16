//! Olm and Megolm, Matrix's end-to-end encryption, on `std.crypto`.
//!
//! `Account` holds a device's identity and one-time keys, `Session` is an
//! Olm session between two devices, and `megolm` has the group sessions of
//! a room. `sas` has the short authentication string that device
//! verification compares, and `pk` libolm's PK encryption, which key backup
//! uses, and PK signing, which cross-signing uses. `ecies` and `hpke` have
//! vodozemac's secure channels for logging in with a QR code (MSC4108).
//! Each has a fixed size and allocates nothing: messages go into buffers
//! the caller provides, and each operation that needs random bytes takes an
//! `std.Io` or, in its `Deterministic` form, the bytes.
//!
//! Beneath them are the primitives std lacks in the form libolm uses (HMAC
//! and HKDF over SHA-256 that keep their keyed state, AES-256-CBC with
//! PKCS#7, Ed25519 with libolm's expanded secret keys, and unpadded base64,
//! strict and as lax as libolm's) and the formats both protocols share: the
//! cipher, the messages and the encrypted pickles, byte for byte as the
//! specification and libolm have them.

const std = @import("std");
const dispatch = @import("crypto/dispatch.zig");
const stack = @import("crypto/stack.zig");

pub const Account = @import("Account.zig");
pub const Session = @import("Session.zig");
pub const megolm = @import("megolm.zig");
pub const sas = @import("sas.zig");
pub const pk = @import("pk.zig");
pub const ecies = @import("ecies.zig");
pub const hpke = @import("hpke.zig");
pub const base64 = @import("base64.zig").With(.callee);
pub const cipher = @import("cipher.zig").With(.callee);
pub const message = @import("message.zig");
pub const pickle = @import("pickle.zig").With(.callee);
pub const ed25519 = @import("crypto/ed25519.zig").With(.callee);
pub const x25519 = @import("crypto/x25519.zig").With(.callee);
pub const aes_cbc = @import("crypto/aes_cbc.zig").With(.callee);
pub const HmacSha256 = @import("crypto/hmac.zig").HmacSha256;
pub const HkdfSha256 = @import("crypto/hmac.zig").HkdfSha256;

/// The libolm release whose API and formats this library reproduces, which
/// `olm_get_library_version` reports.
pub const libolm_version: std.SemanticVersion = .{ .major = 3, .minor = 2, .patch = 16 };

/// SHA-256 of `input`, as libolm's `olm_sha256` computes before base64.
/// The input may be secret, so the call overwrites the stack after it, as
/// each call of olm that handles a secret does (`crypto/stack.zig`).
pub inline fn sha256(input: []const u8) [32]u8 {
    return stack.callThenBurn(.symmetric, dispatch.sha256, .{input});
}

/// Which build of the kernel, the code that costs, this processor runs:
/// "the target's", or one for a processor with more features than the
/// target's (`src/crypto/dispatch.zig`), for reports and bug reports.
pub fn kernelBuildName() []const u8 {
    return dispatch.levelName();
}

/// Checks an Ed25519 signature, as libolm's `olm_ed25519_verify` does.
// zlinter-disable-next-line declaration_naming - a function that `With` gives, which the rule takes for a value
pub const verifyEd25519 = ed25519.verify;

test "sha256 stays within the stack it overwrites" {
    try stack.expectWithin(.symmetric, dispatch.sha256, .{"an input that may be secret, longer than one block of SHA-256's"});
}

test {
    _ = Account;
    _ = Session;
    _ = megolm;
    _ = sas;
    _ = pk;
    _ = ecies;
    _ = hpke;
    _ = @import("base64.zig");
    _ = @import("cipher.zig");
    _ = message;
    _ = @import("pickle.zig");
    _ = @import("crypto/ed25519.zig");
    _ = @import("crypto/aes_cbc.zig");
    _ = @import("crypto/x25519.zig");
    _ = @import("crypto/hmac.zig");
    _ = @import("crypto/dispatch.zig");
    _ = @import("crypto/stack.zig");
}
