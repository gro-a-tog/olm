//! Olm and Megolm, Matrix's end-to-end encryption, on `std.crypto`: `Account`,
//! `Session`, `megolm`, `sas` for device verification, `pk` for libolm's PK
//! encryption and signing, and `ecies` and `hpke` for QR code login. Nothing
//! allocates: results go into the caller's buffers, and a call that needs
//! random bytes takes an `std.Io`, or the bytes in its `Deterministic` form.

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

/// The libolm release whose API and formats this library reproduces.
pub const libolm_version: std.SemanticVersion = .{ .major = 3, .minor = 2, .patch = 16 };

/// SHA-256 of `input`, as libolm's `olm_sha256` computes before base64.
/// Overwrites the stack after it, since the input may be secret.
pub inline fn sha256(input: []const u8) [32]u8 {
    return stack.callThenBurn(.hash, dispatch.sha256, .{input});
}

/// The name of the kernel build this processor runs, for bug reports.
pub fn kernelBuildName() []const u8 {
    return dispatch.levelName();
}

/// Checks an Ed25519 signature, as libolm's `olm_ed25519_verify` does.
// zlinter-disable-next-line declaration_naming - a function the rule takes for a value
pub const verifyEd25519 = ed25519.verify;

test "sha256 stays within the stack it overwrites" {
    try stack.expectWithin(.hash, dispatch.sha256, .{"an input that may be secret, longer than one block of SHA-256's"});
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
