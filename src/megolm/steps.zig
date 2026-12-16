//! The steps that advance the Megolm ratchet (`Ratchet.zig`), for the
//! sessions, whose calls overwrite the stack once for all their work
//! (`crypto/stack.zig`): the steps leave that to them. `Ratchet.advance`
//! and `Ratchet.advanceTo` take these steps for callers outside olm, and
//! overwrite the stack after them.

const std = @import("std");
const Ratchet = @import("Ratchet.zig");
const HmacSha256 = @import("../crypto/hmac.zig").Hmac(.caller);

/// Sets R(to) to the hash of R(from), for each `to` from 3 down to
/// `lowest`, from the value R(from) had before any of them.
fn rehash(ratchet: *Ratchet, from: usize, lowest: usize) void {
    var keyed: HmacSha256 = .init(&ratchet.data[from]);
    defer keyed.deinit();
    var to: usize = Ratchet.part_count;
    while (to > lowest) {
        to -= 1;
        ratchet.data[to] = keyed.mac(&.{@intCast(to)});
    }
}

/// Advances the ratchet by one.
pub fn advance(ratchet: *Ratchet) void {
    ratchet.counter +%= 1;
    // The highest part whose byte of the counter rolled over to zero, or
    // R(3) when none did.
    var h: usize = 0;
    var mask: u32 = 0x00ff_ffff;
    while (h < Ratchet.part_count) : (h += 1) {
        if (ratchet.counter & mask == 0) break;
        mask >>= 8;
    }
    rehash(ratchet, @min(h, Ratchet.part_count - 1), @min(h, Ratchet.part_count - 1));
}

/// Advances the ratchet to `index`, which wraps around past 2^32 as the
/// counter does, as libolm's `megolm_advance_to` does.
pub fn advanceTo(ratchet: *Ratchet, index: u32) void {
    for (0..Ratchet.part_count) |j| {
        const shift: u5 = @intCast((Ratchet.part_count - j - 1) * 8);
        const mask: u32 = @as(u32, std.math.maxInt(u32)) << shift;
        // How many times R(j) must be rehashed; the mask handles wrapping.
        var steps: u32 = ((index >> shift) -% (ratchet.counter >> shift)) & 0xff;
        if (steps == 0) {
            // Only R(0) can see this: the index wrapped around past the
            // counter, and R(0) goes round all 256 times.
            if (index < ratchet.counter) steps = 0x100 else continue;
        }
        // All but the last step touch R(j) alone.
        while (steps > 1) : (steps -= 1) {
            HmacSha256.create(&ratchet.data[j], &.{@intCast(j)}, &ratchet.data[j]);
        }
        // The last also resets the parts after it.
        rehash(ratchet, j, j);
        ratchet.counter = index & mask;
    }
}
