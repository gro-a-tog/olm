const std = @import("std");
const olm = @import("olm");

pub fn main() void {
    var account: olm.Account = .generateDeterministic(@splat(7));
    defer account.deinit();
    const keys = account.identityKeys();
    std.debug.print("identity key {x} from {s}\n", .{ keys.curve25519[0..4], olm.kernelBuildName() });
}
