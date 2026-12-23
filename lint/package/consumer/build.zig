const std = @import("std");

pub fn build(b: *std.Build) void {
    const olm = b.dependency("olm", .{});
    const exe = b.addExecutable(.{
        .name = "consumer",
        .root_module = b.createModule(.{
            .root_source_file = b.path("main.zig"),
            .target = b.graph.host,
            .imports = &.{.{ .name = "olm", .module = olm.module("olm") }},
        }),
    });
    b.installArtifact(exe);
}
