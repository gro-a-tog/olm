//! Builds the linters and runs them over olm, one directory up: zlinter
//! with the rules zui uses, and ziglint with the rules of its that std
//! follows.
//!
//! The linters are a package of their own so that olm's build never
//! compiles their build scripts: a dependency listed in olm's
//! `build.zig.zon` has its `build` function compiled into every `zig build`,
//! in olm and in every project that depends on olm. Here a linter that lags
//! a newer Zig fails `zig build lint` and nothing else.
//!
//! A built-in rule is in the set when std's own code follows it. README.md
//! in this directory says where the numbers for each rule are.

const std = @import("std");
const zlinter = @import("zlinter");

/// The directories no linter reads although git tracks them, from olm's
/// root. This is the only list: every other Zig file that git does not
/// ignore is linted.
const unlinted: []const []const u8 = &.{
    // The decision trail: briefs, and probes kept as evidence, which were
    // never meant to compile.
    ".audit",
};

pub fn build(b: *std.Build) void {
    const test_step = b.step("test", "Test the project's own rules");
    const zlinter_dependency = b.dependency("zlinter", .{});
    const zlinter_module = zlinter_dependency.module("zlinter");
    for ([_][]const u8{ "no_name_prefix", "no_c_outside_ffi", "no_unapproved_vtable" }) |name| {
        const rule_tests = b.addTest(.{
            .name = name,
            .root_module = b.createModule(.{
                .root_source_file = b.path(b.fmt("rules/{s}.zig", .{name})),
                .target = b.graph.host,
                .imports = &.{.{ .name = "zlinter", .module = zlinter_module }},
            }),
        });
        test_step.dependOn(&b.addRunArtifact(rule_tests).step);
    }

    var builder = zlinter.builder(b, .{ .dependency = zlinter_dependency });

    // Names. std has no limit on the length of a name, so those checks are off.
    builder.addRule(.{ .builtin = .declaration_naming }, .{
        // The rule takes every struct with no fields for a namespace, and
        // std names some such structs in TitleCase, as
        // `std.hash_map.StringContext`, so the rule does not judge the name
        // of a struct with no fields.
        .decl_that_is_namespace = .off,
        .decl_name_min_len = .off,
        .decl_name_max_len = .off,
    });
    builder.addRule(.{ .builtin = .field_naming }, .{
        // std names a field that holds a type like any other field: `child: type`.
        .struct_field_that_is_type = .{ .@"error" = .snake_case },
        .error_field_min_len = .off,
        .error_field_max_len = .off,
        .enum_field_min_len = .off,
        .enum_field_max_len = .off,
        .struct_field_min_len = .off,
        .struct_field_max_len = .off,
        .union_field_min_len = .off,
        .union_field_max_len = .off,
    });
    builder.addRule(.{ .builtin = .function_naming }, .{});
    builder.addRule(.{ .builtin = .file_naming }, .{});

    // Dead and outdated code.
    builder.addRule(.{ .builtin = .no_unused }, .{ .container_declaration = .@"error" });
    builder.addRule(.{ .builtin = .no_deprecated }, .{ .severity = .@"error" });
    builder.addRule(.{ .builtin = .no_comment_out_code }, .{ .severity = .@"error" });

    // Idioms std keeps to.
    builder.addRule(.{ .builtin = .require_fmt }, .{ .severity = .@"error" });
    builder.addRule(.{ .builtin = .no_hidden_allocations }, .{ .severity = .@"error" });
    builder.addRule(.{ .builtin = .no_orelse_unreachable }, .{ .severity = .@"error" });
    builder.addRule(.{ .builtin = .no_literal_only_bool_expression }, .{});
    builder.addRule(.{ .builtin = .switch_case_ordering }, .{ .else_is_last = .@"error" });

    // The project's own rules, which zui keeps too.
    builder.addRule(.{ .custom = .{ .name = "no_name_prefix", .path = "rules/no_name_prefix.zig" } }, .{
        .prefixes = &[_][]const u8{ "zig", "olm" },
    });
    builder.addRule(.{ .custom = .{ .name = "no_c_outside_ffi", .path = "rules/no_c_outside_ffi.zig" } }, .{
        // The module that declares libolm's C API for the tests and the
        // benchmark. Only a directory whose `zlinter.zon` turns this rule
        // off may import it.
        .c_modules = &[_][]const u8{"libolm"},
    });
    builder.addRule(.{ .custom = .{ .name = "no_unapproved_vtable", .path = "rules/no_unapproved_vtable.zig" } }, .{});

    // Both linters read every Zig file in the repository that git does not
    // ignore, tracked or not. A new directory is linted without anyone
    // adding it to a list, and a directory git ignores, such as the evidence
    // of a proof run, never is. `ziglint.sh` asks git the same question.
    const root = std.mem.trimEnd(u8, b.run(&.{ "git", "rev-parse", "--show-toplevel" }), "\n");
    const listed = b.run(&.{ "git", "-C", root, "ls-files", "--cached", "--others", "--exclude-standard", "--", "*.zig" });
    var files = std.mem.tokenizeScalar(u8, listed, '\n');
    next_file: while (files.next()) |file| {
        for (unlinted) |directory| {
            if (isUnder(file, directory)) continue :next_file;
        }
        // A file that was deleted and not yet staged is still on git's list.
        std.Io.Dir.cwd().access(b.graph.io, b.pathJoin(&.{ root, file }), .{}) catch continue;
        builder.addPaths(.{ .include_files = &.{b.path(b.fmt("../{s}", .{file}))} });
    }

    // Run from olm's root, so the linter reports paths relative to it.
    const run_linter = builder.build();
    run_linter.cast(std.Build.Step.Run).?.setCwd(b.path(".."));
    // A rule that fails its own tests has no business judging the code.
    run_linter.dependOn(test_step);

    // ziglint reads `.ziglint.zon` in olm's root, which turns off the rules
    // std does not follow. It cannot exclude a path, so `ziglint.sh` hands
    // it the files.
    const ziglint = b.dependency("ziglint", .{ .optimize = .ReleaseFast }).artifact("ziglint");
    const run_ziglint = b.addSystemCommand(&.{"sh"});
    run_ziglint.addFileArg(b.path("ziglint.sh"));
    run_ziglint.addArtifactArg(ziglint);
    run_ziglint.addArgs(unlinted);
    run_ziglint.setCwd(b.path(".."));
    run_ziglint.has_side_effects = true;
    run_ziglint.expectExitCode(0);

    const lint_step = b.step("lint", "Lint olm, after testing the project's own rules");
    lint_step.dependOn(run_linter);
    lint_step.dependOn(&run_ziglint.step);
}

/// Whether `path` names something inside `directory`.
fn isUnder(path: []const u8, directory: []const u8) bool {
    return path.len > directory.len and path[directory.len] == '/' and std.mem.startsWith(u8, path, directory);
}
