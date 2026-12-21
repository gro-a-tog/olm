//! Builds zlinter and runs it over olm, one directory up, with the rules
//! std's own code follows. The linter is a package of its own so that a
//! `zig build` of olm, or of a project that depends on it, never compiles its
//! build script.

const std = @import("std");
const zlinter = @import("zlinter");

/// The tracked directories, relative to olm's root, that the linter does not
/// read.
const unlinted: []const []const u8 = &.{
    // Notes and kept evidence, not meant to compile.
    ".audit",
};

/// The project's own rules, each in `rules/<name>.zig` with its tests, as
/// zui keeps them. The first three come from tako's lint package. The others
/// were ziglint's, whose number README.md gives beside each.
const own_rules = [_][]const u8{
    "no_name_prefix",
    "no_c_outside_ffi",
    "no_unapproved_vtable",
    "no_duplicate_import",
    "split_compound_assert",
    "this_alias",
    "no_redundant_catch",
    "prefer_write_all",
    "specific_testing_assertion",
    "no_instance_decl_access",
};

pub fn build(b: *std.Build) void {
    const test_step = b.step("test", "Test the project's own rules");
    const zlinter_dependency = b.dependency("zlinter", .{});
    const zlinter_module = zlinter_dependency.module("zlinter");
    for (own_rules) |name| {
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

    // std has no limit on the length of a name.
    builder.addRule(.{ .builtin = .declaration_naming }, .{
        // The rule takes a struct with no fields for a namespace, but std
        // names some in TitleCase, as `std.hash_map.StringContext`.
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

    builder.addRule(.{ .builtin = .no_unused }, .{ .container_declaration = .@"error" });
    builder.addRule(.{ .builtin = .no_deprecated }, .{ .severity = .@"error" });
    builder.addRule(.{ .builtin = .no_comment_out_code }, .{ .severity = .@"error" });

    builder.addRule(.{ .builtin = .require_fmt }, .{ .severity = .@"error" });
    builder.addRule(.{ .builtin = .no_hidden_allocations }, .{ .severity = .@"error" });
    builder.addRule(.{ .builtin = .no_orelse_unreachable }, .{ .severity = .@"error" });
    builder.addRule(.{ .builtin = .no_literal_only_bool_expression }, .{});
    builder.addRule(.{ .builtin = .switch_case_ordering }, .{ .else_is_last = .@"error" });

    builder.addRule(.{ .custom = .{ .name = "no_name_prefix", .path = "rules/no_name_prefix.zig" } }, .{
        .prefixes = &[_][]const u8{ "zig", "olm" },
    });
    builder.addRule(.{ .custom = .{ .name = "no_c_outside_ffi", .path = "rules/no_c_outside_ffi.zig" } }, .{
        // libolm's C API, for the tests and the benchmark. Only a directory
        // whose `zlinter.zon` turns this rule off may import it.
        .c_modules = &[_][]const u8{"libolm"},
    });
    builder.addRule(.{ .custom = .{ .name = "no_unapproved_vtable", .path = "rules/no_unapproved_vtable.zig" } }, .{});
    builder.addRule(.{ .custom = .{ .name = "no_duplicate_import", .path = "rules/no_duplicate_import.zig" } }, .{});
    builder.addRule(.{ .custom = .{ .name = "split_compound_assert", .path = "rules/split_compound_assert.zig" } }, .{});
    builder.addRule(.{ .custom = .{ .name = "this_alias", .path = "rules/this_alias.zig" } }, .{});
    builder.addRule(.{ .custom = .{ .name = "no_redundant_catch", .path = "rules/no_redundant_catch.zig" } }, .{});
    builder.addRule(.{ .custom = .{ .name = "prefer_write_all", .path = "rules/prefer_write_all.zig" } }, .{});
    builder.addRule(.{ .custom = .{ .name = "specific_testing_assertion", .path = "rules/specific_testing_assertion.zig" } }, .{});
    builder.addRule(.{ .custom = .{ .name = "no_instance_decl_access", .path = "rules/no_instance_decl_access.zig" } }, .{});

    // The linter reads every Zig file that git does not ignore, tracked or not.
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
    run_linter.dependOn(test_step);

    const lint_step = b.step("lint", "Lint olm, after testing the project's own rules");
    lint_step.dependOn(run_linter);
}

/// Whether `path` names something inside `directory`.
fn isUnder(path: []const u8, directory: []const u8) bool {
    return path.len > directory.len and path[directory.len] == '/' and std.mem.startsWith(u8, path, directory);
}
