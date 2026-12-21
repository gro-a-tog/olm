//! Flags a name given to `@This()` that std would not give it, as ziglint's
//! Z019, Z021 and Z022 did:
//!
//! - In a struct that has a name, the name serves, and an alias is a second
//!   name for it (Z019).
//! - At the top of a file with fields, the alias is the file's name, as in
//!   `std/Io/Writer.zig`, or `Self` (Z021).
//! - In a struct with no name, such as the one a generic function returns,
//!   the alias is `Self`, as in `std/array_list.zig` (Z022).
//!
//! The rule reads only `const X = @This();`. A struct inside a function or a
//! test has no name that its own body can use, so it counts as one with no
//! name, and so does the function's own scope.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Configuration of the `this_alias` rule.
pub const Config = struct {
    /// Whether a misnamed alias is an error, a warning, or ignored.
    severity: zlinter.rules.LintProblemSeverity = .@"error",
};

/// Builds the `this_alias` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return .{
        .rule_id = "this_alias",
        .run = &run,
    };
}

fn run(
    rule: zlinter.rules.LintRule,
    session: *zlinter.session.LintSession,
    doc: *const zlinter.session.LintDocument,
    options: zlinter.rules.RunOptions,
) zlinter.rules.RunError!?zlinter.results.LintResult {
    const config = options.getConfig(Config);
    if (config.severity == .off) return null;

    const session_arena = session.runtime.sessionArena();
    const tree = doc.tree(session);
    const parents = doc.lineage.items(.parent);
    const file_name = std.Io.Dir.path.stem(std.Io.Dir.path.basename(doc.absPath(session)));

    var problems: std.ArrayList(zlinter.results.LintProblem) = .empty;
    for (0..tree.nodes.len) |index| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(index));
        switch (tree.nodeTag(node)) {
            .builtin_call_two, .builtin_call_two_comma => {},
            else => continue,
        }
        if (!std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(node)), "@This")) continue;

        const parent = parents[@backingInt(node)] orelse continue;
        const var_decl = tree.fullVarDecl(parent) orelse continue;
        if (var_decl.ast.init_node.unwrap() != node) continue;
        if (tree.tokenTag(var_decl.ast.mut_token) != .keyword_const) continue;
        const name_token = var_decl.ast.mut_token + 1;
        const alias = tree.tokenSlice(name_token);

        const message = switch (scopeOf(tree, parents, parent)) {
            .named => |struct_name| try session_arena.print(
                "The struct is named {s}. Use {s} and drop this alias of @This()",
                .{ struct_name, struct_name },
            ),
            .file => if (std.mem.eql(u8, alias, "Self") or
                std.ascii.eqlIgnoreCase(alias, file_name) or
                !hasFields(tree, tree.rootDecls()))
                continue
            else
                try session_arena.print(
                    "Name the file's alias of @This() {s}, after the file, or Self",
                    .{file_name},
                ),
            .unnamed => if (std.mem.eql(u8, alias, "Self"))
                continue
            else
                "Name this alias of @This() Self, since its struct has no name",
        };
        try problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfToken(tree, name_token),
            .end = .endOfToken(tree, name_token),
            .message = message,
        });
    }

    return if (problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, problems.items)
    else
        null;
}

const Scope = union(enum) {
    /// The top level of the file.
    file,
    /// A struct that a declaration names, which its body can use.
    named: []const u8,
    /// A struct with no name, or a function or a test.
    unnamed,
};

/// Returns the scope that `decl` declares a name in.
fn scopeOf(tree: Ast, parents: []const ?Ast.Node.Index, decl: Ast.Node.Index) Scope {
    var in_function = false;
    var current = decl;
    const container = while (parents[@backingInt(current)]) |parent| : (current = parent) {
        switch (tree.nodeTag(parent)) {
            .root => return if (in_function) .unnamed else .file,
            .fn_decl, .test_decl => in_function = true,
            else => if (isContainer(tree, parent)) break parent,
        }
    } else return if (in_function) .unnamed else .file;

    // A struct declared in a function or a test is one its body cannot name.
    current = container;
    while (parents[@backingInt(current)]) |parent| : (current = parent) {
        switch (tree.nodeTag(parent)) {
            .fn_decl, .test_decl => return .unnamed,
            else => {},
        }
    }

    const holder = parents[@backingInt(container)] orelse return .unnamed;
    const var_decl = tree.fullVarDecl(holder) orelse return .unnamed;
    if (var_decl.ast.init_node.unwrap() != container) return .unnamed;
    return .{ .named = tree.tokenSlice(var_decl.ast.mut_token + 1) };
}

fn isContainer(tree: Ast, node: Ast.Node.Index) bool {
    return switch (tree.nodeTag(node)) {
        .container_decl,
        .container_decl_trailing,
        .container_decl_two,
        .container_decl_two_trailing,
        .container_decl_arg,
        .container_decl_arg_trailing,
        .tagged_union,
        .tagged_union_trailing,
        .tagged_union_two,
        .tagged_union_two_trailing,
        .tagged_union_enum_tag,
        .tagged_union_enum_tag_trailing,
        => true,
        else => false,
    };
}

fn hasFields(tree: Ast, members: []const Ast.Node.Index) bool {
    for (members) |member| switch (tree.nodeTag(member)) {
        .container_field_init, .container_field_align, .container_field => return true,
        else => {},
    };
    return false;
}

fn expectFound(source: [:0]const u8, filename: []const u8, found: []const [2][]const u8) !void {
    var expected: std.ArrayList(zlinter.testing.LintProblemExpectation) = .empty;
    defer expected.deinit(std.testing.allocator);
    for (found) |each| try expected.append(std.testing.allocator, .{
        .rule_id = "this_alias",
        .severity = .@"error",
        .slice = each[0],
        .message = each[1],
    });
    try zlinter.testing.testRunRule(buildRule(.{}), source, .{ .filename = filename }, Config{}, expected.items);
}

test "flags an alias in a named struct" {
    // ziglint's tests "Z019: @This() in named struct should warn" and "Z019:
    // nested named struct should warn".
    try expectFound(
        \\const Foo = struct {
        \\    const Self = @This();
        \\};
        \\const Outer = struct {
        \\    const Inner = struct {
        \\        const Self = @This();
        \\    };
        \\};
    , "path/to/test.zig", &.{
        .{ "Self", "The struct is named Foo. Use Foo and drop this alias of @This()" },
        .{ "Self", "The struct is named Inner. Use Inner and drop this alias of @This()" },
    });
}

test "flags an alias in a method of a named struct" {
    try expectFound(
        \\pub const Foo = struct {
        \\    fn f() void {
        \\        const T = @This();
        \\        _ = T;
        \\    }
        \\};
    , "path/to/test.zig", &.{
        .{ "T", "The struct is named Foo. Use Foo and drop this alias of @This()" },
    });
}

test "passes Self in a struct with no name" {
    // ziglint's tests "Z019: @This() in anonymous struct is ok", "Z019:
    // @This() in local struct (inside fn) is ok", "Z019: @This() in local
    // struct (inside test) is ok", "Z019: @This() in local struct inside
    // nested if blocks is ok" and "Z022: anonymous struct @This() alias Self
    // is ok".
    try expectFound(
        \\fn Generic(comptime T: type) type {
        \\    _ = T;
        \\    return struct {
        \\        const Self = @This();
        \\    };
        \\}
        \\fn foo() void {
        \\    const Local = struct {
        \\        const Self = @This();
        \\    };
        \\    _ = Local;
        \\}
        \\test {
        \\    const Local = struct {
        \\        const Self = @This();
        \\    };
        \\    _ = Local;
        \\}
        \\fn bar() void {
        \\    if (true) {
        \\        if (true) {
        \\            if (true) {
        \\                const Local = struct {
        \\                    const Self = @This();
        \\                };
        \\                _ = Local;
        \\            }
        \\        }
        \\    }
        \\}
    , "path/to/test.zig", &.{});
}

test "flags another alias in a struct with no name" {
    // ziglint's tests "Z022: anonymous struct @This() alias should be Self"
    // and "Z022: local struct @This() alias should be Self", and a struct
    // that is a field's type.
    try expectFound(
        \\fn Generic(comptime T: type) type {
        \\    _ = T;
        \\    return struct {
        \\        const This = @This();
        \\    };
        \\}
        \\fn foo() void {
        \\    const Local = struct {
        \\        const This = @This();
        \\    };
        \\    _ = Local;
        \\}
        \\const Foo = struct {
        \\    field: struct {
        \\        const Me = @This();
        \\    },
        \\};
    , "path/to/test.zig", &.{
        .{ "This", "Name this alias of @This() Self, since its struct has no name" },
        .{ "This", "Name this alias of @This() Self, since its struct has no name" },
        .{ "Me", "Name this alias of @This() Self, since its struct has no name" },
    });
}

test "passes a file's alias named after the file or Self" {
    // ziglint's tests "Z021: file-struct @This() alias matching filename is
    // ok" and "Z021: file-struct @This() alias Self is ok". ziglint compared
    // the name with the file's without case, and so does the rule.
    try expectFound(
        \\const Writer = @This();
        \\value: u32,
    , "path/to/Writer.zig", &.{});
    try expectFound(
        \\const Self = @This();
        \\value: u32,
    , "path/to/Writer.zig", &.{});
    try expectFound(
        \\const writer = @This();
        \\value: u32,
    , "path/to/Writer.zig", &.{});
}

test "flags a file's alias named otherwise" {
    // ziglint's test "Z021: file-struct @This() alias should match filename
    // or Self".
    try expectFound(
        \\const SelfType = @This();
        \\value: u32,
    , "path/to/Writer.zig", &.{
        .{ "SelfType", "Name the file's alias of @This() Writer, after the file, or Self" },
    });
}

test "passes any alias in a file without fields" {
    try expectFound(
        \\const root = @This();
        \\pub fn f() void {}
    , "path/to/test.zig", &.{});
}

test "passes @This() as an argument and in a variable" {
    // ziglint's test "Z020: @This() as function argument is ok".
    try expectFound(
        \\const Foo = struct {
        \\    comptime {
        \\        std.testing.refAllDecls(@This());
        \\    }
        \\};
        \\var mutable = @This();
    , "path/to/test.zig", &.{});
}
