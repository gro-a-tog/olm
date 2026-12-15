//! Flags raw C: the pointer-cast builtins `@ptrCast`, `@alignCast` and
//! `@constCast`, the type `anyopaque`, C pointers (`[*c]T`), and an import of
//! translated C headers.
//!
//! olm meets C only at libolm's ABI: the C library it exports, and the
//! tests and benchmark that call libolm. That code is the only place that
//! casts a pointer. Code everywhere else holds no pointer to an untyped C
//! object.
//!
//! An FFI directory is one that turns the rule off in its own `zlinter.zon`:
//!
//! ```zig
//! .{ .rules = .{ .no_c_outside_ffi = .{ .severity = .off } } }
//! ```
//!
//! A file of C code that cannot move into such a directory turns the rule
//! off for itself, below its doc comment, with the reason after the dash:
//!
//! ```zig
//! // zlinter-disable no_c_outside_ffi - libolm's C ABI
//! ```

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Configuration of the `no_c_outside_ffi` rule.
pub const Config = struct {
    /// Whether raw C is an error, a warning, or ignored.
    severity: zlinter.rules.LintProblemSeverity = .@"error",

    /// The import names of the modules that hold translated C headers.
    c_modules: []const []const u8 = &.{"c"},
};

/// The builtins that reinterpret a pointer.
const pointer_casts = [_][]const u8{ "@ptrCast", "@alignCast", "@constCast" };

/// Builds the `no_c_outside_ffi` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return .{
        .rule_id = "no_c_outside_ffi",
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
    const rule_arena = session.runtime.ruleArena();
    const tree = doc.tree(session);

    var problems: std.ArrayList(zlinter.results.LintProblem) = .empty;

    var it = try doc.nodeLineageIterator(.root, rule_arena);
    while (try it.next()) |tuple| {
        const node, _ = tuple;
        const message = describe(tree, node, config) orelse continue;

        try problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfNode(tree, node),
            .end = .endOfNode(tree, node),
            .message = try session_arena.dupe(u8, message),
        });
    }

    return if (problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, problems.items)
    else
        null;
}

/// Returns what is wrong with `node`, or null when it is not raw C.
fn describe(tree: Ast, node: Ast.Node.Index, config: Config) ?[]const u8 {
    switch (tree.nodeTag(node)) {
        .identifier => {
            if (std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(node)), "anyopaque"))
                return "`anyopaque` is an untyped C pointee. Keep it in an FFI directory, behind a wrapper that gives the call a typed form";
        },
        .builtin_call, .builtin_call_comma, .builtin_call_two, .builtin_call_two_comma => {
            const name = tree.tokenSlice(tree.nodeMainToken(node));
            for (pointer_casts) |pointer_cast| {
                if (std.mem.eql(u8, name, pointer_cast))
                    return "A pointer cast belongs in an FFI directory, one whose zlinter.zon turns no_c_outside_ffi off. Give the call a typed form there";
            }
            if (std.mem.eql(u8, name, "@import") and importsAnyOf(tree, node, config.c_modules))
                return "Translated C headers are for an FFI directory. Import its typed wrappers instead";
        },
        else => {},
    }

    const ptr_type = tree.fullPtrType(node) orelse return null;
    if (ptr_type.size == .c)
        return "A C pointer belongs in an FFI directory. Use a slice or a single-item pointer";
    return null;
}

/// Whether the `@import` call `node` names one of `modules`.
fn importsAnyOf(tree: Ast, node: Ast.Node.Index, modules: []const []const u8) bool {
    var buffer: [2]Ast.Node.Index = undefined;
    const params = tree.builtinCallParams(&buffer, node) orelse return false;
    if (params.len != 1 or tree.nodeTag(params[0]) != .string_literal) return false;

    const literal = tree.tokenSlice(tree.nodeMainToken(params[0]));
    const name = std.mem.trim(u8, literal, "\"");
    for (modules) |module| {
        if (std.mem.eql(u8, name, module)) return true;
    }
    return false;
}

test "flags pointer casts, anyopaque, C pointers and the raw C import" {
    try zlinter.testing.testRunRule(
        buildRule(.{}),
        \\const c = @import("c");
        \\fn activate(app: *c.GtkApplication, data: ?*anyopaque) callconv(.c) void {
        \\    const state: *State = @ptrCast(@alignCast(data));
        \\    const title: [*c]const u8 = state.title;
        \\    c.gtk_window_set_title(@constCast(state.window), title);
        \\    _ = app;
        \\}
    ,
        .{},
        Config{},
        &.{
            .{
                .rule_id = "no_c_outside_ffi",
                .severity = .@"error",
                .slice = "@constCast(state.window)",
                .message = "A pointer cast belongs in an FFI directory, one whose zlinter.zon turns no_c_outside_ffi off. Give the call a typed form there",
            },
            .{
                .rule_id = "no_c_outside_ffi",
                .severity = .@"error",
                .slice = "[*c]const u8",
                .message = "A C pointer belongs in an FFI directory. Use a slice or a single-item pointer",
            },
            .{
                .rule_id = "no_c_outside_ffi",
                .severity = .@"error",
                .slice = "@ptrCast(@alignCast(data))",
                .message = "A pointer cast belongs in an FFI directory, one whose zlinter.zon turns no_c_outside_ffi off. Give the call a typed form there",
            },
            .{
                .rule_id = "no_c_outside_ffi",
                .severity = .@"error",
                .slice = "@alignCast(data)",
                .message = "A pointer cast belongs in an FFI directory, one whose zlinter.zon turns no_c_outside_ffi off. Give the call a typed form there",
            },
            .{
                .rule_id = "no_c_outside_ffi",
                .severity = .@"error",
                .slice = "anyopaque",
                .message = "`anyopaque` is an untyped C pointee. Keep it in an FFI directory, behind a wrapper that gives the call a typed form",
            },
            .{
                .rule_id = "no_c_outside_ffi",
                .severity = .@"error",
                .slice = "@import(\"c\")",
                .message = "Translated C headers are for an FFI directory. Import its typed wrappers instead",
            },
        },
    );
}

test "passes code that goes through the bindings" {
    try zlinter.testing.testRunRule(
        buildRule(.{}),
        \\const std = @import("std");
        \\const gobject = @import("gobject");
        \\const gtk = @import("gtk");
        \\fn activate(app: *gtk.Application, state: *State) void {
        \\    const window = gobject.ext.cast(gtk.Window, app.newWindow()).?;
        \\    const titles: [*]const []const u8 = state.titles.ptr;
        \\    window.setTitle(titles[0]);
        \\    const count: u8 = @intCast(state.titles.len);
        \\    _ = count;
        \\}
    ,
        .{},
        Config{},
        &.{},
    );
}

test "c_modules names the modules that hold translated headers" {
    try zlinter.testing.testRunRule(
        buildRule(.{}),
        \\const c = @import("c");
        \\const strophe = @import("strophe_c");
    ,
        .{},
        Config{ .c_modules = &.{"strophe_c"} },
        &.{
            .{
                .rule_id = "no_c_outside_ffi",
                .severity = .@"error",
                .slice = "@import(\"strophe_c\")",
                .message = "Translated C headers are for an FFI directory. Import its typed wrappers instead",
            },
        },
    );
}

test "severity off disables the rule, as a zlinter.zon in src/ffi does" {
    try zlinter.testing.testRunRule(
        buildRule(.{}),
        \\const c = @import("c");
        \\fn untyped(data: ?*anyopaque) *u8 {
        \\    return @ptrCast(data);
        \\}
    ,
        .{ .filename = "src/ffi/gtk.zig" },
        Config{ .severity = .off },
        &.{},
    );
}
