//! Flags a declaration whose name starts with the name of a language or a
//! module, such as `zigUpcastClass` or `gtk_window_title`.
//!
//! A name is reached through its namespace, so the prefix repeats what the
//! namespace already says. Write `replacements.upcastClass`, not
//! `zigUpcastClass`. Zig's style guide calls this "Avoid Redundant Names in
//! Fully-Qualified Namespaces".
//!
//! The rule checks functions and container-level declarations. It skips
//! `extern` and `export` declarations, which carry the name of a C symbol,
//! and an alias that keeps the name it points at, such as
//! `const GtkWidget = c.GtkWidget;`.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Configuration of the `no_name_prefix` rule.
pub const Config = struct {
    /// Whether a prefixed name is an error, a warning, or ignored.
    severity: zlinter.rules.LintProblemSeverity = .@"error",

    /// The words a name must not start with, in lower case. A prefix matches
    /// the first word of a name, so `zig` matches `zigFoo`, `ZigFoo` and
    /// `zig_foo`. It matches neither `zigzag` nor a declaration named `zig`.
    prefixes: []const []const u8 = &.{"zig"},
};

/// Builds the `no_name_prefix` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return .{
        .rule_id = "no_name_prefix",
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
        const node, const connections = tuple;
        const name_token = declNameToken(tree, node, connections) orelse continue;
        const name = zlinter.strings.normalizeIdentifierName(tree.tokenSlice(name_token));
        const prefix = findPrefix(name, config.prefixes) orelse continue;

        try problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfToken(tree, name_token),
            .end = .endOfToken(tree, name_token),
            .message = try session_arena.print(
                "The name starts with `{s}`. Drop the prefix and group the declaration under a namespace",
                .{prefix},
            ),
        });
    }

    return if (problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, problems.items)
    else
        null;
}

/// Returns the name token of `node` when it is a declaration this rule
/// checks: a function, or a constant or variable that is a container member.
fn declNameToken(
    tree: Ast,
    node: Ast.Node.Index,
    connections: zlinter.ast.NodeConnections,
) ?Ast.TokenIndex {
    switch (tree.nodeTag(node)) {
        .fn_proto, .fn_proto_multi, .fn_proto_one, .fn_proto_simple => {
            var buffer: [1]Ast.Node.Index = undefined;
            const fn_proto = tree.fullFnProto(&buffer, node).?;
            if (fn_proto.extern_export_inline_token) |token| {
                if (isForeignSymbol(tree, token)) return null;
            }
            return fn_proto.name_token;
        },
        else => {},
    }

    const var_decl = tree.fullVarDecl(node) orelse return null;
    if (!zlinter.ast.isContainerMember(tree, connections)) return null;
    if (var_decl.extern_export_token) |token| {
        if (isForeignSymbol(tree, token)) return null;
    }

    const name_token = var_decl.ast.mut_token + 1;
    if (var_decl.ast.init_node.unwrap()) |init_node| {
        if (tree.nodeTag(init_node) == .field_access) {
            const aliased = tree.tokenSlice(tree.lastToken(init_node));
            if (std.mem.eql(u8, aliased, tree.tokenSlice(name_token))) return null;
        }
    }
    return name_token;
}

/// Whether `token` marks a declaration that binds a C symbol name.
fn isForeignSymbol(tree: Ast, token: Ast.TokenIndex) bool {
    return switch (tree.tokenTag(token)) {
        .keyword_extern, .keyword_export => true,
        else => false,
    };
}

/// Returns the entry of `prefixes` that `name` starts with, if any.
fn findPrefix(name: []const u8, prefixes: []const []const u8) ?[]const u8 {
    const word = firstWord(name);
    if (word.len == name.len) return null;
    for (prefixes) |prefix| {
        if (std.ascii.eqlIgnoreCase(word, prefix)) return prefix;
    }
    return null;
}

/// Returns the first word of an identifier written in camelCase, TitleCase,
/// snake_case or MACRO_CASE. An acronym counts as one word, so the first word
/// of `GTKWindow` is `GTK`.
fn firstWord(name: []const u8) []const u8 {
    for (name, 0..) |char, i| {
        if (i == 0) continue;
        if (char == '_') return name[0..i];
        if (!std.ascii.isUpper(char)) continue;
        const follows_lower = !std.ascii.isUpper(name[i - 1]);
        const starts_word = i + 1 < name.len and std.ascii.isLower(name[i + 1]);
        if (follows_lower or starts_word) return name[0..i];
    }
    return name;
}

test firstWord {
    try std.testing.expectEqualStrings("zig", firstWord("zigUpcastClass"));
    try std.testing.expectEqualStrings("Zig", firstWord("ZigAllocator"));
    try std.testing.expectEqualStrings("zig", firstWord("zig_allocator"));
    try std.testing.expectEqualStrings("ZIG", firstWord("ZIG_VERSION"));
    try std.testing.expectEqualStrings("GTK", firstWord("GTKWindow"));
    try std.testing.expectEqualStrings("zigzag", firstWord("zigzag"));
    try std.testing.expectEqualStrings("zig", firstWord("zig"));
    try std.testing.expectEqualStrings("", firstWord(""));
}

test "flags a language or module prefix on functions and container-level declarations" {
    try zlinter.testing.testRunRule(
        buildRule(.{}),
        \\fn zigUpcastClass() void {}
        \\pub const ZigAllocator = struct {};
        \\var zig_allocator_count: usize = 0;
        \\const gtkWindowTitle = "xmpp";
        \\const Class = struct {
        \\    pub fn gtk_window_present() void {}
        \\};
    ,
        .{},
        Config{ .prefixes = &.{ "zig", "gtk" } },
        &.{
            .{
                .rule_id = "no_name_prefix",
                .severity = .@"error",
                .slice = "gtk_window_present",
                .message = "The name starts with `gtk`. Drop the prefix and group the declaration under a namespace",
            },
            .{
                .rule_id = "no_name_prefix",
                .severity = .@"error",
                .slice = "gtkWindowTitle",
                .message = "The name starts with `gtk`. Drop the prefix and group the declaration under a namespace",
            },
            .{
                .rule_id = "no_name_prefix",
                .severity = .@"error",
                .slice = "zig_allocator_count",
                .message = "The name starts with `zig`. Drop the prefix and group the declaration under a namespace",
            },
            .{
                .rule_id = "no_name_prefix",
                .severity = .@"error",
                .slice = "ZigAllocator",
                .message = "The name starts with `zig`. Drop the prefix and group the declaration under a namespace",
            },
            .{
                .rule_id = "no_name_prefix",
                .severity = .@"error",
                .slice = "zigUpcastClass",
                .message = "The name starts with `zig`. Drop the prefix and group the declaration under a namespace",
            },
        },
    );
}

test "passes names grouped with namespaces, C symbols, aliases and locals" {
    try zlinter.testing.testRunRule(
        buildRule(.{}),
        \\const c = @import("c");
        \\const gtk = @import("gtk");
        \\pub const replacements = struct {
        \\    pub fn upcastClass() void {}
        \\};
        \\fn zigzag() void {}
        \\extern fn gtk_window_new() ?*c.GtkWidget;
        \\export fn gtk_demo_get_type() usize {
        \\    return 0;
        \\}
        \\extern var gtk_major_version: c_uint;
        \\const GtkWidget = c.GtkWidget;
        \\const Callback = *const fn (zig_value: usize) void;
        \\fn present() void {
        \\    const gtk_window = gtk_window_new();
        \\    _ = gtk_window;
        \\}
    ,
        .{},
        Config{ .prefixes = &.{ "zig", "gtk" } },
        &.{},
    );
}

test "severity off disables the rule" {
    try zlinter.testing.testRunRule(
        buildRule(.{}),
        \\fn zigUpcastClass() void {}
    ,
        .{},
        Config{ .severity = .off },
        &.{},
    );
}
