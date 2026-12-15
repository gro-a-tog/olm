//! Flags a hand-built interface: a struct declared as `VTable`, and a struct
//! field named `vtable`.
//!
//! std has four hand-built interfaces: `Allocator`, `Io`, `Io.Reader` and
//! `Io.Writer`. Run over std, this rule finds those four and nothing else. A
//! new interface is justified only when a caller must supply its own
//! implementation of several operations that outlives one call, so the
//! project asks before it builds one.
//!
//! An approved interface carries zlinter's disable comment on the line above,
//! with the reason after the dash:
//!
//! ```zig
//! // zlinter-disable-next-line no_unapproved_vtable - approved 2026-11-21: callers supply the transport
//! pub const VTable = struct {
//! ```
//!
//! The rule also flags that comment when it gives no reason. It cannot do
//! the same for `zlinter-disable-current-line` or for a `zlinter-disable`
//! block, because zlinter drops every report on a line those comments cover
//! before the rule can object.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Configuration of the `no_unapproved_vtable` rule.
pub const Config = struct {
    /// Whether an unapproved interface is an error, a warning, or ignored.
    severity: zlinter.rules.LintProblemSeverity = .@"error",
};

const rule_id = "no_unapproved_vtable";

/// Builds the `no_unapproved_vtable` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return .{
        .rule_id = rule_id,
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
    const source = doc.source(session);

    var problems: std.ArrayList(zlinter.results.LintProblem) = .empty;

    var it = try doc.nodeLineageIterator(.root, rule_arena);
    while (try it.next()) |tuple| {
        const node, const connections = tuple;
        const found = findInterface(tree, node, connections) orelse continue;

        try problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfToken(tree, found.name_token),
            .end = .endOfToken(tree, found.name_token),
            .message = try session_arena.dupe(u8, found.message),
        });

        const line = doc.comments.lineNumber(tree.tokenStart(found.name_token));
        const comment = findBareApproval(doc.comments, source, line) orelse continue;
        const last_token = doc.comments.tokens[comment.last_token];
        try problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfComment(doc.comments, comment),
            // The location of a comment's last byte. `endOfComment` is one past it.
            .end = .{ .byte_offset = last_token.first_byte + last_token.len - 1 },
            .message = try session_arena.dupe(
                u8,
                "Approving an interface needs a reason. Write it after ` - ` in this comment",
            ),
        });
    }

    return if (problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, problems.items)
    else
        null;
}

const Interface = struct {
    name_token: Ast.TokenIndex,
    message: []const u8,
};

/// Returns the name `node` gives a hand-built interface, if it declares one.
fn findInterface(
    tree: Ast,
    node: Ast.Node.Index,
    connections: zlinter.ast.NodeConnections,
) ?Interface {
    if (tree.fullVarDecl(node)) |var_decl| {
        const name_token = var_decl.ast.mut_token + 1;
        if (!std.mem.eql(u8, tree.tokenSlice(name_token), "VTable")) return null;
        const init_node = var_decl.ast.init_node.unwrap() orelse return null;
        if (!isStruct(tree, init_node)) return null;
        return .{
            .name_token = name_token,
            .message = "`VTable` declares a hand-built interface. Ask before building one, then approve it with a disable comment that gives the reason",
        };
    }

    const field = tree.fullContainerField(node) orelse return null;
    if (field.ast.tuple_like) return null;
    if (!std.mem.eql(u8, tree.tokenSlice(field.ast.main_token), "vtable")) return null;
    const parent = connections.parent orelse return null;
    if (!isStruct(tree, parent)) return null;
    return .{
        .name_token = field.ast.main_token,
        .message = "A `vtable` field makes this struct a hand-built interface. Ask before building one, then approve it with a disable comment that gives the reason",
    };
}

/// Whether `node` is a struct: a `struct` container, or a file with fields.
fn isStruct(tree: Ast, node: Ast.Node.Index) bool {
    if (node == .root) return true;
    var buffer: [2]Ast.Node.Index = undefined;
    const container = tree.fullContainerDecl(&buffer, node) orelse return false;
    return tree.tokenTag(container.ast.main_token) == .keyword_struct;
}

/// Returns the `zlinter-disable-next-line` comment that silences this rule on
/// `line` without giving a reason, if there is one.
fn findBareApproval(
    comments: zlinter.comments.CommentsDocument,
    source: []const u8,
    line: usize,
) ?zlinter.comments.Comment {
    for (comments.comments) |comment| {
        const disabled = switch (comment.kind) {
            .disable_lint_lines => |disabled| disabled,
            else => continue,
        };
        if (line < disabled.line_start or line > disabled.line_end) continue;
        // The current-line form sits on the line it disables, where zlinter
        // would drop this report too.
        if (comments.tokens[comment.first_token].line == line) continue;

        const tokens = comments.tokens[comment.first_token .. comment.last_token + 1];
        if (disabled.rule_ids) |rule_ids| {
            const names = comments.tokens[rule_ids.first .. rule_ids.last + 1];
            for (names) |name| {
                if (std.mem.eql(u8, name.getSlice(source), rule_id)) break;
            } else continue;
        }
        if (!hasReason(tokens, source)) return comment;
    }
    return null;
}

/// Whether the tokens of a disable comment hold text after a ` - `.
fn hasReason(tokens: []const zlinter.comments.Token, source: []const u8) bool {
    for (tokens, 0..) |token, i| {
        if (std.mem.eql(u8, token.getSlice(source), "-")) return i + 1 < tokens.len;
    }
    return false;
}

test "flags a VTable struct and a vtable field" {
    try zlinter.testing.testRunRule(
        buildRule(.{}),
        \\pub const Transport = struct {
        \\    context: *Context,
        \\    vtable: *const VTable,
        \\
        \\    pub const VTable = struct {
        \\        send: *const fn (context: *Context, bytes: []const u8) usize,
        \\    };
        \\};
    ,
        .{},
        Config{},
        &.{
            .{
                .rule_id = "no_unapproved_vtable",
                .severity = .@"error",
                .slice = "VTable",
                .message = "`VTable` declares a hand-built interface. Ask before building one, then approve it with a disable comment that gives the reason",
            },
            .{
                .rule_id = "no_unapproved_vtable",
                .severity = .@"error",
                .slice = "vtable",
                .message = "A `vtable` field makes this struct a hand-built interface. Ask before building one, then approve it with a disable comment that gives the reason",
            },
        },
    );
}

test "passes concrete types, typed callbacks and uses of an existing interface" {
    try zlinter.testing.testRunRule(
        buildRule(.{}),
        \\const std = @import("std");
        \\const VTable = std.mem.Allocator.VTable;
        \\pub const Transport = struct {
        \\    allocator: std.mem.Allocator,
        \\    onMessage: *const fn (transport: *Transport, bytes: []const u8) void,
        \\
        \\    pub fn init(allocator: std.mem.Allocator) Transport {
        \\        const vtable = allocator.vtable;
        \\        _ = vtable;
        \\        return .{ .allocator = allocator, .onMessage = undefined };
        \\    }
        \\};
        \\const Tagged = union(enum) { vtable: void, direct: void };
    ,
        .{},
        Config{},
        &.{},
    );
}

/// Runs the rule over `source`, drops the reports that zlinter's disable
/// comments silence, as the linter does after a rule returns, and expects the
/// source text of the reports that remain.
fn expectShown(source: [:0]const u8, expected: []const []const u8) !void {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var session = zlinter.testing.initFakeContext(arena, std.testing.io);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const doc = try zlinter.testing.loadFakeDocument(&session, tmp.dir, "test.zig", source, arena);

    const rule = buildRule(.{});
    var config: Config = .{};
    const result = try rule.run(rule, &session, doc, .{ .config = &config });

    var shown: std.ArrayList([]const u8) = .empty;
    if (result) |lint_result| {
        for (lint_result.problems) |problem| {
            if (doc.shouldSkipProblem(problem)) continue;
            try shown.append(arena, problem.sliceSource(source));
        }
    }
    try zlinter.testing.expectContainsExactlyStrings(expected, shown.items);
}

test "a disable comment with a reason approves the interface" {
    try expectShown(
        \\pub const Transport = struct {
        \\    context: *Context,
        \\    // zlinter-disable-next-line no_unapproved_vtable - approved 2026-11-21: callers supply the transport
        \\    vtable: *const VTable,
        \\
        \\    // zlinter-disable-next-line - approved 2026-11-21: callers supply the transport
        \\    pub const VTable = struct {
        \\        send: *const fn (context: *Context, bytes: []const u8) usize,
        \\    };
        \\};
    , &.{});
}

test "an interface without a disable comment stays flagged" {
    try expectShown(
        \\pub const Transport = struct {
        \\    // zlinter-disable-next-line no_unused - a comment for another rule
        \\    vtable: *const VTable,
        \\};
        \\const VTable = struct {};
    , &.{ "vtable", "VTable" });
}

test "a disable comment without a reason is flagged in the interface's place" {
    try expectShown(
        \\pub const Transport = struct {
        \\    // zlinter-disable-next-line no_unapproved_vtable
        \\    vtable: *const VTable,
        \\};
        \\// zlinter-disable-next-line
        \\const VTable = struct {};
    , &.{
        "// zlinter-disable-next-line no_unapproved_vtable",
        "// zlinter-disable-next-line",
    });
}

test "zlinter drops the report when a same-line comment has no reason" {
    // The limit the module comment describes: nothing the rule returns for
    // this line survives, so the missing reason goes unreported.
    try expectShown(
        \\pub const Transport = struct {
        \\    vtable: *const VTable, // zlinter-disable-current-line no_unapproved_vtable
        \\};
    , &.{});
}
