//! Flags `x catch |err| return err`, as ziglint's Z025 did: `try x` says
//! the same in one word.
//!
//! The rule reads only a `catch` whose body is a `return` of its own
//! capture. A block, another value, or a `catch` with no capture does
//! something `try` does not, and passes.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Configuration of the `no_redundant_catch` rule.
pub const Config = struct {
    /// Whether a redundant catch is an error, a warning, or ignored.
    severity: zlinter.rules.LintProblemSeverity = .@"error",
};

/// Builds the `no_redundant_catch` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return .{
        .rule_id = "no_redundant_catch",
        .run = &run,
    };
}

const message = "The catch returns the error it caught. Write `try` instead";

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

    var problems: std.ArrayList(zlinter.results.LintProblem) = .empty;
    for (0..tree.nodes.len) |index| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(index));
        if (tree.nodeTag(node) != .@"catch") continue;
        const body = tree.nodeData(node).node_and_node[1];
        if (tree.nodeTag(body) != .@"return") continue;
        const returned = tree.nodeData(body).opt_node.unwrap() orelse continue;
        if (tree.nodeTag(returned) != .identifier) continue;

        const catch_token = tree.nodeMainToken(node);
        if (tree.tokenTag(catch_token + 1) != .pipe) continue;
        const capture = tree.tokenSlice(catch_token + 2);
        if (!std.mem.eql(u8, capture, tree.tokenSlice(tree.nodeMainToken(returned)))) continue;

        try problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfToken(tree, catch_token),
            .end = .endOfNode(tree, body),
            .message = message,
        });
    }
    std.mem.sort(zlinter.results.LintProblem, problems.items, {}, byStart);

    return if (problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, problems.items)
    else
        null;
}

fn byStart(_: void, a: zlinter.results.LintProblem, b: zlinter.results.LintProblem) bool {
    return a.start.byte_offset < b.start.byte_offset;
}

fn expectFound(source: [:0]const u8, slices: []const []const u8) !void {
    var expected: std.ArrayList(zlinter.testing.LintProblemExpectation) = .empty;
    defer expected.deinit(std.testing.allocator);
    for (slices) |slice| try expected.append(std.testing.allocator, .{
        .rule_id = "no_redundant_catch",
        .severity = .@"error",
        .slice = slice,
        .message = message,
    });
    try zlinter.testing.testRunRule(buildRule(.{}), source, .{}, Config{}, expected.items);
}

test "flags a catch that returns its capture" {
    // ziglint's tests "Z025: detect catch return" and "Z025: detect catch
    // return in assignment context".
    try expectFound(
        \\fn foo() !u32 {
        \\    return bar() catch |err| return err;
        \\}
        \\fn baz() !u32 {
        \\    const x = bar() catch |e| return e;
        \\    return x;
        \\}
    , &.{ "catch |err| return err", "catch |e| return e" });
}

test "passes a catch that does more or returns something else" {
    // ziglint's tests "Z025: allow catch with different body", "Z025: allow
    // catch without payload", "Z025: allow catch returning different value",
    // "Z025: allow catch with discard payload" and "Z025: no false positive
    // on clean code".
    try expectFound(
        \\fn a() !u32 {
        \\    return bar() catch |err| {
        \\        log.err("{}", .{err});
        \\        return err;
        \\    };
        \\}
        \\fn b() !u32 {
        \\    return bar() catch return;
        \\}
        \\fn c() !u32 {
        \\    return bar() catch |err| return error.Other;
        \\}
        \\fn d() !u32 {
        \\    return bar() catch |_| return error.Other;
        \\}
        \\fn e() !u32 {
        \\    return try bar();
        \\}
        \\fn f() !u32 {
        \\    return bar() catch |err| return other;
        \\}
    , &.{});
}
