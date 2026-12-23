//! Flags `assert(a and b)` with std's assert, as ziglint's Z016 did: two
//! asserts, `assert(a); assert(b);`, say which of the two failed.
//!
//! `assert(a or b)` is not two asserts, and a call of an `assert` that std
//! did not make may mean something else, so the rule leaves both alone. It
//! knows std's assert as `std.safety.assert`, as `std.debug.assert`, which is
//! the same function under its old name, and as a name the file gives
//! either at its top level. ziglint knew only `std.debug.assert`, so it
//! passed every assert of zui since std renamed it.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Configuration of the `split_compound_assert` rule.
pub const Config = struct {
    /// Whether a compound assert is an error, a warning, or ignored.
    severity: zlinter.rules.LintProblemSeverity = .@"error",
};

/// Builds the `split_compound_assert` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return .{
        .rule_id = "split_compound_assert",
        .run = &run,
    };
}

const message = "Split the assert in two, `assert(a); assert(b);`, so that a failure says which condition failed";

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
        var buffer: [1]Ast.Node.Index = undefined;
        const call = tree.fullCall(&buffer, node) orelse continue;
        if (call.ast.params.len == 0) continue;
        if (tree.nodeTag(call.ast.params[0]) != .bool_and) continue;
        if (!isStdAssert(tree, call.ast.fn_expr)) continue;

        try problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfNode(tree, node),
            .end = .endOfNode(tree, node),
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

/// Whether `node` names std's assert: `std.safety.assert`, `std.debug.assert`,
/// either through `@import("std")`, or a name the file declares at its top
/// level for one of them.
fn isStdAssert(tree: Ast, node: Ast.Node.Index) bool {
    if (isStdAssertField(tree, node)) return true;
    if (tree.nodeTag(node) != .identifier) return false;
    const init_node = topLevelInit(tree, tree.tokenSlice(tree.nodeMainToken(node))) orelse return false;
    return isStdAssertField(tree, init_node);
}

fn isStdAssertField(tree: Ast, node: Ast.Node.Index) bool {
    if (tree.nodeTag(node) != .field_access) return false;
    const assert_node, const assert_token = tree.nodeData(node).node_and_token;
    if (!std.mem.eql(u8, tree.tokenSlice(assert_token), "assert")) return false;
    if (tree.nodeTag(assert_node) != .field_access) return false;
    const std_node, const namespace_token = tree.nodeData(assert_node).node_and_token;
    const namespace = tree.tokenSlice(namespace_token);
    if (!std.mem.eql(u8, namespace, "safety") and !std.mem.eql(u8, namespace, "debug")) return false;
    if (tree.nodeTag(std_node) == .identifier) {
        const init_node = topLevelInit(tree, tree.tokenSlice(tree.nodeMainToken(std_node))) orelse return false;
        return isStdImport(tree, init_node);
    }
    return isStdImport(tree, std_node);
}

/// The value of the declaration that the file's top level gives `name`.
fn topLevelInit(tree: Ast, name: []const u8) ?Ast.Node.Index {
    for (tree.rootDecls()) |decl| {
        const var_decl = tree.fullVarDecl(decl) orelse continue;
        if (!std.mem.eql(u8, tree.tokenSlice(var_decl.ast.mut_token + 1), name)) continue;
        return var_decl.ast.init_node.unwrap();
    }
    return null;
}

fn isStdImport(tree: Ast, node: Ast.Node.Index) bool {
    if (!std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(node)), "@import")) return false;
    var buffer: [2]Ast.Node.Index = undefined;
    const params = tree.builtinCallParams(&buffer, node) orelse return false;
    if (params.len != 1) return false;
    return std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(params[0])), "\"std\"");
}

fn expectFlagged(source: [:0]const u8, slices: []const []const u8) !void {
    var expected: std.ArrayList(zlinter.testing.LintProblemExpectation) = .empty;
    defer expected.deinit(std.testing.allocator);
    for (slices) |slice| try expected.append(std.testing.allocator, .{
        .rule_id = "split_compound_assert",
        .severity = .@"error",
        .slice = slice,
        .message = message,
    });
    try zlinter.testing.testRunRule(buildRule(.{}), source, .{}, Config{}, expected.items);
}

test "flags std's assert of an and, under each of its names" {
    // ziglint's tests "Z016: detect compound assert with and" and "Z016:
    // detect std debug assert alias", and the same for std.lang.
    try expectFlagged(
        \\const std = @import("std");
        \\const assert = @import("std").debug.assert;
        \\const safety_assert = std.safety.assert;
        \\fn check(a: bool, b: bool, c: bool) void {
        \\    std.debug.assert(a and b);
        \\    std.safety.assert(a and b and c);
        \\    assert(a and b);
        \\    safety_assert(a and b);
        \\    @import("std").safety.assert(a and b);
        \\}
    , &.{
        "std.debug.assert(a and b)",
        "std.safety.assert(a and b and c)",
        "assert(a and b)",
        "safety_assert(a and b)",
        "@import(\"std\").safety.assert(a and b)",
    });
}

test "passes an or, a single condition, and a condition in parentheses or negated" {
    // ziglint's tests "Z016: assert with or is ok (different semantics)" and
    // "Z016: simple assert is ok".
    try expectFlagged(
        \\const std = @import("std");
        \\const assert = @import("std").debug.assert;
        \\fn check(a: bool, b: bool, c: bool) void {
        \\    assert(a or b);
        \\    std.safety.assert(a);
        \\    std.safety.assert(a or (b and c));
        \\    std.safety.assert((a and b));
        \\    std.safety.assert(!(a and b));
        \\}
    , &.{});
}

test "passes an assert that std did not make" {
    // ziglint's tests "Z016: user-defined assert is not rewritten" and
    // "Z016: user-defined assert method is not rewritten".
    try expectFlagged(
        \\const Recorder = struct { fn assert(value: bool) void { _ = value; } };
        \\fn assert(value: bool) void { _ = value; }
        \\fn check(a: bool, b: bool) void {
        \\    assert(a and b);
        \\    Recorder.assert(a and b);
        \\}
    , &.{});
}
