//! Flags `std.testing.expect` of a comparison that std's testing has an
//! assertion for, as ziglint's Z036 did: `expectEqualStrings(a, b)` prints
//! both strings when it fails, where `expect(std.mem.eql(u8, a, b))` prints
//! only that it did.
//!
//! The rule knows `std.mem.startsWith`, `std.mem.endsWith` and
//! `std.mem.eql` of bytes, `std.mem.eql` of other items, `std.meta.eql`,
//! and `std.math.approxEqAbs` and `approxEqRel`, each through
//! `@import("std")` or a name the file's top level gives it. A negation, an
//! `or`, and a comparison of comptime-only types pass, since no assertion
//! of std's testing says the same.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Configuration of the `specific_testing_assertion` rule.
pub const Config = struct {
    /// Whether a general assertion is an error, a warning, or ignored.
    severity: zlinter.rules.LintProblemSeverity = .@"error",
};

/// Builds the `specific_testing_assertion` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return .{
        .rule_id = "specific_testing_assertion",
        .run = &run,
    };
}

/// A comparison that std's testing has an assertion for.
const Pattern = struct {
    /// The namespace of std that declares the comparison.
    namespace: []const u8,
    name: []const u8,
    arity: usize,
    items: Items = .any,
    /// The assertion of `std.testing` that says the same.
    assertion: []const u8,

    /// What the type of the items, the comparison's first argument, must be.
    const Items = enum { any, bytes, runtime_not_bytes, not_comptime_float };
};

const patterns = [_]Pattern{
    .{ .namespace = "mem", .name = "startsWith", .arity = 3, .items = .bytes, .assertion = "expectStringStartsWith" },
    .{ .namespace = "mem", .name = "endsWith", .arity = 3, .items = .bytes, .assertion = "expectStringEndsWith" },
    .{ .namespace = "mem", .name = "eql", .arity = 3, .items = .bytes, .assertion = "expectEqualStrings" },
    .{ .namespace = "mem", .name = "eql", .arity = 3, .items = .runtime_not_bytes, .assertion = "expectEqualSlices" },
    .{ .namespace = "meta", .name = "eql", .arity = 2, .assertion = "expectEqual" },
    .{ .namespace = "math", .name = "approxEqAbs", .arity = 4, .items = .not_comptime_float, .assertion = "expectApproxEqAbs" },
    .{ .namespace = "math", .name = "approxEqRel", .arity = 4, .items = .not_comptime_float, .assertion = "expectApproxEqRel" },
};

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
        if (call.ast.params.len != 1) continue;
        if (!namesStd(tree, call.ast.fn_expr, &.{ "testing", "expect" }, 0)) continue;
        const pattern = matchPattern(tree, call.ast.params[0]) orelse continue;

        try problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfNode(tree, node),
            .end = .endOfNode(tree, node),
            .message = try session_arena.print(
                "Use std.testing.{s}, which prints what differs, instead of expect of std.{s}.{s}",
                .{ pattern.assertion, pattern.namespace, pattern.name },
            ),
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

/// The pattern that the argument of `expect` matches, if any.
fn matchPattern(tree: Ast, argument: Ast.Node.Index) ?Pattern {
    var node = argument;
    while (tree.nodeTag(node) == .grouped_expression) node = tree.nodeData(node).node_and_token[0];
    var buffer: [1]Ast.Node.Index = undefined;
    const call = tree.fullCall(&buffer, node) orelse return null;
    for (patterns) |pattern| {
        if (call.ast.params.len != pattern.arity) continue;
        if (!itemsMatch(tree, pattern.items, call.ast.params[0])) continue;
        if (!namesStd(tree, call.ast.fn_expr, &.{ pattern.namespace, pattern.name }, 0)) continue;
        return pattern;
    }
    return null;
}

fn itemsMatch(tree: Ast, items: Pattern.Items, node: Ast.Node.Index) bool {
    const name = if (tree.nodeTag(node) == .identifier) tree.tokenSlice(tree.nodeMainToken(node)) else "";
    return switch (items) {
        .any => true,
        .bytes => std.mem.eql(u8, name, "u8"),
        .runtime_not_bytes => !std.mem.eql(u8, name, "u8") and
            !std.mem.eql(u8, name, "type") and
            !std.mem.eql(u8, name, "comptime_int") and
            !std.mem.eql(u8, name, "comptime_float"),
        .not_comptime_float => !std.mem.eql(u8, name, "comptime_float"),
    };
}

/// Whether `node` names the declaration of std at `path`, as
/// `@import("std").path`, or through names the file's top level declares
/// for std or for a part of the path.
fn namesStd(tree: Ast, node: Ast.Node.Index, path: []const []const u8, depth: u8) bool {
    if (depth > 8) return false;
    return switch (tree.nodeTag(node)) {
        .identifier => {
            const init_node = topLevelInit(tree, tree.tokenSlice(tree.nodeMainToken(node))) orelse return false;
            return namesStd(tree, init_node, path, depth + 1);
        },
        .field_access => {
            if (path.len == 0) return false;
            const object, const field = tree.nodeData(node).node_and_token;
            if (!std.mem.eql(u8, tree.tokenSlice(field), path[path.len - 1])) return false;
            return namesStd(tree, object, path[0 .. path.len - 1], depth + 1);
        },
        else => path.len == 0 and isStdImport(tree, node),
    };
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
    switch (tree.nodeTag(node)) {
        .builtin_call_two, .builtin_call_two_comma => {},
        else => return false,
    }
    if (!std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(node)), "@import")) return false;
    var buffer: [2]Ast.Node.Index = undefined;
    const params = tree.builtinCallParams(&buffer, node) orelse return false;
    if (params.len != 1) return false;
    return std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(params[0])), "\"std\"");
}

fn expectFound(source: [:0]const u8, found: []const [2][]const u8) !void {
    var expected: std.ArrayList(zlinter.testing.LintProblemExpectation) = .empty;
    defer expected.deinit(std.testing.allocator);
    for (found) |each| try expected.append(std.testing.allocator, .{
        .rule_id = "specific_testing_assertion",
        .severity = .@"error",
        .slice = each[0],
        .message = each[1],
    });
    try zlinter.testing.testRunRule(buildRule(.{}), source, .{}, Config{}, expected.items);
}

test "flags expect of each comparison" {
    // ziglint's tests "Z036: detect expect(std.mem.startsWith(u8, ...))",
    // "Z036: detect expect(std.mem.endsWith(u8, ...))", "Z036: detect
    // expect(std.mem.eql(u8, ...))", "Z036: detect expect(std.mem.eql(T,
    // ...)) for non-u8 slices", "Z036: detect expect(std.meta.eql(...))" and
    // "Z036: detect expect(std.math.approxEqAbs/Rel(...))".
    try expectFound(
        \\const std = @import("std");
        \\test {
        \\    try std.testing.expect(std.mem.startsWith(u8, actual, "he"));
        \\    try std.testing.expect(std.mem.endsWith(u8, actual, "lo"));
        \\    try std.testing.expect(std.mem.eql(u8, actual, "hello"));
        \\    try std.testing.expect(std.mem.eql(u32, &a, &.{ 1, 2 }));
        \\    try std.testing.expect(std.meta.eql(1, 1));
        \\    try std.testing.expect(std.math.approxEqAbs(f64, x, 1.0, 1e-6));
        \\    try std.testing.expect(std.math.approxEqRel(f64, x, 1.0, 1e-6));
        \\}
    , &.{
        .{ "std.testing.expect(std.mem.startsWith(u8, actual, \"he\"))", "Use std.testing.expectStringStartsWith, which prints what differs, instead of expect of std.mem.startsWith" },
        .{ "std.testing.expect(std.mem.endsWith(u8, actual, \"lo\"))", "Use std.testing.expectStringEndsWith, which prints what differs, instead of expect of std.mem.endsWith" },
        .{ "std.testing.expect(std.mem.eql(u8, actual, \"hello\"))", "Use std.testing.expectEqualStrings, which prints what differs, instead of expect of std.mem.eql" },
        .{ "std.testing.expect(std.mem.eql(u32, &a, &.{ 1, 2 }))", "Use std.testing.expectEqualSlices, which prints what differs, instead of expect of std.mem.eql" },
        .{ "std.testing.expect(std.meta.eql(1, 1))", "Use std.testing.expectEqual, which prints what differs, instead of expect of std.meta.eql" },
        .{ "std.testing.expect(std.math.approxEqAbs(f64, x, 1.0, 1e-6))", "Use std.testing.expectApproxEqAbs, which prints what differs, instead of expect of std.math.approxEqAbs" },
        .{ "std.testing.expect(std.math.approxEqRel(f64, x, 1.0, 1e-6))", "Use std.testing.expectApproxEqRel, which prints what differs, instead of expect of std.math.approxEqRel" },
    });
}

test "flags expect through the file's names and in parentheses" {
    // ziglint's tests "Z036: detect through top-level aliases" and "Z036:
    // detect parenthesized argument".
    try expectFound(
        \\const std = @import("std");
        \\const testing = std.testing;
        \\const expect = testing.expect;
        \\const mem = std.mem;
        \\const startsWith = mem.startsWith;
        \\test {
        \\    try testing.expect(mem.eql(u8, actual, "hello"));
        \\    try expect(startsWith(u8, actual, "he"));
        \\    try std.testing.expect((std.mem.eql(u8, actual, "hello")));
        \\}
    , &.{
        .{ "testing.expect(mem.eql(u8, actual, \"hello\"))", "Use std.testing.expectEqualStrings, which prints what differs, instead of expect of std.mem.eql" },
        .{ "expect(startsWith(u8, actual, \"he\"))", "Use std.testing.expectStringStartsWith, which prints what differs, instead of expect of std.mem.startsWith" },
        .{ "std.testing.expect((std.mem.eql(u8, actual, \"hello\")))", "Use std.testing.expectEqualStrings, which prints what differs, instead of expect of std.mem.eql" },
    });
}

test "passes what no assertion of std's testing says" {
    // ziglint's tests "Z036: allow negated comparisons and compound
    // expressions", "Z036: allow non-u8 startsWith and endsWith", "Z036:
    // allow comptime-only slice and float types", "Z036: ignore custom
    // expect and mem" and "Z036: allow specific std.testing assertions".
    try expectFound(
        \\const std = @import("std");
        \\const custom = @import("custom.zig");
        \\fn check(expect: anytype, actual: []const u8) !void {
        \\    try expect(std.mem.eql(u8, actual, "hello"));
        \\}
        \\test {
        \\    try std.testing.expect(!std.mem.startsWith(u8, actual, "x"));
        \\    try std.testing.expect(!std.meta.eql(actual.len, 0));
        \\    try std.testing.expect(std.mem.startsWith(u8, actual, "h") or std.mem.endsWith(u8, actual, "o"));
        \\    try std.testing.expect(std.mem.startsWith(u32, &nums, &.{ 1, 2 }));
        \\    try std.testing.expect(std.mem.endsWith(u32, &nums, &.{ 2, 3 }));
        \\    try std.testing.expect(std.mem.eql(type, &.{u8}, &.{u8}));
        \\    try std.testing.expect(std.mem.eql(comptime_int, &.{1}, &.{1}));
        \\    try std.testing.expect(std.math.approxEqAbs(comptime_float, 1.0, 1.0, 0.1));
        \\    try custom.expect(std.mem.eql(u8, actual, "hello"));
        \\    try std.testing.expect(custom.eql(u8, actual, "hello"));
        \\    try std.testing.expectEqualStrings("hello", actual);
        \\}
    , &.{});
}
