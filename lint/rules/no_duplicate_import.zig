//! Flags a declaration whose value is an `@import` of a path that an earlier
//! declaration in the file already imports, as ziglint's Z007 did.
//!
//! One name for each import keeps a reader from asking whether two names
//! differ. The rule compares the path as written, so `@import("std")` and
//! `@import("std").mem` are not the same import, and it reads declarations
//! in every scope of the file, a function's and a struct's among them, as
//! ziglint did. The first declaration of a path stays, and each later one
//! is reported at its name.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Configuration of the `no_duplicate_import` rule.
pub const Config = struct {
    /// Whether a duplicate import is an error, a warning, or ignored.
    severity: zlinter.rules.LintProblemSeverity = .@"error",
};

/// Builds the `no_duplicate_import` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return .{
        .rule_id = "no_duplicate_import",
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

    // The name of each declaration that imports a path, in the order of the
    // source, since the first one of a path is the one that stays.
    var imports: std.ArrayList(Import) = .empty;
    for (0..tree.nodes.len) |index| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(index));
        const var_decl = tree.fullVarDecl(node) orelse continue;
        const path = importedPath(tree, var_decl) orelse continue;
        try imports.append(rule_arena, .{ .name_token = var_decl.ast.mut_token + 1, .path = path });
    }
    std.mem.sort(Import, imports.items, {}, Import.lessThan);

    var seen: std.hash_map.String(void) = .empty;
    var problems: std.ArrayList(zlinter.results.LintProblem) = .empty;
    for (imports.items) |import| {
        if (!(try seen.getOrPut(rule_arena, import.path)).found_existing) continue;
        try problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfToken(tree, import.name_token),
            .end = .endOfToken(tree, import.name_token),
            .message = try session_arena.print("The file imports {s} already. Use the first declaration of it", .{import.path}),
        });
    }

    return if (problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, problems.items)
    else
        null;
}

const Import = struct {
    name_token: Ast.TokenIndex,
    /// The path as the source writes it, quotes and all.
    path: []const u8,

    fn lessThan(_: void, a: Import, b: Import) bool {
        return a.name_token < b.name_token;
    }
};

/// Returns the path that `var_decl` imports, when its value is a call of
/// `@import` and nothing more.
fn importedPath(tree: Ast, var_decl: Ast.full.VarDecl) ?[]const u8 {
    const init_node = var_decl.ast.init_node.unwrap() orelse return null;
    if (!std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(init_node)), "@import")) return null;
    var buffer: [2]Ast.Node.Index = undefined;
    const params = tree.builtinCallParams(&buffer, init_node) orelse return null;
    if (params.len == 0) return null;
    return tree.tokenSlice(tree.nodeMainToken(params[0]));
}

const message_std = "The file imports \"std\" already. Use the first declaration of it";

test "flags each later import of a path" {
    // ziglint's tests "Z007: duplicate import" and "Z007: multiple duplicates".
    try zlinter.testing.testRunRule(
        buildRule(.{}),
        \\const std = @import("std");
        \\const std2 = @import("std");
        \\const std3 = @import("std");
        \\const x = std;
        \\const y = std2;
        \\const z = std3;
    ,
        .{},
        Config{},
        &.{
            .{ .rule_id = "no_duplicate_import", .severity = .@"error", .slice = "std2", .message = message_std },
            .{ .rule_id = "no_duplicate_import", .severity = .@"error", .slice = "std3", .message = message_std },
        },
    );
}

test "passes imports of different paths" {
    // ziglint's test "Z007: different imports allowed".
    try zlinter.testing.testRunRule(
        buildRule(.{}),
        \\const std = @import("std");
        \\const foo = @import("foo.zig");
        \\const mem = @import("std").mem;
        \\const x = std;
        \\const y = foo;
    ,
        .{},
        Config{},
        &.{},
    );
}

test "flags a duplicate in a function and in a struct, after the first in the file" {
    try zlinter.testing.testRunRule(
        buildRule(.{}),
        \\const S = struct {
        \\    const inner = @import("a.zig");
        \\};
        \\fn f() void {
        \\    const local = @import("a.zig");
        \\    _ = local;
        \\}
        \\const a = @import("a.zig");
    ,
        .{},
        Config{},
        &.{
            .{ .rule_id = "no_duplicate_import", .severity = .@"error", .slice = "local", .message = "The file imports \"a.zig\" already. Use the first declaration of it" },
            .{ .rule_id = "no_duplicate_import", .severity = .@"error", .slice = "a", .message = "The file imports \"a.zig\" already. Use the first declaration of it" },
        },
    );
}
