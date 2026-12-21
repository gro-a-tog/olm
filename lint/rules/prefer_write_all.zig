//! Flags `writer.print("text", .{})` on a `std.Io.Writer`, as ziglint's Z034
//! did: a format with no placeholders and no arguments formats nothing, and
//! `writer.writeAll("text")` says so.
//!
//! The rule reads the receiver's type from the source alone: a parameter, a
//! local or a top-level declaration with its type written out, a field of
//! the struct that `self` is, or a field of a struct the file declares,
//! each a `std.Io.Writer` behind any pointer or optional, through
//! `@import("std")`, `Io` or a name the file's top level gives either. A
//! receiver it cannot type, such as an `anytype`, passes, since another
//! type's `print`, such as that of `std.json.Stringify`, may have no
//! `writeAll`. ziglint asked its resolver of types first and fell back to
//! the same reading of the source.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Configuration of the `prefer_write_all` rule.
pub const Config = struct {
    /// Whether a print that formats nothing is an error, a warning, or ignored.
    severity: zlinter.rules.LintProblemSeverity = .@"error",
};

/// Builds the `prefer_write_all` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return .{
        .rule_id = "prefer_write_all",
        .run = &run,
    };
}

const message = "The format has no placeholders and no arguments. Use writeAll instead of print";

fn run(
    rule: zlinter.rules.LintRule,
    session: *zlinter.session.LintSession,
    doc: *const zlinter.session.LintDocument,
    options: zlinter.rules.RunOptions,
) zlinter.rules.RunError!?zlinter.results.LintResult {
    const config = options.getConfig(Config);
    if (config.severity == .off) return null;

    const session_arena = session.runtime.sessionArena();
    const source: Source = .{ .tree = doc.tree(session), .parents = doc.lineage.items(.parent) };
    const tree = source.tree;

    var problems: std.ArrayList(zlinter.results.LintProblem) = .empty;
    for (0..tree.nodes.len) |index| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(index));
        var buffer: [1]Ast.Node.Index = undefined;
        const call = tree.fullCall(&buffer, node) orelse continue;
        if (call.ast.params.len != 2) continue;
        if (tree.nodeTag(call.ast.fn_expr) != .field_access) continue;
        const receiver, const method = tree.nodeData(call.ast.fn_expr).node_and_token;
        if (!std.mem.eql(u8, tree.tokenSlice(method), "print")) continue;
        if (!source.isPlainLiteral(call.ast.params[0])) continue;
        if (!source.isEmptyTuple(call.ast.params[1])) continue;
        if (!source.isWriter(node, receiver)) continue;

        try problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfToken(tree, method),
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

const Source = struct {
    tree: Ast,
    /// The parent of each node, as zlinter's lineage holds it.
    parents: []const ?Ast.Node.Index,

    /// Whether `node` is a string literal with no placeholder of a format.
    /// A doubled brace is a brace, not a placeholder.
    fn isPlainLiteral(source: Source, node: Ast.Node.Index) bool {
        const tree = source.tree;
        switch (tree.nodeTag(node)) {
            .string_literal => {
                const raw = tree.tokenSlice(tree.nodeMainToken(node));
                return !hasPlaceholder(raw[1 .. raw.len - 1], true);
            },
            .multiline_string_literal => {
                for (tree.firstToken(node)..tree.lastToken(node) + 1) |token| {
                    const line = tree.tokenSlice(@intCast(token));
                    if (hasPlaceholder(line["\\\\".len..], false)) return false;
                }
                return true;
            },
            else => return false,
        }
    }

    fn isEmptyTuple(source: Source, node: Ast.Node.Index) bool {
        var buffer: [2]Ast.Node.Index = undefined;
        const init = source.tree.fullStructInit(&buffer, node) orelse return false;
        return init.ast.fields.len == 0 and init.ast.type_expr == .none;
    }

    /// Whether the expression `node`, used in `use`, is a `std.Io.Writer`.
    fn isWriter(source: Source, use: Ast.Node.Index, node: Ast.Node.Index) bool {
        const tree = source.tree;
        switch (tree.nodeTag(node)) {
            .identifier => {
                const type_node = source.declaredType(use, tree.tokenSlice(tree.nodeMainToken(node))) orelse return false;
                return source.isWriterType(type_node, 0);
            },
            .address_of => return source.isWriter(use, tree.nodeData(node).node),
            .field_access => {
                const object, const field = tree.nodeData(node).node_and_token;
                const type_node = source.fieldType(use, object, tree.tokenSlice(field)) orelse return false;
                return source.isWriterType(type_node, 0);
            },
            else => return false,
        }
    }

    /// The type written out where `name` is declared, seen from `use`: a
    /// local of a block around it, a parameter of its function, or a
    /// declaration of the file's top level.
    fn declaredType(source: Source, use: Ast.Node.Index, name: []const u8) ?Ast.Node.Index {
        const tree = source.tree;
        var current = use;
        while (source.parents[@backingInt(current)]) |parent| : (current = parent) {
            switch (tree.nodeTag(parent)) {
                .block, .block_semicolon, .block_two, .block_two_semicolon => {
                    var buffer: [2]Ast.Node.Index = undefined;
                    const statements = tree.blockStatements(&buffer, parent) orelse continue;
                    for (statements) |statement| {
                        if (tree.firstToken(statement) > tree.firstToken(use)) break;
                        const var_decl = tree.fullVarDecl(statement) orelse continue;
                        if (!std.mem.eql(u8, tree.tokenSlice(var_decl.ast.mut_token + 1), name)) continue;
                        // Zig forbids shadowing, so this is the declaration.
                        return var_decl.ast.type_node.unwrap();
                    }
                },
                .fn_decl => {
                    var buffer: [1]Ast.Node.Index = undefined;
                    const proto = tree.fullFnProto(&buffer, parent) orelse break;
                    var params = proto.iterate(&tree);
                    while (params.next()) |param| {
                        const name_token = param.name_token orelse continue;
                        if (std.mem.eql(u8, tree.tokenSlice(name_token), name)) return param.type_expr;
                    }
                    break;
                },
                else => {},
            }
        }
        const var_decl = source.topLevelDecl(name) orelse return null;
        return var_decl.ast.type_node.unwrap();
    }

    /// The type of the field `name` of `object`, when `object` is `self` or
    /// `Self` in a struct, or has a struct of the file's top level as its
    /// type.
    fn fieldType(source: Source, use: Ast.Node.Index, object: Ast.Node.Index, name: []const u8) ?Ast.Node.Index {
        const tree = source.tree;
        if (tree.nodeTag(object) != .identifier) return null;
        const object_name = tree.tokenSlice(tree.nodeMainToken(object));
        // A container of two members or fewer keeps them in this buffer.
        var buffer: [2]Ast.Node.Index = undefined;
        const members = if (std.mem.eql(u8, object_name, "self") or std.mem.eql(u8, object_name, "Self"))
            source.enclosingMembers(&buffer, use)
        else members: {
            const object_type = source.declaredType(use, object_name) orelse return null;
            const type_name = source.unwrap(object_type);
            if (tree.nodeTag(type_name) != .identifier) return null;
            const var_decl = source.topLevelDecl(tree.tokenSlice(tree.nodeMainToken(type_name))) orelse return null;
            const container = tree.fullContainerDecl(&buffer, var_decl.ast.init_node.unwrap() orelse return null) orelse return null;
            break :members container.ast.members;
        };
        for (members) |member| {
            const field = tree.fullContainerField(member) orelse continue;
            if (!std.mem.eql(u8, tree.tokenSlice(field.ast.main_token), name)) continue;
            return field.ast.type_expr.unwrap();
        }
        return null;
    }

    /// The members of the struct around `use`, the file's own among them.
    fn enclosingMembers(source: Source, buffer: *[2]Ast.Node.Index, use: Ast.Node.Index) []const Ast.Node.Index {
        const tree = source.tree;
        var current = use;
        while (source.parents[@backingInt(current)]) |parent| : (current = parent) {
            if (tree.nodeTag(parent) == .root) break;
            const container = tree.fullContainerDecl(buffer, parent) orelse continue;
            return container.ast.members;
        }
        return tree.rootDecls();
    }

    /// `type_node` without the pointers and optionals around it.
    fn unwrap(source: Source, type_node: Ast.Node.Index) Ast.Node.Index {
        const tree = source.tree;
        var node = type_node;
        while (true) switch (tree.nodeTag(node)) {
            .ptr_type_aligned, .ptr_type_sentinel, .ptr_type, .ptr_type_bit_range => node = tree.fullPtrType(node).?.ast.child_type,
            .optional_type => node = tree.nodeData(node).node,
            .error_union => node = tree.nodeData(node).node_and_node[1],
            else => return node,
        };
    }

    /// Whether `type_node` names `std.Io.Writer`.
    fn isWriterType(source: Source, type_node: Ast.Node.Index, depth: u8) bool {
        if (depth > 8) return false;
        const tree = source.tree;
        const node = source.unwrap(type_node);
        switch (tree.nodeTag(node)) {
            .identifier => {
                const var_decl = source.topLevelDecl(tree.tokenSlice(tree.nodeMainToken(node))) orelse return false;
                return source.isWriterType(var_decl.ast.init_node.unwrap() orelse return false, depth + 1);
            },
            .field_access => {
                const object, const field = tree.nodeData(node).node_and_token;
                if (!std.mem.eql(u8, tree.tokenSlice(field), "Writer")) return false;
                return source.isStdIo(object, depth + 1);
            },
            else => return false,
        }
    }

    /// Whether `node` names `std.Io`. `Io` alone counts, since std's own
    /// files and zui's call it that.
    fn isStdIo(source: Source, node: Ast.Node.Index, depth: u8) bool {
        if (depth > 8) return false;
        const tree = source.tree;
        switch (tree.nodeTag(node)) {
            .identifier => {
                const name = tree.tokenSlice(tree.nodeMainToken(node));
                const var_decl = source.topLevelDecl(name) orelse return std.mem.eql(u8, name, "Io");
                return source.isStdIo(var_decl.ast.init_node.unwrap() orelse return false, depth + 1);
            },
            .field_access => {
                const object, const field = tree.nodeData(node).node_and_token;
                if (!std.mem.eql(u8, tree.tokenSlice(field), "Io")) return false;
                return source.isStd(object, depth + 1);
            },
            else => return false,
        }
    }

    fn isStd(source: Source, node: Ast.Node.Index, depth: u8) bool {
        if (depth > 8) return false;
        const tree = source.tree;
        switch (tree.nodeTag(node)) {
            .identifier => {
                // std's own files name it `std` too, from `@import("std.zig")`.
                const name = tree.tokenSlice(tree.nodeMainToken(node));
                if (std.mem.eql(u8, name, "std")) return true;
                const var_decl = source.topLevelDecl(name) orelse return false;
                return source.isStd(var_decl.ast.init_node.unwrap() orelse return false, depth + 1);
            },
            .builtin_call_two, .builtin_call_two_comma => {
                if (!std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(node)), "@import")) return false;
                var buffer: [2]Ast.Node.Index = undefined;
                const params = tree.builtinCallParams(&buffer, node) orelse return false;
                if (params.len != 1) return false;
                return std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(params[0])), "\"std\"");
            },
            else => return false,
        }
    }

    fn topLevelDecl(source: Source, name: []const u8) ?Ast.full.VarDecl {
        const tree = source.tree;
        for (tree.rootDecls()) |decl| {
            const var_decl = tree.fullVarDecl(decl) orelse continue;
            if (std.mem.eql(u8, tree.tokenSlice(var_decl.ast.mut_token + 1), name)) return var_decl;
        }
        return null;
    }
};

fn hasPlaceholder(raw: []const u8, has_escapes: bool) bool {
    var index: usize = 0;
    while (index < raw.len) {
        const c = raw[index];
        if (has_escapes and c == '\\') {
            index += 2;
            continue;
        }
        if ((c == '{' or c == '}') and index + 1 < raw.len and raw[index + 1] == c) {
            index += 2;
            continue;
        }
        if (c == '{' or c == '}') return true;
        index += 1;
    }
    return false;
}

fn expectFound(source: [:0]const u8, slices: []const []const u8) !void {
    var expected: std.ArrayList(zlinter.testing.LintProblemExpectation) = .empty;
    defer expected.deinit(std.testing.allocator);
    for (slices) |slice| try expected.append(std.testing.allocator, .{
        .rule_id = "prefer_write_all",
        .severity = .@"error",
        .slice = slice,
        .message = message,
    });
    try zlinter.testing.testRunRule(buildRule(.{}), source, .{}, Config{}, expected.items);
}

test "flags print of a plain literal on a writer" {
    // ziglint's tests "Z034: detect print with literal and empty args",
    // "Z034: detect multiline literal", "Z034: detect escaped braces" and
    // "Z034: detect call in switch prong".
    try expectFound(
        \\const std = @import("std");
        \\fn render(writer: *std.Io.Writer, value: u32) std.Io.Writer.Error!void {
        \\    try writer.print("hello\n", .{});
        \\    try writer.print(
        \\        \\hello
        \\        \\world
        \\    , .{});
        \\    try writer.print("{{}}", .{});
        \\    switch (value) {
        \\        1 => try writer.print("one", .{}),
        \\        else => try writer.print("other", .{}),
        \\    }
        \\}
    , &.{
        "print(\"hello\\n\", .{})",
        "print(\n        \\\\hello\n        \\\\world\n    , .{})",
        "print(\"{{}}\", .{})",
        "print(\"one\", .{})",
        "print(\"other\", .{})",
    });
}

test "flags print on each kind of declared writer" {
    // ziglint's tests "Z034: detect Io alias", "Z034: detect top-level typed
    // writer", "Z034: detect self.writer field" and "Z034: detect annotated
    // local writer".
    try expectFound(
        \\const std = @import("std");
        \\const Io = std.Io;
        \\var out: *std.Io.Writer = undefined;
        \\fn aliased(writer: *Io.Writer) !void {
        \\    try writer.print("a", .{});
        \\}
        \\fn global() !void {
        \\    try out.print("b", .{});
        \\}
        \\const Renderer = struct {
        \\    writer: *std.Io.Writer,
        \\    fn render(self: *Renderer) !void {
        \\        try self.writer.print("c", .{});
        \\    }
        \\};
        \\fn local() !void {
        \\    var writer: *std.Io.Writer = undefined;
        \\    try writer.print("d", .{});
        \\}
        \\fn other(renderer: *Renderer) !void {
        \\    try renderer.writer.print("e", .{});
        \\}
    , &.{ "print(\"a\", .{})", "print(\"b\", .{})", "print(\"c\", .{})", "print(\"d\", .{})", "print(\"e\", .{})" });
}

test "flags print on a writer of std's own files" {
    // std/testing.zig imports std as `@import("std.zig")`.
    try expectFound(
        \\const std = @import("std.zig");
        \\const Io = std.Io;
        \\fn render(w: *Io.Writer) !void {
        \\    try w.print("... truncated ...\n", .{});
        \\}
    , &.{"print(\"... truncated ...\\n\", .{})"});
}

test "flags print on a field of the file's own struct" {
    try expectFound(
        \\const std = @import("std");
        \\out: *std.Io.Writer,
        \\fn render(self: @This()) !void {
        \\    try self.out.print("a", .{});
        \\}
    , &.{"print(\"a\", .{})"});
}

test "passes what formats something or is no writer" {
    // ziglint's tests "Z034: allow format placeholders", "Z034: allow
    // non-empty args", "Z034: allow writeAll", "Z034: allow
    // std.debug.print", "Z034: allow non-writer print method" and "Z034:
    // allow anytype receiver".
    try expectFound(
        \\const std = @import("std");
        \\fn render(writer: *std.Io.Writer, stringify: *std.json.Stringify, any: anytype) !void {
        \\    try writer.print("{s}", .{"x"});
        \\    try writer.print("hello", .{1});
        \\    try writer.writeAll("hello");
        \\    std.debug.print("hello", .{});
        \\    try stringify.print("hello", .{});
        \\    try any.print("hello", .{});
        \\}
    , &.{});
}
