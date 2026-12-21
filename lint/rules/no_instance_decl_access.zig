//! Flags a declaration of a type reached through a value of the type, as
//! ziglint's Z027 did: `instance.limit` reads as a field of `instance`,
//! where `Foo.limit` says that every `Foo` shares it.
//!
//! zlinter resolves `x.name` to the declaration it names, and the rule
//! flags it when that is a constant or a function whose first parameter is
//! not the type, and `x` is a value: a field, or a parameter or a
//! declaration whose type is written out and is not `type`. A method, a
//! field, and a declaration reached through a type pass, and so does a
//! call of a constant, which names a function the type takes as a method.
//! ziglint asked its own resolver of types the same question.
//!
//! Zig master refuses both of the rule's cases itself, with "no field
//! named" and "no field or member function named", so the rule finds only
//! code that no build analyses.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Configuration of the `no_instance_decl_access` rule.
pub const Config = struct {
    /// Whether such an access is an error, a warning, or ignored.
    severity: zlinter.rules.LintProblemSeverity = .@"error",
};

/// Builds the `no_instance_decl_access` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return .{
        .rule_id = "no_instance_decl_access",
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
    for (0..tree.nodes.len) |index| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(index));
        if (tree.nodeTag(node) != .field_access) continue;
        const object, const name_token = tree.nodeData(node).node_and_token;
        switch (tree.nodeTag(object)) {
            .identifier, .field_access => {},
            else => continue,
        }
        if (!try isValue(session, rule_arena, doc, object)) continue;
        if (!try isSharedDecl(session, rule_arena, doc, node, isCallee(doc, tree, node))) continue;

        const name = tree.tokenSlice(name_token);
        try problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfToken(tree, name_token),
            .end = .endOfToken(tree, name_token),
            .message = try session_arena.print(
                "{s} is a declaration of the type, not a field. Reach it through the type",
                .{name},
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

/// Whether `node` names a value: a field, or a parameter or declaration
/// whose type is written out and is not `type`.
fn isValue(
    session: *zlinter.session.LintSession,
    arena: std.mem.Allocator,
    doc: *const zlinter.session.LintDocument,
    node: Ast.Node.Index,
) !bool {
    const decls = &session.decl_store;
    const candidates = try session.resolveDeclCandidatesOfNode(arena, doc, node);
    if (candidates.len == 0) return false;
    for (candidates) |candidate| {
        const id = candidate.decl_id;
        switch (decls.declKind(id)) {
            .field => {},
            .label => return false,
            .declaration => {
                const tree = session.file_store.fileTree(decls.declFileId(id));
                if (decls.declAstNode(id)) |decl_node| {
                    if (tree.nodeTag(decl_node) == .fn_decl) return false;
                }
                const type_node = decls.declTypeNode(id) orelse return false;
                if (tree.nodeTag(type_node) == .identifier and
                    std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(type_node)), "type"))
                    return false;
            },
        }
    }
    return true;
}

/// Whether `node` is the function that a call calls.
fn isCallee(doc: *const zlinter.session.LintDocument, tree: Ast, node: Ast.Node.Index) bool {
    const parent = doc.lineage.items(.parent)[@backingInt(node)] orelse return false;
    var buffer: [1]Ast.Node.Index = undefined;
    const call = tree.fullCall(&buffer, parent) orelse return false;
    return call.ast.fn_expr == node;
}

/// Whether the field access `node` resolves to a constant or a function
/// that takes no value of its type first. A constant that a call calls is
/// another name for a function, which the call takes as a method.
fn isSharedDecl(
    session: *zlinter.session.LintSession,
    arena: std.mem.Allocator,
    doc: *const zlinter.session.LintDocument,
    node: Ast.Node.Index,
    is_callee: bool,
) !bool {
    const decls = &session.decl_store;
    const candidates = try session.resolveDeclCandidatesOfNode(arena, doc, node);
    if (candidates.len == 0) return false;
    for (candidates) |candidate| {
        const id = candidate.decl_id;
        if (decls.declKind(id) != .declaration) return false;
        const decl_node = decls.declAstNode(id) orelse return false;
        const file_id = decls.declFileId(id);
        const tree = session.file_store.fileTree(file_id);
        if (tree.fullVarDecl(decl_node) != null) {
            if (is_callee) return false;
            continue;
        }
        if (tree.nodeTag(decl_node) != .fn_decl) return false;
        if (takesSelf(tree, decl_node, session.file_store.fileAbsPath(file_id))) return false;
    }
    return true;
}

/// Whether the function `fn_decl` takes a value of its own type first, as
/// `@This()`, `Self`, the type's name, or another name the file gives it,
/// behind any pointer or optional.
fn takesSelf(tree: Ast, fn_decl: Ast.Node.Index, path: []const u8) bool {
    var buffer: [1]Ast.Node.Index = undefined;
    const proto = tree.fullFnProto(&buffer, fn_decl) orelse return false;
    var params = proto.iterate(&tree);
    const first = params.next() orelse return false;
    var members_buffer: [2]Ast.Node.Index = undefined;
    const holder = holderOf(tree, &members_buffer, fn_decl);
    const type_name = holder.name orelse std.Io.Dir.path.stem(std.Io.Dir.path.basename(path));
    return namesType(tree, holder, type_name, first.type_expr orelse return false, 0);
}

/// Whether `type_node` names the struct of `holder`, whose name is
/// `type_name`: as `@This()`, as `Self`, by its name, qualified or not, or
/// by a name the struct or the file's top level gives one of those, behind
/// any pointer or optional.
fn namesType(tree: Ast, holder: Holder, type_name: []const u8, type_node: Ast.Node.Index, depth: u8) bool {
    if (depth > 4) return false;
    var node = type_node;
    while (true) switch (tree.nodeTag(node)) {
        .ptr_type_aligned, .ptr_type_sentinel, .ptr_type, .ptr_type_bit_range => node = tree.fullPtrType(node).?.ast.child_type,
        .optional_type => node = tree.nodeData(node).node,
        else => break,
    };
    const name = switch (tree.nodeTag(node)) {
        .builtin_call_two, .builtin_call_two_comma => return isThis(tree, node),
        .identifier => tree.tokenSlice(tree.nodeMainToken(node)),
        .field_access => return std.mem.eql(u8, tree.tokenSlice(tree.nodeData(node).node_and_token[1]), type_name),
        else => return false,
    };
    if (std.mem.eql(u8, name, "Self") or std.mem.eql(u8, name, type_name)) return true;
    for ([_][]const Ast.Node.Index{ holder.members, tree.rootDecls() }) |members| {
        for (members) |member| {
            const var_decl = tree.fullVarDecl(member) orelse continue;
            if (!std.mem.eql(u8, tree.tokenSlice(var_decl.ast.mut_token + 1), name)) continue;
            return namesType(tree, holder, type_name, var_decl.ast.init_node.unwrap() orelse return false, depth + 1);
        }
    }
    return false;
}

fn isThis(tree: Ast, node: Ast.Node.Index) bool {
    return switch (tree.nodeTag(node)) {
        .builtin_call_two, .builtin_call_two_comma => std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(node)), "@This"),
        else => false,
    };
}

/// The struct that holds a member.
const Holder = struct {
    /// The name of the declaration whose value the struct is, or null for
    /// the file's own struct and for a struct with no name.
    name: ?[]const u8,
    members: []const Ast.Node.Index,
};

/// Finds the struct that holds `member`. A struct of two members or fewer
/// keeps them in `buffer`.
fn holderOf(tree: Ast, buffer: *[2]Ast.Node.Index, member: Ast.Node.Index) Holder {
    for (tree.rootDecls()) |decl| {
        if (decl == member) return .{ .name = null, .members = tree.rootDecls() };
    }
    for (0..tree.nodes.len) |index| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(index));
        const container = tree.fullContainerDecl(buffer, node) orelse continue;
        if (std.mem.findScalar(Ast.Node.Index, container.ast.members, member) == null) continue;
        return .{ .name = holderName(tree, node), .members = container.ast.members };
    }
    return .{ .name = null, .members = &.{} };
}

/// The name of the declaration whose value is `container`, if any.
fn holderName(tree: Ast, container: Ast.Node.Index) ?[]const u8 {
    for (0..tree.nodes.len) |index| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(index));
        const var_decl = tree.fullVarDecl(node) orelse continue;
        if (var_decl.ast.init_node.unwrap() != container) continue;
        return tree.tokenSlice(var_decl.ast.mut_token + 1);
    }
    return null;
}

fn expectFound(source: [:0]const u8, found: []const [2][]const u8) !void {
    var expected: std.ArrayList(zlinter.testing.LintProblemExpectation) = .empty;
    defer expected.deinit(std.testing.allocator);
    for (found) |each| try expected.append(std.testing.allocator, .{
        .rule_id = "no_instance_decl_access",
        .severity = .@"error",
        .slice = each[0],
        .message = each[1],
    });
    try zlinter.testing.testRunRule(buildRule(.{}), source, .{}, Config{}, expected.items);
}

test "flags a constant and a function reached through an instance" {
    // ziglint's tests "Z027: flag instance accessing const" and "Z027: flag
    // instance accessing static fn".
    try expectFound(
        \\const Foo = struct {
        \\    field: u32,
        \\    const bar = 42;
        \\    fn staticFn() void {}
        \\};
        \\const instance: Foo = .{ .field = 0 };
        \\pub fn main() void {
        \\    _ = instance.bar;
        \\    instance.staticFn();
        \\}
    , &.{
        .{ "bar", "bar is a declaration of the type, not a field. Reach it through the type" },
        .{ "staticFn", "staticFn is a declaration of the type, not a field. Reach it through the type" },
    });
}

test "flags a constant reached through a parameter and a field" {
    try expectFound(
        \\const Foo = struct {
        \\    const limit = 4;
        \\    inner: Inner,
        \\    fn f(self: *Foo) u32 {
        \\        return self.limit + self.inner.size;
        \\    }
        \\};
        \\const Inner = struct {
        \\    const size = 2;
        \\};
    , &.{
        .{ "limit", "limit is a declaration of the type, not a field. Reach it through the type" },
        .{ "size", "size is a declaration of the type, not a field. Reach it through the type" },
    });
}

test "passes a method, a field and a declaration reached through its type" {
    // ziglint's tests "Z027: allow instance method call", "Z027: allow field
    // access", "Z027: allow type-level access", "Z027: allow method with
    // Self receiver" and "Z027: allow method with named type receiver".
    try expectFound(
        \\const Foo = struct {
        \\    const Self = @This();
        \\    field: u32,
        \\    const bar = 42;
        \\    fn this(self: *@This()) u32 {
        \\        return self.field;
        \\    }
        \\    fn named(self: *Foo) u32 {
        \\        return self.field;
        \\    }
        \\    fn aliased(self: *const Self) u32 {
        \\        return self.field;
        \\    }
        \\};
        \\const instance: Foo = .{ .field = 0 };
        \\pub fn main() void {
        \\    _ = instance.this();
        \\    _ = instance.named();
        \\    _ = instance.aliased();
        \\    _ = instance.field;
        \\    _ = Foo.bar;
        \\    _ = Foo.Self.bar;
        \\}
        \\fn generic(comptime T: type) u32 {
        \\    return T.bar;
        \\}
    , &.{});
}

test "passes a method whose receiver is qualified or another name of the type" {
    // std/Io.zig's `Clock.Timestamp.durationTo` takes `from:
    // Clock.Timestamp`, and std/c/darwin/dispatch.zig's `queue_s.as_object`
    // takes `queue: queue_t`, where `queue_t = *queue_s`.
    try expectFound(
        \\const Clock = struct {
        \\    const Timestamp = struct {
        \\        nanoseconds: u64,
        \\        fn durationTo(from: Clock.Timestamp, to: Clock.Timestamp) u64 {
        \\            return to.nanoseconds - from.nanoseconds;
        \\        }
        \\    };
        \\};
        \\const queue_t = *queue_s;
        \\const queue_s = struct {
        \\    depth: u32,
        \\    fn asObject(queue: queue_t) u32 {
        \\        return queue.depth;
        \\    }
        \\    const run = runQueue;
        \\};
        \\fn runQueue(queue: queue_t) void {
        \\    _ = queue;
        \\}
        \\fn use(stamp: Clock.Timestamp, queue: queue_t) void {
        \\    _ = stamp.durationTo(stamp);
        \\    _ = queue.asObject();
        \\    queue.run();
        \\}
    , &.{});
}

test "passes a method whose receiver is another name of @This()" {
    // std/SemanticVersion.zig names itself `Version`, and its `order` takes
    // `lhs: Version`.
    try expectFound(
        \\const Version = @This();
        \\major: u32,
        \\pub fn order(lhs: Version, rhs: Version) bool {
        \\    return lhs.major < rhs.major;
        \\}
        \\const current: Version = .{ .major = 1 };
        \\test {
        \\    _ = current.order(current);
        \\}
    , &.{});
}
