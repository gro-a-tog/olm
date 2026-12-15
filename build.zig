const std = @import("std");

/// The libolm release whose ABI the C libraries carry. The shared library's
/// name is libolm.so.3, as libolm's is.
const libolm_version: std.SemanticVersion = .{ .major = 3, .minor = 2, .patch = 16 };

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // The library, as a project that depends on olm imports it.
    const olm = b.addModule("olm", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const kernels = addKernels(b, target, optimize, .{});
    kernels.importInto(olm);

    // libolm's C API, as a shared and a static library with its headers
    // and a pkg-config file. C programs call it, so it runs on their libc:
    // without it, std would expect the start-up code of a Zig program.
    const c_api = b.createModule(.{
        .root_source_file = b.path("src/c.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .pic = true,
    });
    addKernels(b, target, optimize, .{ .pic = true }).importInto(c_api);
    const shared = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "olm",
        .root_module = c_api,
        .version = libolm_version,
    });
    // The library holds no C, so it needs no sanitizer runtime, and one it
    // exported could clash with the program's own.
    shared.bundle_ubsan_rt = false;
    shared.installHeadersDirectory(b.path("include/olm"), "olm", .{});
    b.installArtifact(shared);
    const static = b.addLibrary(.{
        .linkage = .static,
        .name = "olm",
        .root_module = c_api,
    });
    b.installArtifact(static);
    // The configurer does not know the install prefix, so the file finds
    // it from where it lies, as pkg-config's `pcfiledir` allows.
    const pkg_config = b.addWriteFiles().add("olm.pc", b.fmt(
        \\prefix=${{pcfiledir}}/../..
        \\exec_prefix=${{prefix}}
        \\libdir=${{prefix}}/lib
        \\includedir=${{prefix}}/include
        \\
        \\Name: olm
        \\Description: Olm and Megolm, Matrix's end-to-end encryption, with libolm's API
        \\Version: {f}
        \\Cflags: -I${{includedir}}
        \\Libs: -L${{libdir}} -lolm
        \\
    , .{libolm_version}));
    b.getInstallStep().dependOn(&b.addInstallFile(pkg_config, "lib/pkgconfig/olm.pc").step);

    // The steps that build the rivals, and the linters, exist only in olm's
    // own build, and each fetches what it needs only when it runs.
    if (b.package.isRoot()) {
        addLibolmTests(b, target, optimize, shared);
        addLibolmInterop(b, target, optimize, olm);
        addVodozemacInterop(b, target, optimize, static);
        addBenchPrograms(b, target);
        addCtgrind(b);
        addLint(b);
    }

    const test_step = b.step("test", "Run the tests");
    const test_filters = b.option([]const []const u8, "test-filter", "Run only the tests whose names hold one of these") orelse &.{};
    for ([_]*std.Build.Module{ olm, c_api, kernels.portable }, [_][]const u8{ "olm", "c-api", "kernel" }) |module, name| {
        const tests = b.addTest(.{ .name = name, .root_module = module, .filters = test_filters });
        const run_tests = b.addRunArtifact(tests);
        run_tests.has_side_effects = true;
        test_step.dependOn(&run_tests.step);
    }
    // The further builds of the kernel run their tests only on a processor
    // that can run them.
    const host = b.graph.host.result.cpu.features;
    const has_v2_aes = std.Target.x86.featureSetHasAll(host, .{ .aes, .cx16, .pclmul, .popcnt, .sahf, .sse3, .sse4_1, .sse4_2, .ssse3 });
    const has_v3 = std.Target.x86.featureSetHasAll(host, .{ .aes, .avx2, .bmi2, .fma, .movbe });
    for ([_]?*std.Build.Module{ kernels.x86_64_v2_aes, kernels.x86_64_v3, kernels.x86_64_v3_sha }, [_]bool{
        has_v2_aes,
        has_v3,
        has_v3 and std.Target.x86.featureSetHas(host, .sha),
    }, [_][]const u8{ "kernel-x86_64_v2_aes", "kernel-x86_64_v3", "kernel-x86_64_v3_sha" }) |kernel, can_run, name| {
        const module = kernel orelse continue;
        if (!can_run) continue;
        const tests = b.addTest(.{ .name = name, .root_module = module, .filters = test_filters });
        const run_tests = b.addRunArtifact(tests);
        run_tests.has_side_effects = true;
        test_step.dependOn(&run_tests.step);
    }
}

/// The kernel (`src/crypto/kernel/`), the code that costs, built for
/// `target` as the module `kernel` and, when `target` is x86-64, three
/// times more: for x86-64-v2 with AES-NI and PCLMUL as
/// `kernel_x86_64_v2_aes`, for x86-64-v3 with AES-NI as
/// `kernel_x86_64_v3`, and for that with the SHA extensions as
/// `kernel_x86_64_v3_sha`, which `src/crypto/dispatch.zig` calls on a
/// processor that has them. A file belongs to one module, so each further
/// build reads a copy of the sources.
const Kernels = struct {
    portable: *std.Build.Module,
    x86_64_v2_aes: ?*std.Build.Module,
    x86_64_v3: ?*std.Build.Module,
    x86_64_v3_sha: ?*std.Build.Module,

    fn importInto(kernels: Kernels, module: *std.Build.Module) void {
        module.addImport("kernel", kernels.portable);
        if (kernels.x86_64_v2_aes) |v2_aes| module.addImport("kernel_x86_64_v2_aes", v2_aes);
        if (kernels.x86_64_v3) |v3| module.addImport("kernel_x86_64_v3", v3);
        if (kernels.x86_64_v3_sha) |v3_sha| module.addImport("kernel_x86_64_v3_sha", v3_sha);
    }
};

/// The options of `std.Build.Module.CreateOptions` that the kernel's
/// modules take from the module that imports them.
const KernelOptions = struct {
    pic: ?bool = null,
    valgrind: ?bool = null,
};

/// The features beyond its processor's level of each further build of
/// the kernel.
const v2_aes_features = [_]std.Target.x86.Feature{ .aes, .pclmul };
const v3_features = [_]std.Target.x86.Feature{.aes};
const v3_sha_features = [_]std.Target.x86.Feature{ .aes, .sha };

fn addKernels(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, options: KernelOptions) Kernels {
    const portable = b.createModule(.{
        .root_source_file = b.path("src/crypto/kernel/kernel.zig"),
        .target = target,
        .optimize = optimize,
        .pic = options.pic,
        .valgrind = options.valgrind,
    });
    if (target.result.cpu.arch != .x86_64) return .{ .portable = portable, .x86_64_v2_aes = null, .x86_64_v3 = null, .x86_64_v3_sha = null };
    const x86 = std.Target.x86.cpu;
    return .{
        .portable = portable,
        .x86_64_v2_aes = addKernelCopy(b, target, optimize, options, "kernel_x86_64_v2_aes", &x86.x86_64_v2, &v2_aes_features),
        .x86_64_v3 = addKernelCopy(b, target, optimize, options, "kernel_x86_64_v3", &x86.x86_64_v3, &v3_features),
        .x86_64_v3_sha = addKernelCopy(b, target, optimize, options, "kernel_x86_64_v3_sha", &x86.x86_64_v3, &v3_sha_features),
    };
}

fn addKernelCopy(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    options: KernelOptions,
    name: []const u8,
    model: *const std.Target.Cpu.Model,
    features: []const std.Target.x86.Feature,
) *std.Build.Module {
    var query = target.query;
    query.cpu_model = .{ .explicit = model };
    query.cpu_features_add = std.Target.x86.featureSet(features);
    query.cpu_features_sub = .empty;
    // Each copy has its own name, since copies of the same files under the
    // same name would be one directory.
    const copy = b.addWriteFiles().addCopyDirectory(b.path("src/crypto/kernel"), name, .{});
    return b.createModule(.{
        .root_source_file = copy.path(b, "kernel.zig"),
        .target = b.resolveTargetQuery(query),
        .optimize = optimize,
        .pic = options.pic,
        .valgrind = options.valgrind,
    });
}

/// `zig build lint`: the linters, which are a package of their own in
/// `lint/` and run as a child build, so that this build never compiles
/// their build scripts and a linter that lags Zig master fails `lint` and
/// nothing else; then the checks on the repository that no linter makes.
/// `lint/README.md` has each rule and check and why it is on. zui lints
/// itself the same way.
fn addLint(b: *std.Build) void {
    const step = b.step("lint", "Check the code against the conventions std follows, and the repository against its own rules");
    const linters = b.addSystemCommand(&.{ b.graph.zig_exe, "build", "lint", "--" });
    linters.setCwd(b.path("lint"));
    linters.addPassthruArgs();
    linters.has_side_effects = true;
    step.dependOn(&linters.step);

    // Each check is a script that names the file to change when it fails.
    for ([_][]const u8{
        // No Rust goes into what olm ships.
        "lint/checks/no-rust.sh",
        // Agents in other checkouts run the same commands.
        "lint/checks/no-pattern-kill.sh",
        // A scratch directory is emptied when its session ends.
        "lint/checks/no-scratch-paths.sh",
        // A release build folds functions whose code is the same into one.
        "lint/checks/no-function-identity.sh",
        // A project that fetches olm gets only the files `.paths` names.
        "lint/checks/package.sh",
    }) |path| {
        const check = b.addSystemCommand(&.{"sh"});
        check.addFileArg(b.path(path));
        check.setCwd(b.path("."));
        check.has_side_effects = true;
        step.dependOn(&check.step);
    }
}

/// The constant-time check (`tests/ctgrind.zig`), by the ctgrind method:
/// valgrind's memcheck runs the code that handles secrets with the
/// secrets marked undefined, and reports each branch and
/// each address that depends on them. It builds the program as a release
/// does, once for the baseline processor, which a distribution builds for
/// and on which `src/crypto/dispatch.zig` chooses at run time, and once for
/// x86-64-v3 with AES-NI, whose AES std computes in hardware. valgrind
/// cannot run SHA-NI, so neither build has it.
fn addCtgrind(b: *std.Build) void {
    const step = b.step("ctgrind", "Run the code that handles secrets under valgrind's memcheck, which reports a branch or address that depends on one");
    const host = b.graph.host.query;
    var queries: [2]std.Target.Query = .{ host, host };
    var names: [2][]const u8 = .{ "native", "" };
    var count: usize = 1;
    if (b.graph.host.result.cpu.arch == .x86_64) {
        queries[0].cpu_model = .baseline;
        names[0] = "baseline";
        queries[1].cpu_model = .{ .explicit = &std.Target.x86.cpu.x86_64_v3 };
        queries[1].cpu_features_add = std.Target.x86.featureSet(&.{ .aes, .pclmul });
        names[1] = "x86_64_v3-aes";
        count = 2;
    }
    for (queries[0..count], names[0..count]) |query, name| {
        const target = b.resolveTargetQuery(query);
        const kernels = addKernels(b, target, .fast, .{ .valgrind = true });
        const olm = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = target,
            .optimize = .fast,
            .valgrind = true,
        });
        kernels.importInto(olm);
        const harness = b.createModule(.{
            .root_source_file = b.path("tests/ctgrind.zig"),
            .target = target,
            .optimize = .fast,
            .valgrind = true,
            .imports = &.{.{ .name = "olm", .module = olm }},
        });
        kernels.importInto(harness);
        const exe = b.addExecutable(.{ .name = b.fmt("ctgrind-{s}", .{name}), .root_module = harness });
        const run = b.addSystemCommand(&.{ "valgrind", "--quiet", "--error-exitcode=1", "--track-origins=yes" });
        run.addArtifactArg(exe);
        run.stdio = .inherit;
        run.has_side_effects = true;
        step.dependOn(&run.step);
    }
}

/// libolm's tests that use only its public API. The others test its
/// internal C++ classes and primitives through headers that are not part of
/// the API (base64, crypto, list, megolm, message, ratchet, session).
const libolm_api_tests = [_][]const u8{
    "group_session",
    "olm",
    "olm_decrypt",
    "olm_sha256",
    "olm_signature",
    "olm_using_malloc",
    "pk",
    "sas",
};

/// Builds libolm's own tests against this library's headers and shared
/// library, and runs each.
fn addLibolmTests(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, shared: *std.Build.Step.Compile) void {
    const step = b.step("libolm-tests", "Run libolm 3.2.16's own API tests against this library");
    const libolm = b.dependencyStep(step, "libolm", .{}) orelse return;
    // The tests of SAS and PK include libolm's internal `olm/crypto.h` and
    // use nothing from it, so an empty one stands in.
    const internal = b.addWriteFiles();
    _ = internal.add("olm/crypto.h", "/* Nothing of libolm's internal crypto.h is used by its API tests. */\n");
    for (libolm_api_tests) |name| {
        const module = b.createModule(.{ .target = target, .optimize = optimize, .link_libcpp = true });
        // This library's headers come with `shared`; libolm's own stay out.
        module.addIncludePath(libolm.path("tests/include"));
        module.addIncludePath(internal.getDirectory());
        module.addCSourceFile(.{ .file = libolm.path(b.fmt("tests/test_{s}.cpp", .{name})), .flags = &.{"-std=c++11"} });
        module.linkLibrary(shared);
        const exe = b.addExecutable(.{ .name = b.fmt("test_{s}", .{name}), .root_module = module });
        const run = b.addRunArtifact(exe);
        run.has_side_effects = true;
        step.dependOn(&run.step);
    }
}

/// Tests that messages, keys and pickles cross between this library's Zig
/// API and libolm's C API each way, and match byte for byte.
fn addLibolmInterop(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, olm: *std.Build.Module) void {
    const step = b.step("interop-libolm", "Check that this library and libolm 3.2.16 read what each other writes");
    const libolm = addLibolm(b, step, target) orelse return;
    const module = b.createModule(.{
        .root_source_file = b.path("tests/interop/libolm.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "olm", .module = olm },
            .{ .name = "libolm", .module = libolmApi(b, target, optimize) },
        },
    });
    module.linkLibrary(libolm.library);
    const tests = b.addTest(.{ .name = "interop-libolm", .root_module = module });
    const run = b.addRunArtifact(tests);
    run.has_side_effects = true;
    step.dependOn(&run.step);
}

/// Tests that messages, keys and pickles cross between this library and
/// vodozemac each way, and match byte for byte where both hold the same
/// state: through libolm's C API, in `static`, and through the parts of the
/// Zig API that have no C API yet, which `tests/interop/vodozemac.zig`
/// exports for this test alone, in a static library of its own that
/// nothing installs. `bench/vodozemac/cargo.sh` builds vodozemac in its own
/// harness and target directory, and passes cargo both libraries' paths.
fn addVodozemacInterop(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    static: *std.Build.Step.Compile,
) void {
    const step = b.step("interop-vodozemac", "Check that this library and vodozemac 0.12.0 read what each other writes");
    // Built as `static` is, for the same program: position-independent,
    // and on the program's libc.
    const olm = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .pic = true,
    });
    addKernels(b, target, optimize, .{ .pic = true }).importInto(olm);
    const exports = b.addLibrary(.{
        .linkage = .static,
        .name = "interop_vodozemac",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/interop/vodozemac.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .pic = true,
            .imports = &.{.{ .name = "olm", .module = olm }},
        }),
    });
    // std.json reads an integer written as a float through f128, whose
    // comparisons live in compiler_rt, which a static library leaves out and
    // Rust's linker does not supply. Its symbols are weak, so they yield to
    // any other copy.
    exports.bundle_compiler_rt = true;
    const run = b.addSystemCommand(&.{"sh"});
    run.addFileArg(b.path("bench/vodozemac/cargo.sh"));
    run.addArg("interop");
    run.addArtifactArg(static);
    run.addArtifactArg(exports);
    run.has_side_effects = true;
    step.dependOn(&run.step);
}

/// The benchmark's programs, each built for speed: `bench-olm` on this
/// library's Zig API, `bench-olm-c` and `bench-libolm` on the C API of this
/// library and of libolm, and vodozemac's, which `bench/vodozemac/cargo.sh`
/// builds in its harness.
/// `bench/run.sh` builds them and runs them.
fn addBenchPrograms(b: *std.Build, target: std.Build.ResolvedTarget) void {
    const step = b.step("bench-programs", "Build the benchmark's programs for this library, libolm 3.2.16 and vodozemac 0.12.0");
    const libolm = addLibolm(b, step, target) orelse return;

    const olm = b.createModule(.{ .root_source_file = b.path("src/root.zig"), .target = target, .optimize = .fast });
    addKernels(b, target, .fast, .{}).importInto(olm);
    const zig_api = b.addExecutable(.{ .name = "bench-olm", .root_module = b.createModule(.{
        .root_source_file = b.path("bench/olm.zig"),
        .target = target,
        .optimize = .fast,
        .imports = &.{.{ .name = "olm", .module = olm }},
    }) });
    step.dependOn(&b.addInstallArtifact(zig_api, .{}).step);

    // One program on libolm's API, linked to either C library.
    const c_api = b.createModule(.{
        .root_source_file = b.path("src/c.zig"),
        .target = target,
        .optimize = .fast,
        .link_libc = true,
    });
    addKernels(b, target, .fast, .{}).importInto(c_api);
    const ours = b.addLibrary(.{ .linkage = .static, .name = "olm", .root_module = c_api });
    for ([_][]const u8{ "bench-olm-c", "bench-libolm" }, [_]*std.Build.Step.Compile{ ours, libolm.library }) |name, library| {
        const module = b.createModule(.{
            .root_source_file = b.path("bench/c_api.zig"),
            .target = target,
            .optimize = .fast,
            .imports = &.{.{ .name = "libolm", .module = libolmApi(b, target, .fast) }},
        });
        // Only this library has the batch call that libolm's header lacks.
        const options = b.addOptions();
        options.addOption(bool, "has_batch", library == ours);
        module.addOptions("options", options);
        module.linkLibrary(library);
        step.dependOn(&b.addInstallArtifact(b.addExecutable(.{ .name = name, .root_module = module }), .{}).step);
    }

    const vodozemac = b.addSystemCommand(&.{"sh"});
    vodozemac.addFileArg(b.path("bench/vodozemac/cargo.sh"));
    vodozemac.addArg("bench");
    vodozemac.has_side_effects = true;
    step.dependOn(&vodozemac.step);
}

/// libolm 3.2.16, built from its sources as its CMake build lists them, with
/// its release flags. Only the steps that measure against libolm or check
/// against it use it.
const Libolm = struct {
    /// The release's source tree.
    source: *std.Build.Dependency,
    library: *std.Build.Step.Compile,
};

/// libolm's C API for Zig (`tests/libolm_api.zig`), which the program that
/// imports it links to libolm or to this library's C library.
fn libolmApi(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path("tests/libolm_api.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
}

fn addLibolm(b: *std.Build, step: *std.Build.Step, target: std.Build.ResolvedTarget) ?Libolm {
    const libolm = b.dependencyStep(step, "libolm", .{}) orelse return null;
    const module = b.createModule(.{ .target = target, .optimize = .fast, .link_libcpp = true });
    module.addIncludePath(libolm.path("include"));
    module.addIncludePath(libolm.path("lib"));
    module.addCMacro("OLMLIB_VERSION_MAJOR", "3");
    module.addCMacro("OLMLIB_VERSION_MINOR", "2");
    module.addCMacro("OLMLIB_VERSION_PATCH", "16");
    module.addCMacro("NDEBUG", "1");
    module.addCSourceFiles(.{
        .root = libolm.path(""),
        .files = &.{
            "src/account.cpp", "src/base64.cpp",  "src/cipher.cpp", "src/crypto.cpp",
            "src/memory.cpp",  "src/message.cpp", "src/pickle.cpp", "src/ratchet.cpp",
            "src/session.cpp", "src/utility.cpp", "src/pk.cpp",     "src/olm.cpp",
        },
        // libolm's list.hh defines an assignment it never uses that today's
        // clang rejects; delayed parsing leaves it unread, as it is unused.
        .flags = &.{ "-std=c++11", "-O3", "-fdelayed-template-parsing" },
    });
    module.addCSourceFiles(.{
        .root = libolm.path(""),
        .files = &.{
            "src/sas.c",                      "src/ed25519.c",
            "src/error.c",                    "src/inbound_group_session.c",
            "src/megolm.c",                   "src/outbound_group_session.c",
            "src/pickle_encoding.c",          "lib/crypto-algorithms/aes.c",
            "lib/crypto-algorithms/sha256.c", "lib/curve25519-donna/curve25519-donna.c",
        },
        .flags = &.{ "-std=c99", "-O3" },
    });
    return .{
        .source = libolm,
        .library = b.addLibrary(.{ .linkage = .static, .name = "libolm", .root_module = module }),
    };
}
