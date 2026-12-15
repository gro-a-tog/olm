# Lint

`zig build lint`, run from the repository root, builds two linters and runs
them over olm: [zlinter](https://github.com/gro-a-tog/zlinter) and
[ziglint](https://github.com/gro-a-tog/ziglint), with the rules zui
runs. zlinter first runs the tests of the project's own rules, which live in
`rules/`. Then the build runs the checks on the repository that no linter
makes, which live in `checks/`.

| Command | What it does |
|---|---|
| `zig build lint` | Tests the project's rules, runs both linters, then runs the checks. |
| `cd lint && zig build test` | Tests the project's rules only. |
| `ziglint --explain Z016` | Prints the note of one ziglint rule. |

The owner asked on 2026-12-15 that zui's linting and design rules carry
over to olm. This package is zui's `lint/` with olm's names: the same two
linters at the same commits, the same rules on and off, and the same three
rules of the project's own, so that a fix to a rule can travel between the
two.

## Why the linters are a package of their own

A dependency listed in olm's `build.zig.zon` has its `build` function
compiled into every `zig build`, in olm and in every project that depends on
olm, matrix-sdk among them. A linter whose build script lagged a newer Zig
would then stop `zig build` and `zig build test`. Here olm's `build.zig` only
starts a child `zig build` in this directory, so such a linter fails
`zig build lint` and nothing else. `build.zig.zon` pins both by commit.

## Answering a finding

Fix the code when the rule is right. When it is wrong for one line, say so
on the line above, with the reason after the dash:

    // zlinter-disable-next-line declaration_naming - std's name, in std/crypto/25519/edwards25519.zig
    // ziglint-ignore: Z016 - the two conditions fail for the same reason

## The project's rules

These come from zui, which took them from tako. `no_c_outside_ffi` differs
in its doc comment alone, which says where olm meets C.

| Rule | Flags |
|---|---|
| `no_name_prefix` | A function or container-level declaration whose first word is `zig` or `olm`. `extern` and `export` declarations keep their C names. |
| `no_c_outside_ffi` | `@ptrCast`, `@alignCast`, `@constCast`, `anyopaque`, `[*c]T`, and `@import("libolm")`, the module that declares libolm's C API for the tests and the benchmark. |
| `no_unapproved_vtable` | A struct declared as `VTable`, and a struct field named `vtable`. An approved interface carries the disable comment with its reason. |

## Where olm meets C

olm meets C at libolm's ABI, in four files, and in one more that only a
test links:

| File | What it is |
|---|---|
| `src/c.zig` | The C library olm exports, under libolm's names. |
| `tests/libolm_api.zig` | libolm's C API declared for Zig, under the names of its headers. |
| `tests/interop/libolm.zig` | The test that this library and libolm read what each other writes. |
| `bench/c_api.zig` | The benchmark's program on libolm's C API, linked to either C library. |
| `tests/interop/vodozemac.zig` | The parts of the Zig API that libolm's C API lacks, exported under C names for the test against vodozemac alone, which is a Rust program. Nothing installs it, and it is no part of olm's API. |

Each turns off, below its doc comment, the rules that C's names and
untyped objects break, with the reason. The last takes each of olm's values
as a typed pointer, so it casts nothing and turns off only the rule on
names. zui keeps such code in an FFI
directory whose `zlinter.zon` turns the rule off. olm departs from that
because `src/c.zig` is the root of the C library's module and imports the
library's files by path, which it could not do from a directory of its own.
Code anywhere else that needs one of these constructs, such as the SHA-256
kernel's view of its schedule as vectors, which std's `sha2.zig` makes the
same way, carries a disable comment on the line above.

## Which rules are on

A built-in rule of either linter is on when std itself follows it, by the
test zui's `lint/README.md` states and with the counts it gives for each
rule, on and off: where the places a rule applies to can be counted, std
breaks it in under 5% of them, and where they cannot, std breaks it less
than once in 10,000 lines. A rule whose limit is a free number stays off.
Where both linters check the same thing, zlinter's rule runs and ziglint's is
off. `.ziglint.zon` in the repository root turns ziglint's other rules off,
and `build.zig` here names zlinter's.

On, from zlinter: `declaration_naming`, `field_naming`, `function_naming`,
`file_naming`, `require_fmt`, `switch_case_ordering`,
`no_orelse_unreachable`, `no_hidden_allocations`, `no_comment_out_code`,
`no_literal_only_bool_expression`, `no_unused` and `no_deprecated`. On, from
ziglint: Z003, Z005, Z007, Z009, Z014, Z016, Z019, Z021, Z022, Z025, Z027,
Z034 and Z036.

The first run over olm on 2026-12-15 found 366 findings from zlinter and 5
from ziglint. About 310 were the names and untyped pointers of libolm's ABI
in the four files above; the code of the Zig API had none. The rest were
fixed: every call of the deprecated `std.debug.assert` and
`std.fmt.bufPrint`, 4 compound asserts, a `@This()` alias in a named struct,
two `type` parameters in lower case, a type alias in snake_case, and a
pointer cast in `megolm/Ratchet.zig` that `std.mem.asBytes` does without.
Ten names copy std's own, such as `basePoint` and `identityElement` from
`std/crypto/25519/edwards25519.zig`, or are types that comptime picks with
an `if`, which the rule takes for values; each carries a disable comment
that says so.

## Checks on the repository

`zig build lint` also runs checks that no linter makes. Each is a script in
`checks/` and names the file to change when it fails. Each is zui's check of
the same name, cut to what olm has.

| Check | What it refuses | Why it holds here |
|---|---|---|
| `checks/no-rust.sh` | A Rust source, a cargo manifest or lock file, or a toolchain file outside `bench/` and `.audit/probes/`, and a line of `build.zig` or `build.zig.zon` that runs cargo or rustc or fetches a crate. | No Rust goes into what olm ships (AGENTS.md). vodozemac is the rival olm is measured and checked against, and `bench/vodozemac/cargo.sh` builds it for the two steps that need it. `build.zig` ran cargo itself until 2026-12-15, and the check fails on that file. |
| `checks/no-pattern-kill.sh` | `pkill` or `killall` in a shell script or a Python file, and in a shell script a `pgrep` that is not by a parent (`-P`). | Agents work on olm in several checkouts at once. In zui on 2026-12-12 an agent's `pkill -f` ended another checkout's test run. |
| `checks/no-scratch-paths.sh` | A tracked file outside `.audit/`, or a probe under `.audit/probes/`, that names a path in an agent session's scratch directory. | Such a directory is emptied when the session ends, so a document that cites it cites nothing. |
| `checks/no-function-identity.sh` | Zig that compares a function's address. | A release build folds functions whose code is the same into one, so the comparison differs between a debug and a release build. In zui it took a view of one type for another. |
| `checks/package.sh` | A project that fetches olm and cannot build it, because olm's build reads a file that `.paths` of `build.zig.zon` leaves out. The probe in `.audit/probes/package/` builds such a project from an archive of the index. | matrix-sdk fetches olm by URL, and every other test runs inside the repository, where every file is there. |

zui's other checks guard what olm does not have: a verification map and
its recipes, a baseline of the benchmark's instructions, web-platform-tests,
and a swarm's scripts.
