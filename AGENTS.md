# Working in this repository

olm is Matrix's end-to-end encryption, Olm and Megolm, written in Zig on `std.crypto`, with libolm's C ABI beside it. The Matrix client Akroma (https://github.com/gro-a-tog/akroma), built on zui, uses it through matrix-sdk. This file holds the rules the code cannot tell you.

## Zig's Olm and Megolm are the product

The goal is a secure and fast Olm and Megolm in Zig, and interoperation with C is no concern. Spend the work on the Zig library's security and speed, and measure speed on the Zig calls.

C for what libolm never had waits. A new part, such as vodozemac's ECIES or dehydrated devices, is built in Zig alone until someone asks for its C functions. libolm's own C API stays a drop-in, and its tests keep passing.

The C surface (`src/c.zig`, `include/olm/`) stays as it is: libolm's function names, arguments, errors and pickle format, built as a shared and a static library with the headers and a pkg-config file. Keep it passing its tests and libolm's, and as secure as the Zig calls under it. Its speed is whatever those calls give it. A new part of the library needs no C API. On 2026-12-15 and 2026-12-16 this replaced the view of 2026-12-02 that the C ABI was the real benefit of the work.

## Security comes first

The library should be fast, but security always comes first, since security is the point of encryption. Where speed and security pull apart, take security, and report what it costs in speed.

- No branch and no table index depends on a secret. Use `std.crypto`'s primitives, and compare MACs with `std.crypto.timing_safe`.
- Zero a secret when it is freed or overwritten, with `std.crypto.secureZero`.
- Every format matches the specification and vodozemac byte for byte, and tests show it both ways.
- A change under `src/crypto/` is done when tests against std's results and the standards' vectors, and `zig build ctgrind`, show it as safe as the code it replaces.

## Faster than Rust

The bar is to be faster than vodozemac, matrix.org's Rust implementation, by enough to be the obvious answer, as zui is beside gpui, Tauri and Electron. libolm stands beside vodozemac. `bench/` builds both only to measure against and to check correctness against, and nothing of either ships or links into the library. No Rust goes into what ships.

- Speed is how the built code runs: instructions and time per operation, and memory per session. Build times are no measure.
- A report of a speed puts vodozemac's and libolm's numbers beside ours: the median, the range, the number of runs, and `uptime`. Where we lose, say so and why.
- Encrypt and decrypt allocate nothing that a caller's buffer can hold.

## Zig master is the only Zig

The project follows Zig master, as zui does. zui's `AGENTS.md` (https://github.com/gro-a-tog/zui/blob/master/AGENTS.md), under "Zig master is the only Zig", lists what remembered Zig gets wrong, and its `docs/research/zig-master.md` has the evidence. The installed std is the source of truth (`zig env` prints `std_dir`). Study it before every write to a Zig file, model your code on the std code that does the same kind of thing, and name that file when you explain a choice.

## Name things the way std does

Namespaces group (`olm.megolm.InboundSession`), and a prefix on a name is a defect. Functions are camelCase and verb-first, booleans read `isX`, `hasX` or `wasX`, namespaces and values are snake_case, types TitleCase, and a field is snake_case even when it holds a type. The C names follow libolm's, since they are its ABI.

- Use std's interfaces where they fit: `std.Io` for randomness and time, a `format` method that takes `*std.Io.Writer`, `std.json` for JSON.
- Pass context. olm has no global `io` and no mutable default.

## Comments

Comments follow std's. A doc comment states the contract in one to three lines: what the declaration does or returns, who owns memory, what its errors mean. An inline comment says why when the code cannot: a specification section, a constraint of a platform or library, an invariant. History, dates, incidents and the paths of notes outside the code belong in commit messages, since a reader of the code cannot use them.

## Shaped as Zig, not as vodozemac

olm is an idiomatic Zig library and need not take the shape of vodozemac's API. It does what vodozemac does, and its formats match vodozemac's byte for byte, but its types, names and calls follow std: fixed-size values the caller owns, results in the caller's buffers, an error set for each call, and a `Deterministic` form that takes its random bytes beside each call that draws them from `io`. A name of vodozemac's stays only where it is also the Zig name.

## Interfaces and C

Reach first for concrete types, typed callbacks and comptime generics. Ask the maintainer before either of these two, and say why nothing else works:

- A runtime interface. The linter flags a `VTable` struct and a `vtable` field. An approved one carries the disable comment with its reason.
- Raw C outside libolm's ABI. `@ptrCast`, `@alignCast`, `@constCast`, `anyopaque` and `[*c]T` belong in the four files `lint/README.md` names, under "Where olm meets C".

## Libraries

Libraries come from the project's repositories at `https://github.com/gro-a-tog`. Ask the maintainer before a library from anywhere else. `std.crypto` holds every primitive Olm needs but AES's CBC mode.

## Proof

A change is done when you have run it and seen it work: `zig build test`, `zig build lint`, the interoperation tests against vodozemac, libolm's own tests against our C library, and the benchmark. Evidence goes under `.verify/`, which git ignores. A finding a later reader needs goes under `.audit/probes/<lane>/`, under the lane (the branch of work) that found it, and is committed.

`zig build lint` runs zlinter and ziglint with zui's rules over every Zig file, then the checks on the repository that no linter makes, since zui's linting and design rules carry over here. `lint/README.md` explains each rule and each check, and why it is on.

## Commits

Write the subject in the imperative and the body as whole sentences in active voice, saying why. Leave out AI attribution lines. The hooks in `.githooks/` refuse a message that breaks the last rule, and a branch, a tag or a message that holds a private word of the clone, one that `git config hooks.privateword` lists. Git runs them once `core.hooksPath` points at `.githooks`. The branch is `master`. Never push.
