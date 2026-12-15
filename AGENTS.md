# Working in this repository

olm is Matrix's end-to-end encryption, Olm and Megolm, written in Zig on `std.crypto`, with a C ABI that any language can call. The owner's Matrix client, built on zui (`/home/wizard/projects/zig/zui`), uses it. This file holds the rules the code cannot tell you.

## Every language is the user

Zig speaks the C ABI, so everything this library does is offered through a C header as well as through Zig. The owner said on 2026-12-02 that this is the real benefit of the work: the whole software world can take it. The C surface aims to be a drop-in replacement for libolm's: the same function names, arguments, errors and pickle format, so that a program still on libolm, which matrix.org deprecated in July 2024, can swap the library and change nothing. The build installs a shared and a static library, the headers, and a pkg-config file.

On 2026-12-15 the owner deferred C for what libolm never had: "we don't need to be reachable by C yet. that can be deferred." A new part, such as vodozemac's ECIES or dehydrated devices, is built in Zig alone until the owner asks for its C functions. libolm's own C API stays a drop-in, and its tests keep passing.

## Faster than Rust is the point

The owner set the bar on 2026-12-02: faster than vodozemac, matrix.org's Rust implementation, by enough to be the obvious answer, as zui is beside gpui, Tauri and Electron. libolm stands beside vodozemac. `bench/` builds both only to measure against and to check correctness against, and nothing of either ships or links into the library. No Rust goes into what ships.

- Speed is how the built code runs: instructions and time per operation, and memory per session. Build times are no measure.
- A report of a speed puts vodozemac's and libolm's numbers beside ours: the median, the range, the number of runs, and `uptime`. Where we lose, say so and why.
- Encrypt and decrypt allocate nothing that a caller's buffer can hold.

## Secrets

- No branch and no table index depends on a secret. Use `std.crypto`'s primitives, and compare MACs with `std.crypto.timing_safe`.
- Zero a secret when it is freed or overwritten, with `std.crypto.secureZero`.
- Every format matches the specification and vodozemac byte for byte, and tests show it both ways.

## Zig master is the only Zig

The project follows Zig master, as zui does. `/home/wizard/projects/zig/zui/AGENTS.md`, under "Zig master is the only Zig", lists what remembered Zig gets wrong, and `/home/wizard/projects/zig/zui/docs/research/zig-master.md` has the evidence. The installed std is the source of truth (`zig env` prints `std_dir`). Study it before every write to a Zig file, model your code on the std code that does the same kind of thing, and name that file when you explain a choice.

## Name things the way std does

Namespaces group (`olm.megolm.InboundSession`), and a prefix on a name is a defect. Functions are camelCase and verb-first, booleans read `isX` or `hasX`, values are snake_case and types TitleCase. The C names follow libolm's, since they are its ABI.

## Libraries

Libraries come from the owner's forge, `https://github.com/gro-a-tog`. Ask the owner before a library from anywhere else. `std.crypto` holds every primitive Olm needs but AES's CBC mode.

## Proof

A change is done when you have run it and seen it work: `zig build test`, the interoperation tests against vodozemac, libolm's own tests against our C library, and the benchmark. Evidence goes under `.verify/`, which git ignores. A finding a later reader needs goes under `.audit/probes/<lane>/` and is committed.

## Commits

Write the subject in the imperative and the body as whole sentences in active voice, saying why. Leave out AI attribution lines. The hooks in `.githooks/` refuse a message that breaks the last rule. End each commit command with the comment `# unslopped`. The branch is `master`. Never push.
