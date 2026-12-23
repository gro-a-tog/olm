# olm

A Zig implementation of Olm and Megolm, the end-to-end encryption that
Matrix uses. It is built on `std.crypto` and allocates no memory.

It also exports libolm's C API, so a program written for libolm 3.2.16 can
link against this library without changing its source.

olm follows Zig master. This version is tested with 0.18.0-dev.1936
([x86_64 Linux](https://ziglang.org/builds/zig-x86_64-linux-0.18.0-dev.1936+475c4cee8.tar.xz)),
the newest build on ziglang.org on 2026-12-22. Builds from
0.18.0-dev.1977 on renamed `std.lang.assert`, so this version does
not build with them yet.

## Features

- **Olm.** Accounts with identity, one-time and fallback keys, inbound and
  outbound sessions, the double ratchet, and the Olm message formats.
- **Megolm.** Inbound and outbound group sessions, key export and import,
  and advancing the ratchet by any number of steps.
- **Pickles.** Saved state uses libolm's pickle format, so it moves freely
  between this library, libolm and vodozemac.
- **SAS.** Short authentication strings for device verification, with both
  MAC methods in the Matrix spec and libolm's long-KDF MAC.
- **PK.** Public-key encryption for key backup, and signing for
  cross-signing.

Every object has a fixed size, and every call writes its output into a
buffer you provide.

## Install

```sh
zig fetch --save git+https://github.com/gro-a-tog/olm#<commit>
```

```zig
// build.zig
const olm = b.dependency("olm", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("olm", olm.module("olm"));
```

## Usage

```zig
const olm = @import("olm");

var alice: olm.Account = .generate(io);
defer alice.deinit();
var session: olm.Session = try .createOutbound(io, &alice, bob_identity_key, bob_one_time_key);
defer session.deinit();
var buffer: [2048]u8 = undefined;
const sent = try session.encrypt(io, "hello", &buffer); // sent.message_type, sent.bytes

var group: olm.megolm.OutboundSession = .generate(io);
const key = group.sessionKey(); // share this with the room over Olm
const message = try group.encrypt("hello, room", &buffer);
```

Functions that need random bytes take a `std.Io`. Each one also has a
`Deterministic` variant that takes the bytes as an argument, for tests.
`encryptedLength`, `pickledLength` and similar functions tell you how big
a buffer must be.

## Using it from C

`zig build` installs `libolm.so.3`, `libolm.a`, the headers in
`include/olm/`, and a pkg-config file. The functions, arguments, error
codes, error strings and pickles are the same as libolm 3.2.16's, and
libolm's own API tests pass against this library.

```sh
zig build -Doptimize=ReleaseFast -p "$HOME/.local"
cc app.c $(PKG_CONFIG_PATH="$HOME/.local/lib/pkgconfig" pkg-config --cflags --libs olm)
```

### Differences from libolm

This library is stricter than libolm in four places:

- It verifies Ed25519 signatures strictly, as vodozemac does.
- It checks every byte of PKCS #7 padding. libolm checks only the last one.
- It rejects small-order keys with `BAD_MESSAGE_KEY_ID`.
- When a pickle fails to load, the object keeps its previous state.

## Build and test

| Command | What it does |
|---|---|
| `zig build test` | Runs the library's tests. |
| `zig build ctgrind` | Runs the code that handles secrets under Valgrind, which reports any branch or memory access that depends on a secret. |
| `zig build libolm-tests` | Runs libolm 3.2.16's API tests against this library. |
| `zig build interop-libolm` | Checks that this library and libolm read each other's messages, keys and pickles, byte for byte. |
| `zig build interop-vodozemac` | The same against vodozemac 0.12.0. Needs cargo. |
| `zig build bench-programs` | Builds the benchmark programs for this library, libolm and vodozemac. |
| `bench/run.sh [runs] [measure...]` | Runs the benchmark, measuring instructions with `perf stat` and wall time. |

libolm and vodozemac are fetched and built only by the steps that test or
benchmark against them. Nothing from either one ships in this library.

## License

MIT. See [LICENSE](LICENSE).
