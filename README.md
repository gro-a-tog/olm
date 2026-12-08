# olm

Olm and Megolm, Matrix's end-to-end encryption, in Zig on `std.crypto`,
with libolm's C API.

- **Olm**: accounts with identity, one-time and fallback keys, outbound
  and inbound sessions, the double ratchet, pre-key matching, and the
  message formats.
- **Megolm**: outbound and inbound group sessions, export and import of
  keys, and advancing the ratchet any distance.
- **Pickles**: libolm's format, so state moves between this library,
  libolm and vodozemac.
- **SAS**: the short authentication string that device verification
  compares, with both MAC forms Matrix names and libolm's long-KDF MAC.
- **PK**: encryption and decryption, which key backup uses, and signing
  from a seed, which cross-signing uses.

Every object has a fixed size and allocates nothing.

## From Zig

```zig
const olm = @import("olm");

var alice: olm.Account = .generate(io);
defer alice.deinit();
var session: olm.Session = try .createOutbound(io, &alice, bob_identity_key, bob_one_time_key);
defer session.deinit();
var buffer: [2048]u8 = undefined;
const sent = try session.encrypt(io, "hello", &buffer); // sent.message_type, sent.bytes

var group: olm.megolm.OutboundSession = .generate(io);
const key = group.sessionKey(); // share it over Olm
const message = try group.encrypt("hello, room", &buffer);
```

Each call that needs random bytes takes an `std.Io`, and has a
`Deterministic` form that takes the bytes instead. Messages and pickles go
into buffers the caller provides; `encryptedLength`, `pickledLength` and
the like say how big.

## From C

The build installs `libolm.so.3`, `libolm.a`, the headers in
`include/olm/` and `lib/pkgconfig/olm.pc`. The API is libolm 3.2.16's:
the same functions, arguments, error codes and strings, and pickles, so a
program built on libolm links against this library and changes nothing.
libolm's own API tests pass against it.

```sh
zig build -Doptimize=ReleaseFast -p "$HOME/.local"
cc app.c $(PKG_CONFIG_PATH="$HOME/.local/lib/pkgconfig" pkg-config --cflags --libs olm)
```

Where libolm is lax, this library is strict: it verifies Ed25519
signatures strictly, as vodozemac does; it checks every byte of PKCS #7
padding, where libolm checks the last; it refuses a small-order key with
`BAD_MESSAGE_KEY_ID`; and a pickle that fails to load leaves the object as
it was.

## Steps

| Step | What it does |
|---|---|
| `zig build test` | the library's tests |
| `zig build libolm-tests` | libolm 3.2.16's own API tests against this library's shared library |
| `zig build interop-libolm` | messages, keys and pickles between this library and libolm, each way and byte for byte |
| `zig build interop-vodozemac` | the same with vodozemac 0.12.0; needs cargo |
| `zig build bench-programs` | the benchmark's programs for this library, libolm and vodozemac |
| `bench/run.sh [runs] [measure...]` | the benchmark, with instructions by `perf stat` and time |

libolm and vodozemac are fetched and built only by the steps that check or
measure against them, and nothing of either ships in this library.
