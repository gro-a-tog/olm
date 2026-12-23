# olm as a fetched package

A project that depends on olm by URL gets only the files that `.paths` of
`build.zig.zon` names. Every test of the repository
runs inside the repository, where every file is there, so none of them sees
a build that reads a file outside those paths.

`run.sh` archives the repository's index, fetches the archive into a copy of
`consumer/` with `zig fetch --save=olm`, builds it, and runs it. The program
makes an account from a fixed seed and prints the first bytes of its
identity key and the name of the kernel it runs, so it needs the module
`olm` and the kernels the build adds to it. `lint/checks/package.sh` runs it
in `zig build lint`. zui keeps the same probe.

With Zig `0.18.0-dev.1823+397917c62` on 2026-12-15 it printed

```
identity key 13be4fea from the target's kernel
```

and exited 0.
