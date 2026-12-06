# mavex-pkg

The `.mxa` package format for [MavexOS](https://github.com/MavexOS/mavexos), plus the tools around it. One crate: a
library (`mxa`) and a multicall binary `mavex-pkg` with two personalities. It builds natively (for making
packages on your machine) and for `wasm32-wasip1` (it runs inside MavexOS).

- **`SPEC.md`**: the format (tar + zstd, `.MXAINFO` manifest, `.MXAHASH` BLAKE3 file table, ed25519 detached signatures, `.msr` recipes).
- **`mxa`**: `pack`, `build recipe.msr`, `index`, `info`, `list`, `verify`, `unpack`, `id`, `keygen`, `sign`.
- **`mpkg`**: `install` (file, URL or repository name), `remove`, `list`, `info`, `files`, `check`, `trust`, `update`, `search`, `upgrade` (database in `/var/lib/mxa/db`, keys in `/etc/mxa/trusted`).

```
mxa pack ./stage -o hello-1.0-wasm32.mxa     # ./stage holds .MXAINFO and the payload tree
mxa keygen dev && mxa sign hello-1.0-wasm32.mxa --key dev.key
mpkg trust dev.pub && mpkg install hello-1.0-wasm32.mxa
```

`zstd -dc foo.mxa | tar t` lists a package with ordinary tools. Packages are verified (structure, every hash,
dependencies, arch/ABI, file conflicts, signature policy) before anything is written.

Set `MXA_ROOT=/some/dir` to run installs against a scratch root natively (that is how `cargo test` works).
Compression is zstd "fastest" (the pure-Rust `ruzstd` encoder); decoding accepts any zstd frame.

Limits in v1 are listed at the end of `SPEC.md`: no install scripts, no content-addressed dedupe, permissions are recorded but not enforced.

Licence: MIT OR Apache-2.0.
