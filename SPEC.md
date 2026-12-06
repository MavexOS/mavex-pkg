# The `.mxa` package format (version 1)

`.mxa` = **MavexOS Archive**. It is the one installable package format for MavexOS. Design: take Arch's
`.pkg.tar.zst` shape (plain tar + zstd, metadata inside, readable with ordinary tools), take Debian's idea of
keeping metadata apart from payload, and add hashes and signatures that travel with the package so any peer
can serve any package safely.

## Container
A **ustar tar** stream compressed as one **zstd** frame. `zstd -d foo.mxa | tar t` works.
File name convention: `<name>-<version>-<arch>.mxa`, e.g. `hello-1.2.0-wasm32.mxa`.

Entry order is mandatory so an installer can read metadata without unpacking everything:
1. `.MXAINFO`  the manifest (text)
2. `.MXAHASH`  the file table (text)
3. payload entries, sorted by path, rooted at `/` of the target system (`usr/bin/hello`, ...)

Payload paths are relative, contain no `..`, no leading `/`, no `.MXA*` names. Entry types: regular files,
directories, symlinks. No hard links, devices or setuid bits (a setuid mode is masked out on install).

## `.MXAINFO` manifest
UTF-8 text, one `key = value` per line, `#` starts a comment line. Unknown keys are kept and ignored.

| key | required | meaning |
|---|---|---|
| `format` | yes | `1` |
| `name` | yes | `[a-z0-9][a-z0-9+._-]*` |
| `version` | yes | dotted version, compared segment by segment (numbers numerically, then text) |
| `arch` | yes | `wasm32`, `wasm64` or `any` |
| `abi` | yes | MavexOS ABI the package needs (integer, currently `1`) |
| `description` | no | one line |
| `license` | no | SPDX expression |
| `depends` | no | comma list: `name`, `name >= 1.0`, also `>`, `<=`, `<`, `=` |
| `provides` | no | comma list of virtual names |
| `perms` | no | comma list of declared capabilities: `network`, `home` (recorded and shown now; enforcement is future work) |

## `.MXAHASH` file table
One line per payload entry, in payload order:

    <blake3-hex> <size> <mode-octal> <type> <path>

`type` is `f`, `d` or `l`. For `l` the hash is over the link target string and `size` is its length. For `d` the
hash is the BLAKE3 of the empty string. Every payload entry must have exactly one line and vice versa. An
installer verifies every file against this table before and while writing.

## Package identity and signatures
The **package id** is the BLAKE3 hash (hex) of the whole `.mxa` file. A signature is a detached file
`<package>.mxa.sig`:

    mxa-sig 1
    key <ed25519 public key, 64 hex chars>
    sig <ed25519 signature, 128 hex chars>

The signature covers the 36 bytes `"mxa1"` followed by the 32-byte BLAKE3 digest of the `.mxa` file.
Trusted public keys are files `/etc/mxa/trusted/*.pub` containing one hex key. `/etc/mxa/mxa.conf` may set
`require-signature = true`; the default is false (signature, when present, must still be valid and trusted).

## Installed state
`/var/lib/mxa/db/<name>/info` (the manifest plus `package-id`, `installed` lines) and `files` (the hash table).
`mpkg remove` deletes exactly the files listed and then empty directories it created; files whose content
changed since install are kept and reported. Installing refuses to overwrite files owned by another package
or existing untracked files unless `--force`.

## Source recipes: `.msr` (Mavex Source Recipe)
Key/value file with the manifest keys above plus repeatable `build =` and `install =` lines (run in order with
`sh -c` in the recipe's directory; `$PKGDIR` is the staging root, `$SRCDIR` the recipe directory).
`mxa build foo.msr` runs them and packs the result. Native only (it needs a shell and toolchain).

## Not in v1 (on purpose)
Install/remove scripts, a content-addressed store with dedupe (installs unpack to their final paths),
repository index and download (`index.json`, later), permission enforcement, bundles.
