# Hosting a package repository

A repository is just static files, so any static host works. The MavexOS page runs in a browser, which adds one
requirement: **the host must send `Access-Control-Allow-Origin`** (CORS), otherwise `mpkg update` is blocked.

| Host | CORS header | Use it? |
|---|---|---|
| GitHub Pages (`<org>.github.io`) | `access-control-allow-origin: *` on every file | **Yes, the best fit** |
| `raw.githubusercontent.com/<org>/<repo>/<branch>/` | `*` | Works, cached 5 minutes |
| GitHub release assets | none on the final download URL | No (blocked in browsers) |
| Any web server you run | add `Access-Control-Allow-Origin: *` | Yes |
| A local folder | not needed (`file:///path` works inside MavexOS) | Yes, for offline mirrors |

## Make one
```
mkdir repo && cp *.mxa repo/
mxa sign repo/foo-1.0-wasm32.mxa --key mykey.key     # one .sig per package (optional)
mxa index repo --name main                           # writes repo/index.json
mxa sign repo/index.json --key mykey.key             # optional signed index
```
Publish the folder (for GitHub Pages: commit it to the branch Pages serves). Then on MavexOS:
```
echo 'main = https://<org>.github.io/<repo>' | sudo tee -a /etc/mxa/repos.list
sudo mpkg trust mykey.pub        # only needed for signed packages or a signed index
sudo mpkg update && mpkg search <term> && sudo mpkg install <name>
```
Re-run `mxa index` whenever you add or replace a package: the index records each file's BLAKE3 hash and
`mpkg` refuses any download that does not match it. Keep `require-signature = true` in `/etc/mxa/mxa.conf`
if you only want signed packages installed.

## Suites (stable / testing / unstable)
The official repo at `https://mavexos.github.io/repo/` follows Debian's idea without any extra tooling: every suite
is its own self-contained folder (`stable/`, `testing/`, `unstable/`) holding that suite's `.mxa` files and its
`index.json`. Point `repos.list` at the suite you want (`https://mavexos.github.io/repo/stable`). To promote a
package, copy its `.mxa` (and `.sig`) into the next suite's folder and re-run `mxa index <folder>`; because each
file is identified by its BLAKE3 hash, the same package is byte-identical in every suite it appears in.
