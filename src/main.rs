//! `mavex-pkg` multicall: `mxa` (build/inspect/sign archives) and `mpkg` (install/remove on this system).
use mxa::install::{self, Opts};
use mxa::manifest::{Dep, Manifest};
use mxa::repo;
use mxa::tar::{Entry, Kind};
use mxa::{blake3_hex, Package};
use std::fs;
use std::path::Path;
use std::process::exit;

/// println! that exits quietly when the reader goes away (e.g. `mpkg list | head`).
macro_rules! outln {
    ($($a:tt)*) => {{
        use std::io::Write;
        if writeln!(std::io::stdout(), $($a)*).is_err() {
            exit(0);
        }
    }};
}

fn die(m: &str) -> ! {
    eprintln!("{}", m);
    exit(1)
}

fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    let prog = Path::new(&args[0])
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut which = prog.trim_end_matches(".wasm").to_string();
    if which != "mxa" && which != "mpkg" {
        if args.len() < 2 || (args[1] != "mxa" && args[1] != "mpkg") {
            die("usage: mxa <command> | mpkg <command>   (or: mavex-pkg mxa|mpkg <command>)");
        }
        which = args.remove(1);
    }
    let rest = &args[1..];
    // -h/--help and -v/--version are handled before anything else, as the first word or after a command
    let wants = |names: [&str; 2]| {
        rest.iter().take(2).any(|a| names.contains(&a.as_str()))
            || rest.iter().any(|a| a == names[0])
    };
    if wants(["-h", "--help"]) {
        outln!(
            "{}",
            if which == "mxa" {
                mxa_help()
            } else {
                mpkg_help()
            }
        );
        return;
    }
    if wants(["-v", "--version"]) {
        outln!("{}", version_line(&which));
        return;
    }
    let r = if which == "mxa" {
        mxa_main(rest)
    } else {
        mpkg_main(rest)
    };
    if let Err(e) = r {
        die(&format!("{}: {}\n(try `{} --help`)", which, e, which));
    }
}

fn read(p: &str) -> Result<Vec<u8>, String> {
    fs::read(p).map_err(|e| format!("{}: {}", p, e))
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn positional(args: &[String]) -> Vec<&String> {
    let mut out = Vec::new();
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
        } else if ["-o", "--key", "--sig", "--out", "--name"].contains(&a.as_str()) {
            skip = true;
        } else if !a.starts_with("--") {
            out.push(a);
        }
    }
    out
}

fn sig_for(pkg: &str, args: &[String]) -> Option<String> {
    let p = flag(args, "--sig").unwrap_or_else(|| format!("{}.sig", pkg));
    fs::read_to_string(p).ok()
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn version_line(tool: &str) -> String {
    format!(
        "{} (mavex-pkg {}), .mxa format 1, ABI {}",
        tool,
        VERSION,
        mxa::ABI
    )
}

fn mxa_help() -> String {
    format!("{}\nBuild, inspect and sign .mxa packages for MavexOS.\n\nUsage: mxa <command> [options]\n\nCommands:\n  pack <dir> [-o file]          pack <dir> (holding .MXAINFO and the payload tree) into an .mxa\n  build <recipe.msr>            run a source recipe and pack the result (native only)\n  index <dir> [--name n] [-o f] write index.json for every .mxa in <dir> (repository index)\n  info <file>                   show a package's manifest\n  list <file>                   list a package's files\n  verify <file> [--sig f]       check structure, every BLAKE3 hash and the signature\n  unpack <file> <dest>          extract the payload into <dest>\n  id <file>                     print the package id (BLAKE3 of the file)\n  keygen <name>                 create <name>.key (secret) and <name>.pub\n  sign <file> --key <name>.key  write <file>.sig (works for packages and index.json)\n\nOptions:\n  -h, --help                    show this help\n  -v, --version                 show the version\n\nFormat: SPEC.md in https://github.com/MavexOS/mavex-pkg", version_line("mxa"))
}

fn mpkg_help() -> String {
    format!("{}\nInstall and manage .mxa packages on this system.\n\nUsage: mpkg <command> [options]\n\nCommands:\n  install <name|file.mxa|url>...  install from a repository, a file or a URL (add --force to override conflicts)\n  remove <name> [--force]         remove a package (files you modified are kept)\n  list                            list installed packages\n  info <name>                     show an installed package's manifest\n  files <name>                    list an installed package's files\n  check [name]                    compare installed files with their recorded hashes\n  trust <key.pub>                 trust a signing key\n  update                          download repository indexes (/etc/mxa/repos.list)\n  search <term>                   search the cached indexes\n  upgrade                         install newer versions of installed packages\n\nOptions:\n  --sig <file>                    signature file for a local package (default <file>.sig)\n  -h, --help                      show this help\n  -v, --version                   show the version\n\nFiles: /var/lib/mxa/db, /etc/mxa/trusted/*.pub, /etc/mxa/mxa.conf, /etc/mxa/repos.list", version_line("mpkg"))
}

fn mxa_usage() -> String {
    "usage: mxa pack <dir> [-o file] | build <recipe.msr> | info <file> | list <file> | verify <file> [--sig f] | unpack <file> <dest> | id <file> | index <dir> [--name n] [-o index.json] | keygen <name> | sign <file> --key <name>.key".into()
}

fn mxa_main(args: &[String]) -> Result<(), String> {
    let cmd = args.first().ok_or_else(mxa_usage)?.as_str();
    let a = &args[1..];
    let pos = positional(a);
    match cmd {
        "pack" => {
            let dir = pos
                .first()
                .ok_or("pack needs a directory (holding a .MXAINFO manifest)")?;
            let m = Manifest::parse(
                &fs::read_to_string(Path::new(dir.as_str()).join(".MXAINFO"))
                    .map_err(|e| format!("{}/.MXAINFO: {}", dir, e))?,
            )?;
            let out = pack_dir(&m, Path::new(dir.as_str()), flag(a, "-o"))?;
            outln!("{}", out);
            Ok(())
        }
        "build" => build(pos.first().ok_or("build needs a recipe.msr")?),
        "info" | "list" | "verify" | "id" => {
            let f = pos.first().ok_or("needs a package file")?;
            let bytes = read(f)?;
            let pkg = Package::open(&bytes)?;
            match cmd {
                "id" => outln!("{}", pkg.id),
                "info" => {
                    print!("{}", pkg.info_text);
                    outln!("package-id = {}", pkg.id);
                    outln!("files = {}", pkg.files.len());
                    outln!("size = {}", pkg.files.iter().map(|f| f.size).sum::<u64>());
                }
                "list" => {
                    for f in &pkg.files {
                        outln!("{} {:>4o} {:>8} {}", f.kind, f.mode, f.size, f.path);
                    }
                }
                _ => {
                    outln!(
                        "structure ok: {} entries, every BLAKE3 hash matches",
                        pkg.files.len()
                    );
                    match sig_for(f, a) {
                        Some(t) => {
                            let k = mxa::verify_sig(&bytes, &t)?;
                            let trusted = install::trusted_keys().contains(&k);
                            outln!(
                                "signature ok, key {} ({})",
                                k,
                                if trusted {
                                    "trusted"
                                } else {
                                    "NOT in /etc/mxa/trusted"
                                }
                            );
                        }
                        None => outln!("no signature file"),
                    }
                }
            }
            Ok(())
        }
        "unpack" => {
            let (f, d) = (
                pos.first().ok_or("unpack <file> <dest>")?,
                pos.get(1).ok_or("unpack <file> <dest>")?,
            );
            let pkg = Package::open(&read(f)?)?;
            for e in &pkg.payload {
                let p = Path::new(d.as_str()).join(&e.path);
                match e.kind {
                    Kind::Dir => fs::create_dir_all(&p).map_err(|e| e.to_string())?,
                    Kind::File => {
                        fs::create_dir_all(p.parent().unwrap()).map_err(|e| e.to_string())?;
                        fs::write(&p, &e.data).map_err(|e| e.to_string())?;
                    }
                    Kind::Symlink => eprintln!(
                        "skipping symlink {} -> {}",
                        e.path,
                        String::from_utf8_lossy(&e.data)
                    ),
                }
            }
            Ok(())
        }
        "index" => {
            let dir = pos.first().ok_or("index needs a directory of .mxa files")?;
            let text = repo::build_index(dir, &flag(a, "--name").unwrap_or_else(|| "main".into()))?;
            let out = flag(a, "-o").unwrap_or_else(|| format!("{}/index.json", dir));
            fs::write(&out, text).map_err(|e| format!("{}: {}", out, e))?;
            outln!(
                "wrote {} (sign it with `mxa sign {} --key k.key` to publish a signed index)",
                out,
                out
            );
            Ok(())
        }
        "keygen" => {
            let n = pos.first().ok_or("keygen <name>")?;
            let k = mxa::generate_key()?;
            fs::write(format!("{}.key", n), mxa::hex(&k.to_bytes()) + "\n")
                .map_err(|e| e.to_string())?;
            fs::write(
                format!("{}.pub", n),
                mxa::hex(k.verifying_key().as_bytes()) + "\n",
            )
            .map_err(|e| e.to_string())?;
            outln!("wrote {n}.key (secret, keep it private) and {n}.pub (give this out)");
            Ok(())
        }
        "sign" => {
            let f = pos.first().ok_or("sign <file> --key <name>.key")?;
            let k = mxa::parse_signing_key(
                &fs::read_to_string(flag(a, "--key").ok_or("sign needs --key <file>")?)
                    .map_err(|e| e.to_string())?,
            )?;
            let t = mxa::sign(&read(f)?, &k)?;
            fs::write(format!("{}.sig", f), t).map_err(|e| e.to_string())?;
            outln!("wrote {}.sig", f);
            Ok(())
        }
        _ => Err(mxa_usage()),
    }
}

fn walk(base: &Path, rel: &str, out: &mut Vec<Entry>) -> Result<(), String> {
    let dir = if rel.is_empty() {
        base.to_path_buf()
    } else {
        base.join(rel)
    };
    let mut names: Vec<_> = fs::read_dir(&dir)
        .map_err(|e| format!("{}: {}", dir.display(), e))?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for n in names {
        if rel.is_empty() && n.starts_with(".MXA") {
            continue;
        }
        let r = if rel.is_empty() {
            n.clone()
        } else {
            format!("{}/{}", rel, n)
        };
        let p = base.join(&r);
        let md = fs::symlink_metadata(&p).map_err(|e| format!("{}: {}", p.display(), e))?;
        let mode = file_mode(&md);
        if md.file_type().is_symlink() {
            let t = fs::read_link(&p).map_err(|e| e.to_string())?;
            out.push(Entry {
                path: r,
                kind: Kind::Symlink,
                mode: 0o777,
                data: t.to_string_lossy().into_owned().into_bytes(),
            });
        } else if md.is_dir() {
            out.push(Entry {
                path: r.clone(),
                kind: Kind::Dir,
                mode,
                data: vec![],
            });
            walk(base, &r, out)?;
        } else if md.is_file() {
            out.push(Entry {
                path: r,
                kind: Kind::File,
                mode,
                data: fs::read(&p).map_err(|e| e.to_string())?,
            });
        }
    }
    Ok(())
}

#[cfg(unix)]
fn file_mode(md: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    md.permissions().mode() & 0o777
}
#[cfg(not(unix))]
fn file_mode(md: &fs::Metadata) -> u32 {
    if md.is_dir() {
        0o755
    } else {
        0o644
    }
}

fn pack_dir(m: &Manifest, dir: &Path, out: Option<String>) -> Result<String, String> {
    let mut payload = Vec::new();
    walk(dir, "", &mut payload)?;
    let bytes = mxa::pack(m, payload)?;
    let out = out.unwrap_or_else(|| m.file_name());
    fs::write(&out, &bytes).map_err(|e| format!("{}: {}", out, e))?;
    Ok(out)
}

fn build(recipe: &str) -> Result<(), String> {
    let text = fs::read_to_string(recipe).map_err(|e| format!("{}: {}", recipe, e))?;
    let (mut manifest_lines, mut build, mut inst) = (
        String::from("format = 1\nabi = 1\n"),
        Vec::new(),
        Vec::new(),
    );
    for l in text.lines() {
        let t = l.trim();
        if let Some(v) = t
            .strip_prefix("build")
            .and_then(|r| r.trim_start().strip_prefix('='))
        {
            build.push(v.trim().to_string());
        } else if let Some(v) = t
            .strip_prefix("install")
            .and_then(|r| r.trim_start().strip_prefix('='))
        {
            inst.push(v.trim().to_string());
        } else {
            manifest_lines += &format!("{}\n", l);
        }
    }
    let m = Manifest::parse(&manifest_lines)?;
    let srcdir = Path::new(recipe)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()
        .map_err(|e| e.to_string())?;
    let pkgdir = srcdir.join(format!(".pkg-{}", m.name));
    let _ = fs::remove_dir_all(&pkgdir);
    fs::create_dir_all(&pkgdir).map_err(|e| e.to_string())?;
    for step in build.iter().chain(inst.iter()) {
        eprintln!("==> {}", step);
        let st = std::process::Command::new("sh")
            .arg("-c")
            .arg(step)
            .current_dir(&srcdir)
            .env("PKGDIR", &pkgdir)
            .env("SRCDIR", &srcdir)
            .status()
            .map_err(|e| e.to_string())?;
        if !st.success() {
            return Err(format!("step failed: {}", step));
        }
    }
    let out = srcdir.join(m.file_name());
    let path = pack_dir(&m, &pkgdir, Some(out.to_string_lossy().into_owned()))?;
    let _ = fs::remove_dir_all(&pkgdir);
    outln!("{}", path);
    Ok(())
}

fn mpkg_usage() -> String {
    "usage: mpkg install <name|file.mxa|url>... [--force] [--sig f] | remove <name> [--force] | list | info <name> | files <name> | check [name] | trust <key.pub> | update | search <term> | upgrade".into()
}

fn mpkg_main(args: &[String]) -> Result<(), String> {
    let cmd = args.first().ok_or_else(mpkg_usage)?.as_str();
    let a = &args[1..];
    let force = a.iter().any(|x| x == "--force");
    let pos = positional(a);
    match cmd {
        "install" => {
            if pos.is_empty() {
                return Err("install needs a package name, file or URL".into());
            }
            for f in pos {
                let is_url = f.contains("://");
                if is_url || f.ends_with(".mxa") || Path::new(f.as_str()).is_file() {
                    let (bytes, sig) = if is_url {
                        let b = mxa::net::get(f)?;
                        let sig = mxa::net::get(&format!("{}.sig", f))
                            .ok()
                            .and_then(|x| String::from_utf8(x).ok());
                        (b, sig)
                    } else {
                        (read(f)?, sig_for(f, a))
                    };
                    let msg = install::install(
                        &bytes,
                        &Opts {
                            force,
                            sig_text: sig.clone(),
                        },
                    )?;
                    outln!(
                        "installed {}{}",
                        msg,
                        if sig.is_some() {
                            " [signed]"
                        } else {
                            " [unsigned]"
                        }
                    );
                } else {
                    install_from_repos(f, force)?;
                }
            }
            Ok(())
        }
        "update" => {
            for l in repo::update()? {
                outln!("{}", l);
            }
            Ok(())
        }
        "search" => {
            let t = pos.first().map(|s| s.as_str()).unwrap_or("");
            let r = repo::search(t);
            if r.is_empty() {
                outln!("no matching packages (have you run `mpkg update`?)");
            }
            for e in r {
                let inst = install::load(&e.name)
                    .map(|i| format!(" [installed {}]", i.manifest.version))
                    .unwrap_or_default();
                outln!(
                    "{} {} ({}){} - {}",
                    e.name,
                    e.version,
                    e.repo,
                    inst,
                    e.description
                );
            }
            Ok(())
        }
        "upgrade" => {
            let all = repo::load_all();
            let mut n = 0;
            for i in install::list_installed() {
                let newer = all
                    .iter()
                    .filter(|e| {
                        e.name == i.manifest.name
                            && (e.arch == "any" || e.arch == install::host_arch())
                            && mxa::manifest::vercmp(&e.version, &i.manifest.version)
                                == std::cmp::Ordering::Greater
                    })
                    .max_by(|x, y| mxa::manifest::vercmp(&x.version, &y.version));
                if let Some(e) = newer {
                    let (bytes, sig) = repo::download(e)?;
                    outln!(
                        "upgrading {} {} -> {}",
                        e.name,
                        i.manifest.version,
                        e.version
                    );
                    install::install(
                        &bytes,
                        &Opts {
                            force,
                            sig_text: sig,
                        },
                    )?;
                    n += 1;
                }
            }
            outln!("{} package(s) upgraded", n);
            Ok(())
        }
        "remove" => {
            let n = pos.first().ok_or("remove needs a package name")?;
            let (gone, kept) = install::remove(n, force)?;
            outln!("removed {} ({} files)", n, gone);
            for k in kept {
                outln!("kept modified file /{}", k);
            }
            Ok(())
        }
        "list" => {
            for i in install::list_installed() {
                outln!(
                    "{} {}{}",
                    i.manifest.name,
                    i.manifest.version,
                    if i.manifest.description.is_empty() {
                        String::new()
                    } else {
                        format!(" - {}", i.manifest.description)
                    }
                );
            }
            Ok(())
        }
        "info" => {
            let n = pos.first().ok_or("info needs a package name")?;
            let i = install::load(n).ok_or_else(|| format!("package {} is not installed", n))?;
            print!("{}", i.manifest.to_text());
            outln!("package-id = {}\nfiles = {}", i.package_id, i.files.len());
            if let Some(s) = i.signer {
                outln!("signer = {}", s);
            }
            Ok(())
        }
        "files" => {
            let n = pos.first().ok_or("files needs a package name")?;
            for f in install::load(n)
                .ok_or_else(|| format!("package {} is not installed", n))?
                .files
            {
                outln!("/{}", f.path);
            }
            Ok(())
        }
        "check" => {
            let names: Vec<String> = match pos.first() {
                Some(n) => vec![n.to_string()],
                None => install::list_installed()
                    .into_iter()
                    .map(|i| i.manifest.name)
                    .collect(),
            };
            let mut bad = 0;
            for n in names {
                for p in install::check(&n)? {
                    outln!("{}: {}", n, p);
                    bad += 1;
                }
            }
            if bad == 0 {
                outln!("all installed files match their recorded hashes");
                Ok(())
            } else {
                Err(format!("{} problem(s)", bad))
            }
        }
        "trust" => {
            let f = pos.first().ok_or("trust needs a public key file")?;
            let key = fs::read_to_string(f)
                .map_err(|e| format!("{}: {}", f, e))?
                .trim()
                .to_lowercase();
            if !mxa::unhex(&key).map(|b| b.len() == 32).unwrap_or(false) {
                return Err("not a valid ed25519 public key (expected 64 hex chars)".into());
            }
            let d = install::trusted_dir();
            fs::create_dir_all(&d).map_err(|e| format!("{}: {}", d.display(), e))?;
            fs::write(
                d.join(format!("{}.pub", &blake3_hex(key.as_bytes())[..16])),
                key + "\n",
            )
            .map_err(|e| e.to_string())?;
            outln!("key trusted");
            Ok(())
        }
        _ => Err(mpkg_usage()),
    }
}

fn install_from_repos(name: &str, force: bool) -> Result<(), String> {
    let all = repo::load_all();
    if all.is_empty() {
        return Err(format!("{}: not a file, and no repository index is cached (configure /etc/mxa/repos.list and run `mpkg update`)", name));
    }
    let dep = Dep::parse(name)?;
    let plan = repo::resolve(&dep, &all, &install::list_installed())?;
    if plan.is_empty() {
        outln!("{} is already installed", name);
        return Ok(());
    }
    outln!(
        "will install: {}",
        plan.iter()
            .map(|e| format!("{}-{}", e.name, e.version))
            .collect::<Vec<_>>()
            .join(" ")
    );
    for e in &plan {
        let (bytes, sig) = repo::download(e)?;
        let msg = install::install(
            &bytes,
            &Opts {
                force,
                sig_text: sig.clone(),
            },
        )?;
        outln!(
            "installed {}{} from {}",
            msg,
            if sig.is_some() {
                " [signed]"
            } else {
                " [unsigned]"
            },
            e.repo
        );
    }
    Ok(())
}
