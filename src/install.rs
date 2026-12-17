//! Installed-package database and install/remove/check. All paths honour `MXA_ROOT` (default `/`) so the
//! same code can be tested on a native machine without touching the real system.
use crate::manifest::Manifest;
use crate::tar::Kind;
use crate::{blake3_hex, unhex, FileRec, Package, Result, ABI};
use std::fs;
use std::path::{Path, PathBuf};

pub fn root() -> PathBuf {
    PathBuf::from(std::env::var("MXA_ROOT").unwrap_or_else(|_| "/".into()))
}
pub fn on_root(p: &str) -> PathBuf {
    root().join(p.trim_start_matches('/'))
}
pub fn db_dir() -> PathBuf {
    on_root("var/lib/mxa/db")
}
pub fn trusted_dir() -> PathBuf {
    on_root("etc/mxa/trusted")
}
pub fn host_arch() -> String {
    std::env::var("MXA_ARCH").unwrap_or_else(|_| "wasm32".into())
}

#[cfg(target_os = "wasi")]
#[link(wasm_import_module = "mavex")]
unsafe extern "C" {
    fn chmod(p: *const u8, n: usize, mode: u32) -> i32;
}

pub fn set_mode(path: &Path, mode: u32) -> Result<()> {
    let mode = mode & 0o777; // never install setuid/setgid/sticky bits
    #[cfg(target_os = "wasi")]
    {
        let s = path.to_string_lossy();
        let r = unsafe { chmod(s.as_ptr(), s.len(), mode) };
        if r < 0 {
            return Err(format!("chmod {}: failed ({})", s, r));
        }
    }
    #[cfg(all(unix, not(target_os = "wasi")))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {}: {}", path.display(), e))?;
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    let _ = (path, mode);
    Ok(())
}

fn make_symlink(target: &str, link: &Path) -> Result<()> {
    #[cfg(target_os = "wasi")]
    let r = {
        // MavexOS advertises only "/" (fd 3) as a preopen, so link paths are given relative to it.
        #[link(wasm_import_module = "wasi_snapshot_preview1")]
        extern "C" {
            fn path_symlink(
                old: *const u8,
                old_n: usize,
                fd: u32,
                new: *const u8,
                new_n: usize,
            ) -> u16;
        }
        let l = link.to_string_lossy();
        let rel = l.trim_start_matches('/');
        let e = unsafe { path_symlink(target.as_ptr(), target.len(), 3, rel.as_ptr(), rel.len()) };
        if e == 0 {
            Ok(())
        } else {
            Err(std::io::Error::from_raw_os_error(e as i32))
        }
    };
    #[cfg(all(unix, not(target_os = "wasi")))]
    let r = std::os::unix::fs::symlink(target, link);
    #[cfg(not(any(unix, target_os = "wasi")))]
    let r: std::io::Result<()> = Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "no symlinks here",
    ));
    r.map_err(|e| format!("symlink {}: {}", link.display(), e))
}

pub struct Installed {
    pub manifest: Manifest,
    pub files: Vec<FileRec>,
    pub package_id: String,
    pub signer: Option<String>,
}

pub fn list_installed() -> Vec<Installed> {
    let mut v: Vec<Installed> = fs::read_dir(db_dir())
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| load(&e.file_name().to_string_lossy()))
                .collect()
        })
        .unwrap_or_default();
    v.sort_by(|a, b| a.manifest.name.cmp(&b.manifest.name));
    v
}

pub fn load(name: &str) -> Option<Installed> {
    if !crate::manifest::valid_name(name) {
        return None;
    }
    let d = db_dir().join(name);
    let info = fs::read_to_string(d.join("info")).ok()?;
    let manifest = Manifest::parse(&info).ok()?;
    let files = fs::read_to_string(d.join("files"))
        .ok()?
        .lines()
        .filter_map(|l| FileRec::parse(l).ok())
        .collect();
    let find = |k: &str| {
        manifest
            .extra
            .iter()
            .find(|(a, _)| a == k)
            .map(|(_, v)| v.clone())
    };
    Some(Installed {
        package_id: find("package-id").unwrap_or_default(),
        signer: find("signer"),
        manifest,
        files,
    })
}

fn config_require_sig() -> bool {
    fs::read_to_string(on_root("etc/mxa/mxa.conf"))
        .map(|t| {
            t.lines().any(|l| {
                l.split_once('=')
                    .map(|(k, v)| k.trim() == "require-signature" && v.trim() == "true")
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

pub fn trusted_keys() -> Vec<String> {
    fs::read_dir(trusted_dir())
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| fs::read_to_string(e.path()).ok())
                .map(|s| s.trim().to_lowercase())
                .filter(|s| unhex(s).map(|b| b.len() == 32).unwrap_or(false))
                .collect()
        })
        .unwrap_or_default()
}

pub struct Opts {
    pub force: bool,
    pub sig_text: Option<String>,
}

/// Checks a package could be installed; returns the signer key if it carried a valid trusted signature.
pub fn preflight(bytes: &[u8], pkg: &Package, opts: &Opts) -> Result<Option<String>> {
    let m = &pkg.manifest;
    if m.arch != "any" && m.arch != host_arch() {
        return Err(format!(
            "{}: built for {}, this system is {}",
            m.name,
            m.arch,
            host_arch()
        ));
    }
    if m.abi > ABI {
        return Err(format!(
            "{}: needs MavexOS ABI {} but this system provides {}",
            m.name, m.abi, ABI
        ));
    }
    let signer = match &opts.sig_text {
        Some(t) => {
            let k = crate::verify_sig(bytes, t)?;
            if !trusted_keys().contains(&k) {
                return Err(format!(
                    "signed by untrusted key {} (add it with `mpkg trust`)",
                    k
                ));
            }
            Some(k)
        }
        None if config_require_sig() => {
            return Err(
                "a trusted signature is required (/etc/mxa/mxa.conf: require-signature = true)"
                    .into(),
            )
        }
        None => None,
    };
    let db = list_installed();
    let others: Vec<&Installed> = db.iter().filter(|i| i.manifest.name != m.name).collect();
    for d in &m.depends {
        if !others.iter().any(|i| {
            (i.manifest.name == d.name && d.satisfied_by(&i.manifest.version))
                || (d.op.is_none() && i.manifest.provides.contains(&d.name))
        }) {
            return Err(format!("{}: missing dependency {}", m.name, d.show()));
        }
    }
    for f in &pkg.files {
        if f.kind == 'd' {
            continue;
        }
        if let Some(o) = others
            .iter()
            .find(|i| i.files.iter().any(|g| g.path == f.path && g.kind != 'd'))
        {
            if !opts.force {
                return Err(format!(
                    "{} is already owned by package {}",
                    f.path, o.manifest.name
                ));
            }
        } else if !opts.force
            && !db
                .iter()
                .any(|i| i.manifest.name == m.name && i.files.iter().any(|g| g.path == f.path))
            && fs::symlink_metadata(on_root(&f.path)).is_ok()
        {
            return Err(format!(
                "/{} exists and belongs to no package (use --force)",
                f.path
            ));
        }
    }
    Ok(signer)
}

pub fn install(bytes: &[u8], opts: &Opts) -> Result<String> {
    let pkg = Package::open(bytes)?;
    let signer = preflight(bytes, &pkg, opts)?;
    let m = &pkg.manifest;
    let old = load(&m.name);
    // write payload
    for (e, f) in pkg.payload.iter().zip(&pkg.files) {
        let dest = on_root(&e.path);
        match e.kind {
            Kind::Dir => {
                fs::create_dir_all(&dest)
                    .map_err(|x| format!("mkdir {}: {}", dest.display(), x))?;
                set_mode(&dest, f.mode)?;
            }
            Kind::File => {
                if let Some(p) = dest.parent() {
                    fs::create_dir_all(p).map_err(|x| format!("mkdir {}: {}", p.display(), x))?;
                }
                let _ = fs::remove_file(&dest);
                fs::write(&dest, &e.data)
                    .map_err(|x| format!("write {}: {}", dest.display(), x))?;
                set_mode(&dest, f.mode)?;
            }
            Kind::Symlink => {
                if let Some(p) = dest.parent() {
                    fs::create_dir_all(p).map_err(|x| format!("mkdir {}: {}", p.display(), x))?;
                }
                let _ = fs::remove_file(&dest);
                make_symlink(&String::from_utf8_lossy(&e.data), &dest)?;
            }
        }
    }
    // upgrade: drop old files that the new version no longer ships
    if let Some(o) = &old {
        for f in o
            .files
            .iter()
            .filter(|f| f.kind != 'd' && !pkg.files.iter().any(|g| g.path == f.path))
        {
            let _ = fs::remove_file(on_root(&f.path));
        }
        remove_empty_dirs(&o.files);
    }
    // record
    let d = db_dir().join(&m.name);
    fs::create_dir_all(&d).map_err(|x| format!("mkdir {}: {}", d.display(), x))?;
    let mut info = pkg.info_text.trim_end().to_string();
    info += &format!("\npackage-id = {}\n", pkg.id);
    if let Some(s) = &signer {
        info += &format!("signer = {}\n", s);
    }
    fs::write(d.join("info"), info).map_err(|x| x.to_string())?;
    let table: String = pkg.files.iter().map(|f| f.line() + "\n").collect();
    fs::write(d.join("files"), table).map_err(|x| x.to_string())?;
    Ok(format!(
        "{} {}{}",
        m.name,
        m.version,
        if old.is_some() { " (upgraded)" } else { "" }
    ))
}

fn remove_empty_dirs(files: &[FileRec]) {
    let mut dirs: Vec<&str> = files
        .iter()
        .filter(|f| f.kind == 'd')
        .map(|f| f.path.as_str())
        .collect();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.len()));
    for d in dirs {
        let _ = fs::remove_dir(on_root(d)); // fails (and is kept) when not empty
    }
}

/// Removes a package. Returns (removed files, kept-because-modified paths).
pub fn remove(name: &str, force: bool) -> Result<(usize, Vec<String>)> {
    let pk = load(name).ok_or_else(|| format!("package {} is not installed", name))?;
    if !force {
        for i in list_installed().iter().filter(|i| i.manifest.name != name) {
            for d in &i.manifest.depends {
                if d.name == name || pk.manifest.provides.contains(&d.name) {
                    return Err(format!("{} is required by {}", name, i.manifest.name));
                }
            }
        }
    }
    let (mut gone, mut kept) = (0, Vec::new());
    for f in pk.files.iter().filter(|f| f.kind != 'd') {
        let p = on_root(&f.path);
        if !fs::symlink_metadata(&p).is_ok() {
            continue;
        }
        if file_ok(&p, f) || force {
            if fs::remove_file(&p).is_ok() {
                gone += 1;
            }
        } else {
            kept.push(f.path.clone());
        }
    }
    remove_empty_dirs(&pk.files);
    let _ = fs::remove_dir_all(db_dir().join(name));
    Ok((gone, kept))
}

fn file_ok(p: &Path, f: &FileRec) -> bool {
    match f.kind {
        'l' => fs::read_link(p)
            .map(|t| blake3_hex(t.to_string_lossy().as_bytes()) == f.hash)
            .unwrap_or(false),
        _ => fs::read(p)
            .map(|d| blake3_hex(&d) == f.hash)
            .unwrap_or(false),
    }
}

/// Compares installed files with their recorded hashes; returns problems.
pub fn check(name: &str) -> Result<Vec<String>> {
    let pk = load(name).ok_or_else(|| format!("package {} is not installed", name))?;
    let mut bad = Vec::new();
    for f in pk.files.iter().filter(|f| f.kind != 'd') {
        let p = on_root(&f.path);
        if fs::symlink_metadata(&p).is_err() {
            bad.push(format!("missing  /{}", f.path));
        } else if !file_ok(&p, f) {
            bad.push(format!("modified /{}", f.path));
        }
    }
    Ok(bad)
}
