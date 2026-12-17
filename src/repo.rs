//! Repository index (`index.json`), cache, search and dependency resolution.
use crate::install::{self, Installed};
use crate::manifest::{vercmp, Dep, Manifest};
use crate::Result;
use serde_json::Value;
use std::cmp::Ordering;
use std::fs;

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub abi: u32,
    pub description: String,
    pub depends: Vec<Dep>,
    pub provides: Vec<String>,
    pub file: String,
    pub id: String,
    pub size: u64,
    pub sig: Option<String>,
    pub repo: String,
    pub base: String,
}

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}
fn list(v: &Value, k: &str) -> Vec<String> {
    v.get(k)
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|y| y.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_index(text: &str, repo: &str, base: &str) -> Result<Vec<Entry>> {
    let v: Value =
        serde_json::from_str(text).map_err(|e| format!("index is not valid JSON: {}", e))?;
    if v.get("format").and_then(|x| x.as_u64()) != Some(1) {
        return Err("unsupported index format (need \"format\": 1)".into());
    }
    let mut out = Vec::new();
    for p in v
        .get("packages")
        .and_then(|x| x.as_array())
        .ok_or("index has no packages list")?
    {
        let e = Entry {
            name: s(p, "name"),
            version: s(p, "version"),
            arch: s(p, "arch"),
            abi: p.get("abi").and_then(|x| x.as_u64()).unwrap_or(1) as u32,
            description: s(p, "description"),
            depends: list(p, "depends")
                .iter()
                .map(|d| Dep::parse(d))
                .collect::<Result<_>>()?,
            provides: list(p, "provides"),
            file: s(p, "file"),
            id: s(p, "id"),
            size: p.get("size").and_then(|x| x.as_u64()).unwrap_or(0),
            sig: p.get("sig").and_then(|x| x.as_str()).map(String::from),
            repo: repo.into(),
            base: base.into(),
        };
        if !crate::manifest::valid_name(&e.name)
            || e.version.is_empty()
            || e.file.is_empty()
            || e.file.contains("..")
            || e.id.len() != 64
        {
            return Err(format!("bad index entry for '{}'", e.name));
        }
        out.push(e);
    }
    Ok(out)
}

fn esc(x: &str) -> String {
    serde_json::to_string(x).unwrap()
}

/// Builds `index.json` text from every `.mxa` file in a directory.
pub fn build_index(dir: &str, name: &str) -> Result<String> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {}", dir, e))?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".mxa"))
        .collect();
    files.sort();
    let mut items = Vec::new();
    for f in files {
        let bytes = fs::read(format!("{}/{}", dir, f)).map_err(|e| format!("{}: {}", f, e))?;
        let pkg = crate::Package::open(&bytes).map_err(|e| format!("{}: {}", f, e))?;
        let m: &Manifest = &pkg.manifest;
        let arr = |v: Vec<String>| {
            format!(
                "[{}]",
                v.iter().map(|x| esc(x)).collect::<Vec<_>>().join(", ")
            )
        };
        let mut o = format!(
            "    {{\"name\": {}, \"version\": {}, \"arch\": {}, \"abi\": {}, \"description\": {}, \"depends\": {}, \"provides\": {}, \"file\": {}, \"id\": {}, \"size\": {}",
            esc(&m.name), esc(&m.version), esc(&m.arch), m.abi, esc(&m.description),
            arr(m.depends.iter().map(Dep::show).collect()), arr(m.provides.clone()), esc(&f), esc(&pkg.id), bytes.len()
        );
        if fs::metadata(format!("{}/{}.sig", dir, f)).is_ok() {
            o += &format!(", \"sig\": {}", esc(&format!("{}.sig", f)));
        }
        o.push('}');
        items.push(o);
    }
    Ok(format!(
        "{{\n  \"format\": 1,\n  \"name\": {},\n  \"packages\": [\n{}\n  ]\n}}\n",
        esc(name),
        items.join(",\n")
    ))
}

// ---- configuration and cache ----

pub fn repos_conf() -> Vec<(String, String)> {
    fs::read_to_string(install::on_root("etc/mxa/repos.list"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') {
                return None;
            }
            let (n, u) = l.split_once('=')?;
            let n = n.trim();
            crate::manifest::valid_name(n)
                .then(|| (n.to_string(), u.trim().trim_end_matches('/').to_string()))
        })
        .collect()
}

fn cache_path(repo: &str) -> std::path::PathBuf {
    install::on_root(&format!("var/lib/mxa/repos/{}.json", repo))
}

/// Downloads every configured repository's index into the cache. Returns a line per repository.
pub fn update() -> Result<Vec<String>> {
    let repos = repos_conf();
    if repos.is_empty() {
        return Err("no repositories configured (add lines like `main = https://example.org/mxa` to /etc/mxa/repos.list)".into());
    }
    let mut report = Vec::new();
    for (name, base) in repos {
        let idx = crate::net::get(&format!("{}/index.json", base))
            .map_err(|e| format!("{}: {}", name, e))?;
        let text =
            String::from_utf8(idx.clone()).map_err(|_| format!("{}: index is not UTF-8", name))?;
        let note = match crate::net::get(&format!("{}/index.json.sig", base)) {
            Ok(sig) => {
                let k = crate::verify_sig(&idx, &String::from_utf8_lossy(&sig))
                    .map_err(|e| format!("{}: index signature: {}", name, e))?;
                if !install::trusted_keys().contains(&k) {
                    return Err(format!("{}: index signed by untrusted key {}", name, k));
                }
                "signed index"
            }
            Err(_) => "unsigned index",
        };
        let entries = parse_index(&text, &name, &base).map_err(|e| format!("{}: {}", name, e))?;
        let p = cache_path(&name);
        fs::create_dir_all(p.parent().unwrap()).map_err(|e| e.to_string())?;
        fs::write(&p, &idx).map_err(|e| format!("{}: {}", p.display(), e))?;
        report.push(format!("{}: {} packages ({})", name, entries.len(), note));
    }
    Ok(report)
}

pub fn load_all() -> Vec<Entry> {
    let mut v = Vec::new();
    for (name, base) in repos_conf() {
        if let Ok(t) = fs::read_to_string(cache_path(&name)) {
            if let Ok(mut e) = parse_index(&t, &name, &base) {
                v.append(&mut e);
            }
        }
    }
    v
}

fn usable(e: &Entry) -> bool {
    (e.arch == "any" || e.arch == install::host_arch()) && e.abi <= crate::ABI
}

pub fn search(term: &str) -> Vec<Entry> {
    let t = term.to_lowercase();
    let mut best: Vec<Entry> = Vec::new();
    for e in load_all().into_iter().filter(usable) {
        if !(e.name.contains(&t) || e.description.to_lowercase().contains(&t)) {
            continue;
        }
        match best.iter_mut().find(|b| b.name == e.name) {
            Some(b) if vercmp(&e.version, &b.version) == Ordering::Greater => *b = e,
            Some(_) => {}
            None => best.push(e),
        }
    }
    best.sort_by(|a, b| a.name.cmp(&b.name));
    best
}

fn newest<'a>(all: &'a [Entry], dep: &Dep) -> Option<&'a Entry> {
    all.iter()
        .filter(|e| {
            usable(e)
                && ((e.name == dep.name && dep.satisfied_by(&e.version))
                    || (dep.op.is_none() && e.provides.contains(&dep.name)))
        })
        .max_by(|a, b| {
            (a.name == dep.name)
                .cmp(&(b.name == dep.name))
                .then(vercmp(&a.version, &b.version))
        })
}

/// Resolves `want` plus everything it needs into install order (dependencies first), skipping what is already
/// installed and satisfying. Fails on missing packages or dependency cycles.
pub fn resolve(want: &Dep, all: &[Entry], installed: &[Installed]) -> Result<Vec<Entry>> {
    let mut order: Vec<Entry> = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    fn visit(
        d: &Dep,
        all: &[Entry],
        inst: &[Installed],
        order: &mut Vec<Entry>,
        stack: &mut Vec<String>,
        top: bool,
    ) -> Result<()> {
        let have = inst.iter().any(|i| {
            (i.manifest.name == d.name && d.satisfied_by(&i.manifest.version))
                || (d.op.is_none() && i.manifest.provides.contains(&d.name))
        });
        if have && !top {
            return Ok(());
        }
        let e = newest(all, d)
            .ok_or_else(|| format!("no package provides {} (try `mpkg update`)", d.show()))?;
        if order.iter().any(|o| o.name == e.name) {
            return Ok(());
        }
        if stack.contains(&e.name) {
            return Err(format!("dependency cycle through {}", e.name));
        }
        stack.push(e.name.clone());
        for sub in &e.depends {
            visit(sub, all, inst, order, stack, false)?;
        }
        stack.pop();
        order.push(e.clone());
        Ok(())
    }
    visit(want, all, installed, &mut order, &mut stack, true)?;
    Ok(order)
}

/// Downloads one package (and its signature when the index lists one), checks it against the index hash.
pub fn download(e: &Entry) -> Result<(Vec<u8>, Option<String>)> {
    let bytes = crate::net::get(&format!("{}/{}", e.base, e.file))?;
    let id = crate::blake3_hex(&bytes);
    if id != e.id {
        return Err(format!(
            "{}: downloaded file does not match the index hash (got {}, index says {})",
            e.file, id, e.id
        ));
    }
    let sig = match &e.sig {
        Some(s) => Some(
            String::from_utf8(crate::net::get(&format!("{}/{}", e.base, s))?)
                .map_err(|_| "signature is not UTF-8")?,
        ),
        None => None,
    };
    Ok((bytes, sig))
}
