//! `.MXAINFO` manifest and version/dependency logic.
use std::cmp::Ordering;

#[derive(Clone, Debug, Default)]
pub struct Manifest {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub abi: u32,
    pub description: String,
    pub license: String,
    pub depends: Vec<Dep>,
    pub provides: Vec<String>,
    pub perms: Vec<String>,
    pub extra: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
pub struct Dep {
    pub name: String,
    pub op: Option<(String, String)>, // (operator, version)
}

impl Dep {
    pub fn parse(s: &str) -> Result<Dep, String> {
        let s = s.trim();
        for op in [">=", "<=", ">", "<", "="] {
            if let Some((n, v)) = s.split_once(op) {
                let (n, v) = (n.trim(), v.trim());
                if n.is_empty() || v.is_empty() {
                    return Err(format!("bad dependency '{}'", s));
                }
                return Ok(Dep {
                    name: n.into(),
                    op: Some((op.into(), v.into())),
                });
            }
        }
        if s.is_empty() || s.contains(char::is_whitespace) {
            return Err(format!("bad dependency '{}'", s));
        }
        Ok(Dep {
            name: s.into(),
            op: None,
        })
    }
    pub fn satisfied_by(&self, version: &str) -> bool {
        match &self.op {
            None => true,
            Some((op, v)) => {
                let c = vercmp(version, v);
                match op.as_str() {
                    ">=" => c != Ordering::Less,
                    "<=" => c != Ordering::Greater,
                    ">" => c == Ordering::Greater,
                    "<" => c == Ordering::Less,
                    _ => c == Ordering::Equal,
                }
            }
        }
    }
    pub fn show(&self) -> String {
        match &self.op {
            None => self.name.clone(),
            Some((o, v)) => format!("{} {} {}", self.name, o, v),
        }
    }
}

/// Dotted-version comparison: split on non-alphanumerics; numeric segments compare numerically and sort
/// after text segments, missing segments count as 0.
pub fn vercmp(a: &str, b: &str) -> Ordering {
    let seg = |s: &str| -> Vec<String> {
        s.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|x| !x.is_empty())
            .map(String::from)
            .collect()
    };
    let (a, b) = (seg(a), seg(b));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (
            a.get(i).map(|s| s.as_str()).unwrap_or("0"),
            b.get(i).map(|s| s.as_str()).unwrap_or("0"),
        );
        let o = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(p), Ok(q)) => p.cmp(&q),
            (Ok(_), Err(_)) => Ordering::Greater,
            (Err(_), Ok(_)) => Ordering::Less,
            _ => x.cmp(y),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

pub fn valid_name(n: &str) -> bool {
    let mut cs = n.chars();
    matches!(cs.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+._-".contains(c))
}

fn list(v: &str) -> Vec<String> {
    v.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

impl Manifest {
    pub fn parse(text: &str) -> Result<Manifest, String> {
        let mut m = Manifest::default();
        let mut format = None;
        let mut abi = None;
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("manifest line {}: expected key = value", i + 1))?;
            let (k, v) = (k.trim(), v.trim());
            match k {
                "format" => format = Some(v.to_string()),
                "name" => m.name = v.into(),
                "version" => m.version = v.into(),
                "arch" => m.arch = v.into(),
                "abi" => {
                    abi = Some(
                        v.parse::<u32>()
                            .map_err(|_| "abi must be an integer".to_string())?,
                    )
                }
                "description" => m.description = v.into(),
                "license" => m.license = v.into(),
                "depends" => {
                    m.depends = list(v)
                        .iter()
                        .map(|d| Dep::parse(d))
                        .collect::<Result<_, _>>()?
                }
                "provides" => m.provides = list(v),
                "perms" => m.perms = list(v),
                _ => m.extra.push((k.into(), v.into())),
            }
        }
        if format.as_deref() != Some("1") {
            return Err("unsupported or missing manifest format (need format = 1)".into());
        }
        m.abi = abi.ok_or("manifest is missing abi")?;
        if !valid_name(&m.name) {
            return Err(format!("invalid package name '{}'", m.name));
        }
        if m.version.is_empty() || m.version.contains(char::is_whitespace) {
            return Err("manifest needs a version without spaces".into());
        }
        if !["wasm32", "wasm64", "any"].contains(&m.arch.as_str()) {
            return Err(format!(
                "arch must be wasm32, wasm64 or any (got '{}')",
                m.arch
            ));
        }
        Ok(m)
    }

    pub fn to_text(&self) -> String {
        let mut s = format!(
            "format = 1\nname = {}\nversion = {}\narch = {}\nabi = {}\n",
            self.name, self.version, self.arch, self.abi
        );
        if !self.description.is_empty() {
            s += &format!("description = {}\n", self.description);
        }
        if !self.license.is_empty() {
            s += &format!("license = {}\n", self.license);
        }
        if !self.depends.is_empty() {
            s += &format!(
                "depends = {}\n",
                self.depends
                    .iter()
                    .map(Dep::show)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if !self.provides.is_empty() {
            s += &format!("provides = {}\n", self.provides.join(", "));
        }
        if !self.perms.is_empty() {
            s += &format!("perms = {}\n", self.perms.join(", "));
        }
        for (k, v) in &self.extra {
            s += &format!("{} = {}\n", k, v);
        }
        s
    }

    pub fn file_name(&self) -> String {
        format!("{}-{}-{}.mxa", self.name, self.version, self.arch)
    }
}
