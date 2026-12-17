//! `.mxa` (MavexOS Archive): pack, parse, verify and sign. See SPEC.md.
pub mod install;
pub mod manifest;
pub mod net;
pub mod repo;
pub mod tar;

use manifest::Manifest;
use std::io::{self, Read};
use tar::{Entry, Kind};

pub const ABI: u32 = 1;
pub const META_INFO: &str = ".MXAINFO";
pub const META_HASH: &str = ".MXAHASH";

pub type Result<T> = std::result::Result<T, String>;

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub fn blake3_hex(data: &[u8]) -> String {
    hex(blake3::hash(data).as_bytes())
}

/// One payload entry as recorded in `.MXAHASH`.
#[derive(Clone, Debug)]
pub struct FileRec {
    pub hash: String,
    pub size: u64,
    pub mode: u32,
    pub kind: char, // f d l
    pub path: String,
}

impl FileRec {
    pub fn line(&self) -> String {
        format!(
            "{} {} {:o} {} {}",
            self.hash, self.size, self.mode, self.kind, self.path
        )
    }
    pub fn parse(line: &str) -> Result<FileRec> {
        let mut it = line.splitn(5, ' ');
        let (h, s, m, k, p) = (it.next(), it.next(), it.next(), it.next(), it.next());
        match (h, s, m, k, p) {
            (Some(h), Some(s), Some(m), Some(k), Some(p)) if k.len() == 1 && "fdl".contains(k) => {
                Ok(FileRec {
                    hash: h.into(),
                    size: s
                        .parse()
                        .map_err(|_| format!("bad size in file table: {}", line))?,
                    mode: u32::from_str_radix(m, 8)
                        .map_err(|_| format!("bad mode in file table: {}", line))?,
                    kind: k.chars().next().unwrap(),
                    path: p.into(),
                })
            }
            _ => Err(format!("bad file table line: {}", line)),
        }
    }
}

pub fn safe_path(p: &str) -> Result<()> {
    if p.is_empty()
        || p.starts_with('/')
        || p.contains('\0')
        || p.contains('\n')
        || p.split('/').any(|s| s == ".." || s == "." || s.is_empty())
    {
        return Err(format!("unsafe path in package: {:?}", p));
    }
    if p.starts_with(".MXA") {
        return Err(format!("reserved name in payload: {}", p));
    }
    Ok(())
}

fn rec_for(e: &Entry) -> FileRec {
    let (hash, size, kind) = match e.kind {
        Kind::File => (blake3_hex(&e.data), e.data.len() as u64, 'f'),
        Kind::Dir => (blake3_hex(b""), 0, 'd'),
        Kind::Symlink => (blake3_hex(&e.data), e.data.len() as u64, 'l'),
    };
    FileRec {
        hash,
        size,
        mode: if e.kind == Kind::Symlink {
            0o777
        } else {
            e.mode & 0o777
        },
        kind,
        path: e.path.clone(),
    }
}

fn compress(raw: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(raw, ruzstd::encoding::CompressionLevel::Fastest)
}

/// Build an `.mxa` from a manifest and payload entries (any order; sorted here).
pub fn pack(manifest: &Manifest, mut payload: Vec<Entry>) -> Result<Vec<u8>> {
    payload.sort_by(|a, b| a.path.cmp(&b.path));
    let mut table = String::new();
    for e in &payload {
        safe_path(&e.path)?;
        table += &rec_for(e).line();
        table.push('\n');
    }
    for w in payload.windows(2) {
        if w[0].path == w[1].path {
            return Err(format!("duplicate path {}", w[0].path));
        }
    }
    let mut raw = Vec::new();
    let meta = |name: &str, body: String| Entry {
        path: name.into(),
        kind: Kind::File,
        mode: 0o644,
        data: body.into_bytes(),
    };
    tar::write_entry(&mut raw, &meta(META_INFO, manifest.to_text())).map_err(|e| e.to_string())?;
    tar::write_entry(&mut raw, &meta(META_HASH, table)).map_err(|e| e.to_string())?;
    for e in &payload {
        tar::write_entry(&mut raw, e).map_err(|e| format!("{}: {}", e, "cannot store entry"))?;
    }
    tar::finish(&mut raw);
    Ok(compress(&raw))
}

/// A parsed and fully verified package held in memory.
pub struct Package {
    pub manifest: Manifest,
    pub files: Vec<FileRec>,
    pub payload: Vec<Entry>,
    pub id: String, // blake3 of the whole .mxa
    pub info_text: String,
}

fn decompress(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut dec = ruzstd::decoding::StreamingDecoder::new(bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("not a zstd stream: {}", e),
        )
    })?;
    let mut out = Vec::new();
    dec.read_to_end(&mut out)?;
    Ok(out)
}

impl Package {
    /// Parse and verify structure: entry order, manifest, file table vs payload (hashes, sizes, modes).
    pub fn open(bytes: &[u8]) -> Result<Package> {
        let raw = decompress(bytes).map_err(|e| e.to_string())?;
        let mut entries = tar::read_all(&raw).map_err(|e| e.to_string())?.into_iter();
        let info = entries
            .next()
            .filter(|e| e.path == META_INFO)
            .ok_or("first entry must be .MXAINFO")?;
        let table = entries
            .next()
            .filter(|e| e.path == META_HASH)
            .ok_or("second entry must be .MXAHASH")?;
        let info_text = String::from_utf8(info.data).map_err(|_| "manifest is not UTF-8")?;
        let manifest = Manifest::parse(&info_text)?;
        let table_text = String::from_utf8(table.data).map_err(|_| "file table is not UTF-8")?;
        let files: Vec<FileRec> = table_text
            .lines()
            .map(FileRec::parse)
            .collect::<Result<_>>()?;
        let payload: Vec<Entry> = entries.collect();
        if payload.len() != files.len() {
            return Err(format!(
                "file table lists {} entries but package holds {}",
                files.len(),
                payload.len()
            ));
        }
        for (e, f) in payload.iter().zip(&files) {
            safe_path(&e.path)?;
            if e.path != f.path {
                return Err(format!("entry order differs from file table at {}", e.path));
            }
            let want = rec_for(e);
            if want.hash != f.hash || want.size != f.size || want.kind != f.kind {
                return Err(format!(
                    "{}: content does not match its recorded BLAKE3 hash",
                    e.path
                ));
            }
            if want.mode != f.mode {
                return Err(format!("{}: mode differs from file table", e.path));
            }
        }
        Ok(Package {
            manifest,
            files,
            payload,
            id: blake3_hex(bytes),
            info_text,
        })
    }
}

// ---- signatures ----

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

pub fn signed_message(package_id_hex: &str) -> Result<Vec<u8>> {
    let d = unhex(package_id_hex)
        .filter(|d| d.len() == 32)
        .ok_or("bad package id")?;
    let mut m = b"mxa1".to_vec();
    m.extend(d);
    Ok(m)
}

pub fn generate_key() -> Result<SigningKey> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| format!("no random source: {}", e))?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn sign(package_bytes: &[u8], key: &SigningKey) -> Result<String> {
    let msg = signed_message(&blake3_hex(package_bytes))?;
    let sig: Signature = key.sign(&msg);
    Ok(format!(
        "mxa-sig 1\nkey {}\nsig {}\n",
        hex(key.verifying_key().as_bytes()),
        hex(&sig.to_bytes())
    ))
}

/// Verifies a detached signature file against the package; returns the signer's public key (hex).
pub fn verify_sig(package_bytes: &[u8], sig_text: &str) -> Result<String> {
    let mut lines = sig_text.lines();
    if lines.next().map(str::trim) != Some("mxa-sig 1") {
        return Err("not an mxa-sig 1 file".into());
    }
    let (mut key, mut sig) = (None, None);
    for l in lines {
        if let Some(v) = l.strip_prefix("key ") {
            key = Some(v.trim().to_string());
        } else if let Some(v) = l.strip_prefix("sig ") {
            sig = Some(v.trim().to_string());
        }
    }
    let kb: [u8; 32] = unhex(&key.clone().ok_or("signature has no key")?)
        .and_then(|v| v.try_into().ok())
        .ok_or("bad public key")?;
    let sb: [u8; 64] = unhex(&sig.ok_or("signature has no sig")?)
        .and_then(|v| v.try_into().ok())
        .ok_or("bad signature")?;
    let vk = VerifyingKey::from_bytes(&kb).map_err(|_| "invalid public key")?;
    let msg = signed_message(&blake3_hex(package_bytes))?;
    vk.verify(&msg, &Signature::from_bytes(&sb))
        .map_err(|_| "signature does not match this package".to_string())?;
    Ok(hex(&kb))
}

pub fn parse_signing_key(text: &str) -> Result<SigningKey> {
    let b: [u8; 32] = unhex(text.trim())
        .and_then(|v| v.try_into().ok())
        .ok_or("secret key file must hold 64 hex chars")?;
    Ok(SigningKey::from_bytes(&b))
}
