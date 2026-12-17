//! Minimal ustar reader/writer. The `tar` crate's wasm32 header code is unusable, and the format is small.
use std::io;

pub struct Entry {
    pub path: String,
    pub kind: Kind,
    pub mode: u32,
    pub data: Vec<u8>, // file contents, or link target bytes
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    File,
    Dir,
    Symlink,
}

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.to_string())
}

fn octal(buf: &mut [u8], v: u64) {
    let n = buf.len() - 1;
    let s = format!("{:0w$o}", v, w = n);
    buf[..n].copy_from_slice(&s.as_bytes()[s.len() - n..]);
    buf[n] = 0;
}

fn put(buf: &mut [u8], s: &[u8]) {
    buf[..s.len()].copy_from_slice(s);
}

fn split_path(path: &str) -> io::Result<(&str, &str)> {
    if path.len() <= 100 {
        return Ok(("", path));
    }
    // ustar prefix/name split at a slash
    for (i, _) in path.match_indices('/') {
        let (p, n) = (&path[..i], &path[i + 1..]);
        if p.len() <= 155 && n.len() <= 100 && !n.is_empty() {
            return Ok((p, n));
        }
    }
    Err(bad("path too long for ustar"))
}

pub fn write_entry(out: &mut Vec<u8>, e: &Entry) -> io::Result<()> {
    let mut h = [0u8; 512];
    let path = if e.kind == Kind::Dir && !e.path.ends_with('/') {
        format!("{}/", e.path)
    } else {
        e.path.clone()
    };
    let (prefix, name) = split_path(&path)?;
    put(&mut h[0..100], name.as_bytes());
    octal(&mut h[100..108], (e.mode & 0o7777) as u64);
    octal(&mut h[108..116], 0);
    octal(&mut h[116..124], 0);
    let size = if e.kind == Kind::File {
        e.data.len() as u64
    } else {
        0
    };
    octal(&mut h[124..136], size);
    octal(&mut h[136..148], 0);
    h[148..156].copy_from_slice(b"        ");
    h[156] = match e.kind {
        Kind::File => b'0',
        Kind::Dir => b'5',
        Kind::Symlink => b'2',
    };
    if e.kind == Kind::Symlink {
        if e.data.len() > 100 {
            return Err(bad("symlink target too long"));
        }
        put(&mut h[157..257], &e.data);
    }
    put(&mut h[257..263], b"ustar\0");
    put(&mut h[263..265], b"00");
    put(&mut h[345..500], prefix.as_bytes());
    let sum: u32 = h.iter().map(|b| *b as u32).sum();
    let s = format!("{:06o}\0 ", sum);
    h[148..156].copy_from_slice(s.as_bytes());
    out.extend_from_slice(&h);
    if e.kind == Kind::File {
        out.extend_from_slice(&e.data);
        let pad = (512 - e.data.len() % 512) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    Ok(())
}

pub fn finish(out: &mut Vec<u8>) {
    out.extend(std::iter::repeat_n(0u8, 1024));
}

fn parse_octal(b: &[u8]) -> io::Result<u64> {
    let s: String = b
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as char)
        .collect();
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| bad("bad octal field"))
}

fn cstr(b: &[u8]) -> String {
    String::from_utf8_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())]).into_owned()
}

/// Reads every entry. Understands ustar plus GNU `L` and pax `x` long-name records so archives made by other
/// tar implementations can also be inspected.
pub fn read_all(data: &[u8]) -> io::Result<Vec<Entry>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut long_name: Option<String> = None;
    let mut long_link: Option<String> = None;
    while pos + 512 <= data.len() {
        let h = &data[pos..pos + 512];
        if h.iter().all(|b| *b == 0) {
            break;
        }
        let want = parse_octal(&h[148..156])? as u32;
        let mut sum = 0u32;
        for (i, b) in h.iter().enumerate() {
            sum += if (148..156).contains(&i) {
                32
            } else {
                *b as u32
            };
        }
        if sum != want {
            return Err(bad("tar header checksum mismatch"));
        }
        let size = parse_octal(&h[124..136])? as usize;
        let mode = parse_octal(&h[100..108])? as u32;
        let flag = h[156];
        let body_at = pos + 512;
        let end = body_at
            .checked_add(size)
            .filter(|e| *e <= data.len())
            .ok_or_else(|| bad("truncated tar"))?;
        let body = &data[body_at..end];
        pos = body_at + size.div_ceil(512) * 512;
        match flag {
            b'L' => long_name = Some(cstr(body)),
            b'K' => long_link = Some(cstr(body)),
            b'x' => {
                for rec in String::from_utf8_lossy(body).split('\n') {
                    if let Some((_, kv)) = rec.split_once(' ') {
                        if let Some(v) = kv.strip_prefix("path=") {
                            long_name = Some(v.to_string());
                        } else if let Some(v) = kv.strip_prefix("linkpath=") {
                            long_link = Some(v.to_string());
                        }
                    }
                }
            }
            b'g' => {}
            _ => {
                let mut path = long_name.take().unwrap_or_else(|| {
                    let p = cstr(&h[345..500]);
                    let n = cstr(&h[0..100]);
                    if &h[257..262] == b"ustar" && !p.is_empty() {
                        format!("{}/{}", p, n)
                    } else {
                        n
                    }
                });
                let link = long_link.take().unwrap_or_else(|| cstr(&h[157..257]));
                let (kind, payload) = match flag {
                    0 | b'0' | b'7' => (Kind::File, body.to_vec()),
                    b'5' => (Kind::Dir, Vec::new()),
                    b'2' => (Kind::Symlink, link.into_bytes()),
                    b'1' => return Err(bad("hard links are not allowed in .mxa")),
                    _ => return Err(bad("unsupported tar entry type")),
                };
                while path.ends_with('/') && path.len() > 1 {
                    path.pop();
                }
                out.push(Entry {
                    path,
                    kind,
                    mode,
                    data: payload,
                });
            }
        }
    }
    Ok(out)
}
