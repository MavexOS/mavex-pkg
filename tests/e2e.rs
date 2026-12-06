use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mavex-pkg")
}

fn run(root: &PathBuf, tool: &str, args: &[&str]) -> (bool, String) {
    let o = Command::new(bin()).arg(tool).args(args).env("MXA_ROOT", root).output().unwrap();
    (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("mxa-test-{}-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn make_pkg(dir: &PathBuf, name: &str, ver: &str, deps: &str, file: &str, body: &str) -> String {
    let src = dir.join(format!("src-{}-{}", name, ver));
    fs::create_dir_all(src.join("usr/bin")).unwrap();
    fs::write(src.join(".MXAINFO"), format!("format = 1\nname = {name}\nversion = {ver}\narch = wasm32\nabi = 1\ndescription = test pkg\ndepends = {deps}\nperms = network\n")).unwrap();
    fs::write(src.join(file), body).unwrap();
    let out = dir.join(format!("{name}-{ver}-wasm32.mxa"));
    let o = Command::new(bin()).args(["mxa", "pack", src.to_str().unwrap(), "-o", out.to_str().unwrap()]).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    out.to_string_lossy().into_owned()
}

#[test]
fn pack_install_upgrade_remove() {
    let d = tmp("flow");
    let root = d.join("root");
    fs::create_dir_all(&root).unwrap();
    let a1 = make_pkg(&d, "hello", "1.0", "", "usr/bin/hello", "v1");
    let b = make_pkg(&d, "world", "1.0", "hello >= 1.0", "usr/bin/world", "w");
    // dependency missing
    let (ok, out) = run(&root, "mpkg", &["install", &b]);
    assert!(!ok && out.contains("missing dependency"), "{out}");
    assert!(run(&root, "mpkg", &["install", &a1]).0);
    assert_eq!(fs::read_to_string(root.join("usr/bin/hello")).unwrap(), "v1");
    assert!(run(&root, "mpkg", &["install", &b]).0);
    assert!(run(&root, "mpkg", &["check"]).0);
    // cannot remove a required package
    let (ok, out) = run(&root, "mpkg", &["remove", "hello"]);
    assert!(!ok && out.contains("required by"), "{out}");
    // upgrade
    let a2 = make_pkg(&d, "hello", "1.1", "", "usr/bin/hello2", "v2");
    let (ok, out) = run(&root, "mpkg", &["install", &a2]);
    assert!(ok && out.contains("upgraded"), "{out}");
    assert!(!root.join("usr/bin/hello").exists() && root.join("usr/bin/hello2").exists());
    // modified file is kept on remove
    fs::write(root.join("usr/bin/hello2"), "edited").unwrap();
    let (ok, out) = run(&root, "mpkg", &["check", "hello"]);
    assert!(!ok && out.contains("modified"), "{out}");
    assert!(run(&root, "mpkg", &["remove", "world"]).0);
    let (ok, out) = run(&root, "mpkg", &["remove", "hello"]);
    assert!(ok && out.contains("kept modified"), "{out}");
    assert!(root.join("usr/bin/hello2").exists());
}

#[test]
fn rejects_tampering_conflicts_and_wrong_arch() {
    let d = tmp("bad");
    let root = d.join("root");
    fs::create_dir_all(root.join("usr/bin")).unwrap();
    let p = make_pkg(&d, "tool", "1.0", "", "usr/bin/tool", "payload-payload-payload");
    // untracked file in the way
    fs::write(root.join("usr/bin/tool"), "mine").unwrap();
    let (ok, out) = run(&root, "mpkg", &["install", &p]);
    assert!(!ok && out.contains("belongs to no package"), "{out}");
    assert!(run(&root, "mpkg", &["install", &p, "--force"]).0);
    // corrupt the archive
    let mut bytes = fs::read(&p).unwrap();
    let n = bytes.len();
    bytes[n / 2] ^= 0xff;
    fs::write(d.join("corrupt.mxa"), &bytes).unwrap();
    assert!(!run(&root, "mxa", &["verify", d.join("corrupt.mxa").to_str().unwrap()]).0);
    // wrong arch
    let o = Command::new(bin()).args(["mpkg", "install", &p]).env("MXA_ROOT", d.join("root2")).env("MXA_ARCH", "wasm64").output().unwrap();
    assert!(String::from_utf8_lossy(&o.stderr).contains("built for wasm32"));
}

#[test]
fn signatures() {
    let d = tmp("sig");
    let root = d.join("root");
    fs::create_dir_all(&root).unwrap();
    let p = make_pkg(&d, "signed", "1.0", "", "usr/bin/s", "x");
    let k = d.join("dev");
    assert!(Command::new(bin()).args(["mxa", "keygen", k.to_str().unwrap()]).status().unwrap().success());
    assert!(Command::new(bin()).args(["mxa", "sign", &p, "--key", &format!("{}.key", k.display())]).status().unwrap().success());
    // require signature + untrusted key -> refused
    fs::create_dir_all(root.join("etc/mxa")).unwrap();
    fs::write(root.join("etc/mxa/mxa.conf"), "require-signature = true\n").unwrap();
    let (ok, out) = run(&root, "mpkg", &["install", &p]);
    assert!(!ok && out.contains("untrusted key"), "{out}");
    assert!(run(&root, "mpkg", &["trust", &format!("{}.pub", k.display())]).0);
    let (ok, out) = run(&root, "mpkg", &["install", &p]);
    assert!(ok && out.contains("[signed]"), "{out}");
    // unsigned package refused when required
    let q = make_pkg(&d, "plain", "1.0", "", "usr/bin/p", "y");
    let (ok, out) = run(&root, "mpkg", &["install", &q]);
    assert!(!ok && out.contains("signature is required"), "{out}");
    // a signature from another package must not validate
    fs::copy(format!("{}.sig", p), format!("{}.sig", q)).unwrap();
    let (ok, out) = run(&root, "mpkg", &["install", &q]);
    assert!(!ok && out.contains("does not match"), "{out}");
}

#[test]
fn recipe_build() {
    let d = tmp("msr");
    fs::write(d.join("hello.msr"), "name = hello\nversion = 2.0\narch = any\ndescription = from recipe\nbuild = echo built\ninstall = mkdir -p \"$PKGDIR/usr/bin\" && echo hi > \"$PKGDIR/usr/bin/hello\" && chmod 755 \"$PKGDIR/usr/bin/hello\"\n").unwrap();
    let o = Command::new(bin()).args(["mxa", "build", d.join("hello.msr").to_str().unwrap()]).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = d.join("hello-2.0-any.mxa");
    assert!(out.exists());
    let (_, l) = run(&d, "mxa", &["list", out.to_str().unwrap()]);
    assert!(l.contains("usr/bin/hello"), "{l}");
}
