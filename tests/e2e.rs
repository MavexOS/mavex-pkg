use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mavex-pkg")
}

fn run(root: &std::path::Path, tool: &str, args: &[&str]) -> (bool, String) {
    let o = Command::new(bin())
        .arg(tool)
        .args(args)
        .env("MXA_ROOT", root)
        .output()
        .unwrap();
    (
        o.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("mxa-test-{}-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn make_pkg(
    dir: &std::path::Path,
    name: &str,
    ver: &str,
    deps: &str,
    file: &str,
    body: &str,
) -> String {
    let src = dir.join(format!("src-{}-{}", name, ver));
    fs::create_dir_all(src.join("usr/bin")).unwrap();
    fs::write(src.join(".MXAINFO"), format!("format = 1\nname = {name}\nversion = {ver}\narch = wasm32\nabi = 1\ndescription = test pkg\ndepends = {deps}\nperms = network\n")).unwrap();
    fs::create_dir_all(src.join(file).parent().unwrap()).unwrap();
    fs::write(src.join(file), body).unwrap();
    let out = dir.join(format!("{name}-{ver}-wasm32.mxa"));
    let o = Command::new(bin())
        .args([
            "mxa",
            "pack",
            src.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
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
    assert_eq!(
        fs::read_to_string(root.join("usr/bin/hello")).unwrap(),
        "v1"
    );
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
    let p = make_pkg(
        &d,
        "tool",
        "1.0",
        "",
        "usr/bin/tool",
        "payload-payload-payload",
    );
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
    assert!(
        !run(
            &root,
            "mxa",
            &["verify", d.join("corrupt.mxa").to_str().unwrap()]
        )
        .0
    );
    // wrong arch
    let o = Command::new(bin())
        .args(["mpkg", "install", &p])
        .env("MXA_ROOT", d.join("root2"))
        .env("MXA_ARCH", "wasm64")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&o.stderr).contains("built for wasm32"));
}

#[test]
fn signatures() {
    let d = tmp("sig");
    let root = d.join("root");
    fs::create_dir_all(&root).unwrap();
    let p = make_pkg(&d, "signed", "1.0", "", "usr/bin/s", "x");
    let k = d.join("dev");
    assert!(Command::new(bin())
        .args(["mxa", "keygen", k.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(bin())
        .args(["mxa", "sign", &p, "--key", &format!("{}.key", k.display())])
        .status()
        .unwrap()
        .success());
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
    let o = Command::new(bin())
        .args(["mxa", "build", d.join("hello.msr").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = d.join("hello-2.0-any.mxa");
    assert!(out.exists());
    let (_, l) = run(&d, "mxa", &["list", out.to_str().unwrap()]);
    assert!(l.contains("usr/bin/hello"), "{l}");
}

#[test]
fn repository_index_update_search_install_upgrade() {
    let d = tmp("repo");
    let root = d.join("root");
    let repo = d.join("repo");
    fs::create_dir_all(root.join("etc/mxa")).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let mk = |name: &str, ver: &str, deps: &str, file: &str| {
        let p = make_pkg(&d, name, ver, deps, file, &format!("{name}-{ver}"));
        fs::copy(&p, repo.join(format!("{name}-{ver}-wasm32.mxa"))).unwrap();
    };
    mk("libfoo", "1.0", "", "usr/lib/libfoo");
    mk("app", "1.0", "libfoo >= 1.0", "usr/bin/app");
    let index = |extra: &[&str]| {
        let mut a = vec!["mxa", "index", repo.to_str().unwrap(), "--name", "main"];
        a.extend_from_slice(extra);
        let o = Command::new(bin()).args(&a).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    };
    index(&[]);
    // no repos configured yet
    let (ok, out) = run(&root, "mpkg", &["update"]);
    assert!(!ok && out.contains("no repositories configured"), "{out}");
    fs::write(
        root.join("etc/mxa/repos.list"),
        format!("# test\nmain = file://{}\n", repo.display()),
    )
    .unwrap();
    let (ok, out) = run(&root, "mpkg", &["update"]);
    assert!(
        ok && out.contains("main: 2 packages (unsigned index)"),
        "{out}"
    );
    let (_, out) = run(&root, "mpkg", &["search", "app"]);
    assert!(out.contains("app 1.0 (main)"), "{out}");
    // installing by name pulls the dependency first
    let (ok, out) = run(&root, "mpkg", &["install", "app"]);
    assert!(
        ok && out.contains("will install: libfoo-1.0 app-1.0"),
        "{out}"
    );
    assert!(root.join("usr/lib/libfoo").exists() && root.join("usr/bin/app").exists());
    // publish a newer app, update, upgrade
    mk("app", "1.2", "libfoo >= 1.0", "usr/bin/app");
    index(&[]);
    assert!(run(&root, "mpkg", &["update"]).0);
    let (ok, out) = run(&root, "mpkg", &["upgrade"]);
    assert!(
        ok && out.contains("app 1.0 -> 1.2") && out.contains("1 package(s) upgraded"),
        "{out}"
    );
    assert!(run(&root, "mpkg", &["info", "app"])
        .1
        .contains("version = 1.2"));
    // a package tampered with after indexing must be refused
    mk("evil", "1.0", "", "usr/bin/evil");
    index(&[]);
    assert!(run(&root, "mpkg", &["update"]).0);
    let mut b = fs::read(repo.join("evil-1.0-wasm32.mxa")).unwrap();
    let n = b.len();
    b[n - 3] ^= 1;
    fs::write(repo.join("evil-1.0-wasm32.mxa"), b).unwrap();
    let (ok, out) = run(&root, "mpkg", &["install", "evil"]);
    assert!(
        !ok && out.contains("does not match the index hash"),
        "{out}"
    );
    // unknown package
    let (ok, out) = run(&root, "mpkg", &["install", "nosuch"]);
    assert!(!ok && out.contains("no package provides"), "{out}");
    // a signed index must be verified: untrusted key refused, trusted accepted
    let k = d.join("repokey");
    assert!(Command::new(bin())
        .args(["mxa", "keygen", k.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(bin())
        .args([
            "mxa",
            "sign",
            repo.join("index.json").to_str().unwrap(),
            "--key",
            &format!("{}.key", k.display())
        ])
        .status()
        .unwrap()
        .success());
    let (ok, out) = run(&root, "mpkg", &["update"]);
    assert!(!ok && out.contains("untrusted key"), "{out}");
    assert!(run(&root, "mpkg", &["trust", &format!("{}.pub", k.display())]).0);
    let (ok, out) = run(&root, "mpkg", &["update"]);
    assert!(ok && out.contains("signed index"), "{out}");
}

#[test]
fn help_and_version_flags() {
    for tool in ["mxa", "mpkg"] {
        for flag in ["--help", "-h"] {
            let o = Command::new(bin()).args([tool, flag]).output().unwrap();
            let out = String::from_utf8_lossy(&o.stdout);
            assert!(
                o.status.success()
                    && out.contains(&format!("Usage: {tool} <command>"))
                    && out.contains("--version"),
                "{tool} {flag}: {out}"
            );
        }
        for flag in ["--version", "-v"] {
            let o = Command::new(bin()).args([tool, flag]).output().unwrap();
            let out = String::from_utf8_lossy(&o.stdout);
            assert!(
                o.status.success()
                    && out.starts_with(&format!("{tool} (mavex-pkg "))
                    && out.lines().count() == 1,
                "{tool} {flag}: {out}"
            );
        }
        // a command followed by -h shows help too, and an unknown command points at --help
        assert!(Command::new(bin())
            .args([tool, "list", "-h"])
            .output()
            .unwrap()
            .status
            .success());
        let o = Command::new(bin()).args([tool, "bogus"]).output().unwrap();
        assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("--help"));
    }
}

/// The http(s) path of `mpkg update/install` against a real local web server (native builds fetch with `curl`).
#[test]
fn repository_over_http() {
    if Command::new("python3").arg("--version").output().is_err()
        || Command::new("curl").arg("--version").output().is_err()
    {
        eprintln!("skipped: needs python3 and curl");
        return;
    }
    let d = tmp("http");
    let root = d.join("root");
    let repo = d.join("repo");
    fs::create_dir_all(root.join("etc/mxa")).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let p = make_pkg(&d, "webpkg", "1.0", "", "usr/bin/webpkg", "web-ok");
    fs::copy(&p, repo.join("webpkg-1.0-wasm32.mxa")).unwrap();
    assert!(Command::new(bin())
        .args(["mxa", "index", repo.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    // find a free port, then serve the repo directory
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut srv = Command::new("python3")
        .args([
            "-m",
            "http.server",
            &port.to_string(),
            "--bind",
            "127.0.0.1",
            "--directory",
            repo.to_str().unwrap(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    fs::write(
        root.join("etc/mxa/repos.list"),
        format!("web = http://127.0.0.1:{port}\n"),
    )
    .unwrap();
    let (ok1, out1) = run(&root, "mpkg", &["update"]); // index.json.sig is a 404 here: must count as "unsigned", not fail
    let (ok2, out2) = run(&root, "mpkg", &["install", "webpkg"]);
    let (ok3, out3) = run(
        &root,
        "mpkg",
        &[
            "install",
            &format!("http://127.0.0.1:{port}/webpkg-1.0-wasm32.mxa"),
        ],
    );
    let (ok4, out4) = run(
        &root,
        "mpkg",
        &["install", &format!("http://127.0.0.1:{port}/missing.mxa")],
    );
    let _ = srv.kill();
    let _ = srv.wait();
    assert!(
        ok1 && out1.contains("web: 1 packages (unsigned index)"),
        "{out1}"
    );
    assert!(
        ok2 && out2.contains("will install: webpkg-1.0") && out2.contains("[unsigned] from web"),
        "{out2}"
    );
    assert_eq!(
        fs::read_to_string(root.join("usr/bin/webpkg")).unwrap(),
        "web-ok"
    );
    assert!(ok3 && out3.contains("installed webpkg 1.0"), "{out3}");
    assert!(!ok4 && out4.contains("404"), "{out4}");
}
