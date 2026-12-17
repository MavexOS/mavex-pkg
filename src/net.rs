//! Fetching bytes for repositories and URL installs. `file://` and plain paths work everywhere (offline
//! mirrors, USB sticks, tests); `http(s)://` uses MavexOS' browser-fetch imports on wasm and `curl` natively.
use crate::Result;

pub fn get(url: &str) -> Result<Vec<u8>> {
    if let Some(p) = url.strip_prefix("file://") {
        return std::fs::read(p).map_err(|e| format!("{}: {}", p, e));
    }
    if url.starts_with("http://") || url.starts_with("https://") {
        return http(url);
    }
    std::fs::read(url).map_err(|e| format!("{}: {}", url, e))
}

#[cfg(target_os = "wasi")]
fn http(url: &str) -> Result<Vec<u8>> {
    #[link(wasm_import_module = "mavex")]
    unsafe extern "C" {
        fn fetch_open(
            mp: *const u8,
            mn: usize,
            up: *const u8,
            un: usize,
            hp: *const u8,
            hn: usize,
            bp: *const u8,
            bn: usize,
        ) -> i32;
        fn fetch_wait(id: i32) -> i32;
        fn fetch_info(id: i32, out: *mut u32) -> i32;
        fn fetch_read(id: i32, which: i32, off: usize, ptr: *mut u8, len: usize) -> i32;
        fn fetch_close(id: i32) -> i32;
    }
    let m = "GET";
    let id = unsafe {
        fetch_open(
            m.as_ptr(),
            m.len(),
            url.as_ptr(),
            url.len(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
        )
    };
    unsafe { fetch_wait(id) };
    let mut info = [0u32; 5];
    unsafe { fetch_info(id, info.as_mut_ptr()) };
    let read = |which: i32, n: u32| -> Vec<u8> {
        let mut buf = vec![0u8; n as usize];
        let mut off = 0;
        while off < buf.len() {
            let got =
                unsafe { fetch_read(id, which, off, buf.as_mut_ptr().add(off), buf.len() - off) };
            if got <= 0 {
                break;
            }
            off += got as usize;
        }
        buf.truncate(off);
        buf
    };
    if info[1] != 0 {
        let note = String::from_utf8_lossy(&read(2, info[4])).into_owned();
        unsafe { fetch_close(id) };
        return Err(if info[1] == 2 {
            note
        } else {
            format!("could not reach {}: {}", url, note)
        });
    }
    let body = read(0, info[2]);
    unsafe { fetch_close(id) };
    if !(200..300).contains(&info[0]) {
        return Err(format!("{}: HTTP {}", url, info[0]));
    }
    Ok(body)
}

#[cfg(not(target_os = "wasi"))]
fn http(url: &str) -> Result<Vec<u8>> {
    let o = std::process::Command::new("curl")
        .args(["-fsSL", url])
        .output()
        .map_err(|e| format!("curl: {}", e))?;
    if o.status.success() {
        Ok(o.stdout)
    } else {
        Err(format!(
            "{}: {}",
            url,
            String::from_utf8_lossy(&o.stderr).trim()
        ))
    }
}
