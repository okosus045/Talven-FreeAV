mod fileguard;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
pub const MAX: u64 = 100 * 1024 * 1024;
const TOTAL: u64 = 16 * 1024 * 1024 * 1024;
const EICAR: &str = "275a021bbfb6489e54d471899f7dbd1663fc695ec2fe2ddf43e7f00fce0f3db8";
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub level: String,
    pub source: String,
    pub message: String,
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct Report {
    pub root: String,
    pub inspected: u64,
    pub skipped: u64,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
    pub cancelled: bool,
    pub clam_available: bool,
    pub clam_enabled: bool,
    pub clam_errors: u64,
    pub partial: bool,
}
#[derive(Clone)]
pub struct Options {
    pub root: PathBuf,
    pub hashes: Option<PathBuf>,
    pub use_hash: bool,
    pub indicators: bool,
    pub use_clam: bool,
    pub engine: Option<PathBuf>,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            root: ".".into(),
            hashes: None,
            use_hash: true,
            indicators: true,
            use_clam: true,
            engine: None,
        }
    }
}
fn stop(c: &AtomicBool) -> bool {
    c.load(Ordering::Relaxed)
}
fn ioerr(_: std::io::Error) -> String {
    "Local filesystem operation failed".into()
}
fn safe_str(s: &str, n: usize) -> String {
    s.chars()
        .take(n)
        .map(|c| {
            if c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {
                '�'
            } else {
                c
            }
        })
        .collect()
}
fn valid_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|x| x.is_ascii_hexdigit())
}
fn fingerprint(p: &Path, limit: u64, c: &AtomicBool) -> Result<(String, u64, Vec<u8>), String> {
    let (mut f, m) = fileguard::open_regular(p, limit, true)?;
    let mut h = Sha256::new();
    let mut b = vec![0u8; 1024 * 1024];
    let mut first = vec![];
    let mut n = 0;
    loop {
        if stop(c) {
            return Err("Cancelled".into());
        }
        let k = f.read(&mut b).map_err(ioerr)?;
        if k == 0 {
            break;
        }
        if n == 0 {
            first.extend_from_slice(&b[..k.min(64)])
        }
        n += k as u64;
        if n > limit {
            return Err("File exceeds size limit".into());
        }
        h.update(&b[..k]);
    }
    if !fileguard::unchanged(p, &f, &m, n) {
        return Err("File changed during scan".into());
    }
    Ok((format!("{:x}", h.finalize()), n, first))
}
fn load_json<T: serde::de::DeserializeOwned>(p: &Path, cap: u64) -> Result<T, String> {
    let (mut f, m) = fileguard::open_regular(p, cap, true)?;
    let mut b = vec![];
    (&mut f).take(cap + 1).read_to_end(&mut b).map_err(ioerr)?;
    if b.len() as u64 > cap || !fileguard::unchanged(p, &f, &m, b.len() as u64) {
        return Err("JSON changed or exceeds limit".into());
    }
    serde_json::from_slice(&b).map_err(|_| "Invalid JSON".into())
}
fn rules(p: Option<&Path>) -> Result<BTreeMap<String, String>, String> {
    let mut r = BTreeMap::new();
    if let Some(p) = p {
        let x: BTreeMap<String, String> = load_json(p, 16 * 1024 * 1024)?;
        if x.len() > 100_000 {
            return Err("Too many hash entries".into());
        }
        for (k, v) in x {
            if !valid_hash(&k) || v.trim().is_empty() {
                return Err("Invalid signature entry".into());
            }
            if r.insert(k.to_ascii_lowercase(), safe_str(&v, 200))
                .is_some()
            {
                return Err("Duplicate signature".into());
            }
        }
    }
    r.insert(EICAR.into(), "EICAR harmless antivirus test hash".into());
    Ok(r)
}
fn state_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|p| p.join("TalvenFreeAV"))
    } else {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|p| p.join(".local/share/TalvenFreeAV"))
    }
}
fn is_excluded(p: &Path) -> bool {
    state_dir().is_some_and(|x| {
        p.starts_with(&x)
            || match (p.canonicalize(), x.canonicalize()) {
                (Ok(a), Ok(b)) => a.starts_with(b),
                _ => false,
            }
    })
}
fn note(r: &mut Report, s: &str) {
    if r.notes.len() < 100 {
        r.notes.push(s.into())
    }
}
fn add(r: &mut Report, p: &Path, d: &str, n: u64, level: &str, source: &str, msg: &str) {
    if r.findings.len() >= 20_000 {
        r.partial = true;
        return;
    }
    r.findings.push(Finding {
        path: safe_str(&p.to_string_lossy(), 8192),
        sha256: d.into(),
        size: n,
        level: level.into(),
        source: source.into(),
        message: safe_str(msg, 500),
    })
}
fn indicator(p: &Path, head: &[u8]) -> Vec<&'static str> {
    let exe = [
        "exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "msi", "lnk", "pif",
    ];
    let doc = [
        "pdf", "jpg", "jpeg", "png", "gif", "mp4", "txt", "doc", "docx", "xlsx", "zip",
    ];
    let name = p
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let parts: Vec<_> = name.split('.').collect();
    let ext = parts.last().copied().unwrap_or("");
    let mut r = vec![];
    if parts.len() > 2 && exe.contains(&ext) && doc.contains(&parts[parts.len() - 2]) {
        r.push("Double extension can disguise an executable")
    }
    if head.starts_with(b"MZ")
        && !exe.contains(&ext)
        && !["dll", "sys", "ocx", "cpl", "drv", "efi"].contains(&ext)
    {
        r.push("PE-style header with unexpected extension")
    }
    r
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Verdict {
    Ok,
    Detected(String),
    Error,
}
fn parse(paths: &[PathBuf], out: &str, code: Option<i32>) -> Vec<Verdict> {
    let mut records: Vec<BTreeSet<Verdict>> = vec![BTreeSet::new(); paths.len()];
    let mut found = false;
    for line in out.lines() {
        let matching: Vec<_> = paths
            .iter()
            .enumerate()
            .filter_map(|(i, p)| {
                line.strip_prefix(&format!("{}: ", p.to_string_lossy()))
                    .map(|s| (i, s))
            })
            .collect();
        if matching.len() != 1 {
            if matching.len() > 1 {
                for (i, _) in matching {
                    records[i].insert(Verdict::Error);
                }
            }
            continue;
        }
        let (i, d) = matching[0];
        let v = if d == "OK" {
            Verdict::Ok
        } else if let Some(sig) = d.strip_suffix(" FOUND") {
            found = true;
            if sig.trim().is_empty() || sig.contains("Heuristics.Limits.Exceeded") {
                Verdict::Error
            } else {
                Verdict::Detected(safe_str(sig, 500))
            }
        } else {
            Verdict::Error
        };
        records[i].insert(v);
    }
    if (code == Some(0) && found) || (code == Some(1) && !found) || !matches!(code, Some(0 | 1)) {
        return vec![Verdict::Error; paths.len()];
    }
    records
        .into_iter()
        .map(|x| {
            if x.len() == 1 {
                x.into_iter().next().unwrap()
            } else {
                Verdict::Error
            }
        })
        .collect()
}
fn clam(engine: &Path, paths: &[PathBuf], c: &AtomicBool) -> Vec<Verdict> {
    let error = || vec![Verdict::Error; paths.len()];
    let result = (|| -> Result<Vec<Verdict>, String> {
        let mut t = tempfile::NamedTempFile::new().map_err(ioerr)?;
        for p in paths {
            let s = p.to_str().ok_or("Non-UTF8 path")?;
            if s.contains(['\n', '\r']) {
                return Err("Invalid engine path".into());
            }
            writeln!(t, "{s}").map_err(ioerr)?;
        }
        t.flush().map_err(ioerr)?;
        let mut log = tempfile::tempfile().map_err(ioerr)?;
        let mut cmd = Command::new(engine);
        cmd.args([
            "--no-summary",
            "--stdout",
            "--alert-exceeds-max=yes",
            "--follow-file-symlinks=0",
            "--follow-dir-symlinks=0",
            "--max-filesize=100M",
            "--max-scansize=100M",
        ])
        .arg(format!("--file-list={}", t.path().display()))
        .stdin(Stdio::null())
        .stdout(log.try_clone().map_err(ioerr)?)
        .stderr(log.try_clone().map_err(ioerr)?);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        if stop(c) {
            return Err("Cancelled".into());
        }
        let mut child = cmd.spawn().map_err(ioerr)?;
        let st = Instant::now();
        let code = loop {
            if stop(c)
                || st.elapsed() > Duration::from_secs(180)
                || log
                    .metadata()
                    .map(|m| m.len() > 4 * 1024 * 1024)
                    .unwrap_or(true)
            {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Engine cancelled/limit".into());
            }
            match child.try_wait() {
                Ok(Some(x)) => break x.code(),
                Ok(None) => (),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Engine failed".into());
                }
            }
            std::thread::sleep(Duration::from_millis(40));
        };
        log.seek(SeekFrom::Start(0)).map_err(ioerr)?;
        let mut b = vec![];
        log.take(4 * 1024 * 1024 + 1)
            .read_to_end(&mut b)
            .map_err(ioerr)?;
        if b.len() > 4 * 1024 * 1024 {
            return Err("Engine output limit".into());
        }
        let s = std::str::from_utf8(&b).map_err(|_| "Invalid engine output")?;
        Ok(parse(paths, s, code))
    })();
    result.unwrap_or_else(|_| error())
}
fn flush(r: &mut Report, b: &mut Vec<(PathBuf, String, u64)>, engine: &Path, c: &AtomicBool) {
    if b.is_empty() {
        return;
    }
    let paths: Vec<_> = b.iter().map(|q| q.0.clone()).collect();
    let verdicts = clam(engine, &paths, c);
    for ((p, d, n), v) in b.drain(..).zip(verdicts) {
        if matches!(v, Verdict::Error) || stop(c) {
            r.clam_errors += 1;
            continue;
        }
        match fingerprint(&p, MAX, c) {
            Ok((now, _, _)) if now == d => {
                if let Verdict::Detected(msg) = v {
                    add(r, &p, &d, n, "malware_match", "ClamAV", &msg)
                }
            }
            _ => {
                r.clam_errors += 1;
                r.skipped += 1
            }
        }
    }
}
pub fn scan(
    o: &Options,
    c: &AtomicBool,
    mut progress: impl FnMut(&Report),
) -> Result<Report, String> {
    let root = std::path::absolute(&o.root).map_err(ioerr)?;
    if fileguard::remote(&root) {
        return Err("Remote scan unsupported".into());
    }
    if let Some(parent) = root.parent() {
        fileguard::ordinary_tree(parent)?
    }
    let m = fs::symlink_metadata(&root).map_err(ioerr)?;
    if fileguard::linked(&m) || (!m.is_file() && !m.is_dir()) || is_excluded(&root) {
        return Err("Choose ordinary local file/folder outside quarantine".into());
    }
    let hashes = if o.use_hash {
        rules(o.hashes.as_deref())?
    } else {
        BTreeMap::new()
    };
    let engine = if o.use_clam {
        if let Some(p) = &o.engine {
            if !p.is_absolute() {
                return Err("ClamAV must be explicitly configured by absolute trusted path".into());
            }
            let _ = fileguard::open_regular(p, 200 * 1024 * 1024, true)?;
            Some(p.clone())
        } else {
            None
        }
    } else {
        None
    };
    let mut r = Report {
        root: safe_str(&root.to_string_lossy(), 8192),
        clam_available: engine.is_some(),
        clam_enabled: o.use_clam,
        ..Default::default()
    };
    if o.use_clam && engine.is_none() {
        note(&mut r, "ClamAV not configured. No broad malware detection.");
        r.partial = true
    }
    if !o.use_hash && !o.indicators && !o.use_clam {
        note(&mut r, "All modules disabled");
        r.partial = true;
        return Ok(r);
    }
    let mut stack = vec![(root, 0usize)];
    let mut total = 0;
    let mut entries = 0;
    let mut batch = vec![];
    while let Some((p, depth)) = stack.pop() {
        if stop(c) {
            break;
        }
        entries += 1;
        if entries > 100_000 || total >= TOTAL {
            r.partial = true;
            note(&mut r, "Scan limits reached");
            break;
        }
        if depth > 64 || is_excluded(&p) {
            r.skipped += 1;
            continue;
        }
        let m = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(_) => {
                r.skipped += 1;
                continue;
            }
        };
        if fileguard::linked(&m) {
            r.skipped += 1;
            continue;
        }
        if m.is_dir() {
            if fileguard::ordinary_tree(&p).is_err() {
                r.skipped += 1;
                continue;
            }
            match fs::read_dir(&p) {
                Ok(iter) => {
                    for e in iter {
                        if stop(c) {
                            break;
                        }
                        if stack.len() + entries >= 100_000 {
                            r.partial = true;
                            break;
                        }
                        match e {
                            Ok(e) => stack.push((e.path(), depth + 1)),
                            Err(_) => r.skipped += 1,
                        }
                    }
                }
                Err(_) => r.skipped += 1,
            }
            continue;
        }
        let (d, n, head) = match fingerprint(&p, MAX.min(TOTAL - total), c) {
            Ok(x) => x,
            Err(_) => {
                r.skipped += 1;
                continue;
            }
        };
        r.inspected += 1;
        total += n;
        if let Some(label) = hashes.get(&d) {
            add(
                &mut r,
                &p,
                &d,
                n,
                if d == EICAR { "test" } else { "hash_match" },
                "local SHA-256",
                label,
            );
        }
        if o.indicators {
            for msg in indicator(&p, &head) {
                add(&mut r, &p, &d, n, "suspicious", "file indicator", msg)
            }
        }
        if let Some(e) = &engine {
            batch.push((p, d, n));
            if batch.len() >= 128 {
                flush(&mut r, &mut batch, e, c)
            }
        }
        progress(&r);
    }
    if let Some(e) = &engine {
        flush(&mut r, &mut batch, e, c)
    }
    r.cancelled = stop(c);
    r.partial |= r.cancelled || r.skipped > 0 || r.clam_errors > 0;
    note(
        &mut r,
        "On-demand second opinion only. No absence-of-malware guarantee.",
    );
    Ok(r)
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Quarantine {
    pub id: String,
    pub source_name: String,
    pub sha256: String,
    pub size: u64,
}
fn store_path(store: Option<&Path>, create: bool) -> Result<PathBuf, String> {
    let p = store
        .map(Path::to_owned)
        .or_else(state_dir)
        .ok_or("Choose a local store")?;
    let p = std::path::absolute(p).map_err(ioerr)?;
    if fileguard::remote(&p) {
        return Err("Remote storage unsupported".into());
    }
    if p.exists() {
        fileguard::ordinary_tree(&p)?
    } else if create {
        let parent = p.parent().ok_or("Invalid store")?;
        fileguard::ordinary_tree(parent)?;
        fs::create_dir(&p).map_err(ioerr)?;
    }
    Ok(p)
}
fn rename_new(a: &Path, b: &Path) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let aa = CString::new(a.as_os_str().as_bytes()).map_err(|_| "Invalid path")?;
        let bb = CString::new(b.as_os_str().as_bytes()).map_err(|_| "Invalid path")?;
        if unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                aa.as_ptr(),
                libc::AT_FDCWD,
                bb.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } == 0
        {
            return Ok(());
        }
        return Err("No-replace same-volume move refused".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn MoveFileExW(a: *const u16, b: *const u16, flags: u32) -> i32;
        }
        let aa: Vec<u16> = a.as_os_str().encode_wide().chain(Some(0)).collect();
        let bb: Vec<u16> = b.as_os_str().encode_wide().chain(Some(0)).collect();
        if unsafe { MoveFileExW(aa.as_ptr(), bb.as_ptr(), 0) } != 0 {
            return Ok(());
        }
        return Err("No-replace same-volume move refused".into());
    }
    #[allow(unreachable_code)]
    {
        let _ = (a, b);
        Err("Safe no-replace move unavailable on this platform".into())
    }
}
pub fn quarantine(file: &Path, expected: &str, store: Option<&Path>) -> Result<String, String> {
    if !valid_hash(expected) {
        return Err("Expected SHA-256 required".into());
    }
    let file = std::path::absolute(file).map_err(ioerr)?;
    let c = AtomicBool::new(false);
    let (d, n, _) = fingerprint(&file, MAX, &c)?;
    if !d.eq_ignore_ascii_case(expected) {
        return Err("Expected hash mismatch".into());
    }
    let store = store_path(store, true)?;
    if file.starts_with(&store)
        || file
            .canonicalize()
            .map_err(ioerr)?
            .starts_with(store.canonicalize().map_err(ioerr)?)
    {
        return Err("Already within store".into());
    }
    let dir = tempfile::Builder::new()
        .prefix("item-")
        .tempdir_in(&store)
        .map_err(ioerr)?;
    let id = dir
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let q = Quarantine {
        id: id.clone(),
        source_name: safe_str(&file.file_name().unwrap_or_default().to_string_lossy(), 255),
        sha256: d.clone(),
        size: n,
    };
    fileguard::save_new(
        &dir.path().join("metadata.json"),
        &serde_json::to_vec_pretty(&q).map_err(|_| "Metadata error")?,
    )?;
    let (d2, _, _) = fingerprint(&file, MAX, &c)?;
    if d2 != d {
        return Err("File changed before move".into());
    }
    let dest = dir.path().join("payload.bin");
    rename_new(&file, &dest)?;
    // Never let temp-directory cleanup delete the moved payload. Retain even on verification failure.
    let _kept = dir.keep();
    if fingerprint(&dest, MAX, &c).is_ok_and(|x| x.0 == d && x.1 == n) {
        return Ok(id);
    }
    if rename_new(&dest, &file).is_ok() {
        return Err("Move verification failed; original restored".into());
    }
    Err(format!(
        "Move verification failed; payload retained for manual recovery: {id}"
    ))
}
fn id_valid(s: &str) -> bool {
    s.starts_with("item-")
        && s.len() < 64
        && s.bytes()
            .all(|x| x.is_ascii_alphanumeric() || x == b'-' || x == b'_')
}
pub fn list(store: Option<&Path>) -> Result<Vec<Quarantine>, String> {
    let p = store_path(store, false)?;
    if !p.exists() {
        return Ok(vec![]);
    }
    let mut entries = vec![];
    for e in fs::read_dir(p).map_err(ioerr)?.take(10000) {
        let e = e.map_err(ioerr)?;
        let n = e.file_name().to_string_lossy().into_owned();
        if !id_valid(&n) || fileguard::ordinary_tree(&e.path()).is_err() {
            continue;
        }
        if let Ok(q) = load_json::<Quarantine>(&e.path().join("metadata.json"), 4096) {
            if q.id == n && valid_hash(&q.sha256) {
                entries.push(q)
            }
        }
    }
    Ok(entries)
}
pub fn restore(id: &str, dest: &Path, store: Option<&Path>) -> Result<(), String> {
    if !id_valid(id) {
        return Err("Invalid quarantine ID".into());
    }
    let p = store_path(store, false)?.join(id);
    fileguard::ordinary_tree(&p)?;
    let q: Quarantine = load_json(&p.join("metadata.json"), 4096)?;
    if q.id != id || !valid_hash(&q.sha256) || q.size > MAX {
        return Err("Invalid quarantine metadata".into());
    }
    let dest = std::path::absolute(dest).map_err(ioerr)?;
    let parent = dest.parent().ok_or("Invalid destination")?;
    fileguard::ordinary_tree(parent)?;
    if dest.starts_with(&p)
        || parent
            .canonicalize()
            .map_err(ioerr)?
            .starts_with(p.canonicalize().map_err(ioerr)?)
    {
        return Err("Destination inside quarantine".into());
    }
    let src = p.join("payload.bin");
    let (mut f, m) = fileguard::open_regular(&src, MAX, true)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(ioerr)?;
    let mut b = vec![0u8; 1024 * 1024];
    let mut h = Sha256::new();
    let mut n = 0;
    loop {
        let k = f.read(&mut b).map_err(ioerr)?;
        if k == 0 {
            break;
        }
        n += k as u64;
        if n > MAX {
            return Err("Payload limit exceeded".into());
        }
        h.update(&b[..k]);
        temp.write_all(&b[..k]).map_err(ioerr)?;
    }
    if n != q.size
        || format!("{:x}", h.finalize()) != q.sha256
        || !fileguard::unchanged(&src, &f, &m, n)
    {
        return Err("Payload verification failed".into());
    }
    temp.as_file().sync_all().map_err(ioerr)?;
    temp.persist_noclobber(dest)
        .map_err(|_| "New destination required")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn engine_verdicts() {
        let p = PathBuf::from("sample.txt");
        let paths = vec![p.clone()];
        assert_eq!(parse(&paths, "sample.txt: OK", Some(0)), vec![Verdict::Ok]);
        assert_eq!(
            parse(&paths, "sample.txt: Synthetic.Test FOUND", Some(1)),
            vec![Verdict::Detected("Synthetic.Test".into())]
        );
        assert_eq!(
            parse(&paths, "sample.txt: Synthetic.Test FOUND", Some(0)),
            vec![Verdict::Error]
        );
        assert_eq!(
            parse(
                &paths,
                "sample.txt: OK\nsample.txt: Synthetic.Test FOUND",
                Some(1)
            ),
            vec![Verdict::Error]
        );
        assert_eq!(
            parse(
                &paths,
                "sample.txt: Heuristics.Limits.Exceeded FOUND",
                Some(1)
            ),
            vec![Verdict::Error]
        );
        assert_eq!(
            parse(&paths, "unrelated: OK", Some(0)),
            vec![Verdict::Error]
        );
    }
}
