use std::{
    fs::{self, File, Metadata, OpenOptions},
    path::Path,
};
pub fn remote(p: &Path) -> bool {
    cfg!(windows)
        && (p.to_string_lossy().starts_with(r"\\") || p.to_string_lossy().starts_with("//"))
}
pub fn linked(m: &Metadata) -> bool {
    if m.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    false
}
pub fn ordinary_tree(p: &Path) -> Result<(), String> {
    if remote(p) {
        return Err("Remote paths unsupported".into());
    }
    let path = std::path::absolute(p).map_err(|_| "Invalid path")?;
    for a in path.ancestors() {
        // Path ancestors can include structural '.' components which metadata handles.
        let m = fs::symlink_metadata(a).map_err(|_| "Path unavailable")?;
        if linked(&m) || !m.is_dir() {
            return Err("Folder and ancestors must be ordinary directories".into());
        }
    }
    Ok(())
}
pub fn same(a: &Metadata, b: &Metadata) -> bool {
    if a.len() != b.len() || a.modified().ok() != b.modified().ok() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (a.dev(), a.ino(), a.ctime(), a.ctime_nsec(), a.nlink())
            != (b.dev(), b.ino(), b.ctime(), b.ctime_nsec(), b.nlink())
        {
            return false;
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if a.creation_time() != b.creation_time() || a.file_attributes() != b.file_attributes() {
            return false;
        }
    }
    true
}
pub fn one_link(f: &File) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        return f.metadata().map(|m| m.nlink() == 1).unwrap_or(false);
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetFileInformationByHandle(handle: *mut std::ffi::c_void, info: *mut u32) -> i32;
        }
        let mut info = [0u32; 13];
        return unsafe { GetFileInformationByHandle(f.as_raw_handle(), info.as_mut_ptr()) } != 0
            && info[10] == 1;
    }
    #[allow(unreachable_code)]
    false
}
pub fn open_regular(p: &Path, max: u64, skip_hardlinks: bool) -> Result<(File, Metadata), String> {
    if remote(p) {
        return Err("Remote paths unsupported".into());
    }
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() {
            ordinary_tree(parent)?
        }
    }
    let before = fs::symlink_metadata(p).map_err(|_| "Unable to read selected file")?;
    if linked(&before) || !before.is_file() || before.len() > max {
        return Err("Choose an ordinary local file within size limit".into());
    }
    let mut op = OpenOptions::new();
    op.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        op.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        op.custom_flags(0x00200000);
    }
    let f = op.open(p).map_err(|_| "Unable to read selected file")?;
    let opened = f
        .metadata()
        .map_err(|_| "Unable to inspect selected file")?;
    if !opened.is_file() || linked(&opened) || !same(&before, &opened) {
        return Err("File changed before read".into());
    }
    if skip_hardlinks && !one_link(&f) {
        return Err("Link or unavailable link count".into());
    }
    Ok((f, opened))
}
pub fn unchanged(p: &Path, f: &File, opened: &Metadata, read: u64) -> bool {
    match (f.metadata(), fs::symlink_metadata(p)) {
        (Ok(a), Ok(b)) => {
            !linked(&b)
                && a.is_file()
                && b.is_file()
                && same(opened, &a)
                && same(&a, &b)
                && read == opened.len()
        }
        _ => false,
    }
}
pub fn save_new(p: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    if remote(p) {
        return Err("Remote paths unsupported".into());
    }
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() {
            ordinary_tree(parent)?
        }
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(p)
        .map_err(|_| "Unable to create new output (existing files refused)")?;
    f.write_all(bytes)
        .map_err(|_| "Unable to write new output".into())
}
