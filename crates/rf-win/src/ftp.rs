//! FTP browsing and transfers through WinINet (built into Windows: no extra dependency, uses
//! the system proxy settings). Locations are `ftp://[user[:pass]@]host[:port]/path` strings;
//! inside the app they travel as `PathBuf`s, so backslashes that `Path::join` adds are
//! normalized here. Blocking: call off the UI thread.

use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rf_core::Entry;
pub use rf_core::ftp::safe_ftp_component;
use windows::Win32::Networking::WinInet::{
    FTP_TRANSFER_TYPE_BINARY, FtpCreateDirectoryW, FtpDeleteFileW, FtpFindFirstFileW, FtpGetFileW, FtpPutFileW, FtpRemoveDirectoryW,
    FtpRenameFileW, INTERNET_DEFAULT_FTP_PORT,
    INTERNET_FLAG_NO_CACHE_WRITE, INTERNET_FLAG_PASSIVE, INTERNET_FLAG_RELOAD, INTERNET_OPEN_TYPE_PRECONFIG,
    INTERNET_SERVICE_FTP, InternetCloseHandle, InternetConnectW, InternetFindNextFileW, InternetOpenW,
};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, WIN32_FIND_DATAW};
use windows::core::PCWSTR;

use crate::wide::wide;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub type AskConflict<'a> = &'a (dyn Fn(&[crate::fastcopy::Conflict]) -> Option<Vec<crate::fastcopy::Resolve>> + Send + Sync);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadOutcome {
    Uploaded,
    Skipped,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FtpUrl {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub pass: Option<String>,
    /// Always starts with \x27/\x27, no trailing \x27/\x27 except for the root.
    pub path: String,
}

pub fn is_ftp(p: &Path) -> bool {
    // byte-safe: never slice inside a multi-byte character (C:\Öğrenci)
    p.to_str().is_some_and(|s| s.len() > 6 && s.as_bytes()[..6].eq_ignore_ascii_case(b"ftp://"))
}

impl FtpUrl {
    pub fn parse(s: &str) -> Option<FtpUrl> {
        let s = s.replace(\x27\\\x27, "/");
        let rest = s.get(..6).filter(|p| p.eq_ignore_ascii_case("ftp://")).map(|_| &s[6..])?;
        let (authority, path) = match rest.find(\x27/\x27) {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (cred, hostport) = match authority.rfind(\x27@\x27) {
            Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
            None => (None, authority),
        };
        let (user, pass) = match cred {
            Some(c) => match c.split_once(\x27:\x27) {
                Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
                None => (Some(c.to_string()), None),
            },
            None => (None, None),
        };
        let (host, port) = match hostport.rsplit_once(\x27:\x27) {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => (h, p.parse().ok()?),
            _ => (hostport, INTERNET_DEFAULT_FTP_PORT),
        };
        if host.is_empty() {
            return None;
        }
        let mut path = path.replace("//", "/");
        while path.len() > 1 && path.ends_with(\x27/\x27) {
            path.pop();
        }
        Some(FtpUrl { host: host.to_string(), port, user, pass, path })
    }
}

struct Handle(*mut core::ffi::c_void);
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = InternetCloseHandle(self.0);
            }
        }
    }
}

/// WinINet codes live in wininet.dll\x27s message table, which `io::Error` cannot format.
fn wininet_message(code: i32) -> Option<&'static str> {
    Some(match code {
        12002 => "zaman aşımı",
        12007 => "sunucu adı çözülemedi",
        12013 => "kullanıcı adı yanlış",
        12014 => "parola yanlış",
        12015 => "oturum açılamadı",
        12029 => "sunucuya bağlanılamadı",
        12030 => "bağlantı kesildi",
        12031 => "bağlantı sunucu tarafından sıfırlandı",
        12003 => "sunucu isteği reddetti",
        12111 => "FTP oturumu iptal edildi",
        _ => return None,
    })
}

fn describe(e: std::io::Error) -> String {
    match e.raw_os_error().and_then(wininet_message) {
        Some(m) => m.to_string(),
        None => e.to_string(),
    }
}

fn last_err(what: &str) -> std::io::Error {
    let e = std::io::Error::last_os_error();
    std::io::Error::new(e.kind(), format!("{what}: {}", describe(e)))
}

/// (session, connection) — the session must outlive the connection; keep both.
fn connect(u: &FtpUrl) -> std::io::Result<(Handle, Handle)> {
    let agent = wide("rustyfiles");
    let session = Handle(unsafe { InternetOpenW(PCWSTR(agent.as_ptr()), INTERNET_OPEN_TYPE_PRECONFIG.0, PCWSTR::null(), PCWSTR::null(), 0) });
    if session.0.is_null() {
        return Err(last_err("InternetOpen"));
    }
    let host = wide(&u.host);
    let user = u.user.as_deref().map(wide);
    let pass = u.pass.as_deref().map(wide);
    let p = |w: &Option<Vec<u16>>| w.as_ref().map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr()));
    let conn = Handle(unsafe {
        InternetConnectW(session.0, PCWSTR(host.as_ptr()), u.port, p(&user), p(&pass), INTERNET_SERVICE_FTP, INTERNET_FLAG_PASSIVE, None)
    });
    if conn.0.is_null() {
        return Err(last_err("FTP bağlantısı"));
    }
    Ok((session, conn))
}

/// Lists a remote directory.
pub fn list(url: &str) -> std::io::Result<Vec<Entry>> {
    let u = parsed(url)?;
    let (_s, conn) = connect(&u)?;
    list_on(&conn, &u.path)
}

fn parsed(url: &str) -> std::io::Result<FtpUrl> {
    FtpUrl::parse(url).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "geçersiz FTP adresi"))
}

/// `name` inside the remote directory `dir` (a path on the server).
fn join(dir: &str, name: &str) -> String {
    if dir == "/" { format!("/{name}") } else { format!("{dir}/{name}") }
}

/// The address of `name` inside the directory at `dir_url`, with slashes whatever `dir_url` had (`Path::join` adds backslashes).
pub fn child_url(dir_url: &str, name: &str) -> String {
    format!("{}/{name}", dir_url.replace(\x27\\\x27, "/").trim_end_matches(\x27/\x27))
}

fn failed(what: &str, e: windows::core::Error) -> std::io::Error {
    std::io::Error::other(format!("{what}: {}", describe(std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))))
}

// F9 will consolidate into fileops_guard
fn is_reparse_point(path: &Path) -> std::io::Result<bool> {
    let meta = std::fs::symlink_metadata(path)?;
    Ok(meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0)
}

fn temp_download_path(dir: &Path) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(".rf-ftp-tmp-{}-{nanos:x}-{seq}", std::process::id()))
}

fn unique_path_in(dir: &Path, name: &str) -> PathBuf {
    let p = Path::new(name);
    match (p.file_stem().and_then(|s| s.to_str()), p.extension().and_then(|e| e.to_str())) {
        (Some(stem), Some(ext)) if !stem.is_empty() => crate::fileops::unique_name(dir, stem, &format!(".{ext}")),
        _ => crate::fileops::unique_name(dir, name, ""),
    }
}

fn unique_remote_name(taken: &[Entry], raw: &str) -> String {
    let exists = |cand: &str| taken.iter().any(|e| e.name.eq_ignore_ascii_case(cand));
    if !exists(raw) {
        return raw.to_string();
    }
    let p = Path::new(raw);
    let (stem, ext) = match (p.file_stem().and_then(|s| s.to_str()), p.extension().and_then(|e| e.to_str())) {
        (Some(s), Some(e)) if !s.is_empty() => (s, format!(".{e}")),
        _ => (raw, String::new()),
    };
    (2..)
        .map(|i| format!("{stem} ({i}){ext}"))
        .find(|cand| !exists(cand))
        .unwrap()
}

/// Deletes `url`: a file, or a directory with all it holds (the server\x27s own delete; Windows\x27 FTP folder cannot be asked: its delete
/// through the shell\x27s engine answers "No such interface supported", issue 223).
///
/// Only what the listing said is a directory is emptied: a server that answers a file\x27s listing with its folder\x27s must not have the
/// file\x27s neighbours deleted.
pub fn delete(url: &str, is_dir: bool) -> std::io::Result<()> {
    let u = parsed(url)?;
    let (_s, conn) = connect(&u)?;
    delete_on(&conn, &u.path, is_dir, 0)
}

fn delete_on(conn: &Handle, path: &str, is_dir: bool, depth: u32) -> std::io::Result<()> {
    let w = wide(path);
    if !is_dir {
        return unsafe { FtpDeleteFileW(conn.0, PCWSTR(w.as_ptr())) }.map_err(|e| failed("FTP silme", e));
    }
    // emptied first (the listing is read whole before anything is deleted: one search at a time on a connection)
    if depth > 64 {
        return Err(std::io::Error::other("FTP silme: klasörler çok derin"));
    }
    for e in list_on(conn, path)? {
        let name = safe_ftp_component(&e.name)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "geçersiz FTP dosya adı"))?;
        delete_on(conn, &join(path, &name), e.is_dir(), depth + 1)?;
    }
    unsafe { FtpRemoveDirectoryW(conn.0, PCWSTR(w.as_ptr())) }.map_err(|e| failed("FTP silme", e))
}

/// Renames `url` to `new_name` in the same directory.
pub fn rename(url: &str, new_name: &str) -> std::io::Result<()> {
    let u = parsed(url)?;
    let (_s, conn) = connect(&u)?;
    let parent = u.path.rsplit_once(\x27/\x27).map_or("/", |(p, _)| if p.is_empty() { "/" } else { p }).to_string();
    let (from, to) = (wide(&u.path), wide(join(&parent, new_name)));
    unsafe { FtpRenameFileW(conn.0, PCWSTR(from.as_ptr()), PCWSTR(to.as_ptr())) }.map_err(|e| failed("FTP yeniden adlandırma", e))
}

/// Makes the directory `name` inside `dir_url`.
pub fn make_dir(dir_url: &str, name: &str) -> std::io::Result<()> {
    let u = parsed(dir_url)?;
    let (_s, conn) = connect(&u)?;
    let w = wide(join(&u.path, name));
    unsafe { FtpCreateDirectoryW(conn.0, PCWSTR(w.as_ptr())) }.map_err(|e| failed("FTP klasör oluşturma", e))
}

/// Downloads `url` into the local folder `dest_dir` under its own name: a file, or a directory with all it holds. Returns what was made.
pub fn download_into(url: &str, is_dir: bool, dest_dir: &Path) -> std::io::Result<PathBuf> {
    let u = parsed(url)?;
    let raw_name = u.path.rsplit(\x27/\x27).next().filter(|n| !n.is_empty()).unwrap_or("ftp");
    let name = safe_ftp_component(raw_name)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "geçersiz FTP dosya adı"))?;
    let canonical_dest = std::fs::canonicalize(dest_dir)?;
    let target = unique_path_in(&canonical_dest, &name);
    let (_s, conn) = connect(&u)?;
    fetch(&conn, &u.path, is_dir, &target, &canonical_dest, 0)?;
    Ok(target)
}

fn ensure_safe_dir(local: &Path, canonical_root: &Path) -> std::io::Result<PathBuf> {
    match std::fs::create_dir(local) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // F9 will consolidate into fileops_guard
            if is_reparse_point(local)? {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "FTP indirme: hedef reparse point"));
            }
            if !std::fs::symlink_metadata(local)?.is_dir() {
                return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "FTP indirme: hedef klasör değil"));
            }
        }
        Err(e) => return Err(e),
    }
    // F9 will consolidate into fileops_guard
    if is_reparse_point(local)? {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "FTP indirme: hedef reparse point"));
    }
    let canonical_local = std::fs::canonicalize(local)?;
    if !canonical_local.starts_with(canonical_root) {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "FTP indirme: hedef dışarı çıkıyor"));
    }
    Ok(canonical_local)
}

fn fetch_file(conn: &Handle, remote_path: &str, dest_file: &Path) -> std::io::Result<()> {
    let parent = dest_file.parent().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "hedef klasör yok"))?;
    let tmp = temp_download_path(parent);
    let (remote, l) = (wide(remote_path), wide(&tmp));
    let res = unsafe {
        FtpGetFileW(
            conn.0,
            PCWSTR(remote.as_ptr()),
            PCWSTR(l.as_ptr()),
            true,
            0,
            FTP_TRANSFER_TYPE_BINARY.0 | INTERNET_FLAG_RELOAD,
            None,
        )
    };
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(failed("FTP indirme", e));
    }
    if let Err(e) = crate::fileops::rename_no_replace(&tmp, dest_file) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn fetch(conn: &Handle, path: &str, is_dir: bool, local: &Path, canonical_root: &Path, depth: u32) -> std::io::Result<()> {
    if !is_dir {
        return fetch_file(conn, path, local);
    }
    if depth > 64 {
        return Err(std::io::Error::other("FTP indirme: klasörler çok derin"));
    }
    let canonical_local = ensure_safe_dir(local, canonical_root)?;
    for e in list_on(conn, path)? {
        let name = safe_ftp_component(&e.name)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "geçersiz FTP dosya adı"))?;
        let child_local = unique_path_in(&canonical_local, &name);
        fetch(conn, &join(path, &name), e.is_dir(), &child_local, canonical_root, depth + 1)?;
    }
    Ok(())
}

/// Uploads the local file or folder `local` into the remote directory `dir_url`.
/// Skips file symlinks and directory junctions, stops at depth > 64, and avoids
/// silent overwrites by checking the remote directory listing first.
pub fn upload_tree(local: &Path, dir_url: &str) -> std::io::Result<()> {
    let _ = upload_tree_with(local, dir_url, None, false)?;
    Ok(())
}

/// Same as [`upload_tree`], with optional conflict prompt (`ask`) and post-upload size verification
/// (used by Move operations so local sources are only removed after verified upload).
pub fn upload_tree_with(
    local: &Path,
    dir_url: &str,
    ask: Option<AskConflict<'_>>,
    verify_size: bool,
) -> std::io::Result<UploadOutcome> {
    let u = parsed(dir_url)?;
    let (_s, conn) = connect(&u)?;
    upload_tree_on(&conn, &u.path, dir_url, local, 0, ask, verify_size)
}

fn upload_file_on(conn: &Handle, remote_dir: &str, remote_name: &str, local: &Path, expected_size: u64, verify_size: bool) -> std::io::Result<()> {
    let remote_path = join(remote_dir, remote_name);
    let remote = wide(&remote_path);
    let l = wide(local);
    unsafe { FtpPutFileW(conn.0, PCWSTR(l.as_ptr()), PCWSTR(remote.as_ptr()), FTP_TRANSFER_TYPE_BINARY, None) }
        .map_err(|e| failed("FTP yükleme", e))?;
    if verify_size {
        let entries = list_on(conn, remote_dir)?;
        let actual = entries.iter().find(|e| !e.is_dir() && e.name.as_ref() == remote_name).map(|e| e.size);
        if actual != Some(expected_size) {
            return Err(std::io::Error::other(format!(
                "FTP yükleme doğrulaması başarısız: {remote_name} boyutu eşleşmiyor"
            )));
        }
    }
    Ok(())
}

fn upload_tree_on(
    conn: &Handle,
    remote_dir: &str,
    dir_url: &str,
    local: &Path,
    depth: u32,
    ask: Option<AskConflict<'_>>,
    verify_size: bool,
) -> std::io::Result<UploadOutcome> {
    if depth > 64 {
        return Err(std::io::Error::other("FTP yükleme: klasörler çok derin"));
    }
    let meta = std::fs::symlink_metadata(local)?;
    // F9 will consolidate into fileops_guard
    if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        return Ok(UploadOutcome::Skipped);
    }
    let raw_name = local.file_name().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "dosya adı yok"))?;
    let name = raw_name.to_string_lossy().into_owned();
    let existing = list_on(conn, remote_dir)?;
    let mut merging_dir = false;
    let target_name = if let Some(hit) = existing.iter().find(|e| e.name.eq_ignore_ascii_case(&name)) {
        let conflict = crate::fastcopy::Conflict {
            src: local.to_path_buf(),
            dst: PathBuf::from(child_url(dir_url, &name)),
            src_dir: meta.is_dir(),
            dst_dir: hit.is_dir(),
            src_size: if meta.is_dir() { 0 } else { meta.len() },
            dst_size: hit.size,
            src_time: meta.modified().ok(),
            dst_time: (hit.modified_ms > 0).then(|| std::time::UNIX_EPOCH + std::time::Duration::from_millis(hit.modified_ms as u64)),
        };
        let resolution = match ask {
            Some(f) => match f(&[conflict]).and_then(|v| v.into_iter().next()) {
                Some(r) => r,
                None => return Ok(UploadOutcome::Cancelled),
            },
            None => crate::fastcopy::Resolve::KeepBoth,
        };
        match resolution {
            crate::fastcopy::Resolve::Skip => return Ok(UploadOutcome::Skipped),
            crate::fastcopy::Resolve::KeepBoth => unique_remote_name(&existing, &name),
            crate::fastcopy::Resolve::Replace => {
                if meta.is_dir() != hit.is_dir() {
                    return Ok(UploadOutcome::Skipped);
                }
                if meta.is_dir() {
                    merging_dir = true;
                } else {
                    let del = wide(join(remote_dir, &name));
                    let _ = unsafe { FtpDeleteFileW(conn.0, PCWSTR(del.as_ptr())) };
                }
                name
            }
        }
    } else {
        name
    };

    if !meta.is_dir() {
        upload_file_on(conn, remote_dir, &target_name, local, meta.len(), verify_size)?;
        return Ok(UploadOutcome::Uploaded);
    }

    let child_remote_dir = join(remote_dir, &target_name);
    if !merging_dir {
        let w = wide(&child_remote_dir);
        if let Err(e) = unsafe { FtpCreateDirectoryW(conn.0, PCWSTR(w.as_ptr())) } {
            log::debug!("ftp mkdir {target_name}: {e}");
        }
    }
    let child_dir_url = child_url(dir_url, &target_name);
    let mut any_skipped = false;
    for e in std::fs::read_dir(local)? {
        match upload_tree_on(conn, &child_remote_dir, &child_dir_url, &e?.path(), depth + 1, ask, verify_size)? {
            UploadOutcome::Cancelled => return Ok(UploadOutcome::Cancelled),
            UploadOutcome::Skipped => any_skipped = true,
            UploadOutcome::Uploaded => {}
        }
    }
    Ok(if any_skipped { UploadOutcome::Skipped } else { UploadOutcome::Uploaded })
}

fn list_on(conn: &Handle, path: &str) -> std::io::Result<Vec<Entry>> {
    let pattern = wide(if path == "/" { "/*".to_string() } else { format!("{path}/*") });
    let mut data = WIN32_FIND_DATAW::default();
    let find = Handle(unsafe {
        FtpFindFirstFileW(conn.0, PCWSTR(pattern.as_ptr()), Some(&mut data), INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, None)
    });
    let mut out = Vec::new();
    if find.0.is_null() {
        let e = std::io::Error::last_os_error();
        // ERROR_NO_MORE_FILES (18): empty directory
        if e.raw_os_error() == Some(18) {
            return Ok(out);
        }
        return Err(std::io::Error::new(e.kind(), format!("FTP listeleme: {}", describe(e))));
    }
    loop {
        if let Some(e) = crate::listing::to_entry(&data) {
            out.push(e);
        }
        if unsafe { InternetFindNextFileW(find.0, &mut data as *mut _ as *mut _) }.is_err() {
            break;
        }
    }
    Ok(out)
}

/// Downloads `url` (a file) to `dest` without silent overwrite.
pub fn download(url: &str, dest: &Path) -> std::io::Result<()> {
    let u = parsed(url)?;
    let (_s, conn) = connect(&u)?;
    fetch_file(&conn, &u.path, dest)
}

/// Uploads a local file into the remote directory `dir_url` without silent overwrite.
pub fn upload(local: &Path, dir_url: &str) -> std::io::Result<()> {
    let u = parsed(dir_url)?;
    let meta = std::fs::symlink_metadata(local)?;
    // F9 will consolidate into fileops_guard
    if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "FTP yükleme: sembolik bağ atlandı"));
    }
    let name = local.file_name().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "dosya adı yok"))?.to_string_lossy();
    let (_s, conn) = connect(&u)?;
    let existing = list_on(&conn, &u.path)?;
    let target_name = unique_remote_name(&existing, &name);
    upload_file_on(&conn, &u.path, &target_name, local, meta.len(), false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_child_address_has_slashes_whatever_the_folder_had() {
        assert_eq!(child_url(r"ftp://h:21\DCIM", "a b.jpg"), "ftp://h:21/DCIM/a b.jpg");
        assert_eq!(child_url("ftp://h/", "x"), "ftp://h/x");
        assert_eq!(join("/", "x"), "/x");
        assert_eq!(join("/a", "x"), "/a/x");
    }

    #[test]
    fn parse_urls() {
        let u = FtpUrl::parse("ftp://user:pw@example.com:2121/pub/dir/").unwrap();
        assert_eq!((u.host.as_str(), u.port, u.user.as_deref(), u.pass.as_deref(), u.path.as_str()), ("example.com", 2121, Some("user"), Some("pw"), "/pub/dir"));
        let u = FtpUrl::parse(r"ftp://example.com\pub\x").unwrap();
        assert_eq!((u.port, u.path.as_str(), u.user), (21, "/pub/x", None));
        assert_eq!(FtpUrl::parse("ftp://h").unwrap().path, "/");
        assert!(FtpUrl::parse("http://h").is_none());
        assert!(is_ftp(Path::new("FTP://h/x")));
        assert!(!is_ftp(Path::new(r"C:\Öğrenci")));
        assert!(!is_ftp(Path::new(r"C:\aaç")));
    }

    #[test]
    fn download_into_rejects_traversal_url() {
        let dir = std::env::temp_dir().join(format!("rf-ftp-trav-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let err = download_into("ftp://host/..", false, &dir).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fetch_rejects_planted_junction_at_dest() {
        let root = std::env::temp_dir().join(format!("rf-ftp-junc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let target = root.join("outside");
        let planted = root.join("sub");
        std::fs::create_dir_all(&target).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J", &planted.to_string_lossy(), &target.to_string_lossy()])
            .status()
            .expect("mklink /J");
        assert!(status.success());
        let canonical_root = std::fs::canonicalize(&root).unwrap();
        let err = ensure_safe_dir(&planted, &canonical_root).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn upload_tree_skips_junction_and_symlink_and_stops_at_depth_64() {
        let root = std::env::temp_dir().join(format!("rf-ftp-up-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let target = root.join("target");
        let junction = root.join("junc");
        std::fs::create_dir_all(&target).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J", &junction.to_string_lossy(), &target.to_string_lossy()])
            .status()
            .expect("mklink /J");
        assert!(status.success());

        // Dummy handle is never used because symlink/junction and depth > 64 return before any WinINet call.
        let dummy = Handle(std::ptr::null_mut());
        assert_eq!(
            upload_tree_on(&dummy, "/", "ftp://127.0.0.1/", &junction, 0, None, false).unwrap(),
            UploadOutcome::Skipped
        );
        let err = upload_tree_on(&dummy, "/", "ftp://127.0.0.1/", &target, 65, None, false).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Needs a local server: `python -m pyftpdlib -p 2121 -d <dir>` and RF_FTP_TEST=ftp://127.0.0.1:2121
    #[test]
    fn live_server() {
        let Ok(base) = std::env::var("RF_FTP_TEST") else { return };
        let entries = list(&base).expect("list");
        eprintln!("{:?}", entries.iter().map(|e| e.name.to_string()).collect::<Vec<_>>());
        assert!(!entries.is_empty());
        let file = entries.iter().find(|e| !e.is_dir()).expect("a file");
        let dest = std::env::temp_dir().join(format!("rf-ftp-{}", file.name));
        download(&format!("{base}/{}", file.name), &dest).expect("download");
        assert_eq!(std::fs::metadata(&dest).unwrap().len(), file.size);
        let _ = std::fs::remove_file(dest);
    }
}
