//! Trusted resolution of Windows system programs and sanitized `PATH` lookups.
//!
//! Avoids bare program names (which `CreateProcess` / `ShellExecuteEx` resolve via CWD, `exe_dir`, or
//! unvalidated `PATH` entries) and avoids trusting `SystemRoot` / `WINDIR` environment variables.

use std::io;
use std::path::{Component, Path, PathBuf};

use rf_core::addrcmd;
use windows::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};

fn query_win_dir(query: unsafe fn(Option<&mut [u16]>) -> u32) -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: `buf` is valid for `buf.len()` UTF-16 code units.
        let n = unsafe { query(Some(&mut buf)) } as usize;
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if n < buf.len() {
            return Ok(PathBuf::from(String::from_utf16_lossy(&buf[..n])));
        }
        buf.resize(n + 1, 0);
    }
}

/// Returns the Windows System32 directory via `GetSystemDirectoryW` (ignores `SystemRoot` env var).
pub fn system32_dir() -> io::Result<PathBuf> {
    query_win_dir(GetSystemDirectoryW)
}

/// Returns the Windows directory via `GetWindowsDirectoryW` (ignores `WINDIR` env var).
pub fn windir_dir() -> io::Result<PathBuf> {
    query_win_dir(GetWindowsDirectoryW)
}

fn join_existing_file(base: &Path, exe: &str) -> io::Result<PathBuf> {
    if exe.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty program name"));
    }
    let rel = Path::new(exe);
    if rel.is_absolute()
        || rel.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid relative system program: {exe}")));
    }
    let p = base.join(rel);
    // Use `symlink_metadata` so reparse points/aliases are inspected without following, and directories are rejected.
    if std::fs::symlink_metadata(&p).is_ok_and(|m| !m.is_dir()) {
        Ok(p)
    } else {
        Err(io::Error::new(io::ErrorKind::NotFound, format!("system program not found: {}", p.display())))
    }
}

/// Resolves `exe` inside `GetSystemDirectoryW()`. Returns `Err(NotFound)` if missing; never falls back to a bare name.
pub fn system32(exe: &str) -> io::Result<PathBuf> {
    let dir = system32_dir()?;
    join_existing_file(&dir, exe)
}

/// Resolves `exe` inside `GetWindowsDirectoryW()`. Returns `Err(NotFound)` if missing; never falls back to a bare name.
pub fn windir(exe: &str) -> io::Result<PathBuf> {
    let dir = windir_dir()?;
    join_existing_file(&dir, exe)
}

/// Resolves Windows PowerShell inside `GetSystemDirectoryW()`.
pub fn powershell_exe() -> io::Result<PathBuf> {
    system32(r"WindowsPowerShell\v1.0\powershell.exe")
}

/// Resolves Windows Terminal via `%LOCALAPPDATA%\Microsoft\WindowsApps\wt.exe` if present.
///
/// Trust boundary note: `%LOCALAPPDATA%` is user-writable (same-user boundary). `wt.exe` in
/// `WindowsApps` is an `IO_REPARSE_TAG_APPEXECLINK` reparse point rather than a regular PE file on
/// disk, so `WinVerifyTrust`/`CryptQueryObject` cannot verify an embedded Authenticode signature on
/// the alias itself without parsing the reparse target under protected `Program Files\WindowsApps`.
/// Same-user integrity is therefore assumed here.
pub fn wt_exe() -> Option<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA")?;
    let p = PathBuf::from(local).join(r"Microsoft\WindowsApps\wt.exe");
    std::fs::symlink_metadata(&p).is_ok_and(|m| !m.is_dir()).then_some(p)
}

/// Expands `%VAR%` in each entry, requires an absolute path, canonicalizes it, and drops any entry
/// matching `current_dir()`, `current_exe().parent()`, or `excluded`.
pub fn filter_dirs_excluding(raw_dirs: &[&str], excluded: &[&Path]) -> Vec<PathBuf> {
    let mut blocked: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir().and_then(std::fs::canonicalize) {
        blocked.push(cwd);
    }
    if let Some(exe_dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .and_then(|d| std::fs::canonicalize(d).ok())
    {
        blocked.push(exe_dir);
    }
    for ex in excluded {
        if let Ok(c) = std::fs::canonicalize(ex) {
            blocked.push(c);
        }
    }

    let mut out: Vec<PathBuf> = Vec::new();
    for raw in raw_dirs {
        let trimmed = raw.trim().trim_matches('"').trim();
        if trimmed.is_empty() {
            continue;
        }
        let expanded = addrcmd::expand_vars(trimmed, &|n| std::env::var(n).ok());
        let expanded = expanded.trim().trim_matches('"').trim();
        if expanded.is_empty() || !addrcmd::is_absolute(expanded) {
            continue;
        }
        let Ok(canon) = std::fs::canonicalize(expanded) else {
            continue;
        };
        if blocked.iter().any(|b| b == &canon) {
            continue;
        }
        if !out.iter().any(|existing| existing == &canon) {
            out.push(canon);
        }
    }
    out
}

/// Searches `PATH` (expanded, absolute, canonicalized, excluding `cwd`, `exe_dir`, and `excluded`)
/// for the first existing non-directory file matching any of `names`.
pub fn resolve_on_path_excluding(names: &[&str], excluded: &[&Path]) -> Option<PathBuf> {
    let path_os = std::env::var_os("PATH")?;
    let raw_owned: Vec<String> = std::env::split_paths(&path_os)
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let raw_refs: Vec<&str> = raw_owned.iter().map(String::as_str).collect();
    for dir in filter_dirs_excluding(&raw_refs, excluded) {
        for name in names {
            let cand = dir.join(name);
            if std::fs::symlink_metadata(&cand).is_ok_and(|m| !m.is_dir()) {
                return Some(cand);
            }
        }
    }
    None
}

/// Is `p` a file a program can be started from? App execution aliases (`wt.exe`, `python.exe` stubs in `WindowsApps`) are
/// reparse points that `std::fs::metadata` (and so `Path::exists`) refuses to follow, so the link itself is looked at.
pub fn is_program_file(p: &Path) -> bool {
    std::fs::symlink_metadata(p).map(|m| !m.is_dir()).unwrap_or(false)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn system32_and_windir_resolve_known_programs() {
        let ex = windir("explorer.exe").expect("explorer.exe in windir");
        assert!(ex.is_absolute());
        assert!(ex.to_string_lossy().to_ascii_lowercase().ends_with("explorer.exe"));

        let np = system32("notepad.exe").expect("notepad.exe in system32");
        assert!(np.is_absolute());
        assert!(np.to_string_lossy().to_ascii_lowercase().ends_with("notepad.exe"));

        let ps = powershell_exe().expect("powershell.exe in system32");
        assert!(ps.is_absolute());
        assert!(ps.to_string_lossy().to_ascii_lowercase().ends_with("powershell.exe"));

        assert!(system32("definitely-not-a-real-system-binary-12345.exe").is_err());
        assert!(system32(r"..\explorer.exe").is_err());
    }

    #[test]
    fn filter_dirs_excluding_rejects_relative_cwd_and_exe_dir() {
        let cwd = std::env::current_dir().unwrap();
        let exe_dir = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
        let custom_ex = std::env::temp_dir().join(format!("rf-sysprog-ex-{}", std::process::id()));
        let kept = std::env::temp_dir().join(format!("rf-sysprog-keep-{}", std::process::id()));
        std::fs::create_dir_all(&custom_ex).unwrap();
        std::fs::create_dir_all(&kept).unwrap();

        let cwd_s = cwd.to_string_lossy().into_owned();
        let exe_s = exe_dir.to_string_lossy().into_owned();
        let ex_s = custom_ex.to_string_lossy().into_owned();
        let kept_s = kept.to_string_lossy().into_owned();

        let out = filter_dirs_excluding(
            &["", ".", r".\bin", "C:cmd", &cwd_s, &exe_s, &ex_s, &kept_s],
            &[custom_ex.as_path()],
        );
        let kept_canon = std::fs::canonicalize(&kept).unwrap();
        assert_eq!(out, vec![kept_canon]);

        let _ = std::fs::remove_dir_all(&custom_ex);
        let _ = std::fs::remove_dir_all(&kept);
    }
}
