//! Shared reparse-point and path-containment guards for Windows file operations.

use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

/// Returns `true` when `m` has `FILE_ATTRIBUTE_REPARSE_POINT` (junction or symlink).
pub(crate) fn is_reparse_meta(m: &std::fs::Metadata) -> bool {
    m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

/// Returns `true` when `path` exists and is a reparse point (junction or symlink).
pub fn is_reparse(path: &Path) -> bool {
    std::fs::symlink_metadata(path).map(|m| is_reparse_meta(&m)).unwrap_or(false)
}

/// Returns `Ok(())` if `path` does not exist or is not a reparse point; otherwise `PermissionDenied`.
pub fn check_not_reparse(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if is_reparse_meta(&m) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("Reparse point refused: {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Checks `path` and every existing normal ancestor component, failing with `PermissionDenied`
/// if any component is a reparse point (junction or symlink).
pub fn check_no_reparse_ancestors(path: &Path) -> io::Result<()> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => cur.push(".."),
            Component::Normal(part) => {
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(m) if is_reparse_meta(&m) => {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("Reparse point in path refused: {}", cur.display()),
                        ));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(e) => return Err(e),
                }
            }
        }
    }
    Ok(())
}

/// Returns `true` if any strict ancestor of `path` is a reparse point.
pub fn has_reparse_ancestor(path: &Path) -> bool {
    let Some(parent) = path.parent() else { return false };
    check_no_reparse_ancestors(parent).is_err()
}

/// Creates `dir` level by level using `create_dir`, verifying after each level via
/// `symlink_metadata` that the component is a real directory and not a reparse point.
/// Returns the list of directories newly created (in creation order).
pub fn ensure_dir_no_reparse(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut created = Vec::new();
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Parent component refused: {}", dir.display()),
                ));
            }
            Component::Normal(part) => {
                cur.push(part);
                match std::fs::create_dir(&cur) {
                    Ok(()) => {
                        let m = std::fs::symlink_metadata(&cur)?;
                        if is_reparse_meta(&m) || !m.is_dir() {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("Reparse point refused: {}", cur.display()),
                            ));
                        }
                        created.push(cur.clone());
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        let m = std::fs::symlink_metadata(&cur)?;
                        if is_reparse_meta(&m) {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("Reparse point refused: {}", cur.display()),
                            ));
                        }
                        if !m.is_dir() {
                            return Err(io::Error::new(
                                io::ErrorKind::AlreadyExists,
                                format!("Not a directory: {}", cur.display()),
                            ));
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }
    Ok(created)
}

/// Resolves `path` to a canonical path even when the leaf does not exist yet (by canonicalizing
/// its parent and joining `file_name`).
pub fn canonicalize_loose(path: &Path) -> Option<PathBuf> {
    if let Ok(c) = std::fs::canonicalize(path) {
        return Some(c);
    }
    let parent = path.parent()?;
    let name = path.file_name()?;
    Some(std::fs::canonicalize(parent).ok()?.join(name))
}

/// Returns `true` when `dst` resolves to `src` itself or a path inside `src`.
pub fn is_same_or_inside(src: &Path, dst: &Path) -> bool {
    let (Some(cs), Some(cd)) = (canonicalize_loose(src), canonicalize_loose(dst)) else {
        return false;
    };
    let ls = cs.to_string_lossy().to_lowercase();
    let ld = cd.to_string_lossy().to_lowercase();
    if ls == ld {
        return true;
    }
    let prefix = if ls.ends_with("\\") { ls } else { format!("{ls}\\") };
    ld.starts_with(&prefix)
}
