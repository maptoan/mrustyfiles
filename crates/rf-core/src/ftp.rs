//! Platform-independent FTP helpers (path-component sanitization).

use std::path::{Component, Path};

const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validates and returns a safe single path component from an untrusted FTP name or URL segment.
///
/// Rejects empty strings, `.`, `..`, path separators (`/` and `\\`), `:`, NUL, control
/// characters, any `Path::components()` entry other than a single `Normal(_)`, trailing dots or
/// whitespace, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
pub fn safe_ftp_component(raw: &str) -> Option<String> {
    if raw.is_empty() || raw == "." || raw == ".." {
        return None;
    }
    if raw.chars().any(|c| matches!(c, '/' | '\\' | ':' | '\0') || c.is_control()) {
        return None;
    }
    if raw.ends_with('.') || raw.ends_with(|c: char| c.is_whitespace()) {
        return None;
    }
    let mut comps = Path::new(raw).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => return None,
    }
    let stem = raw.split('.').next().unwrap_or(raw);
    if WINDOWS_RESERVED_DEVICES.iter().any(|dev| stem.eq_ignore_ascii_case(dev)) {
        return None;
    }
    Some(raw.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_ftp_components() {
        for bad in [
            "",
            ".",
            "..",
            "../x",
            "a/b",
            r"a\b",
            r"C:\x",
            "foo:ads",
            "CON",
            "con",
            "CON.txt",
            "PRN",
            "AUX",
            "NUL",
            "COM1",
            "LPT9",
            "1.0.",
            "file ",
            "file\t",
            "bad\0name",
            "bad\nname",
        ] {
            assert_eq!(safe_ftp_component(bad), None, "should reject {bad:?}");
        }
    }

    #[test]
    fn accepts_safe_ftp_components() {
        for good in ["report-2026.pdf", "ảnh đẹp.png", ".gitignore", "file.tar.gz"] {
            assert_eq!(safe_ftp_component(good).as_deref(), Some(good));
        }
    }
}
