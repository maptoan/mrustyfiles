//! Settings › Advanced › "rustyfiles as the Windows shell" (experimental): the per-user Winlogon `Shell` value, which Windows reads at
//! sign-in instead of starting Explorer. It names `rustyfiles-shellguard.exe`, the watchdog that starts rustyfiles' shell and gives the
//! user Explorer back when it cannot (a crash loop, Safe Mode, Shift held at sign-in: see rf-shellguard's `machine`).
//!
//! Only `HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell` is written or deleted: one value of the user's own, no
//! administrator rights, nothing machine-wide. It takes effect at the next sign-in; switching it off and signing out again brings
//! Explorer back. A running Explorer is never closed from here (on this PC, closing Explorer could hang its process: notes of
//! 2026-11-12).

use std::path::{Path, PathBuf};

const WINLOGON: &str = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon";
const SHELL_BACKUP: &str = "RustyFilesShellBackup";

/// The guard's file name, next to rustyfiles.exe in an installed copy.
pub const GUARD_FILE: &str = "rustyfiles-shellguard.exe";

/// The guard next to `exe` (rustyfiles.exe), when there is one: a build without it (a development build) cannot offer the switch.
pub fn guard_next_to(exe: &Path) -> Option<PathBuf> {
    Some(exe.parent()?.join(GUARD_FILE)).filter(|g| g.is_file())
}

/// The value written for `guard`: its path in quotes (a path with spaces is one program to Winlogon then).
pub fn value_for(guard: &Path) -> String {
    format!("\"{}\"", guard.display())
}

/// Whether `value` (the `Shell` value as read) names `guard`, quoted or not, in any letter case.
pub fn names_guard(value: &str, guard: &Path) -> bool {
    let v = value.trim().trim_matches('"');
    v.eq_ignore_ascii_case(&guard.display().to_string())
}

/// The user's `Shell` value now, when there is one.
pub fn current() -> Option<String> {
    windows_registry::CURRENT_USER.open(WINLOGON).ok()?.get_string("Shell").ok().filter(|v| !v.trim().is_empty())
}

/// Whether the switch is on: the user's `Shell` value names this guard.
pub fn is_on(guard: &Path) -> bool {
    current().is_some_and(|v| names_guard(&v, guard))
}

/// Whether `value` names this exact `guard` path (unquoted, case-insensitive).
pub fn ours(value: &str, guard: &Path) -> bool {
    names_guard(value, guard)
}

fn set_at(winlogon: &str, guard: &Path, on: bool) -> windows::core::Result<()> {
    let key = windows_registry::CURRENT_USER.create(winlogon)?;
    if on {
        if let Ok(prev) = key.get_string("Shell") {
            let has_backup = key.get_string(SHELL_BACKUP).is_ok_and(|b| !b.trim().is_empty());
            if !prev.trim().is_empty() && !ours(&prev, guard) && !has_backup {
                key.set_string(SHELL_BACKUP, prev)?;
            }
        }
        key.set_string("Shell", value_for(guard))
    } else if let Some(backup) = key.get_string(SHELL_BACKUP).ok().filter(|b| !b.trim().is_empty()) {
        key.set_string("Shell", backup)?;
        key.remove_value(SHELL_BACKUP)
    } else {
        match key.get_string("Shell") {
            Ok(v) if ours(&v, guard) => key.remove_value("Shell"),
            _ => Ok(()),
        }
    }
}

/// Turns it on (from the next sign-in) or off (Explorer at the next sign-in). Saves any prior non-ours `Shell` value to
/// `SHELL_BACKUP` and restores it on off; without a backup, deletes `Shell` only when it names this exact guard.
pub fn set(guard: &Path, on: bool) -> windows::core::Result<()> {
    set_at(WINLOGON, guard, on)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_value_is_the_guard_in_quotes_and_is_recognised_either_way() {
        let g = Path::new(r"C:\Users\Me\AppData\Local\rustyfiles\current\rustyfiles-shellguard.exe");
        assert_eq!(value_for(g), r#""C:\Users\Me\AppData\Local\rustyfiles\current\rustyfiles-shellguard.exe""#);
        assert!(names_guard(&value_for(g), g));
        assert!(names_guard(r"c:\users\me\appdata\local\rustyfiles\current\RUSTYFILES-SHELLGUARD.EXE", g));
        assert!(!names_guard("explorer.exe", g));
        assert!(ours(&value_for(g), g));
        assert!(ours(r"c:\users\me\appdata\local\rustyfiles\current\RUSTYFILES-SHELLGUARD.EXE", g));
        assert!(!ours(r"C:\Other\Dir\rustyfiles-shellguard.exe", g));
    }

    #[test]
    fn set_backups_and_restores_prior_shell_and_respects_full_path() {
        let root = format!(r"Software\rustyfiles-shell-test-{}", std::process::id());
        let g = Path::new(r"C:\Users\Me\AppData\Local\rustyfiles\current\rustyfiles-shellguard.exe");
        let k = windows_registry::CURRENT_USER.create(&root).unwrap();
        k.set_string("Shell", "custom-shell.exe").unwrap();

        set_at(&root, g, true).unwrap();
        assert_eq!(k.get_string("Shell").unwrap(), value_for(g));
        assert_eq!(k.get_string(SHELL_BACKUP).unwrap(), "custom-shell.exe");

        // Turning on again keeps the original backup intact.
        set_at(&root, g, true).unwrap();
        assert_eq!(k.get_string(SHELL_BACKUP).unwrap(), "custom-shell.exe");

        // Turning off restores the backed-up shell and removes the backup value.
        set_at(&root, g, false).unwrap();
        assert_eq!(k.get_string("Shell").unwrap(), "custom-shell.exe");
        assert!(k.get_string(SHELL_BACKUP).is_err());

        // Without backup, turning off deletes Shell only when it matches our full guard path.
        k.set_string("Shell", r"C:\Other\rustyfiles-shellguard.exe").unwrap();
        set_at(&root, g, false).unwrap();
        assert_eq!(k.get_string("Shell").unwrap(), r"C:\Other\rustyfiles-shellguard.exe");

        k.set_string("Shell", value_for(g)).unwrap();
        set_at(&root, g, false).unwrap();
        assert!(k.get_string("Shell").is_err());

        let _ = windows_registry::CURRENT_USER.remove_tree(&root);
    }
}
