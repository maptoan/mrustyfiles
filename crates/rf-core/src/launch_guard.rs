//! Pure-Rust launch guard for interpreter arguments and executable extensions.
//!
//! Shared across `rf-win` (dock) and `rf-app` (quick commands, desktop, program_launch)
//! so every file-drop / open-with path enforces the same interpreter rules.

use std::fmt;
use std::path::Path;

/// Returns `true` if `path` has an executable/script/shortcut extension allowed for program launch.
pub fn accepts_program(path: &Path) -> bool {
    path.extension().is_some_and(|e| {
        ["exe", "com", "bat", "cmd", "lnk"]
            .iter()
            .any(|ext| e.eq_ignore_ascii_case(ext))
    })
}

/// Reason an interpreter launch with file arguments was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchRejection {
    CmdMetacharacters,
    PowerShellRequiresFile,
}

impl fmt::Display for LaunchRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CmdMetacharacters => {
                f.write_str("Pass these arguments directly to a .bat or .cmd file.")
            }
            Self::PowerShellRequiresFile => {
                f.write_str("Use PowerShell -File to pass file paths.")
            }
        }
    }
}

impl std::error::Error for LaunchRejection {}

/// Splits a Windows command-line argument string (without argv[0]) into individual tokens,
/// following `CommandLineToArgvW` backslash and quote rules.
pub fn split_windows_args(text: &str) -> anyhow::Result<Vec<String>> {
    anyhow::ensure!(!text.contains('\0'), "Invalid command arguments");
    let mut args = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        while i < len && (chars[i] == ' ' || chars[i] == '\t') {
            i += 1;
        }
        if i >= len {
            break;
        }

        let mut arg = String::new();
        let mut in_quotes = false;

        while i < len {
            let ch = chars[i];
            if !in_quotes && (ch == ' ' || ch == '\t') {
                break;
            }
            if ch == '\\' {
                let mut backslashes = 0;
                while i < len && chars[i] == '\\' {
                    backslashes += 1;
                    i += 1;
                }
                if i < len && chars[i] == '"' {
                    for _ in 0..(backslashes / 2) {
                        arg.push('\\');
                    }
                    if backslashes % 2 == 1 {
                        arg.push('"');
                        i += 1;
                    } else {
                        in_quotes = !in_quotes;
                        i += 1;
                    }
                } else {
                    for _ in 0..backslashes {
                        arg.push('\\');
                    }
                }
            } else if ch == '"' {
                if in_quotes && i + 1 < len && chars[i + 1] == '"' {
                    arg.push('"');
                    i += 2;
                } else {
                    in_quotes = !in_quotes;
                    i += 1;
                }
            } else {
                arg.push(ch);
                i += 1;
            }
        }

        args.push(arg);
    }

    Ok(args)
}

/// Validates `existing` + `file_args` when launching `exe` with dropped/selected file paths.
///
/// - `cmd.exe`: rejects cmd shell metacharacters in `file_args`.
/// - `powershell.exe` / `pwsh.exe`: requires `-File` (via [`powershell_runs_a_file`]) across `existing` + `file_args`.
pub fn validate_interpreter_args(
    exe: &Path,
    existing: &[String],
    file_args: &[String],
) -> Result<(), LaunchRejection> {
    if exe.file_stem().is_some_and(|s| s.eq_ignore_ascii_case("cmd")) {
        let has_meta = file_args.iter().any(|a| {
            a.contains([
                '&', '|', '<', '>', '^', '%', '!', '(', ')', '"', '\r', '\n',
            ])
        });
        if has_meta {
            return Err(LaunchRejection::CmdMetacharacters);
        }
    }
    if exe
        .file_stem()
        .is_some_and(|s| s.eq_ignore_ascii_case("powershell") || s.eq_ignore_ascii_case("pwsh"))
    {
        let all: Vec<String> = existing.iter().chain(file_args).cloned().collect();
        if !powershell_runs_a_file(&all) {
            return Err(LaunchRejection::PowerShellRequiresFile);
        }
    }
    Ok(())
}

/// Whether PowerShell, given `args`, runs a script FILE with what follows as its arguments, so that a file name among them is never
/// read as PowerShell (`$(calc).txt`). An allowlist (a private security report showed a list of refused switches missed `/c`, `–c` with
/// another dash, `-cwa`, `-commandw` and plain arguments, which Windows PowerShell takes as a command): the `-File` switch must come,
/// and before it only switches that are not a command and the values of the few that take one.
pub fn powershell_runs_a_file(args: &[String]) -> bool {
    // a switch's name: after `-`, `/` or another dash (PowerShell takes the en and em dashes and the horizontal bar too)
    let switch = |a: &str| -> Option<String> {
        let t = a.trim_start_matches(['-', '/', '\u{2013}', '\u{2014}', '\u{2015}']);
        (t.len() < a.len() && !t.is_empty()).then(|| t.to_ascii_lowercase())
    };
    let is = |name: &str, full: &str, shortest: usize| name.len() >= shortest && full.starts_with(name);
    // switches that take a value (the next argument)
    let takes_value = |n: &str| {
        is(n, "executionpolicy", 2)
            || n == "ep"
            || is(n, "windowstyle", 1)
            || is(n, "workingdirectory", 2)
            || n == "wd"
            || is(n, "configurationname", 4)
            || is(n, "inputformat", 2)
            || is(n, "outputformat", 2)
            || is(n, "settingsfile", 2)
            || is(n, "version", 1)
    };
    let mut value_next = false;
    for a in args {
        if value_next {
            value_next = false;
            continue;
        }
        let Some(n) = switch(a) else { return false };
        // -File: what follows is the script and its arguments
        if is(&n, "file", 1) {
            return true;
        }
        if takes_value(&n) {
            value_next = true;
            continue;
        }
        // anything that is or may be a command
        if n.starts_with('c') || n.starts_with('e') || n == "cwa" {
            return false;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_program_checks_extensions() {
        assert!(accepts_program(Path::new("tool.exe")));
        assert!(accepts_program(Path::new("SCRIPT.BAT")));
        assert!(accepts_program(Path::new("run.cmd")));
        assert!(accepts_program(Path::new("app.lnk")));
        assert!(!accepts_program(Path::new("notes.txt")));
        assert!(!accepts_program(Path::new("script.ps1")));
    }

    #[test]
    fn split_windows_args_handles_quotes_and_backslashes() {
        assert_eq!(
            split_windows_args(r#"--profile "two words" "C:\My Files\\""#).unwrap(),
            vec!["--profile", "two words", r"C:\My Files\"]
        );
        assert_eq!(split_windows_args("   ").unwrap(), Vec::<String>::new());
        assert!(split_windows_args("bad\0arg").is_err());
    }

    #[test]
    fn powershell_takes_paths_only_after_file() {
        let ok = |v: &[&str]| powershell_runs_a_file(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(ok(&["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "C:/s.ps1", "$(calc).txt"]));
        assert!(ok(&["-f", "C:/s.ps1", "x"]));
        assert!(ok(&["/File", "C:/s.ps1"]));
        assert!(!ok(&["C:/x/$(calc).txt"]), "a plain argument is a command to Windows PowerShell");
        assert!(!ok(&["-Command", "Get-Item", "x"]));
        assert!(!ok(&["/c", "x"]));
        assert!(!ok(&["\u{2013}c", "x"]), "another dash");
        assert!(!ok(&["-cwa", "x"]));
        assert!(!ok(&["-commandw", "x"]));
        assert!(!ok(&["-EncodedCommand", "AAA"]));
        assert!(!ok(&["-NoProfile"]), "no -File at all");
    }

    #[test]
    fn cmd_rejects_metacharacters_in_dropped_files() {
        let cmd = Path::new("cmd.exe");
        assert_eq!(
            validate_interpreter_args(cmd, &[], &["a&b.txt".into()]),
            Err(LaunchRejection::CmdMetacharacters)
        );
        assert_eq!(
            validate_interpreter_args(cmd, &[], &["$(calc).txt".into()]),
            Err(LaunchRejection::CmdMetacharacters)
        );
        assert_eq!(
            validate_interpreter_args(cmd, &[], &["report 2026.txt".into()]),
            Ok(())
        );
    }

    #[test]
    fn powershell_rejects_dropped_files_without_file_switch() {
        for ps in [Path::new("powershell.exe"), Path::new("pwsh.exe")] {
            assert_eq!(
                validate_interpreter_args(ps, &[], &["$(calc).txt".into()]),
                Err(LaunchRejection::PowerShellRequiresFile)
            );
            assert_eq!(
                validate_interpreter_args(ps, &["-NoProfile".into()], &["a&b.txt".into()]),
                Err(LaunchRejection::PowerShellRequiresFile)
            );
            assert_eq!(
                validate_interpreter_args(
                    ps,
                    &["-NoProfile".into(), "-File".into(), "C:/s.ps1".into()],
                    &["$(calc).txt".into(), "a&b.txt".into()]
                ),
                Ok(())
            );
        }
    }
}
