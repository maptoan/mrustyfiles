//! The Git program every Git command runs (Settings > Developer tools > "Git"): `git` from the PATH, or a program the user chose
//! (another Git, or `wslgit.exe`, which runs the Git inside WSL), and the version it answers with.
//!
//! A chosen program may hand what it is given to a shell: wslgit joins its arguments into one line for `bash -c` and escapes only
//! some of the characters a shell acts on. Git is run here just because a folder is browsed, and names out of the repository (its
//! filters, folders, branches) are among the arguments, so a downloaded repository could run anything that way. For a program that
//! is not Git for Windows itself, [`check`] refuses arguments a shell would not take as plain text.
//!
//! Everything that looks at a program blocks, but [`peek`], which is for the interface.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{self, Read};
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// What was seen is taken as it is for this long before the interface has it looked at again.
const FRESH: Duration = Duration::from_secs(15);

/// A program that has not answered by then is not Git (WSL's first start takes some seconds).
const LONGEST: Duration = Duration::from_secs(30);

static CHOSEN: Mutex<String> = Mutex::new(String::new());

type AutoCacheEntry = (Instant, Option<PathBuf>, Option<(SystemTime, u64)>);

/// Cached result of resolving `git.exe` on `PATH` when no program is chosen.
static RESOLVED_AUTO: Mutex<Option<AutoCacheEntry>> = Mutex::new(None);

/// Sets the program Git commands run: a path or a name, or empty for `git` from the PATH.
pub fn set(program: &str) {
    *CHOSEN.lock().unwrap_or_else(|e| e.into_inner()) = program.trim().trim_matches('"').to_string();
}

fn chosen() -> String {
    CHOSEN.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Whether the user chose a program in the settings.
pub(crate) fn is_chosen() -> bool {
    !chosen().is_empty()
}

fn windows_apps_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|local| PathBuf::from(local).join(r"Microsoft\WindowsApps"))
}

fn is_windows_apps_dir(dir: &Path) -> bool {
    dir.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("windowsapps"))
}

/// When `cmd\git.exe` is found, prefers sibling `..\mingw64\bin\git.exe` if it exists.
fn prefer_mingw64(path: PathBuf) -> PathBuf {
    let is_git_exe = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("git.exe"));
    if !is_git_exe {
        return path;
    }
    let Some(cmd_dir) = path.parent() else {
        return path;
    };
    let is_cmd_dir = cmd_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("cmd"));
    if !is_cmd_dir {
        return path;
    }
    if let Some(root) = cmd_dir.parent() {
        let mingw64 = root.join("mingw64").join("bin").join("git.exe");
        if crate::sysprog::is_program_file(&mingw64) {
            return mingw64;
        }
    }
    path
}

fn resolve_on_path_for(names: &[&str]) -> Option<PathBuf> {
    let win_apps = windows_apps_dir();
    let excluded: Vec<&Path> = win_apps.as_deref().into_iter().collect();
    crate::sysprog::resolve_on_path_excluding(names, &excluded)
}

#[cfg(test)]
fn resolve_git_from_dirs(raw_dirs: &[&str], excluded: &[&Path]) -> Option<PathBuf> {
    for dir in crate::sysprog::filter_dirs_excluding(raw_dirs, excluded) {
        if is_windows_apps_dir(&dir) {
            continue;
        }
        let cand = dir.join("git.exe");
        if crate::sysprog::is_program_file(&cand) {
            return Some(prefer_mingw64(cand));
        }
    }
    None
}

fn resolve_auto_uncached() -> Option<PathBuf> {
    let found = resolve_on_path_for(&["git.exe"])?;
    if found.parent().is_some_and(is_windows_apps_dir) {
        return None;
    }
    Some(prefer_mingw64(found))
}

fn resolve_auto() -> Option<PathBuf> {
    {
        let guard = RESOLVED_AUTO.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, maybe_path, saved_stamp)) = guard.as_ref() {
            if at.elapsed() < FRESH {
                match maybe_path {
                    Some(path) => {
                        let current = stamp_path(path);
                        if current.is_some() && current == *saved_stamp {
                            return Some(path.clone());
                        }
                    }
                    None => return None,
                }
            }
        }
    }
    let resolved = resolve_auto_uncached();
    let new_stamp = resolved.as_deref().and_then(stamp_path);
    *RESOLVED_AUTO.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), resolved.clone(), new_stamp));
    resolved
}

fn clear_auto_cache() -> Option<PathBuf> {
    let mut guard = RESOLVED_AUTO.lock().unwrap_or_else(|e| e.into_inner());
    let old = guard.as_ref().and_then(|(_, p, _)| p.clone());
    *guard = None;
    old
}

fn resolve_bare_name(name: &str) -> Option<PathBuf> {
    if name.eq_ignore_ascii_case("git") || name.eq_ignore_ascii_case("git.exe") {
        return resolve_auto();
    }
    if Path::new(name).extension().is_some() {
        resolve_on_path_for(&[name])
    } else {
        let with_exe = format!("{name}.exe");
        resolve_on_path_for(&[with_exe.as_str(), name])
    }
}

/// When running `...\mingw64\bin\git.exe` directly (bypassing `cmd\git.exe`), Git for Windows's
/// wrapper is not there to add `mingw64\bin` and `usr\bin` to `PATH`. Prepend them when present so
/// hooks and `filter.*` commands (like `cat`) find Git's bundled POSIX tools.
fn add_git_tool_dirs(c: &mut Command, program: &str) {
    let p = Path::new(program);
    let Some(bin_dir) = p.parent() else { return };
    if !bin_dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.eq_ignore_ascii_case("bin")) {
        return;
    }
    let Some(mingw_dir) = bin_dir.parent() else { return };
    if !mingw_dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.eq_ignore_ascii_case("mingw64")) {
        return;
    }
    let Some(git_root) = mingw_dir.parent() else { return };
    let usr_bin = git_root.join("usr").join("bin");
    let mut extra: Vec<PathBuf> = Vec::new();
    if bin_dir.is_dir() {
        extra.push(bin_dir.to_path_buf());
    }
    if usr_bin.is_dir() {
        extra.push(usr_bin);
    }
    if extra.is_empty() {
        return;
    }
    let current = std::env::var_os("PATH").unwrap_or_default();
    let existing: Vec<PathBuf> = std::env::split_paths(&current).collect();
    let mut combined: Vec<PathBuf> = extra
        .into_iter()
        .filter(|d| !existing.iter().any(|e| e.to_string_lossy().eq_ignore_ascii_case(&d.to_string_lossy())))
        .collect();
    if combined.is_empty() {
        return;
    }
    combined.extend(existing);
    if let Ok(joined) = std::env::join_paths(combined) {
        c.env("PATH", joined);
    }
}

/// A command that runs Git, with nothing but the program set. Run it after [`check`].
pub(crate) fn command() -> Command {
    let chosen_setting = chosen();
    let Some(program) = named(&chosen_setting) else {
        return Command::new("");
    };
    let mut c = Command::new(&program);
    add_git_tool_dirs(&mut c, &program);
    if !chosen_setting.is_empty() {
        // (the variables `git::git_cmd` sets reach a Git inside WSL only when they are named here; without them it may wait for a
        // password in a console nobody sees)
        c.env("WSLENV", shared_with_wsl(std::env::var("WSLENV").ok().as_deref()));
    }
    c
}

/// `WSLENV` with the variables of our Git commands added to what it already names.
fn shared_with_wsl(current: Option<&str>) -> String {
    let mut names: Vec<&str> = current.unwrap_or_default().split(':').filter(|n| !n.is_empty()).collect();
    for ours in ["GIT_TERMINAL_PROMPT", "GIT_OPTIONAL_LOCKS"] {
        if !names.iter().any(|n| n.split('/').next() == Some(ours)) {
            names.push(ours);
        }
    }
    names.join(":")
}

// ---------------------------------------------------------------- the version

/// What a program turned out to be.
#[derive(Clone)]
struct Seen {
    /// The version it answered with; `None`: it is not there, or it is not Git.
    version: Option<String>,
    /// It was started and did not answer. Not tried again by itself: what does not end may be a program with a window.
    hung: bool,
    /// Git for Windows's own program, which takes its arguments as they are.
    native: bool,
    /// The file as it was then.
    stamp: Option<(SystemTime, u64)>,
    at: Instant,
}

fn seen() -> MutexGuard<'static, HashMap<String, Seen>> {
    static SEEN: std::sync::LazyLock<Mutex<HashMap<String, Seen>>> = std::sync::LazyLock::new(Default::default);
    SEEN.lock().unwrap_or_else(|e| e.into_inner())
}

/// The resolved absolute path for the program a setting's text names, or `None` if it cannot be resolved.
fn named(setting: &str) -> Option<String> {
    let program = setting.trim().trim_matches('"');
    if program.is_empty() {
        return resolve_auto().map(|p| p.to_string_lossy().into_owned());
    }
    let path = Path::new(program);
    if path.is_absolute() {
        return Some(program.to_string());
    }
    if path.components().any(|c| matches!(c, Component::Prefix(_) | Component::RootDir)) {
        return None;
    }
    if !program.contains('\\') && !program.contains('/') {
        return resolve_bare_name(program).map(|p| p.to_string_lossy().into_owned());
    }
    let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    Some(exe_dir.join(path).to_string_lossy().into_owned())
}

fn stamp_path(path: &Path) -> Option<(SystemTime, u64)> {
    let m = path.is_absolute().then(|| std::fs::metadata(path).ok())??;
    Some((m.modified().ok()?, m.len()))
}

fn stamp(program: &str) -> Option<(SystemTime, u64)> {
    stamp_path(Path::new(program))
}

/// The version out of what `git --version` prints ("git version 2.51.0.windows.1"; a shell's greeting may stand before it).
fn version_in(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.trim().strip_prefix("git version ")?.split_whitespace().next().map(str::to_string))
}

/// Git for Windows's own program, by its version resource. (Not by the version it answers with: wslgit can pass that question on to
/// a Windows Git and still give other commands to a shell.)
fn is_native(program: &str) -> bool {
    let path = Path::new(program);
    path.is_absolute() && crate::pe::info(path).and_then(|i| i.company).is_some_and(|c| c == "The Git Development Community")
}

/// Runs `program --version`: the version, and whether it had to be stopped.
fn ask(program: &str) -> (Option<String>, bool) {
    let spawned = Command::new(program)
        .arg("--version")
        .current_dir(std::env::temp_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            log::info!("git: {program}: {e}");
            return (None, false);
        }
    };
    let out = child.stdout.take().expect("stdout piped");
    let (tx, rx) = std::sync::mpsc::channel();
    // (a thread of its own, left behind when the program does not end: something it started may keep the pipe open)
    std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = out.take(16 * 1024).read_to_end(&mut text);
        let _ = tx.send(text);
    });
    let text = rx.recv_timeout(LONGEST);
    let _ = child.kill();
    let _ = child.wait();
    match text {
        Ok(text) => (version_in(&String::from_utf8_lossy(&text)), false),
        Err(_) => (None, true),
    }
}

fn look(program: &str) -> Seen {
    let stamp = stamp(program);
    let (version, hung) = ask(program);
    let now = Seen { version, hung, native: is_native(program), stamp, at: Instant::now() };
    seen().insert(program.to_string(), now.clone());
    now
}

/// What `program` is, looked at now unless it is known. Blocking.
fn known(program: &str) -> Seen {
    let before = seen().get(program).cloned();
    match before {
        Some(s) if s.stamp == stamp(program) && (s.version.is_some() || s.hung || s.at.elapsed() < FRESH) => s,
        _ => look(program),
    }
}

/// The version of the program `setting` names, as last seen (`None`: not looked at yet; `Some(None)`: no Git there), and whether
/// that is recent enough to leave it.
pub fn peek(setting: &str) -> (Option<Option<String>>, bool) {
    if setting.trim().trim_matches('"').is_empty() {
        let guard = RESOLVED_AUTO.lock().unwrap_or_else(|e| e.into_inner());
        let cached_path = match guard.as_ref() {
            Some((at, None, _)) if at.elapsed() < FRESH => return (Some(None), true),
            Some((at, Some(path), saved_stamp)) if at.elapsed() < FRESH => {
                let current = stamp_path(path);
                if current.is_some() && current == *saved_stamp {
                    Some(path.to_string_lossy().into_owned())
                } else {
                    None
                }
            }
            _ => None,
        };
        drop(guard);
        return match cached_path {
            Some(program) => match seen().get(&program) {
                Some(s) => (Some(s.version.clone()), s.hung || s.at.elapsed() < FRESH),
                None => (None, false),
            },
            None => (None, false),
        };
    }
    let Some(program) = named(setting) else {
        return (Some(None), true);
    };
    match seen().get(&program) {
        Some(s) => (Some(s.version.clone()), s.hung || s.at.elapsed() < FRESH),
        None => (None, false),
    }
}

/// Looks at the program `setting` names; says whether its version is another than before. Blocking.
pub fn refresh(setting: &str) -> bool {
    let is_auto = setting.trim().trim_matches('"').is_empty();
    let had_auto_none = if is_auto {
        let guard = RESOLVED_AUTO.lock().unwrap_or_else(|e| e.into_inner());
        matches!(guard.as_ref(), Some((_, None, _)))
    } else {
        false
    };
    if is_auto {
        clear_auto_cache();
    }
    let Some(program) = named(setting) else {
        return is_auto && !had_auto_none;
    };
    let before = seen().get(&program).map(|s| s.version.clone());
    before != Some(look(&program).version)
}

/// Forgets what was seen of the program `setting` names (it was chosen again: one that did not answer gets another try).
pub fn forget(setting: &str) {
    if setting.trim().trim_matches('"').is_empty() {
        if let Some(old_path) = clear_auto_cache() {
            seen().remove(&old_path.to_string_lossy().into_owned());
        }
        return;
    }
    if let Some(program) = named(setting) {
        seen().remove(&program);
    }
}

// ---------------------------------------------------------------- what it may be given

/// Whether the active Git program is something other than Git for Windows, so that a shell may stand between us and Git. Blocking.
///
/// Note: Scoop's shim (`~\scoop\shims\git.exe`) does not carry Git for Windows' `CompanyName` PE metadata, so it is treated as
/// non-native (`refused()` applies). Scoop users should point `git_path` to the real `git.exe` in Settings.
pub(crate) fn may_use_shell() -> bool {
    let Some(program) = named(&chosen()) else {
        return true;
    };
    !known(&program).native
}

/// To be asked before a [`command`] runs: an error when its program is not Git, or when an argument is not safe to give to it.
/// Blocking.
pub(crate) fn check(c: &Command) -> io::Result<()> {
    let program = c.get_program().to_string_lossy();
    if program.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "Git program not found"));
    }
    let resolved = named(&program).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Git program not found"))?;
    let known = known(&resolved);
    if known.version.is_none() {
        return Err(io::ErrorKind::NotFound.into());
    }
    if known.native {
        return Ok(());
    }
    match refused(c.get_args()) {
        None => Ok(()),
        Some(arg) => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("bu metin seçilen Git programına güvenle verilemez: {arg}"))),
    }
}

/// The first argument a program that may use a shell is not given.
fn refused<'a>(args: impl Iterator<Item = &'a OsStr>) -> Option<String> {
    // wslgit puts what these commands print through a shell too, and takes the word for one wherever it stands among the arguments
    // (a folder or a branch named "remote")
    const PRINT_THROUGH_SHELL: [&str; 3] = ["rev-parse", "remote", "init"];
    let (mut command_seen, mut config_next) = (false, false);
    for arg in args {
        let Some(arg) = arg.to_str() else { return Some(arg.to_string_lossy().into_owned()) };
        let fine = if config_next {
            config_next = false;
            is_plain_config(arg)
        } else if command_seen {
            is_plain(arg) && !PRINT_THROUGH_SHELL.contains(&arg)
        } else {
            config_next = arg == "-c";
            command_seen = !arg.starts_with('-');
            is_plain(arg)
        };
        if !fine {
            return Some(arg.to_string());
        }
    }
    None
}

/// A text no shell does anything with, inside double quotes or (its spaces aside) outside them. `%` only in our own `--format=` texts;
/// brackets only there or in a text that is quoted (it has a space: "Program Files (x86)"); `~` and `#` not at its start, where a shell
/// takes them for a home folder and a comment, unless it is quoted. A batch file expands `%NAME%` even inside quotes (a private security
/// report: a folder or branch name out of a repository is an argument too).
fn is_plain(arg: &str) -> bool {
    let ours = arg.starts_with("--format=");
    let quoted = arg.contains(' ');
    !arg.ends_with('\\')
        && arg.char_indices().all(|(i, c)| {
            c.is_alphanumeric()
                || r" -_./\:=,+@".contains(c)
                || (ours && "%()".contains(c))
                || (quoted && "()~#".contains(c))
                || (i > 0 && "~#".contains(c))
        })
}

/// `key=value` after `-c`. Narrower than [`is_plain`]: these switch off the programs a repository's filters name, so nothing may
/// change the key on its way (wslgit rewrites what looks like a Windows path).
fn is_plain_config(arg: &str) -> bool {
    arg.chars().filter(|c| *c == '=').count() == 1 && arg.chars().all(|c| c.is_ascii_alphanumeric() || "._-=".contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn refuses(args: &[&str]) -> Option<String> {
        refused(args.iter().map(OsStr::new))
    }

    #[test]
    fn the_version_out_of_what_git_prints() {
        assert_eq!(version_in("git version 2.51.0.windows.1\r\n").as_deref(), Some("2.51.0.windows.1"));
        assert_eq!(version_in("git version 2.43.0\n").as_deref(), Some("2.43.0"));
        assert_eq!(version_in("git version 2.39.5 (Apple Git-154)\n").as_deref(), Some("2.39.5"));
        assert_eq!(version_in("Welcome to Ubuntu\ngit version 2.43.0\n").as_deref(), Some("2.43.0"), "a shell's greeting before it");
        for other in ["", "git version \n", "bash: git: command not found\n", "Python 3.13.1\n", "my git version 2\n"] {
            assert_eq!(version_in(other), None, "{other:?}");
        }
    }

    #[test]
    fn our_variables_are_shared_with_wsl_once() {
        assert_eq!(shared_with_wsl(None), "GIT_TERMINAL_PROMPT:GIT_OPTIONAL_LOCKS");
        assert_eq!(shared_with_wsl(Some("")), "GIT_TERMINAL_PROMPT:GIT_OPTIONAL_LOCKS");
        assert_eq!(shared_with_wsl(Some("A/p:B")), "A/p:B:GIT_TERMINAL_PROMPT:GIT_OPTIONAL_LOCKS");
        assert_eq!(shared_with_wsl(Some("GIT_OPTIONAL_LOCKS/u:A")), "GIT_OPTIONAL_LOCKS/u:A:GIT_TERMINAL_PROMPT");
    }

    /// The commands `git` runs, as it runs them.
    #[test]
    fn our_own_commands_are_fine() {
        const C: [&str; 4] = ["-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false"];
        let commands: &[&[&str]] = &[
            &["-c", "filter.lfs.clean=", "-c", "filter.lfs.required=false", "--no-optional-locks", "status", "--porcelain=v2", "--branch", "-z"],
            &["--no-optional-locks", "for-each-ref", "--format=%(HEAD)%00%(refname)%00%(upstream:short)%00%(upstream:track,nobracket)", "refs/heads"],
            &["-c", "core.quotepath=false", "log", "--no-renames", "--format=%x01%h%x1f%s%x1f%an%x1f%ct", "--", "src/Program Files (x86)/C#"],
            &["log", "-1", "--format=%h%x00%s%x00%an%x00%ct", "--", r"C:\repo\a b.txt"],
            &["stash", "push", "--include-untracked", "-m", "rustyfiles checkout"],
            &["remote", "add", "origin", "https://example.com/~me/repo.git"],
            &["clone", "--progress", "--", "git@example.com:me/repo.git", "repo"],
            &["switch", "--track", "origin/özellik-1"],
            &["config", "-z", "--name-only", "--list"],
            &["init", "-q"],
        ];
        for args in commands {
            let all: Vec<&str> = C.iter().chain(args.iter()).copied().collect();
            assert_eq!(refuses(&all), None, "{args:?}");
        }
    }

    #[test]
    fn what_a_shell_would_act_on_is_refused() {
        for name in ["a;calc", "a&calc", "a|calc", "`calc`", "$(calc)", "$HOME", "it's", "a\"b", "a>b", "a<b", "a\nb", "a!b", "a*", "a?", "{a,b}", "[ab]", "a^b", "a\\", "a＂b"] {
            assert_eq!(refuses(&["log", "--", name]).as_deref(), Some(name));
        }
    }

    #[test]
    fn a_filters_name_must_reach_git_as_it_is() {
        for arg in ["filter.x;calc.clean=", "filter.x=c:/y.clean=", "filter.c:/y.clean=", "filter.[a].clean=", "filter.a b.clean=", r"filter.a\b.clean="] {
            assert_eq!(refuses(&["-c", arg, "status"]).as_deref(), Some(arg));
        }
    }

    #[test]
    fn a_name_wslgit_takes_for_a_command_is_refused() {
        for word in ["remote", "init", "rev-parse"] {
            assert_eq!(refuses(&["log", "--", word]).as_deref(), Some(word));
            assert_eq!(refuses(&["-c", word, "log"]).as_deref(), Some(word));
            assert_eq!(refuses(&["log", "--", &format!("src/{word}")]), None, "only the whole argument is one");
        }
    }

    #[test]
    fn a_program_that_is_not_there_has_no_version() {
        let program = std::env::temp_dir().join(format!("rf-no-git-{}.exe", std::process::id())).display().to_string();
        assert_eq!(peek(&program), (None, false));
        assert!(refresh(&program), "from not looked at to not there");
        assert_eq!(peek(&program), (Some(None), true));
        assert!(!refresh(&program));
        assert_eq!(check(&Command::new(&program)).unwrap_err().kind(), io::ErrorKind::NotFound);
        forget(&program);
        assert_eq!(peek(&program), (None, false));
    }

    #[test]
    fn resolver_ignores_cwd_exe_dir_windows_apps_and_prefers_mingw64() {
        let base = std::env::temp_dir().join(format!("rf-git-res-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cwd = std::env::current_dir().unwrap();
        let exe_dir = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
        let win_apps = base.join("WindowsApps");
        let git_root = base.join("Git");
        let cmd_dir = git_root.join("cmd");
        let mingw_dir = git_root.join("mingw64").join("bin");

        std::fs::create_dir_all(&win_apps).unwrap();
        std::fs::create_dir_all(&cmd_dir).unwrap();
        std::fs::create_dir_all(&mingw_dir).unwrap();
        std::fs::write(win_apps.join("git.exe"), b"stub").unwrap();
        std::fs::write(cmd_dir.join("git.exe"), b"cmd").unwrap();
        std::fs::write(mingw_dir.join("git.exe"), b"mingw64").unwrap();

        let cwd_s = cwd.to_string_lossy().into_owned();
        let exe_s = exe_dir.to_string_lossy().into_owned();
        let win_apps_s = win_apps.to_string_lossy().into_owned();
        let cmd_s = cmd_dir.to_string_lossy().into_owned();

        let resolved = resolve_git_from_dirs(
            &[".", r".\bin", &cwd_s, &exe_s, &win_apps_s, &cmd_s],
            &[win_apps.as_path()],
        )
        .expect("should resolve mingw64 git.exe");
        assert_eq!(resolved, std::fs::canonicalize(mingw_dir.join("git.exe")).unwrap());

        // Without mingw64\bin\git.exe, falls back to cmd\git.exe.
        std::fs::remove_file(mingw_dir.join("git.exe")).unwrap();
        let fallback = resolve_git_from_dirs(&[&win_apps_s, &cmd_s], &[]).expect("should fall back to cmd git.exe");
        assert_eq!(fallback, std::fs::canonicalize(cmd_dir.join("git.exe")).unwrap());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn check_refuses_shell_metachars_when_non_native_even_in_automatic_mode() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!("rf-git-nonnative-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let fake_git = base.join("git.exe");
        std::fs::write(&fake_git, b"not-a-pe-git").unwrap();
        let fake_str = fake_git.to_string_lossy().into_owned();
        let st = stamp_path(&fake_git);

        // Simulate automatic mode resolving to a non-native git.exe (e.g., Scoop shim or wrapper).
        set("");
        *RESOLVED_AUTO.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), Some(fake_git.clone()), st));
        seen().insert(
            fake_str.clone(),
            Seen {
                version: Some("2.45.0".to_string()),
                hung: false,
                native: false,
                stamp: st,
                at: Instant::now(),
            },
        );

        assert!(may_use_shell());

        let mut c1 = command();
        c1.args(["log", "--", "a;calc"]);
        assert_eq!(check(&c1).unwrap_err().kind(), io::ErrorKind::InvalidInput);

        let mut c2 = command();
        c2.args(["log", "--", "$(calc)"]);
        assert_eq!(check(&c2).unwrap_err().kind(), io::ErrorKind::InvalidInput);

        forget("");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn auto_cache_invalidates_on_stamp_change_forget_and_refresh() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!("rf-git-ttl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let fake_git = base.join("git.exe");
        std::fs::write(&fake_git, b"v1").unwrap();
        let fake_str = fake_git.to_string_lossy().into_owned();
        let st = stamp_path(&fake_git);

        set("");
        *RESOLVED_AUTO.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), Some(fake_git.clone()), st));
        seen().insert(
            fake_str.clone(),
            Seen {
                version: Some("2.40.0".to_string()),
                hung: false,
                native: false,
                stamp: st,
                at: Instant::now(),
            },
        );

        assert_eq!(peek("").0.flatten().as_deref(), Some("2.40.0"));

        // Changing file size invalidates stamp -> peek("") no longer treats cached entry as fresh.
        std::fs::write(&fake_git, b"v2-longer").unwrap();
        assert_eq!(peek(""), (None, false));

        // forget("") clears both RESOLVED_AUTO and SEEN entry.
        *RESOLVED_AUTO.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), Some(fake_git.clone()), stamp_path(&fake_git)));
        forget("");
        assert!(RESOLVED_AUTO.lock().unwrap_or_else(|e| e.into_inner()).is_none());
        assert!(!seen().contains_key(&fake_str));

        // refresh("") clears RESOLVED_AUTO before re-resolving.
        *RESOLVED_AUTO.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), Some(fake_git.clone()), stamp_path(&fake_git)));
        let _ = refresh("");
        // After refresh(""), RESOLVED_AUTO no longer points to the unlisted fake_git.
        let after = RESOLVED_AUTO.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|(_, p, _)| p.clone());
        assert_ne!(after.as_ref(), Some(&fake_git));

        forget("");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn real_git_pe_company_name_on_runner() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        forget("");
        if let Some(resolved) = resolve_auto() {
            let info = crate::pe::info(&resolved);
            eprintln!("resolved git PE info for {}: company={:?}", resolved.display(), info.as_ref().and_then(|i| i.company.as_deref()));
            assert!(info.is_some(), "expected PE info for {}", resolved.display());
            if let Some(root) = resolved.parent().and_then(|p| p.parent()).and_then(|p| p.parent()) {
                for rel in [r"cmd\git.exe", r"mingw64\bin\git.exe"] {
                    let p = root.join(rel);
                    if p.exists() {
                        let pe = crate::pe::info(&p);
                        eprintln!("sibling {} company={:?}", p.display(), pe.as_ref().and_then(|i| i.company.as_deref()));
                    }
                }
            }
        }
        forget("");
    }
}
