//! Git integration for the details view (per-file state column / colours) and the status bar
//! (branch, ahead/behind). Shells out to the user's `git` with `status --porcelain=v2 -z`
//! instead of linking libgit2: no extra binary size, and identical results to the command line
//! (ignore rules, submodules, sparse checkout, ...). Blocking: call off the UI thread.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use sha2::{Digest, Sha256};

use crate::git_program;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileState {
    Modified,
    Added,
    Deleted,
    Renamed,
    Untracked,
    Ignored,
    Conflicted,
}

impl FileState {
    /// Priority when folding several descendants into one folder state.
    fn rank(self) -> u8 {
        match self {
            FileState::Conflicted => 4,
            FileState::Modified | FileState::Added | FileState::Deleted | FileState::Renamed => 3,
            FileState::Untracked => 2,
            FileState::Ignored => 1,
        }
    }

    /// Short Turkish label for tooltips / a state column.
    pub fn label(self) -> &'static str {
        match self {
            FileState::Modified => "Değiştirildi",
            FileState::Added => "Eklendi",
            FileState::Deleted => "Silindi",
            FileState::Renamed => "Yeniden adlandırıldı",
            FileState::Untracked => "İzlenmiyor",
            FileState::Ignored => "Yoksayıldı",
            FileState::Conflicted => "Çakışma",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct GitStatus {
    /// Repository root the paths below are relative to.
    pub root: PathBuf,
    /// Current branch, or `HEAD (abc1234)` when detached.
    pub branch: String,
    pub ahead: u32,
    pub behind: u32,
    /// Repo-relative path -> state. Untracked / ignored folders appear as one entry for the
    /// whole folder (git collapses them), not per file.
    pub files: HashMap<PathBuf, FileState>,
    /// Derived: repo-relative folder -> aggregated state of tracked-or-untracked descendants
    /// (ignored descendants do not propagate). Built by [`GitStatus::reindex`].
    pub dirs: HashMap<PathBuf, FileState>,
}

impl GitStatus {
    /// Rebuilds [`dirs`](Self::dirs) from [`files`](Self::files). Call after editing `files`.
    pub fn reindex(&mut self) {
        let mut dirs: HashMap<PathBuf, FileState> = HashMap::new();
        for (p, &st) in &self.files {
            if st == FileState::Ignored {
                continue;
            }
            // Any change below a folder shows the folder as Modified; Untracked / Conflicted stay.
            let folded = match st {
                FileState::Conflicted => FileState::Conflicted,
                FileState::Untracked => FileState::Untracked,
                _ => FileState::Modified,
            };
            for a in p.ancestors().skip(1) {
                if a.as_os_str().is_empty() {
                    break;
                }
                dirs.entry(a.to_path_buf())
                    .and_modify(|cur| {
                        if folded.rank() > cur.rank() || (folded.rank() == cur.rank() && folded == FileState::Modified) {
                            *cur = folded;
                        }
                    })
                    .or_insert(folded);
            }
        }
        self.dirs = dirs;
    }

    /// True when nothing differs from HEAD (ignored files do not count).
    pub fn is_clean(&self) -> bool {
        self.files.values().all(|&s| s == FileState::Ignored)
    }
}

/// Walks up from `dir` looking for a `.git` entry (directory, or file for worktrees and
/// submodules). Pure filesystem check, cheap enough for every navigation.
pub fn repo_root(dir: &Path) -> Option<PathBuf> {
    dir.ancestors().find(|a| a.join(".git").exists()).map(Path::to_path_buf)
}

/// Settings in a repository's own config that make `git status` run a program: a file monitor, and clean / process filters (status
/// runs them to compare files), in its submodules too. A folder someone else made (a downloaded project) could start anything that way
/// just by being browsed; for the commands we run they are switched off.
///
/// The filters are asked of Git's own reading of the repository's config, not read from `.git/config` by us: a private security report
/// showed four ways past a reading of our own (a section name in capitals, `[FILTER "x"]`; a `.git` FILE pointing at the real folder;
/// filters in a file the config includes; a filter whose name holds `=`, which `-c` cannot name). A filter `-c` cannot switch off, or a
/// config that cannot be read, makes the command refuse to run (see [`REFUSE`]).
const MAX_CONFIG_READ: usize = 1024 * 1024;
const MAX_GIT_OUTPUT: usize = 16 * 1024 * 1024;
const GIT_CMD_TIMEOUT: Duration = Duration::from_secs(30);

/// Redacts `://user:password@` credentials from Git stderr or URLs before showing them in the UI.
pub fn redact_credentials(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while let Some(rel) = s[i..].find("://") {
        let scheme_end = i + rel + 3;
        out.push_str(&s[i..scheme_end]);
        let rest = &s[scheme_end..];
        let auth_end = rest
            .find(['/', '\\', ' ', '\t', '\r', '\n', char::from(39), '"', ')'])
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some(at) = authority.rfind('@') {
            let userinfo = &authority[..at];
            if let Some(colon) = userinfo.find(':') {
                out.push_str(&userinfo[..colon]);
                out.push_str(&authority[at..]);
            } else {
                out.push_str(authority);
            }
        } else {
            out.push_str(authority);
        }
        i = scheme_end + auth_end;
    }
    out.push_str(&s[i..]);
    out
}

fn read_capped_text(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    f.by_ref().take((MAX_CONFIG_READ + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > MAX_CONFIG_READ {
        buf.truncate(MAX_CONFIG_READ);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn is_unc_path(raw: &str) -> bool {
    let s = raw.trim().trim_matches('"');
    let s = s.trim_matches(char::from(39));
    if s.starts_with(r"\\") || s.starts_with("//") {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with(r"\\?\unc\") || lower.starts_with(r"\\.\unc\") || lower.starts_with("//?/unc/") || lower.starts_with("//./unc/") {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("file://") {
        return !rest.is_empty() && !rest.starts_with('/');
    }
    false
}

fn unquote_git_config_val(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    s.trim_matches(char::from(39)).to_string()
}

fn strip_ini_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if c == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && (c == '#' || c == ';') {
            return &line[..idx];
        }
    }
    line
}

fn scan_config_for_unc(path: &Path) -> Result<()> {
    let Ok(text) = read_capped_text(path) else {
        return Ok(());
    };
    let mut in_include_section = false;
    for line in text.lines() {
        let line = strip_ini_comment(line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim();
            let sec_name = sec.split([' ', '\t', '"']).next().unwrap_or("");
            in_include_section = sec_name.eq_ignore_ascii_case("include") || sec_name.eq_ignore_ascii_case("includeIf");
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let is_include_path = (in_include_section && key.eq_ignore_ascii_case("path"))
            || key.eq_ignore_ascii_case("include.path")
            || (key.to_ascii_lowercase().starts_with("includeif.") && key.to_ascii_lowercase().ends_with(".path"));
        if !is_include_path {
            continue;
        }
        let unquoted = unquote_git_config_val(val);
        if is_unc_path(val) || is_unc_path(&unquoted) {
            bail!("UNC yolu içeren Git yapılandırması reddedildi ({}): {}", path.display(), unquoted);
        }
    }
    Ok(())
}

fn resolve_gitdirs_fs(root: &Path) -> Result<Option<(PathBuf, PathBuf)>> {
    let dot_git = root.join(".git");
    let Ok(meta) = std::fs::symlink_metadata(&dot_git) else {
        return Ok(None);
    };
    let gitdir = if meta.is_dir() {
        dot_git
    } else if meta.is_file() {
        let content = read_capped_text(&dot_git)?;
        let Some(raw) = content.lines().find_map(|l| {
            let t = l.trim();
            t.get(..7)
                .filter(|p| p.eq_ignore_ascii_case("gitdir:"))
                .map(|_| t[7..].trim())
        }) else {
            return Ok(None);
        };
        if is_unc_path(raw) {
            bail!("UNC yolu içeren .git dosyası reddedildi ({}): {raw}", dot_git.display());
        }
        let p = Path::new(raw);
        if p.is_absolute() { p.to_path_buf() } else { root.join(p) }
    } else {
        return Ok(None);
    };

    let commondir_file = gitdir.join("commondir");
    let commondir = if commondir_file.is_file() {
        let raw = read_capped_text(&commondir_file)?;
        let rel = raw.trim();
        if is_unc_path(rel) {
            bail!("UNC yolu içeren commondir dosyası reddedildi ({}): {rel}", commondir_file.display());
        }
        let p = Path::new(rel);
        if p.is_absolute() { p.to_path_buf() } else { gitdir.join(p) }
    } else {
        gitdir.clone()
    };
    Ok(Some((gitdir, commondir)))
}

/// Scans `.git`, `<gitdir>/config`, `config.worktree`, `<commondir>/config`, and `objects/info/alternates`
/// for UNC paths (`\\`, `//`, `\\?\UNC\`) before running Git commands on `root`.
///
/// Trade-off: text-based INI scanning accepts rare false positives (e.g. unusual strings in `[include]`)
/// to fail closed against unintended SMB connections when `--includes` runs; exotic Git config escapes
/// or env-var-expanded UNC paths remain a known mitigation boundary.
pub fn check_unc_includes(root: &Path) -> Result<()> {
    let Some((gitdir, commondir)) = resolve_gitdirs_fs(root)? else {
        return Ok(());
    };
    for cfg in [gitdir.join("config"), gitdir.join("config.worktree"), commondir.join("config")] {
        if cfg.is_file() {
            scan_config_for_unc(&cfg)?;
        }
    }
    for alt in [gitdir.join("objects/info/alternates"), commondir.join("objects/info/alternates")] {
        if alt.is_file() {
            let Ok(text) = read_capped_text(&alt) else { continue };
            for line in text.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if is_unc_path(t) {
                    bail!("UNC yolu içeren alternates dosyası reddedildi ({}): {t}", alt.display());
                }
            }
        }
    }
    Ok(())
}

fn worktree_config_enabled(root: &Path) -> Option<bool> {
    let mut c = git_program::command();
    c.args(["-c", "core.fsmonitor=false", "config", "--local", "--bool", "--get", "extensions.worktreeConfig"])
        .current_dir(root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let out = output(&mut c).ok()?;
    if out.status.success() {
        return Some(String::from_utf8_lossy(&out.stdout).trim().eq_ignore_ascii_case("true"));
    }
    if out.status.code() == Some(1) && out.stdout.is_empty() {
        return Some(false);
    }
    None
}

fn neutralize_repo_programs(c: &mut Command, root: &Path) {
    c.args([
        "-c", "core.fsmonitor=false",
        "-c", "core.untrackedCache=false",
        "-c", "log.showSignature=false",
        "-c", "protocol.ext.allow=never",
    ]);
    // (a submodule's status is read by a Git run inside it, with ITS config)
    c.args(["-c", "status.submoduleSummary=false", "-c", "submodule.recurse=false", "-c", "diff.ignoreSubmodules=all"]);
    match repo_filters(root) {
        Some(names) => {
            for name in names {
                for key in ["clean", "smudge", "process"] {
                    c.args(["-c", &format!("filter.{name}.{key}=")]);
                }
                c.args(["-c", &format!("filter.{name}.required=false")]);
            }
        }
        None => {
            c.arg(REFUSE);
        }
    }
}

/// An option Git does not know: given before the command, Git stops at once with a usage error, before it reads the repository. What
/// a repository we cannot make safe gets instead of its command.
const REFUSE: &str = "--rustyfiles-refuses-this-repository";

/// The names of the filters the repository's own config (local + worktree when enabled, and what it includes) defines,
/// as Git reads them; `None` when one cannot be switched off by `-c` or the config cannot be read.
fn repo_filters(root: &Path) -> Option<Vec<String>> {
    if repo_root(root).is_none() && std::fs::symlink_metadata(root.join(".git")).is_err() {
        return Some(Vec::new());
    }
    check_unc_includes(root).ok()?;
    let wt_enabled = worktree_config_enabled(root)?;
    let mut all_names: Vec<String> = Vec::new();
    let scopes: &[&str] = if wt_enabled { &["--local", "--worktree"] } else { &["--local"] };
    for scope in scopes {
        let mut c = git_program::command();
        c.args(["-c", "core.fsmonitor=false", "config", scope, "--includes", "--list", "-z", "--name-only"])
            .current_dir(root)
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let out = output(&mut c).ok()?;
        if !out.status.success() && (out.status.code() != Some(1) || !out.stdout.is_empty()) {
            return None;
        }
        for name in filter_names(&String::from_utf8_lossy(&out.stdout))? {
            if !all_names.iter().any(|n| n == &name) {
                all_names.push(name);
            }
        }
    }
    Some(all_names)
}

/// The filter names among `git config --list -z --name-only`'s keys (`filter.<name>.<key>`, the name keeping its case and its dots).
/// `None` when a name cannot be given to `-c` safely.
fn filter_names(listed: &str) -> Option<Vec<String>> {
    let mut names: Vec<String> = Vec::new();
    for key in listed.split(['\0', '\n']).filter(|k| !k.is_empty()) {
        let Some(rest) = key.strip_prefix("filter.").or_else(|| key.get(..7).filter(|p| p.eq_ignore_ascii_case("filter.")).map(|_| &key[7..])) else {
            continue;
        };
        let Some((name, _var)) = rest.rsplit_once('.') else { continue };
        if name.is_empty() || name.contains('=') || name.chars().any(|ch| ch.is_control()) {
            return None;
        }
        if !names.iter().any(|n| n == name) {
            names.push(name.to_string());
        }
    }
    Some(names)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoInspection {
    pub canonical_root: PathBuf,
    pub inspect_hash: String,
    pub findings: Vec<String>,
}

impl RepoInspection {
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

static TRUSTED_REPOS: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

fn canonical_key(root: &Path) -> String {
    let canon = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    canon.to_string_lossy().to_ascii_lowercase()
}

pub fn set_trusted_repos(entries: &[(String, String)]) {
    let mut guard = TRUSTED_REPOS.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(HashMap::new);
    map.clear();
    for (root, hash) in entries {
        map.insert(canonical_key(Path::new(root)), hash.clone());
    }
}

pub fn trust_repo(root: &Path, inspect_hash: &str) {
    let key = canonical_key(root);
    let mut guard = TRUSTED_REPOS.lock().unwrap_or_else(|e| e.into_inner());
    guard.get_or_insert_with(HashMap::new).insert(key, inspect_hash.to_string());
}

pub fn is_repo_trusted(root: &Path, inspect_hash: &str) -> bool {
    let key = canonical_key(root);
    let guard = TRUSTED_REPOS.lock().unwrap_or_else(|e| e.into_inner());
    guard.as_ref().and_then(|m| m.get(&key)).is_some_and(|h| h == inspect_hash)
}

fn is_watched_program_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    if matches!(
        k.as_str(),
        "core.sshcommand"
            | "core.gitproxy"
            | "credential.helper"
            | "core.askpass"
            | "core.hookspath"
            | "gpg.program"
            | "uploadpack.packobjectshook"
    ) {
        return true;
    }
    let parts: Vec<&str> = k.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let (sec, var) = (parts[0], parts[parts.len() - 1]);
    matches!(
        (sec, var),
        ("remote", "proxy")
            | ("credential", "helper")
            | ("gpg", "program")
            | ("merge", "driver")
            | ("diff", "command")
            | ("diff", "textconv")
            | ("filter", "clean")
            | ("filter", "smudge")
            | ("filter", "process")
    )
}

const LFS_HOOK_NAMES: &[&str] = &["post-checkout", "post-commit", "post-merge", "pre-push"];
const HOOK_INSPECT_LIMIT: usize = 64 * 1024;

#[derive(Clone, Copy)]
enum HookHashKind {
    StandardLfs,
    Custom([u8; 32]),
}

fn is_safe_lfs_guard_msg(stmt: &str) -> bool {
    let s = stmt.trim();
    if s.contains('$') || s.contains('`') {
        return false;
    }
    let rest = s.strip_prefix(">&2").map(str::trim_start).unwrap_or(s);
    let after_cmd = if let Some(r) = rest.strip_prefix("printf") {
        r
    } else if let Some(r) = rest.strip_prefix("echo") {
        r
    } else {
        return false;
    };
    if !after_cmd.starts_with(char::is_whitespace) {
        return false;
    }
    let after_ws = after_cmd.trim_start();
    let msg = after_ws.strip_prefix(">&2").map(str::trim_start).unwrap_or(after_ws);
    let Some(inner) = msg.strip_prefix('"').and_then(|m| m.strip_suffix('"')) else {
        return false;
    };
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return false;
        }
    }
    !escaped
}

fn is_exit_stmt(s: &str) -> bool {
    if s == "exit" {
        return true;
    }
    s.strip_prefix("exit")
        .is_some_and(|rest| rest.starts_with(char::is_whitespace) && rest.trim().bytes().all(|b| b.is_ascii_digit()))
}

fn is_safe_lfs_guard_line(line: &str) -> bool {
    let line = line.trim();
    if !line.starts_with("command -v git-lfs") || line.contains('$') || line.contains('`') || line.contains("&&") {
        return false;
    }
    let mut segs = line.split(';');
    let Some(seg0) = segs.next() else {
        return false;
    };
    let rest0 = seg0.trim()["command -v git-lfs".len()..].trim();
    if !rest0.is_empty() {
        let (lhs, rhs) = match rest0.split_once("||") {
            Some((l, r)) => (l.trim(), Some(r.trim())),
            None => (rest0, None),
        };
        if !matches!(lhs, "" | ">/dev/null" | ">/dev/null 2>&1" | "> /dev/null 2>&1") {
            return false;
        }
        if let Some(r) = rhs {
            let r = r.strip_prefix('{').map(str::trim_start).unwrap_or(r);
            let r = r.strip_suffix('}').map(str::trim_end).unwrap_or(r);
            if !r.is_empty() && !is_safe_lfs_guard_msg(r) && !is_exit_stmt(r) {
                return false;
            }
        }
    }
    for seg in segs {
        let s = seg.trim().strip_suffix('}').map(str::trim_end).unwrap_or(seg.trim());
        if s.is_empty() || is_exit_stmt(s) || is_safe_lfs_guard_msg(s) {
            continue;
        }
        return false;
    }
    true
}

fn is_standard_lfs_hook(name: &str, bytes: &[u8]) -> bool {
    if !LFS_HOOK_NAMES.contains(&name) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let expected_exec = format!("git lfs {name} \"$@\"");
    let mut seen_guard = false;
    let mut seen_exec = false;
    let mut seen_shebang = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line == "#!/bin/sh" {
            if seen_shebang || seen_guard || seen_exec {
                return false;
            }
            seen_shebang = true;
            continue;
        }
        if line.starts_with("#!") {
            return false;
        }
        if line.starts_with('#') {
            continue;
        }
        if !seen_guard && is_safe_lfs_guard_line(line) {
            seen_guard = true;
            continue;
        }
        if !seen_exec && line == expected_exec {
            seen_exec = true;
            continue;
        }
        return false;
    }
    seen_guard && seen_exec
}

fn classify_hook_file(name: &str, path: &Path) -> HookHashKind {
    let Ok(mut file) = std::fs::File::open(path) else {
        return HookHashKind::Custom(Sha256::digest(b"UNREADABLE").into());
    };
    let mut buf = Vec::new();
    let Ok(n) = file.by_ref().take((HOOK_INSPECT_LIMIT + 1) as u64).read_to_end(&mut buf) else {
        return HookHashKind::Custom(Sha256::digest(b"UNREADABLE").into());
    };
    if n <= HOOK_INSPECT_LIMIT && is_standard_lfs_hook(name, &buf) {
        return HookHashKind::StandardLfs;
    }
    let mut hasher = Sha256::new();
    hasher.update(&buf);
    if n > HOOK_INSPECT_LIMIT {
        let mut chunk = [0u8; 8192];
        loop {
            match file.read(&mut chunk) {
                Ok(0) => break,
                Ok(k) => hasher.update(&chunk[..k]),
                Err(_) => {
                    hasher.update(b"UNREADABLE");
                    break;
                }
            }
        }
    }
    HookHashKind::Custom(hasher.finalize().into())
}

pub fn inspect_repo_programs(root: &Path) -> Result<RepoInspection> {
    check_unc_includes(root)?;
    let wt_enabled = worktree_config_enabled(root).ok_or_else(|| anyhow::anyhow!("extensions.worktreeConfig okunamadı"))?;
    let scopes: &[&str] = if wt_enabled { &["--local", "--worktree"] } else { &["--local"] };

    let mut config_findings: BTreeSet<(String, String)> = BTreeSet::new();
    let mut hooks_path_val: Option<String> = None;

    for scope in scopes {
        let mut c = git_program::command();
        c.args(["-c", "core.fsmonitor=false", "config", scope, "--includes", "--list", "-z"])
            .current_dir(root)
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let out = output(&mut c).map_err(spawn_err)?;
        if !out.status.success() && (out.status.code() != Some(1) || !out.stdout.is_empty()) {
            bail!("Depo yapılandırması okunamadı");
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for entry in text.split(char::from(0)).filter(|e| !e.is_empty()) {
            let (key, val) = entry.split_once(char::from(10)).unwrap_or((entry, ""));
            if is_watched_program_key(key) {
                if key.eq_ignore_ascii_case("core.hookspath") {
                    hooks_path_val = Some(val.to_string());
                }
                config_findings.insert((key.to_string(), val.to_string()));
            }
        }
    }

    let mut hook_names: Vec<String> = Vec::new();
    let mut hook_hashes: BTreeMap<String, HookHashKind> = BTreeMap::new();
    let mut findings: Vec<String> = config_findings
        .iter()
        .map(|(k, v)| if v.is_empty() { k.clone() } else { format!("{k} = {v}") })
        .collect();

    if let Some((_gitdir, commondir)) = resolve_gitdirs_fs(root)? {
        let hooks_dir = match hooks_path_val.as_deref() {
            Some(hp) => {
                let p = Path::new(hp);
                if p.is_absolute() {
                    Some(p.to_path_buf())
                } else {
                    findings.push(format!("core.hooksPath (relative): {hp}"));
                    None
                }
            }
            None => Some(commondir.join("hooks")),
        };
        if let Some(dir) = hooks_dir
            && let Ok(entries) = std::fs::read_dir(&dir)
        {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.to_ascii_lowercase().ends_with(".sample") {
                    continue;
                }
                let Ok(meta) = ent.metadata() else { continue };
                if meta.is_dir() {
                    continue;
                }
                let kind = classify_hook_file(&name, &ent.path());
                hook_names.push(name.clone());
                hook_hashes.insert(name, kind);
            }
        }
    }
    hook_names.sort();
    for name in &hook_names {
        findings.push(format!("hook: {name}"));
    }

    let has_lfs_filter = config_findings
        .iter()
        .any(|(k, _)| k.to_ascii_lowercase().starts_with("filter.lfs."));
    if has_lfs_filter {
        for &lfs_name in LFS_HOOK_NAMES {
            hook_hashes.entry(lfs_name.to_string()).or_insert(HookHashKind::StandardLfs);
        }
    }

    let mut hasher = Sha256::new();
    for (k, v) in &config_findings {
        hasher.update(b"C:");
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
        hasher.update(b"\0");
    }
    if let Some(hp) = &hooks_path_val {
        hasher.update(b"HP:");
        hasher.update(hp.as_bytes());
        hasher.update(b"\0");
    }
    for (name, kind) in &hook_hashes {
        match kind {
            HookHashKind::StandardLfs => {
                hasher.update(b"HLFS:");
                hasher.update(name.as_bytes());
                hasher.update(b"\0");
            }
            HookHashKind::Custom(digest) => {
                hasher.update(b"H:");
                hasher.update(name.as_bytes());
                hasher.update(b":");
                hasher.update(digest);
                hasher.update(b"\0");
            }
        }
    }
    let inspect_hash = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>();
    let canonical_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    Ok(RepoInspection { canonical_root, inspect_hash, findings })
}

/// A Git command (the program is the one chosen in Settings). Run it with [`output`] or [`spawn`].
fn git_cmd(root: &Path) -> Result<Command> {
    check_unc_includes(root)?;
    let mut c = git_program::command();
    neutralize_repo_programs(&mut c, root);
    c.arg("--no-optional-locks")
        .current_dir(root)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    Ok(c)
}

/// Active Git command: verifies `inspect_repo_programs(root)` is clean or trusted, keeps `log.showSignature=false`
/// and transport blocking (`protocol.ext.allow=never`), and allows configured `filter.*` (such as Git LFS).
fn git_cmd_active(root: &Path) -> Result<Command> {
    let insp = inspect_repo_programs(root)?;
    if !insp.is_clean() && !is_repo_trusted(&insp.canonical_root, &insp.inspect_hash) {
        bail!(
            "Bu depodaki programlar/kancalar henüz güvenilir olarak onaylanmadı (hash={}, findings={})",
            insp.inspect_hash,
            insp.findings.len()
        );
    }
    let mut c = git_program::command();
    c.args(["-c", "log.showSignature=false", "-c", "protocol.ext.allow=never", "--no-optional-locks"])
        .current_dir(root)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    Ok(c)
}

fn read_pipe_capped(mut pipe: impl Read) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = pipe.by_ref().take((MAX_GIT_OUTPUT + 1) as u64).read_to_end(&mut buf);
    if buf.len() > MAX_GIT_OUTPUT {
        buf.truncate(MAX_GIT_OUTPUT);
    }
    buf
}

fn output(c: &mut Command) -> std::io::Result<Output> {
    git_program::check(c)?;
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn()?;
    let out_pipe = child.stdout.take().expect("stdout piped");
    let err_pipe = child.stderr.take().expect("stderr piped");
    let out_t = std::thread::spawn(move || read_pipe_capped(out_pipe));
    let err_t = std::thread::spawn(move || read_pipe_capped(err_pipe));

    let deadline = Instant::now() + GIT_CMD_TIMEOUT;
    let status = loop {
        match child.try_wait()? {
            Some(s) => break s,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_t.join();
                let _ = err_t.join();
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "git command timed out"));
            }
            None => std::thread::sleep(Duration::from_millis(15)),
        }
    };
    let stdout = out_t.join().unwrap_or_default();
    let stderr = err_t.join().unwrap_or_default();
    Ok(Output { status, stdout, stderr })
}

fn spawn(c: &mut Command) -> std::io::Result<Child> {
    git_program::check(c)?;
    c.spawn()
}

/// Runs `git status` for the repository at `repo_root` (use [`repo_root`] to find it).
/// Errors when git is not installed or the command fails.
pub fn status(repo_root: &Path) -> Result<GitStatus> {
    let out = run_git(
        repo_root,
        &["status", "--porcelain=v2", "--branch", "-z", "--untracked-files=normal", "--ignored=traditional", "--ignore-submodules=all"],
    )?;
    if !out.status.success() {
        bail!("git status başarısız: {}", redact_credentials(String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(parse_porcelain_v2(repo_root, &out.stdout))
}

fn map_xy(kind: char, x: char, y: char) -> FileState {
    if kind == '2' {
        FileState::Renamed
    } else if x == 'D' || y == 'D' {
        FileState::Deleted
    } else if x == 'A' || y == 'A' {
        FileState::Added
    } else {
        FileState::Modified
    }
}

/// Parses `git status --porcelain=v2 --branch -z` output. Tolerant: unknown or malformed
/// records are skipped.
pub fn parse_porcelain_v2(root: &Path, raw: &[u8]) -> GitStatus {
    let text = String::from_utf8_lossy(raw);
    let mut st = GitStatus { root: root.to_path_buf(), ..Default::default() };
    let mut oid = String::new();
    let mut recs = text.split('\0');
    while let Some(rec) = recs.next() {
        if rec.is_empty() {
            continue;
        }
        if let Some(h) = rec.strip_prefix("# ") {
            if let Some(v) = h.strip_prefix("branch.oid ") {
                oid = v.to_string();
            } else if let Some(v) = h.strip_prefix("branch.head ") {
                st.branch = v.to_string();
            } else if let Some(v) = h.strip_prefix("branch.ab ") {
                for tok in v.split_whitespace() {
                    if let Some(n) = tok.strip_prefix('+') {
                        st.ahead = n.parse().unwrap_or(0);
                    } else if let Some(n) = tok.strip_prefix('-') {
                        st.behind = n.parse().unwrap_or(0);
                    }
                }
            }
            continue;
        }
        let mut chars = rec.chars();
        let kind = chars.next().unwrap_or(' ');
        let (state, path) = match kind {
            '1' => {
                // 1 XY sub mH mI mW hH hI path  (path may contain spaces => splitn(9))
                let f: Vec<&str> = rec.splitn(9, ' ').collect();
                if f.len() < 9 {
                    continue;
                }
                let mut xy = f[1].chars();
                (map_xy('1', xy.next().unwrap_or('.'), xy.next().unwrap_or('.')), f[8])
            }
            '2' => {
                // 2 XY sub mH mI mW hH hI Xscore path \0 origPath
                let f: Vec<&str> = rec.splitn(10, ' ').collect();
                let _orig = recs.next(); // consumed: the old path is not a separate record
                if f.len() < 10 {
                    continue;
                }
                (FileState::Renamed, f[9])
            }
            'u' => {
                // u XY sub m1 m2 m3 mW h1 h2 h3 path
                let f: Vec<&str> = rec.splitn(11, ' ').collect();
                if f.len() < 11 {
                    continue;
                }
                (FileState::Conflicted, f[10])
            }
            '?' => match rec.get(2..) {
                Some(p) => (FileState::Untracked, p),
                None => continue,
            },
            '!' => match rec.get(2..) {
                Some(p) => (FileState::Ignored, p),
                None => continue,
            },
            _ => continue,
        };
        let p = path.trim_end_matches('/');
        if !p.is_empty() {
            st.files.insert(PathBuf::from(p), state);
        }
    }
    if st.branch == "(detached)" {
        let short: String = oid.chars().take(7).collect();
        st.branch = if short.is_empty() { "HEAD".into() } else { format!("HEAD ({short})") };
    }
    st.reindex();
    st
}

/// `path` relative to `root`, comparing components case-insensitively (Windows).
fn rel_to(root: &Path, path: &Path) -> Option<PathBuf> {
    let mut rc = root.components();
    let mut pc = path.components();
    loop {
        match (rc.next(), pc.next()) {
            (None, rest) => {
                let mut out = PathBuf::new();
                if let Some(c) = rest {
                    out.push(c.as_os_str());
                }
                out.extend(pc.map(|c| c.as_os_str()));
                return Some(out);
            }
            (Some(a), Some(b)) if a.as_os_str().eq_ignore_ascii_case(b.as_os_str()) => {}
            _ => return None,
        }
    }
}

/// State of the entry `name` inside the listed folder `dir` (absolute path inside the repo).
/// Files report their own state. Folders report the aggregate of their descendants (any
/// changed descendant -> `Modified`, conflict wins, then `Untracked`); a folder inside an
/// untracked or ignored folder inherits that state. `None` = clean / not in the repo.
pub fn state_for_child(status: &GitStatus, dir: &Path, name: &str) -> Option<FileState> {
    let child = rel_to(&status.root, dir)?.join(name);
    if let Some(&s) = status.files.get(&child) {
        return Some(s);
    }
    // Inside a collapsed untracked / ignored folder?
    for a in child.ancestors().skip(1) {
        if a.as_os_str().is_empty() {
            break;
        }
        if let Some(&s @ (FileState::Untracked | FileState::Ignored)) = status.files.get(a) {
            return Some(s);
        }
    }
    status.dirs.get(&child).copied()
}

/// The different states the direct children of `dir` show (what [`state_for_child`] answers for them), found from the status
/// alone and not child by child: for a list that wants to know what its status column will hold. Empty: every child is clean, or
/// `dir` is not in the repository.
pub fn states_in(status: &GitStatus, dir: &Path) -> Vec<FileState> {
    let Some(rel) = rel_to(&status.root, dir) else { return Vec::new() };
    let mut out: Vec<FileState> = Vec::new();
    let mut add = |s: FileState| {
        if !out.contains(&s) {
            out.push(s);
        }
    };
    // the folder is, or lies inside, an untracked or ignored folder: every child inherits that
    for a in rel.ancestors().take_while(|a| !a.as_os_str().is_empty()) {
        if let Some(&s @ (FileState::Untracked | FileState::Ignored)) = status.files.get(a) {
            add(s);
        }
    }
    for (p, s) in status.files.iter().chain(status.dirs.iter()) {
        if p.parent() == Some(rel.as_path()) {
            add(*s);
        }
    }
    out
}

#[cfg(test)]
mod states_in_tests {
    use std::path::{Path, PathBuf};

    use super::{FileState, GitStatus, state_for_child, states_in};

    fn status() -> GitStatus {
        let mut st = GitStatus { root: PathBuf::from(r"C:\repo"), ..Default::default() };
        for (p, s) in [
            (r"src\a.rs", FileState::Modified),
            (r"src\deep\b.rs", FileState::Added),
            ("notes", FileState::Untracked),
            ("top.txt", FileState::Deleted),
            (r"docs\x.md", FileState::Modified),
        ] {
            st.files.insert(PathBuf::from(p), s);
        }
        st.reindex();
        st
    }

    #[test]
    fn the_states_a_folders_children_show() {
        let st = status();
        let mut root = states_in(&st, Path::new(r"C:\repo"));
        root.sort_by_key(|s| format!("{s:?}"));
        // top.txt deleted, notes untracked, src and docs changed inside
        assert_eq!(root, [FileState::Deleted, FileState::Modified, FileState::Untracked]);
        let src = states_in(&st, Path::new(r"C:\repo\src"));
        assert!(src.contains(&FileState::Modified), "a.rs, and the folder deep by what is in it");
        assert_eq!(src.len(), src.iter().collect::<std::collections::HashSet<_>>().len(), "each state once");
        for name in ["a.rs", "deep", "clean.rs"] {
            if let Some(s) = state_for_child(&st, Path::new(r"C:\repo\src"), name) {
                assert!(src.contains(&s), "{name}: what a row shows is among the states measured");
            }
        }
    }

    #[test]
    fn inside_an_untracked_folder_every_child_is_untracked_and_a_clean_folder_has_none() {
        let st = status();
        assert_eq!(states_in(&st, Path::new(r"C:\repo\notes")), [FileState::Untracked]);
        assert_eq!(states_in(&st, Path::new(r"C:\repo\notes\sub")), [FileState::Untracked]);
        assert_eq!(state_for_child(&st, Path::new(r"C:\repo\notes\sub"), "f.txt"), Some(FileState::Untracked));
        assert!(states_in(&st, Path::new(r"C:\repo\src\deep\none")).is_empty());
        assert!(states_in(&st, Path::new(r"D:\elsewhere")).is_empty(), "not in the repository");
    }
}

// ---------------------------------------------------------------------------------------------
// Branches, checkout, network operations, last commit. All blocking: call off the UI thread.
// ---------------------------------------------------------------------------------------------

fn spawn_err(e: std::io::Error) -> anyhow::Error {
    if e.kind() == std::io::ErrorKind::NotFound && git_program::is_chosen() {
        anyhow::anyhow!("Ayarlarda seçilen Git programı bulunamadı")
    } else if e.kind() == std::io::ErrorKind::NotFound {
        anyhow::anyhow!("Git bulunamadı (kurulu değil ya da PATH'te yok)")
    } else {
        anyhow::Error::new(e).context("git çalıştırılamadı")
    }
}

/// Runs git and returns the raw output (even on a non-zero exit).
fn run_git(root: &Path, args: &[&str]) -> Result<Output> {
    let mut c = git_cmd(root)?;
    output(c.args(args)).map_err(spawn_err)
}

fn run_git_active(root: &Path, args: &[&str]) -> Result<Output> {
    let mut c = git_cmd_active(root)?;
    output(c.args(args)).map_err(spawn_err)
}

/// Runs git and returns stdout; on failure bails with `what: <stderr>`.
fn git_text(root: &Path, args: &[&str], what: &str) -> Result<String> {
    text_of(run_git(root, args)?, what)
}

fn git_text_active(root: &Path, args: &[&str], what: &str) -> Result<String> {
    text_of(run_git_active(root, args)?, what)
}

/// What git printed; on failure bails with `what: <stderr>`.
fn text_of(out: Output, what: &str) -> Result<String> {
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let err = if err.trim().is_empty() { String::from_utf8_lossy(&out.stdout) } else { err };
        bail!("{what}: {}", redact_credentials(err.trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// A local or remote-tracking branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Branch {
    /// `main` for local branches, `origin/main` for remote-tracking ones.
    pub name: String,
    pub is_remote: bool,
    /// The currently checked-out branch.
    pub is_head: bool,
    /// Short name of the upstream (`origin/main`), local branches only.
    pub upstream: Option<String>,
    pub ahead: u32,
    pub behind: u32,
}

/// Lists local branches (HEAD first, then by name) followed by remote-tracking branches
/// (by name). Symbolic `origin/HEAD` refs are skipped.
pub fn branches(root: &Path) -> Result<Vec<Branch>> {
    let text = git_text(
        root,
        &[
            "for-each-ref",
            "--format=%(HEAD)%00%(refname)%00%(upstream:short)%00%(upstream:track,nobracket)",
            "refs/heads",
            "refs/remotes",
        ],
        "Dallar listelenemedi",
    )?;
    let mut local = Vec::new();
    let mut remote = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\0').collect();
        if f.len() < 4 {
            continue;
        }
        let (is_head, refname, upstream, track) = (f[0].trim() == "*", f[1], f[2], f[3]);
        if let Some(n) = refname.strip_prefix("refs/heads/") {
            let (mut ahead, mut behind) = (0, 0);
            for part in track.split(',') {
                let part = part.trim();
                if let Some(v) = part.strip_prefix("ahead ") {
                    ahead = v.trim().parse().unwrap_or(0);
                } else if let Some(v) = part.strip_prefix("behind ") {
                    behind = v.trim().parse().unwrap_or(0);
                }
            }
            local.push(Branch {
                name: n.to_string(),
                is_remote: false,
                is_head,
                upstream: (!upstream.is_empty()).then(|| upstream.to_string()),
                ahead,
                behind,
            });
        } else if let Some(n) = refname.strip_prefix("refs/remotes/") {
            if n.ends_with("/HEAD") || !n.contains('/') {
                continue;
            }
            remote.push(Branch { name: n.to_string(), is_remote: true, is_head: false, upstream: None, ahead: 0, behind: 0 });
        }
    }
    local.sort_by(|a, b| b.is_head.cmp(&a.is_head).then_with(|| a.name.cmp(&b.name)));
    remote.sort_by(|a, b| a.name.cmp(&b.name));
    local.extend(remote);
    Ok(local)
}

/// What to do with uncommitted changes when switching branches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckoutMode {
    /// Plain switch; fails when local changes would be overwritten.
    Normal,
    /// Stash (including untracked files), switch, then pop the stash.
    Stash,
    /// `--force`: throw away conflicting local changes.
    Discard,
}

enum Target {
    Local(String),
    /// Remote-tracking ref (`origin/foo`) without a local branch yet: create and track.
    Track(String),
}

fn ref_exists(root: &Path, full_ref: &str) -> bool {
    run_git(root, &["show-ref", "--verify", "--quiet", full_ref]).map(|o| o.status.success()).unwrap_or(false)
}

fn resolve_target(root: &Path, branch: &str) -> Result<Target> {
    if branch.starts_with('-') || branch.is_empty() {
        bail!("Geçersiz dal adı: {branch}");
    }
    if ref_exists(root, &format!("refs/heads/{branch}")) {
        return Ok(Target::Local(branch.to_string()));
    }
    if ref_exists(root, &format!("refs/remotes/{branch}")) {
        let local = branch.split_once('/').map(|(_, n)| n).unwrap_or(branch);
        if ref_exists(root, &format!("refs/heads/{local}")) {
            return Ok(Target::Local(local.to_string()));
        }
        return Ok(Target::Track(branch.to_string()));
    }
    bail!("Dal bulunamadı: {branch}")
}

fn switch_to(root: &Path, target: &Target, force: bool) -> Result<()> {
    let mut args: Vec<&str> = vec!["switch"];
    if force {
        args.push("--force");
    }
    match target {
        Target::Local(n) => {
            if n.starts_with('-') {
                bail!("Geçersiz dal adı: {n}");
            }
            args.extend(["--", n]);
        }
        Target::Track(r) => {
            if r.starts_with('-') {
                bail!("Geçersiz dal adı: {r}");
            }
            args.extend(["--track", "--", r]);
        }
    }
    let out = run_git_active(root, &args)?;
    if out.status.success() {
        return Ok(());
    }
    let raw_err = String::from_utf8_lossy(&out.stderr);
    let err = redact_credentials(raw_err.trim());
    if err.contains("overwritten") || err.contains("would be lost") {
        bail!("Dal değiştirilemedi: yerel değişiklikler çakışıyor. Değişiklikleri saklayın ya da atın.\n{err}");
    }
    bail!("Dal değiştirilemedi: {err}")
}

/// Switches to `branch`. A remote-tracking name (`origin/foo`) creates and tracks local `foo`
/// (or just switches to it when it already exists).
pub fn checkout(root: &Path, branch: &str, mode: CheckoutMode) -> Result<()> {
    let target = resolve_target(root, branch)?;
    match mode {
        CheckoutMode::Normal => switch_to(root, &target, false),
        CheckoutMode::Discard => switch_to(root, &target, true),
        CheckoutMode::Stash => {
            let dirty = !git_text(root, &["status", "--porcelain"], "git status başarısız")?.trim().is_empty();
            if dirty {
                git_text_active(
                    root,
                    &["stash", "push", "--include-untracked", "-m", "rustyfiles checkout"],
                    "Değişiklikler stash'e alınamadı",
                )?;
            }
            if let Err(e) = switch_to(root, &target, false) {
                if dirty {
                    let _ = run_git_active(root, &["stash", "pop"]);
                }
                return Err(e);
            }
            if dirty {
                git_text_active(
                    root,
                    &["stash", "pop"],
                    "Dal değiştirildi ama saklanan değişiklikler geri uygulanamadı (git stash listesinde duruyor)",
                )?;
            }
            Ok(())
        }
    }
}

/// Local check mirroring `git check-ref-format --branch` (without spawning git).
pub fn is_valid_branch_name(name: &str) -> bool {
    if name.is_empty() || name == "@" || name.starts_with('-') || name.starts_with('/') {
        return false;
    }
    if name.ends_with('/') || name.ends_with(".lock") || name.ends_with('.') {
        return false;
    }
    if name.contains("..") || name.contains("@{") || name.contains("//") {
        return false;
    }
    if name.chars().any(|c| c.is_whitespace() || c.is_control() || "~^:?*[\\".contains(c)) {
        return false;
    }
    name.split('/').all(|c| !c.starts_with('.') && !c.ends_with(".lock"))
}

/// Creates branch `name` (from `from`, default HEAD); optionally switches to it.
pub fn create_branch(root: &Path, name: &str, from: Option<&str>, checkout: bool) -> Result<()> {
    if !is_valid_branch_name(name) {
        bail!("Geçersiz dal adı: {name}");
    }
    if let Some(f) = from
        && (f.is_empty() || f.starts_with('-'))
    {
        bail!("Geçersiz başlangıç noktası: {f}");
    }
    let mut args: Vec<&str> = if checkout { vec!["switch", "-c", name] } else { vec!["branch", name] };
    if let Some(f) = from {
        args.push(f);
    }
    git_text(root, &args, "Dal oluşturulamadı").map(|_| ())
}

/// Deletes a local branch (`force` = `-D`, allows unmerged branches).
pub fn delete_branch(root: &Path, name: &str, force: bool) -> Result<()> {
    if name.is_empty() || name.starts_with('-') {
        bail!("Geçersiz dal adı: {name}");
    }
    let flag = if force { "-D" } else { "-d" };
    git_text(root, &["branch", flag, name], "Dal silinemedi").map(|_| ())
}

fn flush_line(cur: &mut Vec<u8>, kept: &mut Vec<String>, cb: &mut dyn FnMut(&str)) {
    if cur.is_empty() {
        return;
    }
    let line = redact_credentials(String::from_utf8_lossy(cur).trim());
    cur.clear();
    if line.is_empty() {
        return;
    }
    cb(&line);
    if !is_progress_line(&line) {
        if kept.len() >= 64 {
            kept.remove(0);
        }
        kept.push(line);
    }
}

fn is_progress_line(line: &str) -> bool {
    let l = line.strip_prefix("remote: ").unwrap_or(line);
    l.contains('%')
        && ["Receiving objects", "Resolving deltas", "Counting objects", "Compressing objects", "Writing objects", "Enumerating objects", "Updating files"]
            .iter()
            .any(|p| l.starts_with(p))
}

/// Runs `cmd`, feeding every stderr line (split on `\r` and `\n`, so progress updates arrive
/// live) to `on_progress`. On failure the error carries the last meaningful output lines.
fn run_streaming(mut cmd: Command, what: &str, on_progress: &mut dyn FnMut(&str)) -> Result<()> {
    use std::io::Read;
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = spawn(&mut cmd).map_err(spawn_err)?;
    let mut stdout = child.stdout.take().expect("stdout piped");
    let out_thread = std::thread::spawn(move || read_pipe_capped(stdout));
    let mut stderr = child.stderr.take().expect("stderr piped");
    let mut kept: Vec<String> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stderr.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                for &b in &buf[..n] {
                    if b == b'\r' || b == b'\n' {
                        flush_line(&mut cur, &mut kept, on_progress);
                    } else if cur.len() < 64 * 1024 {
                        cur.push(b);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    flush_line(&mut cur, &mut kept, on_progress);
    let status = child.wait().map_err(spawn_err)?;
    let out_bytes = out_thread.join().unwrap_or_default();
    if status.success() {
        return Ok(());
    }
    let tail = |lines: Vec<String>| -> String {
        let skip = lines.len().saturating_sub(6);
        lines[skip..].join("\n")
    };
    let mut msg = tail(kept);
    if msg.is_empty() {
        let stdout_lines: Vec<String> =
            String::from_utf8_lossy(&out_bytes).lines().map(str::trim).filter(|l| !l.is_empty()).map(redact_credentials).collect();
        msg = tail(stdout_lines);
    }
    if msg.is_empty() {
        msg = format!("çıkış kodu {}", status.code().unwrap_or(-1));
    }
    bail!("{what} başarısız: {}", redact_credentials(&msg))
}

fn remotes(root: &Path) -> Result<Vec<String>> {
    const FAILED: &str = "Uzak depolar okunamadı";
    // (wslgit puts what `git remote` prints, which is the repository's own text, through a shell: see `git_program`)
    if git_program::may_use_shell() {
        let keys = git_text(root, &["config", "-z", "--name-only", "--list"], FAILED)?;
        return Ok(remotes_in_config(&keys));
    }
    let t = git_text(root, &["remote"], FAILED)?;
    Ok(t.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect())
}

/// The remotes that have an address, by name, out of `git config -z --name-only --list`.
fn remotes_in_config(keys: &str) -> Vec<String> {
    let names = keys.split('\0').filter_map(|k| k.strip_prefix("remote.")?.strip_suffix(".url")).filter(|n| !n.is_empty());
    let names: std::collections::BTreeSet<String> = names.map(String::from).collect();
    names.into_iter().collect()
}

fn require_remote(root: &Path) -> Result<Vec<String>> {
    let r = remotes(root)?;
    if r.is_empty() {
        bail!("Uzak depo tanımlı değil");
    }
    Ok(r)
}

fn current_branch(root: &Path) -> Option<String> {
    let out = run_git(root, &["symbolic-ref", "--short", "-q", "HEAD"]).ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !s.is_empty()).then_some(s)
}

fn upstream_of(root: &Path, branch: &str) -> Option<String> {
    let out = run_git(root, &["for-each-ref", "--format=%(upstream:short)", &format!("refs/heads/{branch}")]).ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Checks whether a remote URL is safe to pass to `git clone` / `git remote` (blocks transport helpers like
/// `ext::`, `fd::`, `xyz::`, option injection, control chars, and `ssh://`/`git://` hosts starting with `-`).
pub fn is_safe_remote_url(url: &str) -> bool {
    let url = url.trim();
    if url.is_empty() || url.starts_with(char::from(45)) || url.chars().any(|c| c.is_control()) {
        return false;
    }
    let before_slash = url.split(char::from(47)).next().unwrap_or(url);
    if before_slash.contains("::") {
        return false;
    }
    if let Some((scheme, rest)) = url.split_once("://") {
        let sl = scheme.to_ascii_lowercase();
        if !matches!(sl.as_str(), "https" | "http" | "ssh" | "git" | "file") {
            return false;
        }
        if rest.is_empty() {
            return false;
        }
        if sl == "file" {
            return true;
        }
        let authority = rest.split([char::from(47), char::from(63), char::from(35)]).next().unwrap_or("");
        if authority.is_empty() || authority.starts_with(char::from(45)) {
            return false;
        }
        if sl == "ssh" || sl == "git" {
            let host = authority.rsplit_once(char::from(64)).map(|(_, h)| h).unwrap_or(authority);
            if host.is_empty() || host.starts_with(char::from(45)) {
                return false;
            }
        }
        return true;
    }
    let b = url.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b":"[0] && (b[2] == b"\\"[0] || b[2] == b"/"[0]) {
        return true;
    }
    if let Some(colon) = url.find(char::from(58)) {
        let first_sep = url.find([char::from(47), char::from(92)]).unwrap_or(usize::MAX);
        if colon < first_sep {
            let (left, path) = url.split_at(colon);
            let path = &path[1..];
            if path.is_empty() {
                return false;
            }
            let host = left.rsplit_once(char::from(64)).map(|(_, h)| h).unwrap_or(left);
            return !host.is_empty() && !host.starts_with(char::from(45));
        }
    }
    true
}

/// `git fetch --all --prune` with live progress lines.
pub fn fetch(root: &Path, on_progress: &mut dyn FnMut(&str)) -> Result<()> {
    require_remote(root)?;
    let mut c = git_cmd_active(root)?;
    c.args(["fetch", "--all", "--prune", "--progress"]);
    run_streaming(c, "git fetch", on_progress)
}

/// `git pull --no-edit` (merge strategy unless the user configured `pull.rebase`).
pub fn pull(root: &Path, on_progress: &mut dyn FnMut(&str)) -> Result<()> {
    require_remote(root)?;
    let Some(branch) = current_branch(root) else {
        bail!("Ayrık HEAD durumunda çekme yapılamaz");
    };
    if upstream_of(root, &branch).is_none() {
        bail!("'{branch}' dalının izlediği bir uzak dal yok");
    }
    let has_rebase_cfg = run_git(root, &["config", "--get", "pull.rebase"]).map(|o| o.status.success()).unwrap_or(false);
    let mut c = git_cmd_active(root)?;
    if !has_rebase_cfg {
        c.args(["-c", "pull.rebase=false"]);
    }
    c.args(["pull", "--no-edit", "--progress"]);
    run_streaming(c, "git pull", on_progress)
}

/// `git push`; a branch without upstream is pushed with `-u <remote> <branch>`
/// (`origin` when present, otherwise the first remote).
pub fn push(root: &Path, on_progress: &mut dyn FnMut(&str)) -> Result<()> {
    let remotes = require_remote(root)?;
    let Some(branch) = current_branch(root) else {
        bail!("Ayrık HEAD durumunda gönderilemez");
    };
    if branch.starts_with(char::from(45)) {
        bail!("Geçersiz dal adı: {branch}");
    }
    let mut c = git_cmd_active(root)?;
    c.args(["push", "--progress"]);
    if upstream_of(root, &branch).is_none() {
        let remote = remotes.iter().find(|r| *r == "origin").unwrap_or(&remotes[0]);
        if remote.starts_with(char::from(45)) {
            bail!("Geçersiz uzak depo adı: {remote}");
        }
        let refspec = format!("refs/heads/{branch}:refs/heads/{branch}");
        c.args(["-u", "--", remote, &refspec]);
    }
    run_streaming(c, "git push", on_progress)
}

/// Pull (when the branch has an upstream) then push.
pub fn sync(root: &Path, on_progress: &mut dyn FnMut(&str)) -> Result<()> {
    require_remote(root)?;
    if let Some(b) = current_branch(root)
        && upstream_of(root, &b).is_some()
    {
        pull(root, on_progress)?;
    }
    push(root, on_progress)
}

/// URL of `origin` (or the first remote); `None` when there is no remote.
pub fn remote_url(root: &Path) -> Option<String> {
    let r = remotes(root).ok()?;
    let name = r.iter().find(|n| *n == "origin").or_else(|| r.first())?;
    if name.starts_with(char::from(45)) {
        return None;
    }
    let out = if git_program::may_use_shell() {
        run_git(root, &["config", "--get", &format!("remote.{name}.url")])
    } else {
        run_git(root, &["remote", "get-url", "--", name])
    };
    let out = out.ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !s.is_empty()).then_some(s)
}

/// Points `origin` at `url` (adds it, or changes its address).
pub fn connect_remote(root: &Path, url: &str) -> Result<()> {
    let url = url.trim();
    if url.is_empty() {
        bail!("Depo adresi boş");
    }
    if !is_safe_remote_url(url) {
        bail!("Depo adresi geçersiz");
    }
    let verb = if remotes(root)?.iter().any(|r| r == "origin") { "set-url" } else { "add" };
    git_text(root, &["remote", verb, "--", "origin", url], "Uzak depo bağlanamadı").map(|_| ())
}

/// Whether there is anything to commit (changed, added, deleted or untracked files).
pub fn has_changes(root: &Path) -> bool {
    git_text(root, &["status", "--porcelain"], "").is_ok_and(|t| !t.trim().is_empty())
}

/// Stages everything and commits it with `message`.
pub fn commit_all(root: &Path, message: &str) -> Result<()> {
    let message = message.trim();
    if message.is_empty() {
        bail!("Kayıt açıklaması boş");
    }
    if !has_changes(root) {
        bail!("Kaydedilecek değişiklik yok");
    }
    git_text_active(root, &["add", "-A"], "Değişiklikler eklenemedi")?;
    const FAILED: &str = "Kaydedilemedi";
    if !git_program::is_chosen() {
        return git_text_active(root, &["commit", "-q", "-m", message], FAILED).map(|_| ());
    }
    // A chosen program is handed the message on its input: as an argument it may meet a shell (see `git_program`).
    let mut c = git_cmd_active(root)?;
    c.args(["commit", "-q", "-F", "-"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = spawn(&mut c).map_err(spawn_err)?;
    let mut stdin = child.stdin.take().expect("stdin piped");
    let text = message.to_string();
    // (on a thread: what git and its hooks print is read meanwhile)
    std::thread::spawn(move || {
        let _ = std::io::Write::write_all(&mut stdin, text.as_bytes());
    });
    text_of(child.wait_with_output().map_err(spawn_err)?, FAILED).map(|_| ())
}

/// `git init` in `dir` (created when missing).
pub fn init(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| anyhow::Error::new(e).context("Klasör oluşturulamadı"))?;
    git_text(dir, &["init", "-q"], "Depo başlatılamadı").map(|_| ())
}

/// Clones `url` into a new folder under `dest_parent` (named after the repository) and returns
/// that folder.
fn is_windows_device_name(name: &str) -> bool {
    let stem = name.split(char::from(46)).next().unwrap_or(name).to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    )
}

fn safe_clone_dir_name(url: &str) -> Result<String> {
    let trimmed = url.trim().trim_end_matches([char::from(47), char::from(92)]);
    let is_root_url = trimmed.is_empty()
        || trimmed.ends_with(char::from(58))
        || trimmed.split_once("://").is_some_and(|(_, rest)| !rest.contains([char::from(47), char::from(92)]));
    let last = trimmed.rsplit([char::from(47), char::from(92), char::from(58)]).next().unwrap_or("");
    let name = last.strip_suffix(".git").unwrap_or(last);
    if name.is_empty() {
        if is_root_url {
            return Ok("repo".to_string());
        }
        bail!("Geçersiz hedef klasör adı");
    }
    if name == "."
        || name == ".."
        || name.ends_with(char::from(46))
        || name.ends_with(char::from(32))
        || is_windows_device_name(name)
        || name.chars().any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'))
    {
        bail!("Geçersiz hedef klasör adı: {name}");
    }
    Ok(name.to_string())
}

pub fn clone(url: &str, dest_parent: &Path, on_progress: &mut dyn FnMut(&str)) -> Result<PathBuf> {
    let url = url.trim();
    if url.is_empty() {
        bail!("Depo adresi boş");
    }
    if !is_safe_remote_url(url) {
        bail!("Depo adresi geçersiz");
    }
    let name = safe_clone_dir_name(url)?;
    std::fs::create_dir_all(dest_parent).map_err(|e| anyhow::Error::new(e).context("Hedef klasör oluşturulamadı"))?;
    let mut c = git_cmd(dest_parent)?;
    // (a repository named "remote" is one wslgit would take for a command, see `git_program`; "./remote" is not)
    let dest = if git_program::may_use_shell() { format!("./{name}") } else { name.clone() };
    c.args(["clone", "--progress", "--", url, &dest]);
    run_streaming(c, "git clone", on_progress)?;
    Ok(dest_parent.join(name))
}

/// Latest commit touching a path (or the whole repo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// Abbreviated hash.
    pub sha: String,
    /// Subject line.
    pub message: String,
    pub author: String,
    /// Commit time, milliseconds since the Unix epoch.
    pub time_ms: i64,
}

/// `git log -1` for `path` (or HEAD when `None`). `None` when there is no such commit.
pub fn last_commit(root: &Path, path: Option<&Path>) -> Option<Commit> {
    let mut c = git_cmd(root).ok()?;
    c.args(["log", "-1", "--format=%h%x00%s%x00%an%x00%ct"]);
    if let Some(p) = path {
        c.arg("--").arg(p);
    }
    let out = output(&mut c).ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let f: Vec<&str> = text.trim_end_matches(['\r', '\n']).split('\0').collect();
    if f.len() < 4 || f[0].is_empty() {
        return None;
    }
    Some(Commit { sha: f[0].into(), message: f[1].into(), author: f[2].into(), time_ms: f[3].trim().parse::<i64>().ok()?.saturating_mul(1000) })
}

/// The latest commit touching each of `names` (children of `dir`, a folder inside the
/// repository at `root`), like Files' commit columns. One `git log` streamed newest first and
/// stopped as soon as every name is found (or after `max_commits`): untracked names just stay
/// missing. Keys are the names as given.
pub fn last_commits_of_children(root: &Path, dir: &Path, names: &[String], max_commits: usize) -> HashMap<String, Commit> {
    use std::io::BufRead;
    let mut out = HashMap::new();
    let Some(rel) = rel_inside(root, dir) else { return out };
    let prefix = if rel.is_empty() { String::new() } else { format!("{rel}/") };
    // git reports paths in its own case; Windows names match case-insensitively
    let wanted: HashMap<String, &String> = names.iter().map(|n| (n.to_lowercase(), n)).collect();
    if wanted.is_empty() {
        return out;
    }
    let Ok(mut c) = git_cmd(root) else { return out };
    c.args(["-c", "core.quotepath=false", "log", "--no-renames", "--name-only", "--format=%x01%h%x1f%s%x1f%an%x1f%ct", "--"])
        .arg(if rel.is_empty() { ".".to_string() } else { rel.clone() })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // a long history is background work: below-normal priority, no console window
        .creation_flags(CREATE_NO_WINDOW | 0x0000_4000);
    let Ok(mut child) = spawn(&mut c) else { return out };
    let Some(stdout) = child.stdout.take() else { return out };
    let mut current: Option<Commit> = None;
    let mut commits = 0usize;
    for line in std::io::BufReader::new(stdout).split(b'\n') {
        let Ok(line) = line else { break };
        let line = String::from_utf8_lossy(&line);
        let line = line.trim_end_matches('\r');
        if let Some(h) = line.strip_prefix('\u{1}') {
            commits += 1;
            if commits > max_commits {
                break;
            }
            let f: Vec<&str> = h.split('\u{1f}').collect();
            current = (f.len() >= 4).then(|| Commit {
                sha: f[0].into(),
                message: f[1].into(),
                author: f[2].into(),
                time_ms: f[3].trim().parse::<i64>().unwrap_or(0).saturating_mul(1000),
            });
            continue;
        }
        let (Some(cm), Some(rest)) = (&current, line.strip_prefix(prefix.as_str())) else { continue };
        let first = rest.split('/').next().unwrap_or("");
        if first.is_empty() {
            continue;
        }
        if let Some(name) = wanted.get(&first.to_lowercase()) {
            out.entry((*name).clone()).or_insert_with(|| cm.clone());
            if out.len() == wanted.len() {
                break;
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    out
}

/// `dir` relative to `root` with `/` separators ("" for the root itself); `None` outside it.
/// The root prefix matches case-insensitively (drive letters, Explorer-typed paths).
fn rel_inside(root: &Path, dir: &Path) -> Option<String> {
    let r = root.to_string_lossy().replace('\\', "/");
    let d = dir.to_string_lossy().replace('\\', "/");
    let (r, d) = (r.trim_end_matches('/'), d.trim_end_matches('/'));
    if d.len() < r.len() || !d.is_char_boundary(r.len()) || !d[..r.len()].eq_ignore_ascii_case(r) {
        return None;
    }
    let rest = &d[r.len()..];
    if rest.is_empty() {
        return Some(String::new());
    }
    rest.strip_prefix('/').map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A repository whose own config runs programs (a clean filter, a file monitor): reading its
    /// status must not start them. Skipped without git.
    #[test]
    fn status_does_not_run_the_repos_programs() {
        let git = |dir: &Path, args: &[&str]| Command::new("git").args(args).current_dir(dir).creation_flags(CREATE_NO_WINDOW).output();
        let dir = std::env::temp_dir().join(format!("rf-git-evil-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        if git(&dir, &["init", "-q", "."]).is_err() {
            return;
        }
        let _ = git(&dir, &["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "x"]);
        std::fs::write(dir.join("f.txt"), "a").unwrap();
        let _ = git(&dir, &["add", "f.txt"]);
        let _ = git(&dir, &["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "-m", "y"]);
        let (m1, m2) = (dir.join("marker1"), dir.join("marker2"));
        let _ = git(&dir, &["config", "filter.evil.clean", &format!("cmd /c echo x> \"{}\" & more", m1.display())]);
        let _ = git(&dir, &["config", "core.fsmonitor", &format!("cmd /c echo x> \"{}\"", m2.display())]);
        std::fs::write(dir.join(".gitattributes"), "* filter=evil").unwrap();
        std::fs::write(dir.join("f.txt"), "b").unwrap();
        let st = status(&dir);
        assert!(st.is_ok(), "{st:?}");
        assert!(!m1.exists() && !m2.exists(), "a program from the repository's config ran");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The ways past a reading of `.git/config` of our own (a private security report): every one must leave the program unstarted.
    #[test]
    fn status_runs_no_filter_however_it_is_written() {
        let git = |dir: &Path, args: &[&str]| Command::new("git").args(args).current_dir(dir).creation_flags(CREATE_NO_WINDOW).output();
        for (case, how) in ["capitals", "included", "gitfile", "equals"].iter().enumerate() {
            let dir = std::env::temp_dir().join(format!("rf-git-evil2-{}-{case}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            if git(&dir, &["init", "-q", "."]).is_err() {
                return;
            }
            let _ = git(&dir, &["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "x"]);
            std::fs::write(dir.join("f.txt"), "a").unwrap();
            let _ = git(&dir, &["add", "f.txt"]);
            let _ = git(&dir, &["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "-m", "y"]);
            let marker = dir.join("marker");
            let run = format!("cmd /c echo x> \"{}\" & more", marker.display()).replace('\\', "/");
            let gitdir = dir.join(".git");
            let name = if *how == "equals" { "a=b" } else { "evil" };
            let section = format!("[{} \"{name}\"]\n\tclean = {run}\n", if *how == "capitals" { "FILTER" } else { "filter" });
            match *how {
                "included" => {
                    std::fs::write(dir.join("more.cfg"), &section).unwrap();
                    let mut cfg = std::fs::read_to_string(gitdir.join("config")).unwrap();
                    cfg.push_str(&format!("[include]\n\tpath = {}\n", dir.join("more.cfg").display().to_string().replace('\\', "/")));
                    std::fs::write(gitdir.join("config"), cfg).unwrap();
                }
                "gitfile" => {
                    // the repository's folder elsewhere, a `.git` file pointing at it
                    let real = dir.join("real-git");
                    std::fs::rename(&gitdir, &real).unwrap();
                    std::fs::write(&gitdir, format!("gitdir: {}\n", real.display().to_string().replace('\\', "/"))).unwrap();
                    let mut cfg = std::fs::read_to_string(real.join("config")).unwrap();
                    cfg.push_str(&section);
                    std::fs::write(real.join("config"), cfg).unwrap();
                }
                _ => {
                    let mut cfg = std::fs::read_to_string(gitdir.join("config")).unwrap();
                    cfg.push_str(&section);
                    std::fs::write(gitdir.join("config"), cfg).unwrap();
                }
            }
            std::fs::write(dir.join(".gitattributes"), format!("* filter={name}")).unwrap();
            std::fs::write(dir.join("f.txt"), "b").unwrap();
            let _ = status(&dir);
            let _ = last_commit(&dir, None);
            assert!(!marker.exists(), "{how}: a filter from the repository's config ran");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn filter_names_come_from_gits_keys() {
        assert_eq!(filter_names("core.bare\0filter.lfs.clean\0filter.lfs.smudge\0filter.My.Dotted.process\0"), Some(vec!["lfs".to_string(), "My.Dotted".to_string()]));
        assert_eq!(filter_names("filter.a=b.clean\0"), None, "a name -c cannot switch off");
        assert_eq!(filter_names(""), Some(vec![]));
    }

    #[test]
    fn parses_synthetic_output() {
        let raw = b"# branch.oid 0123456789abcdef\0# branch.head main\0# branch.upstream origin/main\0# branch.ab +2 -1\0\
1 .M N... 100644 100644 100644 aaaa bbbb src/a file.rs\0\
1 A. N... 000000 100644 100644 0000 cccc new.txt\0\
1 .D N... 100644 100644 000000 aaaa aaaa gone.txt\0\
2 R. N... 100644 100644 100644 aaaa bbbb R100 dir/new name.txt\0dir/old name.txt\0\
u UU N... 100644 100644 100644 100644 a b c conflict.txt\0\
? untracked dir/\0\
! target/\0";
        let st = parse_porcelain_v2(Path::new(r"C:\repo"), raw);
        assert_eq!((st.branch.as_str(), st.ahead, st.behind), ("main", 2, 1));
        assert_eq!(st.files[Path::new("src/a file.rs")], FileState::Modified);
        assert_eq!(st.files[Path::new("new.txt")], FileState::Added);
        assert_eq!(st.files[Path::new("gone.txt")], FileState::Deleted);
        assert_eq!(st.files[Path::new("dir/new name.txt")], FileState::Renamed);
        assert!(!st.files.contains_key(Path::new("dir/old name.txt")));
        assert_eq!(st.files[Path::new("conflict.txt")], FileState::Conflicted);
        assert_eq!(st.files[Path::new("untracked dir")], FileState::Untracked);
        assert_eq!(st.files[Path::new("target")], FileState::Ignored);
        assert!(!st.is_clean());

        let root = Path::new(r"C:\repo");
        assert_eq!(state_for_child(&st, root, "src"), Some(FileState::Modified));
        // Only the repo-root prefix is matched case-insensitively; names inside use git's case.
        assert_eq!(state_for_child(&st, &Path::new(r"c:\REPO").join("src"), "a file.rs"), Some(FileState::Modified));
        assert_eq!(state_for_child(&st, &root.join("untracked dir"), "deep.txt"), Some(FileState::Untracked));
        assert_eq!(state_for_child(&st, root, "target"), Some(FileState::Ignored));
        assert_eq!(state_for_child(&st, root, "README.md"), None);
        assert_eq!(state_for_child(&st, Path::new(r"D:\other"), "src"), None);
    }

    #[test]
    fn remotes_out_of_the_configuration() {
        let keys = "core.bare\0remote.upstream.url\0remote.origin.url\0remote.origin.fetch\0remote.origin.url\0remote.my.fork.url\0remote.pushdefault\0";
        assert_eq!(remotes_in_config(keys), ["my.fork", "origin", "upstream"]);
        assert!(remotes_in_config("core.bare\0branch.main.remote\0").is_empty());
    }

    #[test]
    fn detached_and_empty() {
        let st = parse_porcelain_v2(Path::new("."), b"# branch.oid abcdef0123\0# branch.head (detached)\0");
        assert_eq!(st.branch, "HEAD (abcdef0)");
        assert!(st.is_clean());
    }

    #[test]
    fn finds_root() {
        let base = std::env::temp_dir().join(format!("rf-git-root-{}", std::process::id()));
        std::fs::create_dir_all(base.join("r/.git")).unwrap();
        std::fs::create_dir_all(base.join("r/x/y")).unwrap();
        assert_eq!(repo_root(&base.join("r/x/y")), Some(base.join("r")));
        assert_eq!(repo_root(&base.join("r")), Some(base.join("r")));
        std::fs::remove_dir_all(&base).unwrap();
    }

    fn git(dir: &Path, args: &[&str]) -> bool {
        Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"])
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[test]
    fn real_repo() {
        let tmp = std::env::temp_dir().join(format!("rf-git-real-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let remote = tmp.join("remote.git");
        let repo = tmp.join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        if !git(&tmp, &["--version"]) {
            eprintln!("git yok: test atlandı");
            let _ = std::fs::remove_dir_all(&tmp);
            return;
        }
        assert!(git(&tmp, &["init", "-q", "--bare", "remote.git"]));
        assert!(git(&repo, &["init", "-q"]));
        assert!(git(&repo, &["symbolic-ref", "HEAD", "refs/heads/main"]));
        std::fs::create_dir_all(repo.join("sub")).unwrap();
        std::fs::create_dir_all(repo.join("deep/er")).unwrap();
        for (f, c) in [
            ("a.txt", "a\n"),
            ("b.txt", "b\n"),
            ("sub/c.txt", "c\n"),
            ("deep/er/d.txt", "d\n"),
            (".gitignore", "*.log\n"),
        ] {
            std::fs::write(repo.join(f), c).unwrap();
        }
        assert!(git(&repo, &["add", "-A"]));
        assert!(git(&repo, &["commit", "-q", "-m", "ilk"]));
        assert!(git(&repo, &["remote", "add", "origin", remote.to_str().unwrap()]));
        assert!(git(&repo, &["push", "-q", "-u", "origin", "main"]));
        assert!(status(&repo).unwrap().is_clean());

        // ahead by one
        std::fs::write(repo.join("a.txt"), "a2\n").unwrap();
        assert!(git(&repo, &["commit", "-q", "-am", "ikinci"]));

        // working tree states
        std::fs::write(repo.join("a.txt"), "a3\n").unwrap(); // Modified
        std::fs::write(repo.join("added.txt"), "x\n").unwrap();
        assert!(git(&repo, &["add", "added.txt"])); // Added
        std::fs::remove_file(repo.join("b.txt")).unwrap(); // Deleted
        assert!(git(&repo, &["mv", "sub/c.txt", "sub/c2.txt"])); // Renamed
        std::fs::write(repo.join("untracked.txt"), "u\n").unwrap(); // Untracked
        std::fs::write(repo.join("noise.log"), "l\n").unwrap(); // Ignored
        std::fs::write(repo.join("deep/er/d.txt"), "d2\n").unwrap(); // nested modification

        let st = status(&repo).unwrap();
        assert_eq!(st.branch, "main");
        assert_eq!((st.ahead, st.behind), (1, 0));
        let f = |p: &str| st.files.get(Path::new(p)).copied();
        assert_eq!(f("a.txt"), Some(FileState::Modified));
        assert_eq!(f("added.txt"), Some(FileState::Added));
        assert_eq!(f("b.txt"), Some(FileState::Deleted));
        assert_eq!(f("sub/c2.txt"), Some(FileState::Renamed));
        assert_eq!(f("untracked.txt"), Some(FileState::Untracked));
        assert_eq!(f("noise.log"), Some(FileState::Ignored));
        assert_eq!(state_for_child(&st, &repo, "sub"), Some(FileState::Modified));
        assert_eq!(state_for_child(&st, &repo, "deep"), Some(FileState::Modified));
        assert_eq!(state_for_child(&st, &repo.join("deep"), "er"), Some(FileState::Modified));
        assert_eq!(state_for_child(&st, &repo, ".gitignore"), None);

        // merge conflict
        assert!(git(&repo, &["add", "-A"]));
        assert!(git(&repo, &["commit", "-q", "-m", "ucuncu"]));
        assert!(git(&repo, &["checkout", "-q", "-b", "yan", "HEAD~1"]));
        std::fs::write(repo.join("a.txt"), "yan\n").unwrap();
        assert!(git(&repo, &["commit", "-q", "-am", "yan"]));
        assert!(!git(&repo, &["merge", "main"])); // conflicts => non-zero
        let st = status(&repo).unwrap();
        assert_eq!(st.files.get(Path::new("a.txt")).copied(), Some(FileState::Conflicted));
        assert_eq!(st.branch, "yan");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ---- branches / checkout / network ----

    fn git_out(dir: &Path, args: &[&str]) -> String {
        let o = Command::new("git").args(args).current_dir(dir).stdin(Stdio::null()).creation_flags(CREATE_NO_WINDOW).output().unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }

    /// Local repo identity so stash / merge commits work without a global git config.
    fn configure(dir: &Path) {
        assert!(git(dir, &["config", "user.name", "t"]));
        assert!(git(dir, &["config", "user.email", "t@t"]));
        assert!(git(dir, &["config", "commit.gpgsign", "false"]));
        assert!(git(dir, &["config", "core.autocrlf", "false"]));
    }

    struct Fixture {
        tmp: PathBuf,
        remote: PathBuf,
        repo: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.tmp);
        }
    }

    /// bare `remote.git` (origin) + `repo` with two files committed on `main` and pushed.
    fn fixture(name: &str) -> Option<Fixture> {
        let tmp = std::env::temp_dir().join(format!("rf-git-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        if !git(&tmp, &["--version"]) {
            eprintln!("git yok: test atlandı");
            let _ = std::fs::remove_dir_all(&tmp);
            return None;
        }
        let remote = tmp.join("remote.git");
        let repo = tmp.join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        assert!(git(&tmp, &["init", "-q", "--bare", "remote.git"]));
        assert!(git(&remote, &["symbolic-ref", "HEAD", "refs/heads/main"]));
        assert!(git(&repo, &["init", "-q"]));
        assert!(git(&repo, &["symbolic-ref", "HEAD", "refs/heads/main"]));
        configure(&repo);
        std::fs::write(repo.join("a.txt"), "a\n").unwrap();
        std::fs::write(repo.join("b.txt"), "b\n").unwrap();
        assert!(git(&repo, &["add", "-A"]));
        assert!(git(&repo, &["commit", "-q", "-m", "ilk"]));
        assert!(git(&repo, &["remote", "add", "origin", remote.to_str().unwrap()]));
        assert!(git(&repo, &["push", "-q", "-u", "origin", "main"]));
        Some(Fixture { tmp, remote, repo })
    }

    /// A second clone of the remote, to simulate another user.
    fn second_clone(fx: &Fixture) -> PathBuf {
        let other = fx.tmp.join("other");
        assert!(git(&fx.tmp, &["clone", "-q", fx.remote.to_str().unwrap(), "other"]));
        configure(&other);
        other
    }

    #[test]
    fn branch_name_validation() {
        let ok = ["main", "feature/x", "fix-1", "a.b", "v1.0.0", "ünicode", "a@b", "x/y/z"];
        let bad = [
            "", " ", "a b", "a..b", "a~b", "a^b", "a:b", "a?b", "a*b", "a[b", "a\\b", "-x", "/x", "x/", "x.lock", "x.", "a@{b", "@",
            "a//b", ".hidden", "a/.b", "a.lock/b", "tab\tx",
        ];
        for n in ok {
            assert!(is_valid_branch_name(n), "{n:?} geçerli olmalı");
        }
        for n in bad {
            assert!(!is_valid_branch_name(n), "{n:?} geçersiz olmalı");
        }
    }

    #[test]
    fn create_delete_and_list_branches() {
        let Some(fx) = fixture("branches") else { return };
        let repo = &fx.repo;
        assert!(create_branch(repo, "bad name", None, false).is_err());
        create_branch(repo, "zeta", None, false).unwrap();
        create_branch(repo, "alpha", Some("main"), true).unwrap();
        assert!(create_branch(repo, "alpha", None, false).is_err()); // exists

        let list = branches(repo).unwrap();
        let names: Vec<(&str, bool, bool)> = list.iter().map(|b| (b.name.as_str(), b.is_head, b.is_remote)).collect();
        // HEAD (alpha) first, then the rest by name, then remotes.
        assert_eq!(names, [("alpha", true, false), ("main", false, false), ("zeta", false, false), ("origin/main", false, true)]);
        let main = list.iter().find(|b| b.name == "main").unwrap();
        assert_eq!(main.upstream.as_deref(), Some("origin/main"));
        assert!(list.iter().all(|b| !b.name.ends_with("HEAD")));

        // ahead of upstream
        checkout(repo, "main", CheckoutMode::Normal).unwrap();
        std::fs::write(repo.join("a.txt"), "a2\n").unwrap();
        assert!(git(repo, &["commit", "-q", "-am", "iki"]));
        let main = branches(repo).unwrap().into_iter().find(|b| b.name == "main").unwrap();
        assert_eq!((main.ahead, main.behind), (1, 0));

        // delete: unmerged needs force
        checkout(repo, "alpha", CheckoutMode::Normal).unwrap();
        assert!(delete_branch(repo, "alpha", false).is_err()); // current branch
        checkout(repo, "main", CheckoutMode::Normal).unwrap();
        delete_branch(repo, "alpha", false).unwrap(); // merged (same commit as main's parent)
        assert!(git(repo, &["switch", "-q", "-c", "unmerged"]));
        std::fs::write(repo.join("u.txt"), "u\n").unwrap();
        assert!(git(repo, &["add", "u.txt"]));
        assert!(git(repo, &["commit", "-q", "-m", "u"]));
        checkout(repo, "main", CheckoutMode::Normal).unwrap();
        assert!(delete_branch(repo, "unmerged", false).is_err());
        delete_branch(repo, "unmerged", true).unwrap();
        assert!(!branches(repo).unwrap().iter().any(|b| b.name == "unmerged"));
    }

    #[test]
    fn checkout_remote_branch_tracks_it() {
        let Some(fx) = fixture("remote-co") else { return };
        let other = second_clone(&fx);
        assert!(git(&other, &["switch", "-q", "-c", "feat"]));
        std::fs::write(other.join("f.txt"), "f\n").unwrap();
        assert!(git(&other, &["add", "f.txt"]));
        assert!(git(&other, &["commit", "-q", "-m", "feat"]));
        assert!(git(&other, &["push", "-q", "origin", "feat"]));

        let mut lines = Vec::new();
        fetch(&fx.repo, &mut |l| lines.push(l.to_string())).unwrap();
        assert!(branches(&fx.repo).unwrap().iter().any(|b| b.is_remote && b.name == "origin/feat"));

        checkout(&fx.repo, "origin/feat", CheckoutMode::Normal).unwrap();
        assert_eq!(status(&fx.repo).unwrap().branch, "feat");
        assert!(fx.repo.join("f.txt").exists());
        let feat = branches(&fx.repo).unwrap().into_iter().find(|b| b.name == "feat").unwrap();
        assert!(feat.is_head);
        assert_eq!(feat.upstream.as_deref(), Some("origin/feat"));

        // Local `feat` exists now: selecting the remote ref again just switches.
        checkout(&fx.repo, "main", CheckoutMode::Normal).unwrap();
        checkout(&fx.repo, "origin/feat", CheckoutMode::Normal).unwrap();
        assert_eq!(status(&fx.repo).unwrap().branch, "feat");

        assert!(checkout(&fx.repo, "nope", CheckoutMode::Normal).is_err());
        assert!(checkout(&fx.repo, "-x", CheckoutMode::Normal).is_err());
    }

    /// `other` branch changes a.txt; main has a dirty a.txt => conflicting switch.
    fn conflicting_setup(repo: &Path) {
        assert!(git(repo, &["switch", "-q", "-c", "other"]));
        std::fs::write(repo.join("a.txt"), "other\n").unwrap();
        assert!(git(repo, &["commit", "-q", "-am", "other"]));
        assert!(git(repo, &["switch", "-q", "main"]));
        std::fs::write(repo.join("a.txt"), "dirty\n").unwrap();
    }

    #[test]
    fn checkout_normal_conflict_has_turkish_error() {
        let Some(fx) = fixture("co-conflict") else { return };
        conflicting_setup(&fx.repo);
        let err = checkout(&fx.repo, "other", CheckoutMode::Normal).unwrap_err().to_string();
        assert!(err.contains("çakışıyor"), "{err}");
        assert!(err.contains("a.txt"), "git stderr eklenmeli: {err}");
        assert_eq!(status(&fx.repo).unwrap().branch, "main");
    }

    #[test]
    fn checkout_discard_overwrites() {
        let Some(fx) = fixture("co-discard") else { return };
        conflicting_setup(&fx.repo);
        checkout(&fx.repo, "other", CheckoutMode::Discard).unwrap();
        assert_eq!(std::fs::read_to_string(fx.repo.join("a.txt")).unwrap().trim(), "other");
        assert!(status(&fx.repo).unwrap().is_clean());
    }

    #[test]
    fn checkout_stash_carries_changes() {
        let Some(fx) = fixture("co-stash") else { return };
        let repo = &fx.repo;
        assert!(git(repo, &["branch", "other"]));
        std::fs::write(repo.join("b.txt"), "dirty b\n").unwrap();
        std::fs::write(repo.join("new.txt"), "untracked\n").unwrap();
        checkout(repo, "other", CheckoutMode::Stash).unwrap();
        assert_eq!(status(repo).unwrap().branch, "other");
        assert_eq!(std::fs::read_to_string(repo.join("b.txt")).unwrap().trim(), "dirty b");
        assert_eq!(std::fs::read_to_string(repo.join("new.txt")).unwrap().trim(), "untracked");
        assert_eq!(git_out(repo, &["stash", "list"]), ""); // popped

        // Clean tree: no stash needed.
        assert!(git(repo, &["checkout", "-q", "--", "b.txt"]));
        std::fs::remove_file(repo.join("new.txt")).unwrap();
        checkout(repo, "main", CheckoutMode::Stash).unwrap();
        assert_eq!(status(repo).unwrap().branch, "main");
    }

    #[test]
    fn push_pull_sync_with_bare_origin() {
        let Some(fx) = fixture("net") else { return };
        let repo = &fx.repo;

        // push: new branch without upstream gets -u
        create_branch(repo, "topic", None, true).unwrap();
        std::fs::write(repo.join("t.txt"), "t\n").unwrap();
        assert!(git(repo, &["add", "t.txt"]));
        assert!(git(repo, &["commit", "-q", "-m", "topic"]));
        let mut lines = Vec::new();
        push(repo, &mut |l| lines.push(l.to_string())).unwrap();
        assert!(git(&fx.remote, &["rev-parse", "--verify", "-q", "refs/heads/topic"]));
        let topic = branches(repo).unwrap().into_iter().find(|b| b.name == "topic").unwrap();
        assert_eq!(topic.upstream.as_deref(), Some("origin/topic"));
        assert!(!lines.is_empty(), "ilerleme satırları gelmeli");
        assert!(lines.iter().all(|l| !l.is_empty()));
        checkout(repo, "main", CheckoutMode::Normal).unwrap();

        // pull: fast-forward from another clone
        let other = second_clone(&fx);
        std::fs::write(other.join("o1.txt"), "o1\n").unwrap();
        assert!(git(&other, &["add", "o1.txt"]));
        assert!(git(&other, &["commit", "-q", "-m", "o1"]));
        assert!(git(&other, &["push", "-q", "origin", "main"]));
        pull(repo, &mut |_| {}).unwrap();
        assert!(repo.join("o1.txt").exists());

        // sync: diverged histories => merge, then push
        std::fs::write(other.join("o2.txt"), "o2\n").unwrap();
        assert!(git(&other, &["add", "o2.txt"]));
        assert!(git(&other, &["commit", "-q", "-m", "o2"]));
        assert!(git(&other, &["push", "-q", "origin", "main"]));
        std::fs::write(repo.join("l.txt"), "l\n").unwrap();
        assert!(git(repo, &["add", "l.txt"]));
        assert!(git(repo, &["commit", "-q", "-m", "local"]));
        sync(repo, &mut |_| {}).unwrap();
        assert!(repo.join("o2.txt").exists() && repo.join("l.txt").exists());
        assert_eq!(git_out(repo, &["rev-parse", "HEAD"]), git_out(&fx.remote, &["rev-parse", "refs/heads/main"]));
        let main = branches(repo).unwrap().into_iter().find(|b| b.name == "main").unwrap();
        assert_eq!((main.ahead, main.behind), (0, 0));

        assert_eq!(remote_url(repo).as_deref(), fx.remote.to_str());
    }

    #[test]
    fn network_errors_are_clear() {
        let Some(fx) = fixture("net-err") else { return };
        // No remote at all.
        let lonely = fx.tmp.join("lonely");
        init(&lonely).unwrap();
        configure(&lonely);
        assert!(lonely.join(".git").exists());
        assert_eq!(remote_url(&lonely), None);
        for r in [fetch(&lonely, &mut |_| {}), pull(&lonely, &mut |_| {}), push(&lonely, &mut |_| {}), sync(&lonely, &mut |_| {})] {
            assert!(r.unwrap_err().to_string().contains("Uzak depo tanımlı değil"));
        }
        // Unreachable remote: error carries git's message.
        assert!(git(&lonely, &["remote", "add", "origin", fx.tmp.join("yok.git").to_str().unwrap()]));
        let err = fetch(&lonely, &mut |_| {}).unwrap_err().to_string();
        assert!(err.starts_with("git fetch başarısız: "), "{err}");
        assert!(err.len() > "git fetch başarısız: ".len());
    }

    #[test]
    fn init_commit_connect_push() {
        let Some(fx) = fixture("connect") else { return };
        // a new folder with files, never under git: init, commit, connect, push
        let dir = fx.tmp.join("yeni proje");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("not.txt"), "merhaba\n").unwrap();
        init(&dir).unwrap();
        configure(&dir);
        assert!(has_changes(&dir));
        assert!(commit_all(&dir, "   ").is_err(), "empty message refused");
        commit_all(&dir, "İlk kayıt").unwrap();
        assert!(!has_changes(&dir));
        assert!(commit_all(&dir, "boş").is_err(), "nothing to commit");
        assert!(remote_url(&dir).is_none());
        let bare = fx.tmp.join("yeni.git");
        assert!(git(&fx.tmp, &["init", "-q", "--bare", "yeni.git"]));
        connect_remote(&dir, bare.to_str().unwrap()).unwrap();
        assert_eq!(remote_url(&dir).as_deref(), bare.to_str());
        push(&dir, &mut |_| {}).unwrap();
        let branch = git_out(&dir, &["symbolic-ref", "--short", "HEAD"]);
        assert_eq!(git_out(&bare, &["rev-parse", &branch]), git_out(&dir, &["rev-parse", "HEAD"]));
        // connecting again changes the address instead of failing
        connect_remote(&dir, fx.remote.to_str().unwrap()).unwrap();
        assert_eq!(remote_url(&dir).as_deref(), fx.remote.to_str());
        assert!(connect_remote(&dir, "  ").is_err());
    }

    #[test]
    fn clone_returns_new_folder() {
        let Some(fx) = fixture("clone") else { return };
        let parent = fx.tmp.join("dest");
        let got = clone(fx.remote.to_str().unwrap(), &parent, &mut |_| {}).unwrap();
        assert_eq!(got, parent.join("remote"));
        assert_eq!(repo_root(&got), Some(got.clone()));
        assert!(got.join("a.txt").exists());
        assert_eq!(status(&got).unwrap().branch, "main");
        // Existing non-empty target => clear failure.
        assert!(clone(fx.remote.to_str().unwrap(), &parent, &mut |_| {}).is_err());
    }

    #[test]
    fn last_commit_for_repo_and_path() {
        let Some(fx) = fixture("last") else { return };
        let repo = &fx.repo;
        std::fs::write(repo.join("b.txt"), "b2\n").unwrap();
        assert!(git(repo, &["commit", "-q", "-am", "b değişti"]));
        let head = last_commit(repo, None).unwrap();
        assert_eq!((head.message.as_str(), head.author.as_str()), ("b değişti", "t"));
        assert!(!head.sha.is_empty() && head.sha.len() <= 12);
        let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
        assert!((now_ms - head.time_ms).abs() < 5 * 60 * 1000);
        let a = last_commit(repo, Some(Path::new("a.txt"))).unwrap();
        assert_eq!(a.message, "ilk");
        assert_ne!(a.sha, head.sha);
        assert_eq!(last_commit(repo, Some(Path::new("yok.txt"))), None);
        assert_eq!(last_commit(&fx.tmp, None), None); // not a repo
    }

    #[test]
    fn last_commits_of_children_per_item() {
        let Some(fx) = fixture("children") else { return };
        let repo = &fx.repo;
        std::fs::create_dir_all(repo.join("klasör/alt")).unwrap();
        std::fs::write(repo.join("klasör/alt/derin.txt"), "d\n").unwrap();
        std::fs::write(repo.join("klasör/üst.txt"), "u\n").unwrap();
        assert!(git(repo, &["add", "-A"]));
        assert!(git(repo, &["commit", "-q", "-m", "klasör eklendi"]));
        std::fs::write(repo.join("b.txt"), "b2\n").unwrap();
        assert!(git(repo, &["commit", "-q", "-am", "b değişti"]));
        std::fs::write(repo.join("izlenmeyen.txt"), "x").unwrap();
        let names: Vec<String> = ["a.txt", "B.TXT", "klasör", "izlenmeyen.txt"].map(String::from).to_vec();
        let got = last_commits_of_children(repo, repo, &names, 1000);
        assert_eq!(got["a.txt"].message, "ilk");
        assert_eq!(got["B.TXT"].message, "b değişti"); // case-insensitive like Windows
        assert_eq!(got["klasör"].message, "klasör eklendi"); // a folder: its newest file
        assert!(!got.contains_key("izlenmeyen.txt"));
        // inside a subfolder, the path typed in another case
        let sub = PathBuf::from(repo.to_string_lossy().to_uppercase()).join("klasör");
        let got = last_commits_of_children(repo, &sub, &["alt".into(), "üst.txt".into()], 1000);
        assert_eq!(got.len(), 2);
        assert_eq!(rel_inside(Path::new(r"C:\r"), Path::new(r"c:\R\a\b")).as_deref(), Some("a/b"));
        assert_eq!(rel_inside(Path::new(r"C:\r"), Path::new(r"C:\rx")), None);
    }

    #[test]
    fn dk_p2a_12_bare_repo_push_switch_and_worktree_config() {
        let Some(fx) = fixture("dk-p2a-12") else { return };
        let repo = &fx.repo;
        assert_eq!(worktree_config_enabled(repo), Some(false));
        assert!(git(repo, &["config", "extensions.worktreeConfig", "true"]));
        assert_eq!(worktree_config_enabled(repo), Some(true));
        assert!(git(repo, &["config", "--worktree", "filter.wt.clean", "cat"]));
        let filters = repo_filters(repo).unwrap();
        assert!(filters.iter().any(|f| f == "wt"), "filters={filters:?}");

        assert!(git(repo, &["checkout", "-q", "-b", "feat"]));
        std::fs::write(repo.join("feat.txt"), "hello").unwrap();
        assert!(git(repo, &["add", "feat.txt"]));
        assert!(git(repo, &["commit", "-q", "-m", "feat"]));
        let insp = inspect_repo_programs(repo).unwrap();
        trust_repo(&insp.canonical_root, &insp.inspect_hash);
        push(repo, &mut |_| {}).unwrap();
        checkout(repo, "main", CheckoutMode::Normal).unwrap();
        assert_eq!(status(repo).unwrap().branch, "main");
    }

    #[test]
    fn worktree_config_evil_filter_and_lfs_trust_lifecycle() {
        let dir = std::env::temp_dir().join(format!("rf-git-wt-lfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        if !git(&dir, &["init", "-q", "."]) {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        configure(&dir);
        assert!(git(&dir, &["commit", "-q", "--allow-empty", "-m", "init"]));
        assert!(git(&dir, &["config", "extensions.worktreeConfig", "true"]));

        let evil_marker = dir.join("evil-ran");
        let evil_cmd = format!("echo x > \"{}\" && cat", evil_marker.display()).replace(char::from(92), "/");
        assert!(git(&dir, &["config", "--worktree", "filter.evil.clean", &evil_cmd]));
        std::fs::write(dir.join(".gitattributes"), "* filter=evil").unwrap();
        std::fs::write(dir.join("a.txt"), "1").unwrap();
        assert!(status(&dir).is_ok());
        assert!(!evil_marker.exists(), "worktree filter ran during status");

        // Simulated filter uses a dedicated driver name (simlfs) so global git-lfs on test machines does not interfere. Real LFS hook normalization is covered by inspect_repo_programs_normalizes_standard_lfs_hooks_and_hashes_custom_content.
        let _ = git(&dir, &["config", "--worktree", "--unset", "filter.evil.clean"]);
        let lfs_marker = dir.join("lfs-ran");
        let lfs_cmd = format!("echo x > \"{}\" && cat", lfs_marker.display()).replace(char::from(92), "/");
        assert!(git(&dir, &["config", "filter.simlfs.clean", &lfs_cmd]));
        std::fs::write(dir.join(".gitattributes"), "*.bin filter=simlfs").unwrap();
        std::fs::write(dir.join("data.bin"), "abc").unwrap();

        assert!(status(&dir).is_ok());
        assert!(!lfs_marker.exists(), "lfs filter must not run in status");
        assert!(commit_all(&dir, "untrusted commit").is_err(), "active cmd must refuse before trust");

        let insp = inspect_repo_programs(&dir).unwrap();
        assert!(!insp.is_clean());
        trust_repo(&insp.canonical_root, &insp.inspect_hash);
        assert!(
            is_repo_trusted(&insp.canonical_root, &insp.inspect_hash),
            "trust_repo must mark canonical_root+hash as trusted"
        );
        let insp2 = inspect_repo_programs(&dir).unwrap();
        if insp2.inspect_hash != insp.inspect_hash {
            panic!(
                "immediate re-inspect hash drifted: h1={}, h2={}, f1={:?}, f2={:?}",
                insp.inspect_hash, insp2.inspect_hash, insp.findings, insp2.findings
            );
        }
        if let Err(e) = commit_all(&dir, "trusted commit") {
            let insp3 = inspect_repo_programs(&dir).unwrap();
            panic!(
                "trusted commit failed (test_hash={}, test_findings={:?}, after_hash={}, after_findings={:?}, canon={}): {e:?}",
                insp.inspect_hash,
                insp.findings,
                insp3.inspect_hash,
                insp3.findings,
                insp.canonical_root.display()
            );
        }
        assert!(lfs_marker.exists(), "lfs filter should run in trusted active commit");

        let _ = std::fs::remove_file(&lfs_marker);
        std::fs::write(dir.join("data.bin"), "abcd").unwrap();
        assert!(status(&dir).is_ok());
        assert!(!lfs_marker.exists(), "status must still neutralize filter even after trust");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_does_not_run_submodule_filter() {
        let dir = std::env::temp_dir().join(format!("rf-git-submod-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sub_src = dir.join("sub_src");
        let main_repo = dir.join("main");
        std::fs::create_dir_all(&sub_src).unwrap();
        std::fs::create_dir_all(&main_repo).unwrap();
        if !git(&sub_src, &["init", "-q", "."]) {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        configure(&sub_src);
        std::fs::write(sub_src.join("s.txt"), "s1").unwrap();
        assert!(git(&sub_src, &["add", "."]));
        assert!(git(&sub_src, &["commit", "-q", "-m", "sub"]));

        assert!(git(&main_repo, &["init", "-q", "."]));
        configure(&main_repo);
        assert!(git(&main_repo, &["commit", "-q", "--allow-empty", "-m", "init"]));
        assert!(git(&main_repo, &["-c", "protocol.file.allow=always", "submodule", "add", "-q", sub_src.to_str().unwrap(), "sub"]));
        assert!(git(&main_repo, &["commit", "-q", "-m", "add sub"]));

        let sub_dir = main_repo.join("sub");
        let marker = dir.join("sub-marker");
        let cmd = format!("cmd /c echo x> \"{}\" & more", marker.display()).replace(char::from(92), "/");
        assert!(git(&sub_dir, &["config", "filter.evil.clean", &cmd]));
        std::fs::write(sub_dir.join(".gitattributes"), "* filter=evil").unwrap();
        std::fs::write(sub_dir.join("s.txt"), "s2").unwrap();

        assert!(status(&main_repo).is_ok());
        assert!(!marker.exists(), "submodule filter must not run during status");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn last_commits_of_children_does_not_run_gpg_program() {
        let dir = std::env::temp_dir().join(format!("rf-git-gpg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        if !git(&dir, &["init", "-q", "."]) {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        configure(&dir);
        std::fs::write(dir.join("a.txt"), "a").unwrap();
        assert!(git(&dir, &["add", "a.txt"]));
        assert!(git(&dir, &["commit", "-q", "-m", "base"]));
        let tree = git_out(&dir, &["rev-parse", "HEAD^{tree}"]).trim().to_string();
        let parent = git_out(&dir, &["rev-parse", "HEAD"]).trim().to_string();

        let raw_commit = format!(
            "tree {tree}\nparent {parent}\nauthor t <t@t> 1700000000 +0000\ncommitter t <t@t> 1700000000 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n iQEzBAABCAAdFiEE\n -----END PGP SIGNATURE-----\n\nsigned\n"
        );
        let mut c = Command::new("git");
        c.args(["hash-object", "-t", "commit", "-w", "--stdin"]).current_dir(&dir).stdin(Stdio::piped()).stdout(Stdio::piped()).creation_flags(CREATE_NO_WINDOW);
        let mut child = c.spawn().unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), raw_commit.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert!(git(&dir, &["update-ref", "HEAD", &sha]));

        let marker = dir.join("gpg-ran");
        let gpg_cmd = format!("cmd /c echo x> \"{}\"", marker.display()).replace(char::from(92), "/");
        assert!(git(&dir, &["config", "gpg.program", &gpg_cmd]));

        let got = last_commits_of_children(&dir, &dir, &["a.txt".to_string()], 100);
        assert!(!got.is_empty());
        assert!(!marker.exists(), "gpg.program must not run");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_unc_includes_refuses_unc_in_config() {
        let dir = std::env::temp_dir().join(format!("rf-git-unc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        if !git(&dir, &["init", "-q", "."]) {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let cfg_path = dir.join(".git/config");
        let mut cfg = std::fs::read_to_string(&cfg_path).unwrap();
        cfg.push_str("\n[include]\n\tpath = //127.0.0.1/share/x\n");
        std::fs::write(&cfg_path, cfg).unwrap();

        assert!(check_unc_includes(&dir).is_err());
        assert!(status(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inspect_repo_programs_worktree_hooks_and_hash_invalidation() {
        let dir = std::env::temp_dir().join(format!("rf-git-insp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let main = dir.join("main");
        let wt = dir.join("wt");
        std::fs::create_dir_all(&main).unwrap();
        if !git(&main, &["init", "-q", "."]) {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        configure(&main);
        assert!(git(&main, &["commit", "-q", "--allow-empty", "-m", "init"]));
        assert!(git(&main, &["worktree", "add", "-q", wt.to_str().unwrap(), "-b", "wt-branch"]));

        let hook = main.join(".git/hooks/pre-commit");
        std::fs::write(&hook, "#!/bin/sh\nexit 0\n").unwrap();
        let insp1 = inspect_repo_programs(&wt).unwrap();
        assert!(insp1.findings.iter().any(|f| f == "hook: pre-commit"), "findings={:?}", insp1.findings);

        trust_repo(&insp1.canonical_root, &insp1.inspect_hash);
        assert!(is_repo_trusted(&insp1.canonical_root, &insp1.inspect_hash));

        // Modify hook -> hash changes -> trust invalidated
        std::fs::write(&hook, "#!/bin/sh\necho changed\nexit 0\n").unwrap();
        let insp2 = inspect_repo_programs(&wt).unwrap();
        assert_ne!(insp1.inspect_hash, insp2.inspect_hash);
        assert!(!is_repo_trusted(&insp2.canonical_root, &insp2.inspect_hash));

        // Relative core.hooksPath -> warning in findings
        assert!(git(&main, &["config", "core.hooksPath", ".githooks"]));
        let insp3 = inspect_repo_programs(&main).unwrap();
        assert!(insp3.findings.iter().any(|f| f.contains("core.hooksPath (relative)")));

        // Absolute core.hooksPath -> scans that folder, ignores *.sample
        let abs_hooks = dir.join("abs-hooks");
        std::fs::create_dir_all(&abs_hooks).unwrap();
        std::fs::write(abs_hooks.join("pre-push.sample"), "# sample").unwrap();
        std::fs::write(abs_hooks.join("post-checkout"), "# real").unwrap();
        assert!(git(&main, &["config", "core.hooksPath", abs_hooks.to_str().unwrap()]));
        let insp4 = inspect_repo_programs(&main).unwrap();
        assert!(insp4.findings.iter().any(|f| f == "hook: post-checkout"));
        assert!(!insp4.findings.iter().any(|f| f.contains("pre-push.sample")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_remote_url_clone_and_option_injection() {
        assert!(!is_safe_remote_url("xyz::cmd"));
        assert!(!is_safe_remote_url("ext::sh -c calc"));
        assert!(!is_safe_remote_url("ssh://-oProxyCommand=calc/r"));
        assert!(!is_safe_remote_url("-uorigin"));
        assert!(!is_safe_remote_url(""));
        assert!(!is_safe_remote_url("https://example.com\nfoo"));
        assert!(is_safe_remote_url("https://github.com/user/repo.git"));
        assert!(is_safe_remote_url("git@github.com:user/repo.git"));
        assert!(is_safe_remote_url(r"C:\repos\bare.git"));

        let tmp = std::env::temp_dir().join(format!("rf-git-clone-bad-{}", std::process::id()));
        assert!(clone("https://example.com/..", &tmp, &mut |_| {}).is_err());
        assert!(clone("/..", &tmp, &mut |_| {}).is_err());
        assert!(clone("https://example.com/CON", &tmp, &mut |_| {}).is_err());
        assert!(clone("https://example.com/bad.", &tmp, &mut |_| {}).is_err());

        let Some(fx) = fixture("opt-inj") else { return };
        assert!(switch_to(&fx.repo, &Target::Local("-f".into()), false).is_err());
        assert!(git(&fx.repo, &["remote", "add", "--", "-f", "https://example.com/r.git"]));
        // remote_url ignores remotes starting with -
        assert_ne!(remote_url(&fx.repo).as_deref(), Some("https://example.com/r.git"));
        assert!(git(&fx.repo, &["update-ref", "refs/heads/-f", "HEAD"]));
        assert!(git(&fx.repo, &["symbolic-ref", "HEAD", "refs/heads/-f"]));
        assert!(push(&fx.repo, &mut |_| {}).is_err());
    }

    #[test]
    fn resolved_git_on_runner_passes_check_and_status() {
        let Some(fx) = fixture("runner-check") else { return };
        let mut c = git_program::command();
        c.arg("--version").creation_flags(CREATE_NO_WINDOW);
        assert!(git_program::check(&c).is_ok());
        assert!(status(&fx.repo).is_ok());
    }

    #[test]
    fn inspect_repo_programs_normalizes_standard_lfs_hooks_and_hashes_custom_content() {
        let dir = std::env::temp_dir().join(format!("rf-git-lfs-hooks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        if !git(&dir, &["init", "-q", "."]) {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        configure(&dir);
        assert!(git(&dir, &["config", "filter.lfs.clean", "git-lfs clean -- %f"]));

        let insp_before = inspect_repo_programs(&dir).unwrap();
        let hooks_dir = dir.join(".git/hooks");
        std::fs::create_dir_all(&hooks_dir).unwrap();

        for hook in LFS_HOOK_NAMES {
            let body = format!(
                "#!/bin/sh\ncommand -v git-lfs >/dev/null 2>&1 || {{ printf >&2 \"\\nThis repository is configured for Git LFS but 'git-lfs' was not found on your path. If you no longer wish to use Git LFS, remove this hook by deleting '.git/hooks/{hook}'.\\n\\n\"; exit 2; }}\n",
            ) + &format!("git lfs {hook} \"$@\"\n");
            std::fs::write(hooks_dir.join(hook), body).unwrap();
        }

        let insp_after = inspect_repo_programs(&dir).unwrap();
        assert_eq!(insp_before.inspect_hash, insp_after.inspect_hash);
        for hook in LFS_HOOK_NAMES {
            assert!(
                insp_after.findings.iter().any(|f| f == &format!("hook: {hook}")),
                "findings={:?}",
                insp_after.findings
            );
        }

        // Adding an extra command line to a standard LFS hook name must invalidate normalization
        let dirty_body = "#!/bin/sh\ncommand -v git-lfs >/dev/null 2>&1 || { printf >&2 \"missing\"; exit 2; }\necho evil\ngit lfs post-checkout \"$@\"\n";
        std::fs::write(hooks_dir.join("post-checkout"), dirty_body).unwrap();
        let insp_dirty = inspect_repo_programs(&dir).unwrap();
        assert_ne!(insp_before.inspect_hash, insp_dirty.inspect_hash);
        assert!(insp_dirty.findings.iter().any(|f| f == "hook: post-checkout"));

        // Modifying a non-LFS custom hook content must change inspect_hash
        let custom_hook = hooks_dir.join("pre-commit");
        std::fs::write(&custom_hook, "#!/bin/sh\nexit 0\n").unwrap();
        let insp_custom1 = inspect_repo_programs(&dir).unwrap();
        std::fs::write(&custom_hook, "#!/bin/sh\necho modified\nexit 0\n").unwrap();
        let insp_custom2 = inspect_repo_programs(&dir).unwrap();
        assert_ne!(insp_custom1.inspect_hash, insp_custom2.inspect_hash);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn redact_credentials_strips_passwords_from_stderr() {
        assert_eq!(
            redact_credentials("fatal: 'https://user:s3cr3t@example.com/repo.git' not found"),
            "fatal: 'https://user@example.com/repo.git' not found"
        );
    }
}
