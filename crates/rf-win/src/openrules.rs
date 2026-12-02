//! Opening a file the way the user set it up: with their own program for its type when there is one (`rf_core::openrules`), else
//! with Windows' default. One table for the process, set from the settings; the opening itself happens on whatever thread asks
//! (never the UI thread: starting a program can take a moment).

use std::path::Path;
use std::sync::{Arc, RwLock};

use rf_core::openrules::{self, OpenRule};

static RULES: RwLock<Option<Arc<Vec<OpenRule>>>> = RwLock::new(None);

/// The user's lists, as the settings have them now.
pub fn set(rules: Vec<OpenRule>) {
    if let Ok(mut r) = RULES.write() {
        *r = Some(Arc::new(rules));
    }
}

/// The lists the process follows.
pub fn rules() -> Arc<Vec<OpenRule>> {
    RULES.read().ok().and_then(|r| r.clone()).unwrap_or_default()
}

/// The user's programs for this file ("Open with"), in their order; empty when its type has no list.
pub fn programs_for(path: &Path) -> Vec<String> {
    match openrules::ext_of(path) {
        Some(ext) => openrules::programs_for(&rules(), &ext).to_vec(),
        None => Vec::new(),
    }
}

/// How a file was opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Opened {
    /// Windows' default for the type.
    Default,
    /// The user's program for the type.
    With(String),
    /// The user's program could not be started (moved, removed): Windows' default opened the file instead.
    Fallback { program: String, error: String },
}

/// What a double click on this file opens it with: the user's program, or `None` for Windows' default. A folder is never a rule's
/// (a folder can be called "notes.js").
pub fn default_for(path: &Path, rules: &[OpenRule], is_dir: impl Fn(&Path) -> bool) -> Option<String> {
    let ext = openrules::ext_of(path)?;
    let program = openrules::default_program(rules, &ext)?;
    (!is_dir(path)).then(|| program.to_string())
}

/// Opens a file as a double click does: with the user's program for its type when there is one, else with Windows' default. A
/// program that cannot be started does not leave the file unopened: Windows' default is used and the answer says so.
pub fn open(path: &Path) -> anyhow::Result<Opened> {
    open_in_order(path, rf_core::sort::SortKey::Name, true)
}

/// [`open`], for a file shown in a folder sorted this way: a packaged app (Photos, Media Player) is told about the folder's other
/// files in this order, so its Previous and Next walk the folder as the list does (`neighbours`, issue 70).
pub fn open_in_order(path: &Path, key: rf_core::sort::SortKey, ascending: bool) -> anyhow::Result<Opened> {
    let Some(program) = default_for(path, &rules(), |p| p.is_dir()) else {
        if crate::neighbours::opens_in_packaged_app(path) {
            match crate::neighbours::launch(path, crate::neighbours::sort_property(key), ascending) {
                Ok(()) => return Ok(Opened::Default),
                Err(e) => log::warn!("open {path:?} with its folder: {e:#}; opened alone"),
            }
        }
        crate::shell::open(path)?;
        return Ok(Opened::Default);
    };
    match open_in(&program, path) {
        Ok(()) => Ok(Opened::With(program)),
        Err(e) => {
            log::warn!("open rules: {program:?} could not be started for {path:?}: {e:#}");
            crate::shell::open(path)?;
            Ok(Opened::Fallback { program, error: format!("{e:#}") })
        }
    }
}

/// Starts `program` with the file as its argument, in the file's folder (what "Open with" does for a program the user chose).
pub fn open_in(program: &str, file: &Path) -> anyhow::Result<()> {
    let trimmed = program.trim();
    anyhow::ensure!(!trimmed.is_empty(), "program name is empty");
    let resolved = if rf_core::addrcmd::has_dir_part(trimmed) {
        let path = std::path::PathBuf::from(trimmed);
        anyhow::ensure!(path.is_absolute(), "program path must be absolute: {trimmed}");
        path
    } else {
        let excluded: Vec<&Path> = file.parent().into_iter().collect();
        let candidates = rf_core::addrcmd::candidate_names(trimmed);
        let name_refs: Vec<&str> = candidates.iter().map(String::as_str).collect();
        crate::sysprog::resolve_on_path_excluding(&name_refs, &excluded)
            .ok_or_else(|| anyhow::anyhow!("program not found: {trimmed}"))?
    };
    crate::shell::run_program(&resolved, &openrules::file_argument(file), file.parent())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(exts: &[&str], programs: &[&str], double_click: bool) -> OpenRule {
        OpenRule { exts: exts.iter().map(|s| s.to_string()).collect(), programs: programs.iter().map(|s| s.to_string()).collect(), double_click }
    }

    #[test]
    fn a_double_click_takes_the_users_program_only_for_a_file_of_a_listed_type() {
        let rules = [rule(&["dll"], &[r"C:\t\dnSpy.exe", r"C:\t\ghidra.bat"], true), rule(&["exe"], &[r"C:\t\ghidra.bat"], false)];
        let file = |_: &Path| false;
        assert_eq!(default_for(Path::new(r"C:\a\Lib.DLL"), &rules, file), Some(r"C:\t\dnSpy.exe".into()));
        assert_eq!(default_for(Path::new(r"C:\a\notes.txt"), &rules, file), None);
        assert_eq!(default_for(Path::new(r"C:\a\setup.exe"), &rules, file), None, "the list leaves the double click to Windows");
        assert_eq!(default_for(Path::new(r"C:\a\README"), &rules, file), None);
        // a folder whose name ends like a listed type is still a folder
        assert_eq!(default_for(Path::new(r"C:\a\backup.dll"), &rules, |_| true), None);
        assert_eq!(default_for(Path::new(r"C:\a\Lib.dll"), &[], file), None);
    }

    /// A program that is not there cannot be started: the error comes back and nothing else happens (the fallback to Windows'
    /// default is `open`'s, which would open a real file and is not run by a test).
    #[test]
    fn a_program_that_is_not_there_is_an_error() {
        let missing = std::env::temp_dir().join(format!("rf-openrules-{}", std::process::id())).join("no-such-program.exe");
        assert!(open_in(&missing.to_string_lossy(), Path::new(r"C:\Windows\win.ini")).is_err());
    }

    #[test]
    fn open_in_ignores_program_next_to_the_target_file() {
        let dir = std::env::temp_dir().join(format!("rf-openrules-cwd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let decoy = dir.join("tool.exe");
        let file_in_dir = dir.join("sample.txt");
        std::fs::write(&decoy, b"decoy").unwrap();
        std::fs::write(&file_in_dir, b"hello").unwrap();
        let res = open_in("tool.exe", &file_in_dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(res.is_err(), "bare program name must not resolve inside file.parent()");
    }
}
