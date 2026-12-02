//! Browsing inside archives like folders (Files' "browsable archives"): a path such as
//! `C:\x\photos.zip\2024\summer` lists the archive's `2024/summer` entries. Listings are cached
//! per archive version; opening or copying an item extracts just that item into a new temp
//! folder and uses the real file from there.
//!
//! Every function here touches the disk: call them off the UI thread.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use gpui_kit::AppContext;
use rf_core::{Entry, EntryKind};

use crate::t;

/// Archive types that open like folders (single-stream .gz/.xz/.zst files open normally).
pub fn is_browsable(p: &Path) -> bool {
    let n = lower_name(p);
    ends_with_archive_suffix(&n)
        // first part of a split archive (name.7z.001, name.zip.001…); a bare `name.001` is told by its first bytes (disk access)
        || (n.ends_with(".001") && rf_archive::is_supported(p))
}

const ARCHIVE_SUFFIXES: [&str; 18] =
    [".zip", ".7z", ".tar", ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.zst", ".tzst", ".tar.bz2", ".tbz2", ".tbz", ".jar", ".apk", ".nupkg", ".vsix", ".rar", ".iso"];

fn lower_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default()
}

fn ends_with_archive_suffix(n: &str) -> bool {
    ARCHIVE_SUFFIXES.iter().any(|s| n.ends_with(s))
}

/// [`is_browsable`] from the name alone, for the UI thread: it never opens the file. A bare `name.001` (a split set whose format only
/// the first bytes tell) counts as not browsable here; `name.7z.001` is told by its name.
pub fn is_browsable_by_name(p: &Path) -> bool {
    let n = lower_name(p);
    ends_with_archive_suffix(&n) || n.strip_suffix(".001").is_some_and(ends_with_archive_suffix)
}

/// Whether the name of `p` MAY be that of an archive: [`is_browsable_by_name`] and any `.001`, which only the first bytes can tell.
/// Never opens the file.
pub fn may_be_archive_name(p: &Path) -> bool {
    is_browsable_by_name(p) || lower_name(p).ends_with(".001")
}

/// WinRAR's Rar.exe (looked up once; RAR creation needs it).
pub fn winrar() -> Option<PathBuf> {
    static EXE: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    EXE.get_or_init(rf_archive::rar_exe).clone()
}

// ---------- passwords (remembered for this session only, never written to disk) ----------

static PASSWORDS: Mutex<Option<HashMap<PathBuf, String>>> = Mutex::new(None);

pub fn set_password(archive: &Path, pw: Option<String>) {
    {
        let mut g = PASSWORDS.lock().unwrap();
        let m = g.get_or_insert_with(HashMap::new);
        match pw {
            Some(p) => {
                m.insert(archive.to_path_buf(), p);
            }
            None => {
                m.remove(archive);
            }
        }
    }
    // a listing made without the password may be incomplete (7z hides even names)
    if let Some(c) = LISTINGS.lock().unwrap().as_mut() {
        c.remove(archive);
    }
}

pub fn options(archive: &Path) -> rf_archive::Options {
    rf_archive::Options {
        password: PASSWORDS.lock().unwrap().as_ref().and_then(|m| m.get(archive).cloned()),
        zone_identifier: rf_win::fileinfo::read_zone_identifier(archive),
        ..Default::default()
    }
}

/// Prefix of a listing error that asks for the archive's password.
pub const PASSWORD_MARK: &str = "\u{1}pw:";

/// `Some(true)` = a password was given but is wrong, `Some(false)` = one is needed.
pub fn password_problem(e: &anyhow::Error) -> Option<bool> {
    e.chain().find_map(|c| c.downcast_ref::<rf_archive::PasswordError>()).map(|p| matches!(p, rf_archive::PasswordError::Wrong))
}

/// Before browsing a protected archive: `Some(false)` = a password is needed, `Some(true)` =
/// the remembered one is wrong (and is forgotten), `None` = go ahead. Disk access.
pub fn password_gate(archive: &Path) -> Option<bool> {
    if !rf_archive::needs_password(archive).unwrap_or(false) {
        return None;
    }
    let opts = options(archive);
    if opts.password.is_none() {
        return Some(false);
    }
    match rf_archive::check_password(archive, &opts) {
        Err(e) if password_problem(&e).is_some() => {
            set_password(archive, None);
            Some(true)
        }
        _ => None,
    }
}

/// Needs a password that we don't have yet? (cheap probe; disk access)
pub fn needs_password_now(archive: &Path) -> bool {
    options(archive).password.is_none() && rf_archive::needs_password(archive).unwrap_or(false)
}

/// Estimated total uncompressed byte size of `archive` from its listing.
pub fn estimated_unpacked_bytes(archive: &Path) -> u64 {
    rf_archive::list_with(archive, &options(archive))
        .map(|es| es.iter().map(|e| e.size).fold(0u64, u64::saturating_add))
        .unwrap_or(0)
}

/// Available free bytes on the volume containing `dest` (walking up to the nearest existing ancestor).
pub fn free_space_at(dest: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    let mut cur = dest;
    while !cur.exists() {
        cur = cur.parent()?;
    }
    let w: Vec<u16> = cur.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut free = 0u64;
    let ok = unsafe {
        windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            windows::core::PCWSTR(w.as_ptr()),
            Some(&mut free),
            None,
            None,
        )
    }
    .is_ok();
    ok.then_some(free)
}

/// Returns `Some((needed, free))` when estimated unpacked size exceeds free space at `dest`.
pub fn space_shortfall(archives: &[PathBuf], dest: &Path) -> Option<(u64, u64)> {
    let free = free_space_at(dest)?;
    let needed = archives
        .iter()
        .fold(0u64, |acc, a| acc.saturating_add(estimated_unpacked_bytes(a)));
    (needed > free).then_some((needed, free))
}

/// Paste / drop into an archive's folder view: adds `sources` under `inner`.
pub fn add_into(cx: &mut gpui_kit::App, archive: PathBuf, inner: PathBuf, sources: Vec<PathBuf>) {
    let title = format!("{} {} → {}", t!("Arşive ekleniyor:"), crate::i18n::items(sources.len()), rf_core::history::display_name(&archive));
    let inner_dir = inner.to_string_lossy().replace('\\', "/").trim_matches('/').to_string();
    crate::status_center::start(cx, title, move |t| {
        let cancel = t.cancel.clone();
        let opts = options(&archive);
        let mut prog = crate::status_center::archive_progress_pub(&t);
        match rf_archive::add(&archive, &sources, &inner_dir, &opts, &mut prog, &|| cancel.load(std::sync::atomic::Ordering::Relaxed)) {
            Ok(_) => Ok(true),
            Err(e) if e.downcast_ref::<rf_archive::Cancelled>().is_some() => Ok(false),
            Err(e) => Err(e),
        }
    });
}

/// F2 inside an archive: renames the entry (a folder renames everything below it).
pub fn rename_inside(cx: &mut gpui_kit::App, archive: PathBuf, inner: String, new_name: String) {
    let title = format!("{} {} → {new_name}", t!("Arşivde yeniden adlandırılıyor:"), inner.rsplit('/').next().unwrap_or_default());
    crate::status_center::start(cx, title, move |t| {
        let cancel = t.cancel.clone();
        let opts = options(&archive);
        let mut prog = crate::status_center::archive_progress_pub(&t);
        match rf_archive::rename(&archive, &inner, &new_name, &opts, &mut prog, &|| cancel.load(std::sync::atomic::Ordering::Relaxed)) {
            Ok(_) => Ok(true),
            Err(e) if e.downcast_ref::<rf_archive::Cancelled>().is_some() => Ok(false),
            Err(e) => Err(e),
        }
    });
}

/// "New folder" inside an archive.
pub fn mkdir_inside(cx: &mut gpui_kit::App, archive: PathBuf, inner_dir: String, name: String) {
    let title = format!("{} {name}", t!("Arşivde klasör oluşturuluyor:"));
    crate::status_center::start(cx, title, move |t| {
        let cancel = t.cancel.clone();
        let opts = options(&archive);
        let mut prog = crate::status_center::archive_progress_pub(&t);
        match rf_archive::create_dir(&archive, &inner_dir, &name, &opts, &mut prog, &|| cancel.load(std::sync::atomic::Ordering::Relaxed)) {
            Ok(_) => Ok(true),
            Err(e) if e.downcast_ref::<rf_archive::Cancelled>().is_some() => Ok(false),
            Err(e) => Err(e),
        }
    });
}

/// `name`, `name (2)`, … — the first one not among `taken` (case-insensitive).
pub fn unique_name(base: &str, ext: &str, taken: &[String]) -> String {
    let lower: Vec<String> = taken.iter().map(|t| t.to_lowercase()).collect();
    let mut n = 1;
    loop {
        let cand = if n == 1 { format!("{base}{ext}") } else { format!("{base} ({n}){ext}") };
        if !lower.contains(&cand.to_lowercase()) {
            return cand;
        }
        n += 1;
    }
}

/// Delete inside an archive (selection of an archive's folder view).
pub fn delete_inside(cx: &mut gpui_kit::App, archive: PathBuf, inners: Vec<String>) {
    let title = format!("{} {} ← {}", t!("Arşivden siliniyor:"), crate::i18n::items(inners.len()), rf_core::history::display_name(&archive));
    crate::status_center::start(cx, title, move |t| {
        let cancel = t.cancel.clone();
        let opts = options(&archive);
        let mut prog = crate::status_center::archive_progress_pub(&t);
        match rf_archive::delete(&archive, &inners, &opts, &mut prog, &|| cancel.load(std::sync::atomic::Ordering::Relaxed)) {
            Ok(_) => Ok(true),
            Err(e) if e.downcast_ref::<rf_archive::Cancelled>().is_some() => Ok(false),
            Err(e) => Err(e),
        }
    });
}

/// Asks for an archive's password; `then` runs once one was entered.
pub fn ask_password(archive: PathBuf, wrong: bool, window: &mut gpui_kit::Window, cx: &mut gpui_kit::App, then: impl Fn(&mut gpui_kit::App) + 'static) {
    use crate::prompt::{Button, Kind};
    let msg = if wrong { t!("Parola yanlış. Tekrar deneyin.") } else { t!("Bu arşiv parola ile korunuyor.") };
    let name = rf_core::history::display_name(&archive);
    crate::prompt::show_secret(
        format!("{} — {name}", t!("Parola")),
        Some(msg.to_string()),
        t!("Parola").to_string(),
        vec![
            Button::new(t!("Tamam"), Kind::Primary, move |text, _, cx| {
                let pw = text.unwrap_or_default();
                if pw.is_empty() {
                    return Err(t!("Parola boş olamaz").to_string());
                }
                set_password(&archive, Some(pw));
                then(cx);
                Ok(())
            }),
            Button::cancel(),
        ],
        window,
        cx,
    );
}

/// Whether some component of `p` is named like an archive (no disk access, except the first bytes of a `.001` file: use
/// [`is_browsable_path_by_name`] on the UI thread).
pub fn is_browsable_path(p: &Path) -> bool {
    p.ancestors().any(is_browsable)
}

/// [`is_browsable_path`] from the names alone: it never opens a file.
pub fn is_browsable_path_by_name(p: &Path) -> bool {
    p.ancestors().any(is_browsable_by_name)
}

/// Splits a path into (archive file, path inside it) when some ancestor is an archive file.
/// A plain folder (or a non-existent path outside any archive) gives `None`.
pub fn split(path: &Path) -> Option<(PathBuf, PathBuf)> {
    // (the disk is asked only when a name in the path looks like an archive: see nav_touch)
    crate::nav_touch::archive_split(&crate::nav_touch::RealDisk, path)
}

/// [`split`] for an item somewhere inside an archive: None for the archive file itself (which
/// splits as its own root, with an empty inner path).
pub fn split_inside(path: &Path) -> Option<(PathBuf, PathBuf)> {
    split(path).filter(|(_, inner)| !inner.as_os_str().is_empty())
}

type Listing = Arc<Vec<rf_archive::ArchiveEntry>>;

static LISTINGS: Mutex<Option<HashMap<PathBuf, (i64, Listing)>>> = Mutex::new(None);

fn mtime_ms(p: &Path) -> i64 {
    std::fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn listing(archive: &Path) -> anyhow::Result<Listing> {
    let m = mtime_ms(archive);
    {
        let g = LISTINGS.lock().unwrap();
        if let Some((t, l)) = g.as_ref().and_then(|c| c.get(archive)) {
            if *t == m {
                return Ok(l.clone());
            }
        }
    }
    let l: Listing = Arc::new(rf_archive::list_with(archive, &options(archive))?);
    let mut g = LISTINGS.lock().unwrap();
    let c = g.get_or_insert_with(HashMap::new);
    if c.len() > 32 {
        c.clear();
    }
    c.insert(archive.to_path_buf(), (m, l.clone()));
    Ok(l)
}

/// The entries directly inside `inner` (folders implied by deeper paths included).
pub fn list_inside(archive: &Path, inner: &Path) -> anyhow::Result<Vec<Entry>> {
    let l = listing(archive)?;
    let prefix: String = inner.to_string_lossy().replace('\\', "/").trim_matches('/').to_string();
    let mut out: BTreeMap<String, Entry> = BTreeMap::new();
    for e in l.iter() {
        let p = e.path.replace('\\', "/");
        let p = p.trim_matches('/');
        let rest = if prefix.is_empty() {
            p
        } else if let Some(r) = p.strip_prefix(&prefix).and_then(|r| r.strip_prefix('/')) {
            r
        } else {
            continue;
        };
        if rest.is_empty() {
            continue;
        }
        match rest.split_once('/') {
            // a deeper entry: its first component is a folder here
            Some((dir, _)) => {
                out.entry(dir.to_lowercase()).or_insert_with(|| Entry::new(dir, EntryKind::Dir, 0, e.modified_ms, 0, 0x10));
            }
            None => {
                let kind = if e.is_dir { EntryKind::Dir } else { EntryKind::File };
                // read-only; encrypted members carry the Windows "encrypted" bit (a lock in the list)
                let attrs = if e.is_dir { 0x10 } else { 0x01 | if e.encrypted { rf_core::attrs::ENCRYPTED } else { 0 } };
                out.insert(rest.to_lowercase(), Entry::new(rest, kind, e.size, e.modified_ms, 0, attrs));
            }
        }
    }
    Ok(out.into_values().collect())
}

/// Where items opened or copied out of archives are extracted.
pub(crate) fn temp_root() -> PathBuf {
    std::env::temp_dir().join("rustyfiles-arsiv")
}

/// Extracts the given items (paths inside archives) into a new temp folder per archive and
/// returns where each one landed, in order. Only the selected members are decoded; paths that
/// exist on disk pass through unchanged.
pub fn extract_items(paths: &[PathBuf], cancelled: &dyn Fn() -> bool, progress: &mut dyn FnMut(rf_archive::Progress)) -> anyhow::Result<Vec<PathBuf>> {
    extract_items_max(paths, None, cancelled, progress)
}

/// The most a copy made without the user asking for it (the preview pane, DirectLook following the selection) may write: a member
/// whose stream is far bigger than its header says is stopped there (a private security report: such a copy could fill TEMP).
const AUTO_COPY_MAX: u64 = PREVIEW_EXTRACT_RESTED_MAX + (64 << 20);

/// [`extract_items`] with a limit on the bytes written (see `rf_archive::Options::max_bytes`).
pub fn extract_items_max(paths: &[PathBuf], max_bytes: Option<u64>, cancelled: &dyn Fn() -> bool, progress: &mut dyn FnMut(rf_archive::Progress)) -> anyhow::Result<Vec<PathBuf>> {
    let mut out: Vec<PathBuf> = paths.to_vec();
    // archive → (indexes into `paths`, inner paths)
    let mut groups: Vec<(PathBuf, Vec<usize>, Vec<PathBuf>)> = Vec::new();
    for (i, p) in paths.iter().enumerate() {
        if p.exists() {
            continue;
        }
        let Some((a, inner)) = split(p) else { continue };
        match groups.iter_mut().find(|g| g.0 == a) {
            Some(g) => {
                g.1.push(i);
                g.2.push(inner);
            }
            None => groups.push((a, vec![i], vec![inner])),
        }
    }
    for (archive, idx, inners) in groups {
        let stem = archive.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let dir = create_unique_temp_dir(&stem)?;
        let mut opts = options(&archive);
        opts.only = inners.iter().map(|p| p.to_string_lossy().replace('\\', "/")).collect();
        opts.max_bytes = max_bytes;
        if let Err(e) = rf_archive::extract_with(&archive, &dir, &opts, progress, cancelled) {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
        for (i, inner) in idx.into_iter().zip(inners) {
            let p = dir.join(&inner);
            if !p.exists() {
                let _ = std::fs::remove_dir_all(&dir);
                anyhow::bail!("{}: {}", t!("Arşivde bulunamadı"), inner.display());
            }
            out[i] = p;
        }
    }
    Ok(out)
}

fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish()
}

fn create_unique_temp_dir(stem: &str) -> anyhow::Result<PathBuf> {
    let root = temp_root();
    std::fs::create_dir_all(&root)?;
    for _ in 0..16 {
        let dir = root.join(format!("{stem}-{:016x}", random_u64()));
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("could not create unique temp directory")
}

fn is_reparse_point(m: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        m.file_type().is_symlink() || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        m.file_type().is_symlink()
    }
}

fn clean_temp_in(root: &Path, old: std::time::Duration) {
    let Ok(rd) = std::fs::read_dir(root) else { return };
    for e in rd.flatten() {
        let path = e.path();
        let Ok(m) = std::fs::symlink_metadata(&path) else { continue };
        let age = m.created().or_else(|_| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if !age.is_some_and(|a| a > old) {
            continue;
        }
        if is_reparse_point(&m) {
            if std::fs::remove_dir(&path).is_err() {
                let _ = std::fs::remove_file(&path);
            }
        } else if m.is_dir() {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// Deletes extraction folders older than two days (an app may still have a newer one open).
pub fn clean_temp() {
    clean_temp_in(&temp_root(), std::time::Duration::from_secs(2 * 24 * 3600));
}

const TEMP_HEADROOM: u64 = 256 << 20;

fn temp_max_bytes() -> u64 {
    free_space_at(&temp_root())
        .map(|f| f.saturating_sub(TEMP_HEADROOM))
        .unwrap_or(1 << 30)
}

fn estimated_selected_bytes(paths: &[PathBuf]) -> u64 {
    let mut groups: Vec<(PathBuf, Vec<String>)> = Vec::new();
    for p in paths {
        if p.exists() {
            continue;
        }
        let Some((a, inner)) = split(p) else { continue };
        let inner_str = inner.to_string_lossy().replace("\\", "/").trim_matches('/').to_string();
        match groups.iter_mut().find(|g| g.0 == a) {
            Some(g) => g.1.push(inner_str),
            None => groups.push((a, vec![inner_str])),
        }
    }
    let mut total = 0u64;
    for (archive, inners) in groups {
        let Ok(l) = listing(&archive) else { continue };
        for e in l.iter() {
            let ep = e.path.replace("\\", "/");
            let ep = ep.trim_matches('/');
            let matched = inners.iter().any(|sel| {
                sel.is_empty()
                    || ep == sel
                    || ep.strip_prefix(sel.as_str()).is_some_and(|r| r.starts_with("/"))
            });
            if matched {
                total = total.saturating_add(e.size);
            }
        }
    }
    total
}

fn confirm_temp_space(
    cx: &mut gpui_kit::App,
    est: u64,
    max_bytes: u64,
    proceed: impl Fn(&mut gpui_kit::App) + 'static,
) {
    let proceed = std::rc::Rc::new(proceed);
    if est > max_bytes {
        if let Some(w) = cx.active_window() {
            let proceed_btn = proceed.clone();
            let shown = w
                .update(cx, |_, window, cx| {
                    crate::prompt::show(
                        crate::i18n::tx("Geçici klasörde yeterli alan olmayabilir", "Not enough space in temp folder"),
                        Some(
                            crate::i18n::tx(
                                "Seçili öğeler geçici klasördeki boş alanı (256 MiB pay hariç) aşabilir. Yine de çıkarılsın mı?",
                                "The selected items may exceed the free space in the temp folder (after a 256 MiB margin). Extract anyway?",
                            )
                            .to_string(),
                        ),
                        None,
                        vec![
                            crate::prompt::Button::new(
                                crate::i18n::tx("Yine de çıkar", "Extract anyway"),
                                crate::prompt::Kind::Primary,
                                move |_, _, cx| {
                                    proceed_btn(cx);
                                    Ok(())
                                },
                            ),
                            crate::prompt::Button::cancel(),
                        ],
                        window,
                        cx,
                    );
                })
                .is_ok();
            if shown {
                return;
            }
        }
    }
    proceed(cx);
}

fn start_open_items(cx: &mut gpui_kit::App, paths: Vec<PathBuf>, max_bytes: u64) {
    let title = format!("{} {}", t!("Arşivden açılıyor:"), names(&paths));
    crate::status_center::start(cx, title, move |t| {
        let cancel = t.cancel.clone();
        let mut prog = crate::status_center::archive_progress_pub(&t);
        let real = match extract_items_max(&paths, Some(max_bytes), &|| cancel.load(std::sync::atomic::Ordering::Relaxed), &mut prog) {
            Ok(r) => r,
            Err(e) if e.downcast_ref::<rf_archive::Cancelled>().is_some() => return Ok(false),
            Err(e) => return Err(e),
        };
        for p in real {
            rf_win::openrules::open(&p)?;
        }
        Ok(true)
    });
}

const DANGEROUS_EXTS: [&str; 17] = [
    "exe", "com", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "wsh", "msi", "msp", "scr", "hta", "lnk", "cpl", "reg",
];

pub fn is_dangerous_executable_name(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| DANGEROUS_EXTS.iter().any(|d| d.eq_ignore_ascii_case(e)))
}

fn dangerous_executable_names(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .filter(|p| is_dangerous_executable_name(p))
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect()
}

fn confirm_dangerous_open(
    cx: &mut gpui_kit::App,
    paths: &[PathBuf],
    proceed: impl Fn(&mut gpui_kit::App) + 'static,
) {
    let proceed = std::rc::Rc::new(proceed);
    let names = dangerous_executable_names(paths);
    if !names.is_empty() {
        if let Some(w) = cx.active_window() {
            let proceed_btn = proceed.clone();
            let list = names.join(", ");
            let msg = format!(
                "{}\n\n{list}",
                crate::i18n::tx(
                    "Bu dosya varsayılan uygulama ile açılacak ve çalıştırılabilir kod içerebilir. Devam etmek istiyor musunuz?",
                    "This file will be opened with its default application and may run executable code. Continue?",
                )
            );
            let shown = w
                .update(cx, |_, window, cx| {
                    crate::prompt::show(
                        crate::i18n::tx("Çalıştırılabilir dosya uyarısı", "Executable file warning"),
                        Some(msg.clone()),
                        None,
                        vec![
                            crate::prompt::Button::new(
                                crate::i18n::tx("Yine de aç", "Open anyway"),
                                crate::prompt::Kind::Primary,
                                move |_, _, cx| {
                                    proceed_btn(cx);
                                    Ok(())
                                },
                            ),
                            crate::prompt::Button::cancel(),
                        ],
                        window,
                        cx,
                    );
                })
                .is_ok();
            if shown {
                return;
            }
        }
    }
    proceed(cx);
}

/// Opens items inside archives: extracts just them (Status Center shows progress and errors),
/// then opens each with its default app.
pub fn open_items(cx: &mut gpui_kit::App, paths: Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }
    let paths_for_probe = paths.clone();
    confirm_dangerous_open(cx, &paths, move |cx| {
        let paths = paths_for_probe.clone();
        let probe = cx.background_spawn({
            let paths = paths.clone();
            async move { (temp_max_bytes(), estimated_selected_bytes(&paths)) }
        });
        cx.spawn(async move |cx| {
            let (max_bytes, est) = probe.await;
            cx.update(|cx| {
                confirm_temp_space(cx, est, max_bytes, move |cx| {
                    start_open_items(cx, paths.clone(), max_bytes);
                });
            });
        })
        .detach();
    });
}

fn start_copy_items(cx: &mut gpui_kit::App, paths: Vec<PathBuf>, max_bytes: u64) {
    let (tx, rx) = std::sync::mpsc::channel();
    rf_win::sta::run(move |owner| {
        if let Err(e) = rf_win::clipboard::clear(owner) {
            log::warn!("clipboard: {e:#}");
        }
        let _ = tx.send(rf_win::clipboard::sequence());
    });
    let title = format!("{} {}", t!("Arşivden kopyalanıyor:"), names(&paths));
    crate::status_center::start(cx, title, move |t| {
        let seq = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap_or(0);
        let cancel = t.cancel.clone();
        let mut prog = crate::status_center::archive_progress_pub(&t);
        let real = match extract_items_max(&paths, Some(max_bytes), &|| cancel.load(std::sync::atomic::Ordering::Relaxed), &mut prog) {
            Ok(r) => r,
            Err(e) if e.downcast_ref::<rf_archive::Cancelled>().is_some() => return Ok(false),
            Err(e) => return Err(e),
        };
        if rf_win::clipboard::sequence() != seq {
            // the user copied something else in the meantime: keep that
            return Ok(true);
        }
        let (tx, rx) = std::sync::mpsc::channel();
        rf_win::sta::run(move |owner| {
            let _ = tx.send(rf_win::clipboard::set_files(owner, &real, rf_win::fileops::Transfer::Copy));
        });
        rx.recv().map_err(|_| anyhow::anyhow!("pano"))??;
        Ok(true)
    });
}

/// Ctrl+C on items inside an archive: the clipboard is emptied at once (a quick paste must not
/// paste what was there before), the items are extracted, then the copies go on the clipboard
/// unless something else was copied meanwhile. Cut copies: the archive is left as it is.
pub fn copy_items(cx: &mut gpui_kit::App, paths: Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }
    let probe = cx.background_spawn({
        let paths = paths.clone();
        async move { (temp_max_bytes(), estimated_selected_bytes(&paths)) }
    });
    cx.spawn(async move |cx| {
        let (max_bytes, est) = probe.await;
        cx.update(|cx| {
            confirm_temp_space(cx, est, max_bytes, move |cx| {
                start_copy_items(cx, paths.clone(), max_bytes);
            });
        });
    })
    .detach();
}

/// Copies extracted for DirectLook: (archive, mtime, inner) → file. Moving through an archive
/// with the arrow keys must not extract the same member again and again.
static LOOK_COPIES: Mutex<Option<HashMap<(PathBuf, i64, PathBuf), PathBuf>>> = Mutex::new(None);

/// Members bigger than this are not extracted just because the selection passed over them.
const LOOK_FOLLOW_MAX: u64 = 64 << 20;

/// Sends a DirectLook message for `path`. An item inside an archive is extracted first (in the
/// background) and DirectLook gets the real file; `follow` (selection moved) skips big members.
pub fn look_send(path: PathBuf, size: u64, follow: bool) {
    use crate::look::ipc::{Msg, send};
    let msg = move |p: PathBuf| if follow { Msg::Follow(p) } else { Msg::Toggle(p) };
    if path.exists() || split(&path).is_none() {
        send(msg(path), !follow);
        return;
    }
    if follow && size > LOOK_FOLLOW_MAX {
        return;
    }
    std::thread::spawn(move || {
        if let Some(real) = real_copy(&path) {
            send(msg(real), !follow);
        }
    });
}

/// A real file for an item inside an archive: extracted once (blocking), then reused while the
/// archive is unchanged. `None` when it isn't in an archive or can't be extracted.
pub fn real_copy(path: &Path) -> Option<PathBuf> {
    real_copy_with(path, &|| false)
}

/// [`real_copy`] that can be given up part way: `cancelled` is asked while the member is decoded (the partial file is removed).
pub fn real_copy_with(path: &Path, cancelled: &dyn Fn() -> bool) -> Option<PathBuf> {
    let (archive, inner) = split(path)?;
    let key = (archive.clone(), mtime_ms(&archive), inner);
    if let Some(p) = LOOK_COPIES.lock().unwrap().as_ref().and_then(|m| m.get(&key).cloned()).filter(|p| p.exists()) {
        return Some(p);
    }
    match extract_items_max(&[path.to_path_buf()], Some(AUTO_COPY_MAX), cancelled, &mut |_| {}) {
        Ok(mut v) => {
            let p = v.pop()?;
            let mut g = LOOK_COPIES.lock().unwrap();
            let m = g.get_or_insert_with(HashMap::new);
            if m.len() > 256 {
                m.clear();
            }
            m.insert(key, p.clone());
            Some(p)
        }
        Err(e) if e.downcast_ref::<rf_archive::Cancelled>().is_some() => None,
        Err(e) => {
            log::warn!("archive item {path:?}: {e:#}");
            None
        }
    }
}

/// Members up to this size are extracted for the preview pane as the selection moves.
pub const PREVIEW_EXTRACT_MAX: u64 = LOOK_FOLLOW_MAX;

/// Bigger members, up to this size, are extracted for the pane once the selection has rested on them.
pub const PREVIEW_EXTRACT_RESTED_MAX: u64 = 1 << 30;

/// How long the selection must rest on a big member before the pane extracts it.
pub const PREVIEW_REST: std::time::Duration = std::time::Duration::from_millis(600);

/// When the preview pane extracts a member of an archive to show it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaneCopy {
    /// As soon as it is selected.
    AtOnce,
    /// Once the selection has rested on it for [`PREVIEW_REST`]; given up when the selection moves on.
    Rested,
    /// Only when the user asks for it (Play).
    Asked,
}

/// The rule for a member of `size` bytes.
///
/// WHY (rustyfiles Discord, 2026-11-24: "large image files (>64MB) inside archives" showed in DirectLook and not in the pane): the
/// pane took nothing over 64 MB, so that arrow-keying through an archive did not decode every big member on the way. Resting on
/// one is not passing over it. A very big one is still left alone: its copy would fill the temp folder for a glance.
pub fn pane_copy(size: u64) -> PaneCopy {
    if size <= PREVIEW_EXTRACT_MAX {
        PaneCopy::AtOnce
    } else if size <= PREVIEW_EXTRACT_RESTED_MAX {
        PaneCopy::Rested
    } else {
        PaneCopy::Asked
    }
}

/// "a.txt" or "3 öğe" for a title.
fn names(paths: &[PathBuf]) -> String {
    match paths {
        [one] => one.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        _ => crate::i18n::items(paths.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pane_extracts_small_members_at_once_big_ones_after_a_rest_and_huge_ones_only_when_asked() {
        assert_eq!(pane_copy(0), PaneCopy::AtOnce);
        assert_eq!(pane_copy(64 << 20), PaneCopy::AtOnce);
        assert_eq!(pane_copy((64 << 20) + 1), PaneCopy::Rested);
        assert_eq!(pane_copy(1 << 30), PaneCopy::Rested);
        assert_eq!(pane_copy((1 << 30) + 1), PaneCopy::Asked);
    }

    /// #11: a .zip file itself is not an item inside an archive (deleting it asked to delete ""
    /// from inside it); its entries are.
    #[test]
    fn an_archive_is_not_inside_itself() {
        let dir = std::env::temp_dir().join(format!("rf-av-inside-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let zip = dir.join("paket.zip");
        // an empty ZIP (its end record): the path rules look at the name and that it is a file
        let mut eocd = b"PK".to_vec();
        eocd.resize(22, 0);
        std::fs::write(&zip, eocd).unwrap();
        assert!(split(&zip).is_some_and(|(_, inner)| inner.as_os_str().is_empty()), "the root still splits");
        assert_eq!(split_inside(&zip), None);
        assert_eq!(split_inside(&zip.join("a.txt")), Some((zip.clone(), PathBuf::from("a.txt"))));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn extracts_just_the_items_asked_for() {
        let base = std::env::temp_dir().join(format!("rf-av-items-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("proje");
        std::fs::create_dir_all(src.join("alt")).unwrap();
        std::fs::write(src.join("a.txt"), b"a").unwrap();
        std::fs::write(src.join("alt").join("b.txt"), b"bbb").unwrap();
        std::fs::write(src.join("buyuk.bin"), vec![7u8; 300_000]).unwrap();
        let zip = base.join("arsiv.zip");
        rf_archive::compress(&[src.clone()], &zip, rf_archive::Format::Zip, 5, &mut |_| {}, &|| false).unwrap();

        let outside = base.join("dis.txt");
        std::fs::write(&outside, b"x").unwrap();
        let asked = vec![zip.join("proje").join("alt").join("b.txt"), outside.clone(), zip.join("proje").join("a.txt")];
        let got = extract_items(&asked, &|| false, &mut |_| {}).unwrap();
        assert_eq!(std::fs::read(&got[0]).unwrap(), b"bbb");
        assert_eq!(got[1], outside); // real files pass through
        assert_eq!(std::fs::read(&got[2]).unwrap(), b"a");
        // one folder for the archive, without the member nobody asked for
        let root = got[0].parent().unwrap().parent().unwrap().parent().unwrap();
        assert_eq!(got[2].parent().unwrap().parent().unwrap(), root);
        assert!(!root.join("proje").join("buyuk.bin").exists());

        // asking again gives a fresh copy (the first may be open in an app)
        let again = extract_items(&asked[..1], &|| false, &mut |_| {}).unwrap();
        assert_ne!(again[0], got[0]);
        assert!(extract_items(&[zip.join("yok.txt")], &|| false, &mut |_| {}).is_err());

        for p in [root.to_path_buf(), again[0].parent().unwrap().parent().unwrap().parent().unwrap().to_path_buf()] {
            let _ = std::fs::remove_dir_all(p);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn unique_temp_dir_uses_random_hex_and_avoids_collisions() {
        let a = create_unique_temp_dir("arsiv").unwrap();
        let b = create_unique_temp_dir("arsiv").unwrap();
        assert_ne!(a, b);
        assert!(a.is_dir());
        assert!(b.is_dir());
        let name_a = a.file_name().unwrap().to_string_lossy();
        assert!(name_a.starts_with("arsiv-"));
        assert_eq!(name_a.len(), "arsiv-".len() + 16);
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn clean_temp_removes_old_junction_without_touching_target() {
        let base = std::env::temp_dir().join(format!("rf-av-cleantemp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("temp_root");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let keep = outside.join("keep.txt");
        std::fs::write(&keep, b"important").unwrap();

        let link = root.join("junc");
        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(&link)
                .arg(&outside)
                .status()
                .unwrap();
            assert!(status.success(), "mklink /J failed");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, &link).unwrap();
        }

        let normal_dir = root.join("normal");
        std::fs::create_dir_all(normal_dir.join("sub")).unwrap();
        std::fs::write(normal_dir.join("sub").join("old.txt"), b"x").unwrap();

        std::thread::sleep(std::time::Duration::from_millis(20));
        clean_temp_in(&root, std::time::Duration::from_millis(5));

        assert!(std::fs::symlink_metadata(&link).is_err(), "junction/symlink should be removed");
        assert!(!normal_dir.exists(), "normal old dir should be removed");
        assert!(keep.is_file(), "target file outside temp_root must stay intact");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dangerous_executable_extension_classification() {
        assert!(is_dangerous_executable_name(Path::new("setup.EXE")));
        assert!(is_dangerous_executable_name(Path::new("C:\\dir\\run.ps1")));
        assert!(!is_dangerous_executable_name(Path::new("notes.txt")));
        assert!(!is_dangerous_executable_name(Path::new("archive.tar.gz")));
        assert!(!is_dangerous_executable_name(Path::new("README")));
    }
}
