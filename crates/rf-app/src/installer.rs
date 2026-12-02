//! Installing and updating through Velopack (see notes/design/2026-11-08-install-update-design.md):
//! the Setup.exe on GitHub Releases installs per user, updates come from the same Releases.
//! A copy that wasn't installed by Velopack (a dev build, scripts/install.ps1) runs without
//! updates.

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use velopack::sources::GithubSource;
use velopack::{UpdateCheck, UpdateInfo, UpdateManager, VelopackApp};

pub const REPO: &str = "https://github.com/maptoan/mrustyfiles"; // FORK-ONLY
/// AppUserModelID of the installed app (Velopack names shortcuts "velopack.<pack id>").
pub const APP_ID: &str = "velopack.rustyfiles";

/// Pinned Authenticode signer subject for rustyfiles binaries (empty = unsigned channel).
pub const RF_SIGNER_SUBJECT: &str = match option_env!("RF_SIGNER_SUBJECT") {
    Some(s) => s,
    None => "",
};

/// Pinned Authenticode signer subject for Velopack Squirrel.exe (empty = valid + timestamped only).
pub const RF_SQUIRREL_SUBJECT: &str = match option_env!("RF_SQUIRREL_SUBJECT") {
    Some(s) => s,
    None => "",
};

pub fn signing_channel_enabled() -> bool {
    !RF_SIGNER_SUBJECT.trim().is_empty()
}

fn register_package_verifier() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    if signing_channel_enabled() {
        ONCE.call_once(|| {
            velopack::set_package_verifier(|path, asset| verify_nupkg_pes(path, &asset.Version));
        });
    }
}

/// Whether a process started with this first argument may apply a waiting update as it starts. Velopack does that before any code
/// of ours runs, and it ends every running rustyfiles process to do it.
///
/// WHY NOT EVERY PROCESS (the updater's log on the user's PC, 2026-11-14: an update from 0.7.0 to 0.7.2 was applied by a process
/// started with `--pick`, that is by another program's Open dialog; the dock, the picker, the quick search and the main app in the
/// background are all started without the user asking for rustyfiles). Only a start the user means as "open rustyfiles" applies it:
/// no argument, a folder or file to open, or a Settings page. Everything that begins with `--` otherwise is a side process (and
/// the updater's own hooks, which never apply anything). The update is not lost: the next such start applies it, and so does the
/// button in Settings and in the status bar.
pub fn applies_update_at_start(first_arg: Option<&str>) -> bool {
    match first_arg {
        None => true,
        Some(a) if a.starts_with("--settings=") => true,
        Some(a) => !a.starts_with("--"),
    }
}

/// First thing in `main`: Velopack's install / update / uninstall hooks run here and exit.
pub fn startup() {
    register_package_verifier();
    if signing_channel_enabled() {
        if let Some(um) = manager() {
            if let Some(pending) = um.get_update_pending_restart() {
                let _ = verify_pending_package(&pending);
            }
        }
    }
    let first = std::env::args().nth(1);
    VelopackApp::build()
        .set_auto_apply_on_startup(applies_update_at_start(first.as_deref()))
        .on_after_install_fast_callback(|_| after_install_or_update())
        .on_after_update_fast_callback(|_| after_install_or_update())
        .on_before_uninstall_fast_callback(|_| before_uninstall())
        .run();
}

/// Registrations that are on follow this install: the default file manager, DirectLook's start
/// with Windows, and the Open/Save dialog DLL (a per-build copy).
fn after_install_or_update() {
    let Ok(me) = std::env::current_exe() else { return };
    if rf_win::default_fm::is_enabled(rf_win::default_fm::CLASSES) {
        let _ = rf_win::default_fm::enable(&me.display().to_string(), rf_win::default_fm::CLASSES);
    }
    // the start at sign-in written by an older version opened a window: it starts in the background now
    if rf_win::dialogs::starts_with_windows() {
        let _ = rf_win::dialogs::set_start_with_windows(&me, true);
    }
    if rf_win::dialogs::starts_with_windows_as("DirectLook") {
        let _ = rf_win::dialogs::set_start_with_windows_as("DirectLook", &me.with_file_name("directlook.exe"), &["--background"], true);
    }
    let _ = crate::dialog_registration(crate::DialogReg::Follow);
    // the icon the user chose for rustyfiles' shortcuts (the update wrote them with the default)
    if let Some(icon) = crate::settings::Settings::load().app_icon {
        rf_win::shell::ensure_com();
        rf_win::app_icon::apply(Some(&icon));
    }
}

/// Everything rustyfiles changed in Windows goes back (settings in %APPDATA% stay).
fn before_uninstall() {
    let classes = rf_win::default_fm::CLASSES;
    if rf_win::default_fm::is_enabled(classes) {
        let _ = rf_win::default_fm::disable(classes);
    }
    let _ = rf_win::dialog_reg::disable(rf_win::dialog_reg::CLASSES);
    if let Ok(me) = std::env::current_exe() {
        let guard = rf_win::shell_switch::guard_next_to(&me).unwrap_or_else(|| me.with_file_name(rf_win::shell_switch::GUARD_FILE));
        let _ = rf_win::shell_switch::set(&guard, false);
    }
    crate::hyperdownload::unregister_host();
    let none = Path::new("");
    let _ = rf_win::dialogs::set_start_with_windows_as("DirectLook", none, &[], false);
    let _ = rf_win::dialogs::set_start_with_windows(none, false);
    // DirectLook holds its exe open
    rf_win::single_instance::send_to(&crate::look::ipc::app_name(), &crate::look::ipc::Msg::Quit.encode());
    std::thread::sleep(Duration::from_millis(500));
    // and so does a running dock (a process of its own that outlives rustyfiles' window)
    crate::dock::control::stop_for_update();
}

#[derive(Clone, Debug, PartialEq)]
pub enum State {
    /// Not installed by Velopack: no updates.
    NotInstalled,
    Idle,
    Checking,
    UpToDate,
    /// Found by a check that was not to download it (auto-download is off): the About page offers to download it.
    Available(String),
    /// Version and percent downloaded.
    Downloading(String, u8),
    /// Downloaded: applied on restart (or at the next start anyway).
    Ready(String),
    Failed(String),
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

/// The downloaded version, when a release between this one and it is marked important (see [`IMPORTANT_MARK`]).
static IMPORTANT: Mutex<Option<String>> = Mutex::new(None);

/// The mark that makes a release an important one: a line in its release notes on GitHub, an HTML comment, so nobody reading the
/// notes sees it. WHY (the owner, 2026-11-17, the morning 0.8.6 left the dock empty: "güncelleme denetimine de önemli fix modu
/// ekleyelim. bunun gibi önemli fixleri yayınlayınca önemli bir güncelleme olduğunu belirtsin uygulamada"): an update was always
/// announced the same quiet way, "ready, restart", which a fix for a broken dock should not be.
pub const IMPORTANT_MARK: &str = "<!-- rustyfiles: important -->";

/// Whether the downloaded `version` brings an important fix.
pub fn is_important(version: &str) -> bool {
    IMPORTANT.lock().unwrap_or_else(|p| p.into_inner()).as_deref() == Some(version)
}

/// "0.8.7", "v0.8.7", "0.8.7-beta.1" as numbers (a pre-release counts as its version).
fn version_parts(s: &str) -> Option<(u64, u64, u64)> {
    let core = s.trim().trim_start_matches('v').split(['-', '+']).next()?;
    let mut it = core.split('.').map(|x| x.parse::<u64>().ok());
    Some((it.next()??, it.next()??, it.next()??))
}

/// Whether one of `releases` (tag, notes) newer than `current` and not newer than `target` carries [`IMPORTANT_MARK`]: a copy that
/// skipped several releases is told when any of them was important.
fn any_important(releases: &[(String, String)], current: &str, target: &str) -> bool {
    let (Some(cur), Some(tgt)) = (version_parts(current), version_parts(target)) else { return false };
    releases.iter().any(|(tag, notes)| version_parts(tag).is_some_and(|v| v > cur && v <= tgt) && notes.contains(IMPORTANT_MARK))
}

/// Reads the latest releases' notes from GitHub and remembers whether the update to `target` is an important one. One request, only
/// when an update was downloaded; on any failure the update is an ordinary one. Blocking.
/// Fetches recent non-draft releases from the configured GitHub repository: (tag_name, body, prerelease).
fn fetch_github_releases() -> Result<Vec<(String, String, bool)>, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(8))).http_status_as_error(false).build().into();
    let api = REPO.replace("https://github.com/", "https://api.github.com/repos/") + "/releases?per_page=15";
    let mut resp = agent
        .get(api)
        .header("User-Agent", format!("rustyfiles/{}", version()))
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| e.to_string())?;
    if resp.status() != 200 {
        return Err(format!("GitHub API HTTP {}", resp.status()));
    }
    let text = resp.body_mut().read_to_string().map_err(|e| e.to_string())?;
    let arr = serde_json::from_str::<serde_json::Value>(&text)
        .map_err(|e| e.to_string())?
        .as_array()
        .cloned()
        .ok_or_else(|| "GitHub API returned non-array".to_string())?;
    Ok(arr
        .into_iter()
        .filter(|r| !r["draft"].as_bool().unwrap_or(false))
        .filter_map(|r| {
            Some((
                r["tag_name"].as_str()?.to_string(),
                r["body"].as_str().unwrap_or("").to_string(),
                r["prerelease"].as_bool().unwrap_or(false),
            ))
        })
        .collect())
}

/// Decision for a manual update check. Pure. // FORK-ONLY
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManualCheckAction {
    UpToDate,
    OpenReleasesPage(String),
    VelopackFlow,
}

/// Decides what a manual update check should do based on signing channel status, latest release, and current version. Pure. // FORK-ONLY
pub fn decide_manual_check(signing_enabled: bool, latest_version: Option<&str>, current_version: &str) -> ManualCheckAction {
    if signing_enabled {
        return ManualCheckAction::VelopackFlow;
    }
    let Some(latest) = latest_version.map(str::trim).filter(|s| !s.is_empty()) else {
        return ManualCheckAction::UpToDate;
    };
    let latest_clean = latest.trim_start_matches("v");
    match (version_parts(latest_clean), version_parts(current_version)) {
        (Some(new), Some(cur)) if new > cur => ManualCheckAction::OpenReleasesPage(latest_clean.to_string()),
        _ => ManualCheckAction::UpToDate,
    }
}

/// Checks GitHub Releases of the fork without touching Velopack download or apply. // FORK-ONLY
fn check_fork_releases() {
    set(State::Checking);
    let releases = match fetch_github_releases() {
        Ok(r) => r,
        Err(e) => {
            set(State::Failed(e));
            return;
        }
    };
    let include_betas = takes_betas(BETAS.load(std::sync::atomic::Ordering::Relaxed), &version());
    let newest = releases
        .into_iter()
        .filter(|(_, _, pre)| include_betas || !*pre)
        .filter_map(|(tag, _, _)| version_parts(&tag).map(|parts| (parts, tag)))
        .max_by_key(|(parts, _)| *parts)
        .map(|(_, tag)| tag);
    match decide_manual_check(false, newest.as_deref(), &version()) {
        ManualCheckAction::OpenReleasesPage(v) => set(State::Available(v)),
        ManualCheckAction::UpToDate | ManualCheckAction::VelopackFlow => set(State::UpToDate),
    }
}

fn learn_importance(target: &str) {
    let releases: Vec<(String, String)> = fetch_github_releases()
        .unwrap_or_default()
        .into_iter()
        .map(|(tag, body, _)| (tag, body))
        .collect();
    let important = any_important(&releases, &version(), target);
    if important {
        log::info!("update: {target} is an important update");
    }
    *IMPORTANT.lock().unwrap_or_else(|p| p.into_inner()) = important.then(|| target.to_string());
}
static PENDING: Mutex<Option<UpdateInfo>> = Mutex::new(None);
/// The update a check found and did not download (`State::Available`), for the About page's Download button.
static AVAILABLE: Mutex<Option<UpdateInfo>> = Mutex::new(None);

pub fn state() -> State {
    STATE.lock().unwrap().clone().unwrap_or(State::Idle)
}

fn set(s: State) {
    if matches!(s, State::Ready(_)) && !matches!(state(), State::Ready(_)) {
        *READY_SINCE.lock().unwrap() = Some(std::time::Instant::now());
    }
    *STATE.lock().unwrap() = Some(s);
}

static READY_SINCE: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// When the downloaded update became ready (the Status Center button pulses for a few seconds).
pub fn ready_since() -> Option<std::time::Instant> {
    *READY_SINCE.lock().unwrap()
}

/// A check or download is running (the About page redraws while this is true).
pub fn busy() -> bool {
    matches!(state(), State::Checking | State::Downloading(..))
}

/// `RUSTYFILES_FAKE_UPDATE=1` (test copies): check, download 0→100 % and "ready" without a network,
/// to see the About page's states.
fn fake_check(download: bool) {
    use std::thread::sleep;
    set(State::Checking);
    sleep(Duration::from_millis(1500));
    if !download {
        set(State::Available("9.9.9".into()));
        return;
    }
    fake_download();
}

fn fake_download() {
    use std::thread::sleep;
    for pct in (0..=100).step_by(4) {
        set(State::Downloading("9.9.9".into(), pct));
        sleep(Duration::from_millis(120));
    }
    // (`RUSTYFILES_FAKE_UPDATE=important`: the look of an important one)
    if std::env::var("RUSTYFILES_FAKE_UPDATE").is_ok_and(|v| v.trim() == "important") {
        *IMPORTANT.lock().unwrap_or_else(|p| p.into_inner()) = Some("9.9.9".into());
    }
    set(State::Ready("9.9.9".into()));
}

/// The beta switch of the settings (About page), as the update checks read it: they run off the UI thread and cannot ask the
/// settings themselves. Set at start and before every check.
static BETAS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_beta_updates(on: bool) {
    BETAS.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Whether a version is a beta: it has a pre-release part ("0.7.0-beta.1"; build metadata after a plus does not count). Pure.
pub fn is_beta(version: &str) -> bool {
    version.split('+').next().unwrap_or("").contains('-')
}

/// Whether a copy looks at GitHub's PRE-RELEASES too. A beta is published as a pre-release, which the update source leaves out
/// unless it is asked for them, so a copy on an ordinary version with the switch off never sees one and never downloads one. The
/// switch asks for them; so does a copy that is a beta itself, or whoever installed a beta by hand would stay on it with no way on
/// until the release. Pure.
pub fn takes_betas(switch_on: bool, this_version: &str) -> bool {
    switch_on || is_beta(this_version)
}

fn manager() -> Option<UpdateManager> {
    register_package_verifier();
    let betas = takes_betas(BETAS.load(std::sync::atomic::Ordering::Relaxed), env!("CARGO_PKG_VERSION"));
    UpdateManager::new(GithubSource::new(REPO, None, betas), None, None).ok()
}

/// This build's version (Velopack's when installed, else the crate's). Read once.
/// "0.1.0 · b241ace · 08.11.2026 02:40": the version, the commit and when it was built.
pub fn version_full() -> String {
    let built = env!("RUSTYFILES_BUILT").parse::<i64>().ok().and_then(|s| chrono::DateTime::from_timestamp(s, 0));
    let when = built.map(|t| t.with_timezone(&chrono::Local).format("%d.%m.%Y %H:%M").to_string()).unwrap_or_default();
    format!("{} · {} · {when}", version(), env!("RUSTYFILES_COMMIT"))
}

pub fn version() -> String {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| manager().map(|m| m.get_current_version_as_string()).unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string())).clone()
}

/// Whether the difference packages between the installed version and the newest one are less to download than the full package.
/// Pure.
///
/// WHY WE DECIDE IT: Velopack does not (read in 1.2.161 and 1.3.39: `MaximumDeltasBeforeFallback` is set and never used). It chains
/// EVERY delta the feed lists between the two versions and turns to the full package only when patching fails. A copy updates
/// straight to the newest version, so one that is several releases behind got one delta per release it skipped. Measured on our
/// releases up to 0.8.0: a delta is about 10 MB whatever the release changed, the full package 39 MB, so three releases behind was
/// 31 MB of deltas, four 41 MB (more than the full package), seven 79 MB. And the feed lists only the ten newest releases: a copy
/// older than those would download the whole chain, fail to patch (the first delta is not made from its version) and then download
/// the full package as well. With this rule nobody downloads more than the full package, and nobody more than before.
pub fn deltas_are_the_smaller_download(deltas: &[u64], full: u64) -> bool {
    let sum = deltas.iter().fold(0u64, |all, one| all.saturating_add(*one));
    !deltas.is_empty() && sum < full
}

/// Looks for an update and, with `download`, downloads it; without, an update found is only told (`State::Available`) and waits
/// for the About page's Download button ([`download_available`]).
///
/// WHY `download` (a user on Discord, 2026-11-28, on 1.0.2: "I set to NOT download updates automatically, but it did download an
/// update. I don't want to update anything, until I do it myself."): the About page's "Check for updates" button downloaded what it
/// found whatever "Download updates automatically" said. With that switch off a check now only looks. Blocking: call off the UI
/// thread.
struct TempVerifyDir(std::path::PathBuf);

impl Drop for TempVerifyDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn subject_matches(sig: &rf_win::signature::Signature, expected: &str) -> bool {
    let want = expected.trim();
    sig.subject_dn.eq_ignore_ascii_case(want) || (!want.contains("=") && sig.signer.eq_ignore_ascii_case(want))
}

/// Verifies Authenticode trust, timestamp countersignature, optional pinned signer subject,
/// and optional PE ProductName / ProductVersion metadata for a single PE file.
pub fn verify_single_pe(
    pe_path: &Path,
    expected_subject: &str,
    expected_product: Option<&str>,
    expected_version: Option<&str>,
) -> Result<(), String> {
    let sigs = rf_win::signature::read(pe_path)
        .ok_or_else(|| format!("{} has no embedded Authenticode signature", pe_path.display()))?;
    if let Err(reason) = &sigs.verdict {
        return Err(format!("{} failed WinVerifyTrust: {reason}", pe_path.display()));
    }
    let want_subject = expected_subject.trim();
    let has_valid_sig = sigs.list.iter().any(|s| {
        s.timestamp_ms.is_some() && (want_subject.is_empty() || subject_matches(s, want_subject))
    });
    if !has_valid_sig {
        return Err(format!(
            "{} signature missing required timestamp or subject mismatch (expected {:?})",
            pe_path.display(),
            want_subject
        ));
    }
    if expected_product.is_some() || expected_version.is_some() {
        let info = rf_win::pe::info(pe_path)
            .ok_or_else(|| format!("{} is not a valid PE image", pe_path.display()))?;
        if let Some(prod) = expected_product {
            if info.product.as_deref() != Some(prod) {
                return Err(format!(
                    "{} ProductName mismatch: expected {:?}, got {:?}",
                    pe_path.display(),
                    prod,
                    info.product
                ));
            }
        }
        if let Some(ver) = expected_version {
            let want = ver.strip_prefix("v").unwrap_or(ver);
            if info.product_version.as_deref() != Some(want) {
                return Err(format!(
                    "{} ProductVersion mismatch: expected {:?}, got {:?}",
                    pe_path.display(),
                    want,
                    info.product_version
                ));
            }
        }
    }
    Ok(())
}

/// Extracts and verifies Authenticode + PE metadata for all required binaries in a .nupkg.
pub fn verify_nupkg_pes(nupkg: &Path, expected_version: &str) -> Result<(), String> {
    if RF_SIGNER_SUBJECT.trim().is_empty() {
        return Err("unsigned channel".to_string());
    }
    let bundle = velopack::bundle::load_bundle_from_file(nupkg)
        .map_err(|e| format!("failed to open package {}: {e}", nupkg.display()))?;
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = TempVerifyDir(std::env::temp_dir().join(format!("rf-pe-verify-{}-{n}", std::process::id())));
    std::fs::create_dir_all(&tmp.0)
        .map_err(|e| format!("failed to create temp dir: {e}"))?;

    const REQUIRED_PES: [(&str, bool); 5] = [
        ("rustyfiles.exe", true),
        ("directlook.exe", true),
        ("rustyfiles-shellguard.exe", true),
        ("rustyfiles_dialog.dll", true),
        ("Squirrel.exe", false),
    ];

    for (pe_name, is_ours) in REQUIRED_PES {
        let dest = tmp.0.join(pe_name);
        bundle
            .extract_zip_predicate_to_path(
                |entry| {
                    let base = entry.rsplit(['/', '\\']).next().unwrap_or(entry);
                    base.eq_ignore_ascii_case(pe_name)
                },
                &dest,
            )
            .map_err(|e| format!("missing or unreadable {pe_name} in package: {e}"))?;
        if is_ours {
            verify_single_pe(&dest, RF_SIGNER_SUBJECT, Some("rustyfiles"), Some(expected_version))?;
        } else {
            verify_single_pe(&dest, RF_SQUIRREL_SUBJECT, None, None)?;
        }
    }
    Ok(())
}

/// Rejects update metadata when any asset to download lacks a SHA-256 checksum.
fn sha256_file_hex(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02X}")).collect())
}

fn pending_packages_dir() -> Option<std::path::PathBuf> {
    if let Ok(loc) = velopack::locator::auto_locate_app_manifest(velopack::locator::LocationContext::FromCurrentExe) {
        return Some(loc.get_packages_dir());
    }
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.parent()?.join("packages"))
}

/// Verifies a pending .nupkg (SHA-256 if known + Authenticode/PE metadata) and purges it if untrusted.
pub fn verify_pending_package(asset: &velopack::VelopackAsset) -> Result<(), String> {
    let Some(dir) = pending_packages_dir() else {
        return Err("cannot locate packages directory".to_string());
    };
    let pkg_path = dir.join(&asset.FileName);
    let res = (|| -> Result<(), String> {
        if !asset.SHA256.trim().is_empty() {
            let got = sha256_file_hex(&pkg_path)?;
            if !got.eq_ignore_ascii_case(asset.SHA256.trim()) {
                return Err(format!("pending package {} SHA-256 mismatch", asset.FileName));
            }
        }
        verify_nupkg_pes(&pkg_path, &asset.Version)
    })();
    if let Err(ref reason) = res {
        let _ = std::fs::remove_file(&pkg_path);
        log::warn!("update: purged untrusted pending package {}: {reason}", pkg_path.display());
    }
    res
}

pub fn validate_update_checksums(info: &UpdateInfo) -> Result<(), String> {
    if info.TargetFullRelease.SHA256.trim().is_empty() {
        return Err(format!("update {} is missing a SHA-256 checksum", info.TargetFullRelease.Version));
    }
    for delta in &info.DeltasToTarget {
        if delta.SHA256.trim().is_empty() {
            return Err(format!("delta {} is missing a SHA-256 checksum", delta.FileName));
        }
    }
    Ok(())
}

pub fn check(download: bool) {
    if std::env::var_os("RUSTYFILES_FAKE_UPDATE").is_some() {
        return fake_check(download);
    }
    if !signing_channel_enabled() {
        check_fork_releases();
        return;
    }
    let Some(um) = manager() else {
        set(State::NotInstalled);
        return;
    };
    if let Some(ready) = um.get_update_pending_restart() {
        if signing_channel_enabled() {
            if let Err(e) = verify_pending_package(&ready) {
                set(State::Failed(e));
                return;
            }
        }
        learn_importance(&ready.Version);
        set(State::Ready(ready.Version));
        return;
    }
    set(State::Checking);
    match um.check_for_updates() {
        Ok(UpdateCheck::UpdateAvailable(mut info)) => {
            let deltas: Vec<u64> = info.DeltasToTarget.iter().map(|a| a.Size).collect();
            if !deltas.is_empty() && !deltas_are_the_smaller_download(&deltas, info.TargetFullRelease.Size) {
                log::info!("update: {} deltas ({:?} bytes) against a full package of {} bytes: taking the full one", deltas.len(), deltas, info.TargetFullRelease.Size);
                info.DeltasToTarget.clear();
                info.BaseRelease = None;
            }
            if !download {
                let v = info.TargetFullRelease.Version.clone();
                *AVAILABLE.lock().unwrap_or_else(|p| p.into_inner()) = Some(*info);
                set(State::Available(v));
                return;
            }
            fetch(&um, *info);
        }
        Ok(_) => set(State::UpToDate),
        Err(e) => set(State::Failed(e.to_string())),
    }
}

/// Downloads the update a check found and left (`State::Available`), or looks again and downloads when there is none kept.
/// Blocking: call off the UI thread.
pub fn download_available() {
    if std::env::var_os("RUSTYFILES_FAKE_UPDATE").is_some() {
        return fake_download();
    }
    if !signing_channel_enabled() {
        check_fork_releases();
        return;
    }
    let kept = AVAILABLE.lock().unwrap_or_else(|p| p.into_inner()).take();
    match (kept, manager()) {
        (Some(info), Some(um)) => fetch(&um, info),
        _ => check(true),
    }
}

/// Downloads `info` and makes it the update applied at the next start.
fn fetch(um: &UpdateManager, info: UpdateInfo) {
    if let Err(e) = validate_update_checksums(&info) {
        set(State::Failed(e));
        return;
    }
    let v = info.TargetFullRelease.Version.clone();
    set(State::Downloading(v.clone(), 0));
    // Velopack reports 0–100 on a channel; mirror it into the state while it downloads
    let (tx, rx) = std::sync::mpsc::channel::<i16>();
    let pv = v.clone();
    let progress = std::thread::spawn(move || {
        for pct in rx {
            set(State::Downloading(pv.clone(), pct.clamp(0, 100) as u8));
        }
    });
    let result = um.download_updates(&info, Some(tx));
    let _ = progress.join();
    match result {
        Ok(()) => {
            *PENDING.lock().unwrap() = Some(info);
            learn_importance(&v);
            set(State::Ready(v));
        }
        Err(e) => set(State::Failed(e.to_string())),
    }
}

/// Starts the background checks: soon after start, then every 2 hours (when auto-download is
/// on; the Check button works either way). Calls `changed` on the UI thread after each.
pub fn spawn_checks(cx: &mut gpui_kit::App, changed: impl Fn(&mut gpui_kit::App) + 'static) {
    // test copies don't look for updates, unless they fake one (RUSTYFILES_FAKE_UPDATE)
    let fake = std::env::var_os("RUSTYFILES_FAKE_UPDATE").is_some();
    if std::env::var_os("RUSTYFILES_CONFIG_DIR").is_some() && !fake {
        return;
    }
    cx.spawn(async move |cx| {
        let mut wait = Duration::from_secs(if fake { 2 } else { 30 });
        loop {
            cx.background_executor().timer(wait).await;
            // a file manager stays open for days: a long gap meant releases waited a day to arrive
            // (GitHub allows 60 unauthenticated calls an hour; this is one call every two hours)
            wait = Duration::from_secs(2 * 3600);
            let (auto, betas) = cx.update(|cx| {
                let s = cx.global::<crate::settings::Settings>();
                (s.auto_update, s.beta_updates)
            });
            set_beta_updates(betas);
            if !auto {
                continue;
            }
            let run = cx.background_executor().spawn(async { check(true) });
            redraw_while_busy(cx).await;
            run.await;
            cx.update(|cx| changed(cx));
        }
    })
    .detach();
}

/// Redraws the windows a few times a second while a check or download runs (progress on About).
pub async fn redraw_while_busy(cx: &mut gpui_kit::AsyncApp) {
    cx.background_executor().timer(Duration::from_millis(50)).await;
    while busy() {
        cx.update(|cx| cx.refresh_windows());
        cx.background_executor().timer(Duration::from_millis(150)).await;
    }
    cx.update(|cx| cx.refresh_windows());
}

/// Restarts into the downloaded update. DirectLook is asked to quit first (its exe is replaced).
pub fn restart_to_update() {
    if !signing_channel_enabled() {
        return;
    }
    let Some(um) = manager() else { return };
    let pending = PENDING.lock().unwrap().clone();
    rf_win::single_instance::send_to(&crate::look::ipc::app_name(), &crate::look::ipc::Msg::Quit.encode());
    std::thread::sleep(Duration::from_millis(300));
    // the dock is its own process and holds the exe open too; the new version's start brings it back
    crate::dock::control::stop_for_update();
    let asset = match pending {
        Some(info) => info.TargetFullRelease.clone(),
        None => match um.get_update_pending_restart() {
            Some(asset) => asset,
            None => return,
        },
    };
    // our window with the installer's logo while Velopack applies the update silently (its own
    // box is a plain progress dialog); Velopack's box when that window couldn't start
    let splash = crate::update_splash::launch();
    match um.wait_exit_then_apply_updates(&asset, splash.is_some(), true, Vec::<String>::new()) {
        Ok(()) => {
            // a launch in the next moments must not be forwarded to a process that ends now (see rf_win::handover)
            rf_win::handover::GATE.leave_now();
            std::process::exit(0)
        }
        Err(e) => {
            if let Some(mut s) = splash {
                let _ = s.kill();
            }
            set(State::Failed(e.to_string()));
        }
    }
}

/// The one-time "star it on GitHub" strip: after a week and 30 starts, until answered.
pub fn star_due(s: &crate::settings::Settings) -> bool {
    let now = chrono::Utc::now().timestamp_millis();
    !s.star_asked && s.first_start_ms > 0 && s.starts >= 30 && now - s.first_start_ms >= 7 * 24 * 3600 * 1000
}

/// Where a coffee is bought (the README's button).
pub const DONATE: &str = "https://www.buymeacoffee.com/ozerguzel";

const DAY_MS: i64 = 24 * 3600 * 1000;

/// The "buy me a coffee" strip: after two weeks and 40 starts, then again some weeks after each
/// answer, until turned off. Never on the same day as the star strip.
pub fn donate_due(s: &crate::settings::Settings) -> bool {
    let now = chrono::Utc::now().timestamp_millis();
    if s.donate_never || star_due(s) || s.first_start_ms == 0 || s.starts < 40 {
        return false;
    }
    let first = s.first_start_ms + 14 * DAY_MS;
    now >= first.max(s.donate_next_ms)
}

/// How long the strip stays away after an answer: longer after a coffee than after "later".
pub fn donate_answered(s: &mut crate::settings::Settings, donated: bool) {
    let now = chrono::Utc::now().timestamp_millis();
    s.donate_next_ms = now + if donated { 120 } else { 30 } * DAY_MS;
    s.donate_seen = s.donate_seen.saturating_add(1);
}

/// Counted at each start of the app (not for test copies or a dialog-only start).
pub fn count_start(cx: &mut gpui_kit::App) {
    if std::env::var_os("RUSTYFILES_CONFIG_DIR").is_some() {
        return;
    }
    let now = chrono::Utc::now().timestamp_millis();
    crate::settings::update(cx, |s| {
        if s.first_start_ms == 0 {
            s.first_start_ms = now;
        }
        s.starts = s.starts.saturating_add(1);
    });
}

#[cfg(test)]
mod tests {
    use super::{DAY_MS, donate_answered, donate_due, is_beta, star_due, takes_betas};

    /// Manual, needs the network: the update source's TLS setup (vendor/velopack: Windows' certificate store, issue 121) reaches
    /// GitHub. `cargo test -p rf-app --lib installer::tests::github_answers_through_the_windows_store -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn github_answers_through_the_windows_store() {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build())
            .build()
            .into();
        let body = agent.get("https://api.github.com/repos/gelenmedya/rustyfiles/releases?per_page=1").call().unwrap().body_mut().read_to_string().unwrap();
        println!("{} bytes", body.len());
        assert!(body.contains("releases.win.json"));
    }

    #[test]
    fn a_beta_is_a_version_with_a_pre_release_part() {
        assert!(is_beta("0.7.0-beta.1"));
        assert!(is_beta("1.0.0-rc.2+build.5"));
        assert!(!is_beta("0.6.5"));
        assert!(!is_beta("0.7.0"));
        assert!(!is_beta("0.7.0+with-a-hyphen-in-the-build-part"));
        assert!(!is_beta(""));
    }

    #[test]
    fn an_ordinary_copy_takes_betas_only_when_its_switch_is_on_and_a_beta_always_does() {
        assert!(!takes_betas(false, "0.6.5"), "the installed copies of today: a beta is never downloaded by itself");
        assert!(!takes_betas(false, "0.7.0"));
        assert!(takes_betas(true, "0.7.0"));
        assert!(takes_betas(false, "0.7.0-beta.1"), "installed by hand: the next betas and then the release");
        assert!(takes_betas(true, "0.7.0-beta.1"));
        // the default of the setting is off
        assert!(!crate::settings::Settings::default().beta_updates);
    }

    #[test]
    fn coffee_strip_now_and_then() {
        let now = chrono::Utc::now().timestamp_millis();
        let mut s = crate::settings::Settings::default();
        s.star_asked = true;
        s.first_start_ms = now - 15 * DAY_MS;
        s.starts = 39;
        assert!(!donate_due(&s)); // too few starts
        s.starts = 40;
        assert!(donate_due(&s));
        s.first_start_ms = now - 13 * DAY_MS;
        assert!(!donate_due(&s)); // not two weeks yet
        s.first_start_ms = now - 15 * DAY_MS;
        donate_answered(&mut s, false);
        assert!(!donate_due(&s) && s.donate_seen == 1); // "later": a month away
        s.donate_next_ms = now - 1;
        assert!(donate_due(&s));
        donate_answered(&mut s, true);
        assert!(s.donate_next_ms - now >= 119 * DAY_MS); // after a coffee: four months
        s.donate_next_ms = 0;
        s.donate_never = true;
        assert!(!donate_due(&s));
        // never together with the star strip
        let mut t = crate::settings::Settings::default();
        t.first_start_ms = now - 15 * DAY_MS;
        t.starts = 50;
        assert!(star_due(&t) && !donate_due(&t));
    }

    #[test]
    fn star_strip_waits_a_week_and_30_starts() {
        let now = chrono::Utc::now().timestamp_millis();
        let week = 7 * 24 * 3600 * 1000;
        let mut s = crate::settings::Settings::default();
        assert!(!star_due(&s)); // never started
        s.first_start_ms = now - week - 1;
        s.starts = 29;
        assert!(!star_due(&s));
        s.starts = 30;
        assert!(star_due(&s));
        s.first_start_ms = now - week + 60_000;
        assert!(!star_due(&s)); // not a week yet
        s.first_start_ms = now - week - 1;
        s.star_asked = true;
        assert!(!star_due(&s));
    }
}

#[cfg(test)]
mod delta_tests {
    use super::deltas_are_the_smaller_download;

    const MB: u64 = 1024 * 1024;

    /// With the sizes of our own releases (0.7.2 to 0.8.0: deltas of 10.0, 9.6, 9.7, 10.0 and 11.5 MB, a full package of 38.8 MB).
    #[test]
    fn deltas_are_taken_only_while_they_are_less_to_download() {
        let full = 388 * MB / 10;
        let chain = [115 * MB / 10, 100 * MB / 10, 97 * MB / 10, 96 * MB / 10, 100 * MB / 10];
        assert!(deltas_are_the_smaller_download(&chain[..1], full), "one release behind: 11.5 MB");
        assert!(deltas_are_the_smaller_download(&chain[..2], full), "two behind: 21.5 MB");
        assert!(deltas_are_the_smaller_download(&chain[..3], full), "three behind: 31.2 MB");
        assert!(!deltas_are_the_smaller_download(&chain[..4], full), "four behind: 40.8 MB is more than the full package");
        assert!(!deltas_are_the_smaller_download(&chain, full));
    }

    #[test]
    fn nothing_to_chain_or_an_unknown_size_means_the_full_package() {
        assert!(!deltas_are_the_smaller_download(&[], 40 * MB));
        assert!(!deltas_are_the_smaller_download(&[5 * MB], 0), "a feed that does not tell the full package's size");
        assert!(deltas_are_the_smaller_download(&[0], 40 * MB), "a delta of unknown size is still tried: Velopack falls back by itself");
        assert!(!deltas_are_the_smaller_download(&[u64::MAX, 1], u64::MAX), "no overflow");
        assert!(!deltas_are_the_smaller_download(&[40 * MB], 40 * MB), "the same size: the full package, which needs no patching");
    }
}

#[cfg(test)]
mod start_apply_tests {
    use super::applies_update_at_start;

    /// A waiting update is applied when the user opens rustyfiles, and never by a process started behind the user's back.
    #[test]
    fn only_a_start_the_user_means_applies_a_waiting_update() {
        for open in [None, Some(r"C:\Users\x\Documents"), Some("D:\\"), Some("report.pdf"), Some("--settings=dock"), Some("--settings=speed")] {
            assert!(applies_update_at_start(open), "{open:?}");
        }
        for side in ["--pick", "--dock", "--shell", "--quick-search", "--no-window", "--update-splash", "--bar-preview", "--shell-probe", "--veloapp-updated", "--veloapp-obsolete", "--open-with-folder"] {
            assert!(!applies_update_at_start(Some(side)), "{side}");
        }
    }
}

#[cfg(test)]
mod important_tests {
    use super::{IMPORTANT_MARK, any_important, version_parts};

    #[test]
    fn versions_are_read_as_numbers() {
        assert_eq!(version_parts("v0.8.7"), Some((0, 8, 7)));
        assert_eq!(version_parts("0.10.0-beta.2"), Some((0, 10, 0)));
        assert_eq!(version_parts("0.8"), None);
        assert!(version_parts("0.10.0") > version_parts("0.9.12"), "numbers, not text");
    }

    #[test]
    fn an_update_is_important_when_a_release_on_the_way_is_marked() {
        let notes = |important: bool| if important { format!("## Fixed\n{IMPORTANT_MARK}\n- the dock") } else { "## Fixed\n- a typo".to_string() };
        let rel = |tag: &str, imp: bool| (tag.to_string(), notes(imp));
        let list = vec![rel("v0.8.9", false), rel("v0.8.8", false), rel("v0.8.7", true), rel("v0.8.6", false)];
        assert!(any_important(&list, "0.8.6", "0.8.9"), "0.8.7 is on the way from 0.8.6 to 0.8.9");
        assert!(any_important(&list, "0.8.6", "0.8.7"));
        assert!(!any_important(&list, "0.8.7", "0.8.9"), "already past the important one");
        assert!(!any_important(&list, "0.8.5", "0.8.6"), "the important one is after the target");
        assert!(!any_important(&[rel("v0.8.7", false)], "0.8.6", "0.8.7"));
        assert!(!any_important(&list, "x", "0.8.9"), "an unreadable version: ordinary");
    }

    #[test]
    fn empty_sha256_is_rejected() {
        let mut info = super::UpdateInfo::default();
        info.TargetFullRelease.Version = "1.0.7".into();
        info.TargetFullRelease.FileName = "rustyfiles-1.0.7-full.nupkg".into();
        info.TargetFullRelease.SHA1 = "2AAE6C35C94FCFB415DBE95F408B9CE91EE846ED".into();
        assert!(super::validate_update_checksums(&info).is_err());

        info.TargetFullRelease.SHA256 = "B94D27B9934D3E08A52E52D7DA7DABFAC484EFE37A5380EE9088F7ACE2EFCDE9".into();
        assert!(super::validate_update_checksums(&info).is_ok());

        info.DeltasToTarget.push(velopack::VelopackAsset {
            FileName: "rustyfiles-1.0.7-delta.nupkg".into(),
            SHA256: String::new(),
            ..Default::default()
        });
        assert!(super::validate_update_checksums(&info).is_err());
    }

    #[test]
    fn unsigned_pe_is_rejected() {
        let dir = std::env::temp_dir().join(format!("rf-pe-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("unsigned.exe");
        std::fs::write(&f, b"MZ not signed").unwrap();
        let res = super::verify_single_pe(&f, "CN=Test", Some("rustyfiles"), Some("1.0.0"));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(res.is_err());
    }

    #[test]
    fn notepad_with_wrong_subject_is_rejected() {
        let notepad = std::path::Path::new(r"C:\Windows\System32\notepad.exe");
        if !notepad.exists() {
            return;
        }
        let res = super::verify_single_pe(notepad, "CN=Not Microsoft At All", None, None);
        assert!(res.is_err());
    }

    #[test]
    fn microsoft_pe_with_matching_subject_and_metadata_is_accepted() {
        let candidates = [
            r"C:\Windows\System32\notepad.exe",
            r"C:\Windows\explorer.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        ];
        for c in candidates {
            let p = std::path::Path::new(c);
            if let Some(sigs) = rf_win::signature::read(p) {
                if sigs.verdict.is_ok() {
                    if let Some(sig) = sigs.list.iter().find(|s| s.timestamp_ms.is_some() && !s.subject_dn.is_empty()) {
                        let info = rf_win::pe::info(p).unwrap();
                        let res = super::verify_single_pe(
                            p,
                            &sig.subject_dn,
                            info.product.as_deref(),
                            info.product_version.as_deref(),
                        );
                        assert!(res.is_ok(), "failed for {c}: {res:?}");
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod manual_check_tests {
    use super::{ManualCheckAction, decide_manual_check};

    #[test]
    fn manual_check_with_signing_enabled_uses_velopack() {
        assert_eq!(decide_manual_check(true, Some("v2.0.0"), "1.0.0"), ManualCheckAction::VelopackFlow);
        assert_eq!(decide_manual_check(true, None, "1.0.0"), ManualCheckAction::VelopackFlow);
    }

    #[test]
    fn manual_check_unsigned_opens_releases_page_when_newer() {
        assert_eq!(
            decide_manual_check(false, Some("v1.0.8"), "1.0.7"),
            ManualCheckAction::OpenReleasesPage("1.0.8".to_string())
        );
        assert_eq!(
            decide_manual_check(false, Some("1.1.0"), "1.0.7"),
            ManualCheckAction::OpenReleasesPage("1.1.0".to_string())
        );
    }

    #[test]
    fn manual_check_unsigned_is_up_to_date_when_same_older_or_missing() {
        assert_eq!(decide_manual_check(false, Some("v1.0.7"), "1.0.7"), ManualCheckAction::UpToDate);
        assert_eq!(decide_manual_check(false, Some("1.0.6"), "1.0.7"), ManualCheckAction::UpToDate);
        assert_eq!(decide_manual_check(false, None, "1.0.7"), ManualCheckAction::UpToDate);
        assert_eq!(decide_manual_check(false, Some(""), "1.0.7"), ManualCheckAction::UpToDate);
        assert_eq!(decide_manual_check(false, Some("invalid"), "1.0.7"), ManualCheckAction::UpToDate);
    }
}
