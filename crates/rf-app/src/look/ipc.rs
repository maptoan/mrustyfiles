//! rustyfiles ↔ DirectLook iletileri (tek örnek borusu üzerinden, satır başına bir ileti).

use std::path::PathBuf;

use super::ShowOpts;

/// DirectLook'un tek örnek adı (boru ve kilit).
pub const APP: &str = "directlook";

/// The single-instance name. `RUSTYFILES_LOOK_INSTANCE=<x>` gives a test copy its own
/// ("directlook-<x>"), so it never talks to the user's running DirectLook.
pub fn app_name() -> String {
    match std::env::var("RUSTYFILES_LOOK_INSTANCE") {
        Ok(x) if !x.is_empty() => format!("{APP}-{x}"),
        _ => APP.to_string(),
    }
}
const PREFIX: &str = "\u{1}dl:";
const TO_APP_PREFIX: &str = "\u{1}directlook:";

/// DirectLook'a giden ileti.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Msg {
    /// Göster (komut satırı `--look`).
    Show(PathBuf, ShowOpts),
    /// Açıksa kapat, değilse göster (rustyfiles'ta Boşluk).
    Toggle(PathBuf),
    /// Seçim değişti: açıksa bu dosyaya geç, değilse bir şey yapma.
    Follow(PathBuf),
    Close,
    /// Ayar dosyası değişti.
    Reload,
    Quit,
    /// Yalnız çalışsın (arka planda başlatma).
    Wake,
    /// The icon in the notification area is to be looked at again (rustyfiles' own came or went; see `app::sync_tray`).
    TrayAgain,
}

impl Msg {
    pub fn encode(&self) -> String {
        let opts = |o: &ShowOpts| [(o.topmost, "top"), (o.pin, "pin")].iter().filter(|(on, _)| *on).map(|(_, n)| *n).collect::<Vec<_>>().join(",");
        match self {
            Msg::Show(p, o) => format!("{PREFIX}show|{}|{}", opts(o), p.display()),
            Msg::Toggle(p) => format!("{PREFIX}toggle|{}", p.display()),
            Msg::Follow(p) => format!("{PREFIX}follow|{}", p.display()),
            Msg::Close => format!("{PREFIX}close"),
            Msg::Reload => format!("{PREFIX}reload"),
            Msg::Quit => format!("{PREFIX}quit"),
            Msg::Wake => String::new(),
            Msg::TrayAgain => format!("{PREFIX}tray"),
        }
    }

    pub fn decode(s: &str) -> Option<Msg> {
        if s.trim().is_empty() {
            return Some(Msg::Wake);
        }
        let rest = s.strip_prefix(PREFIX)?;
        let (verb, arg) = rest.split_once('|').unwrap_or((rest, ""));
        Some(match verb {
            "show" => {
                let (opts, path) = arg.split_once('|')?;
                let mut o = ShowOpts::default();
                for w in opts.split(',') {
                    match w {
                        "top" => o.topmost = true,
                        "pin" => o.pin = true,
                        _ => {}
                    }
                }
                Msg::Show(PathBuf::from(path), o)
            }
            "toggle" => Msg::Toggle(PathBuf::from(arg)),
            "follow" => Msg::Follow(PathBuf::from(arg)),
            "close" => Msg::Close,
            "reload" => Msg::Reload,
            "quit" => Msg::Quit,
            "tray" => Msg::TrayAgain,
            _ => return None,
        })
    }
}

/// DirectLook'tan rustyfiles'a giden ileti.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToApp {
    /// Önizleme penceresi kapandı (rustyfiles "açık" bilgisini bırakır).
    LookClosed,
    /// Ayarlar → DirectLook sayfasını aç.
    OpenSettings,
    /// An arrow key in DirectLook: the list's selection moves to the next (true) or the previous item, and DirectLook shows that.
    Step(bool),
}

impl ToApp {
    pub fn encode(&self) -> String {
        match self {
            ToApp::LookClosed => format!("{TO_APP_PREFIX}closed"),
            ToApp::OpenSettings => format!("{TO_APP_PREFIX}settings"),
            ToApp::Step(true) => format!("{TO_APP_PREFIX}next"),
            ToApp::Step(false) => format!("{TO_APP_PREFIX}prev"),
        }
    }

    pub fn decode(s: &str) -> Option<ToApp> {
        match s.strip_prefix(TO_APP_PREFIX)? {
            "closed" => Some(ToApp::LookClosed),
            "settings" => Some(ToApp::OpenSettings),
            "next" => Some(ToApp::Step(true)),
            "prev" => Some(ToApp::Step(false)),
            _ => None,
        }
    }
}

struct OwnedHandle(windows::Win32::Foundation::HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            let _ = unsafe { windows::Win32::Foundation::CloseHandle(self.0) };
        }
    }
}

const DIRECTLOOK_MEMORY_LIMIT: usize = (4u64 << 30) as usize;

/// Builds the Job Object limits for DirectLook: kill on job close and a 4 GiB per-process memory cap.
/// Does not set `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` so DirectLook may spawn legitimate helper processes.
pub(crate) fn job_limits() -> windows::Win32::System::JobObjects::JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    use windows::Win32::System::JobObjects::{
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_BASIC_LIMIT_INFORMATION,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    };

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION {
            LimitFlags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_MEMORY,
            ..Default::default()
        },
        ProcessMemoryLimit: DIRECTLOOK_MEMORY_LIMIT,
        ..Default::default()
    }
}

fn create_job_object_with_limits() -> Option<windows::Win32::Foundation::HANDLE> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::JobObjects::{
        CreateJobObjectW, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows::core::PCWSTR;

    let job = match unsafe { CreateJobObjectW(None, PCWSTR::null()) } {
        Ok(h) => h,
        Err(e) => {
            log::warn!("directlook job oluşturulamadı: {e}");
            return None;
        }
    };
    let limits = job_limits();
    let res = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if let Err(e) = res {
        log::warn!("directlook job sınırları ayarlanamadı: {e}");
        let _ = unsafe { CloseHandle(job) };
        return None;
    }
    Some(job)
}

/// Process-lifetime Job Object shared by all DirectLook spawns (never closed while rf-app runs).
fn directlook_job() -> Option<windows::Win32::Foundation::HANDLE> {
    static JOB: std::sync::OnceLock<Option<isize>> = std::sync::OnceLock::new();
    let raw = *JOB.get_or_init(|| create_job_object_with_limits().map(|h| h.0 as isize));
    raw.map(|p| windows::Win32::Foundation::HANDLE(p as *mut _))
}

fn quote_win_arg(arg: &str) -> String {
    let quote = char::from(0x22);
    let backslash = char::from(0x5c);
    if !arg.is_empty() && !arg.contains(" ") && !arg.contains("\t") && !arg.contains(quote) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push(quote);
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == backslash {
            backslashes += 1;
        } else if ch == quote {
            for _ in 0..(backslashes * 2 + 1) {
                out.push(backslash);
            }
            out.push(quote);
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push(backslash);
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push(backslash);
    }
    out.push(quote);
    out
}

fn build_command_line(exe: &std::path::Path, args: &[&str]) -> Vec<u16> {
    let mut line = quote_win_arg(&exe.to_string_lossy());
    for arg in args {
        line.push_str(" ");
        line.push_str(&quote_win_arg(arg));
    }
    line.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Spawns `exe` suspended, assigns it to `job` if present, then resumes it.
/// Job assignment failure logs a warning and still resumes the process.
pub(crate) fn spawn_in_job(
    exe: &std::path::Path,
    args: &[&str],
    job: Option<windows::Win32::Foundation::HANDLE>,
) -> std::io::Result<u32> {
    use windows::Win32::System::JobObjects::AssignProcessToJobObject;
    use windows::Win32::System::Threading::{
        CREATE_SUSPENDED, CreateProcessW, PROCESS_INFORMATION, ResumeThread, STARTUPINFOW,
    };
    use windows::core::{PCWSTR, PWSTR};

    let app_w: Vec<u16> = exe.as_os_str().to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
    let mut cmd_w = build_command_line(exe, args);
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();
    unsafe {
        CreateProcessW(
            PCWSTR(app_w.as_ptr()),
            Some(PWSTR(cmd_w.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_SUSPENDED,
            None,
            PCWSTR::null(),
            &si,
            &mut pi,
        )
    }
    .map_err(|e| std::io::Error::other(e.to_string()))?;

    let _proc_guard = OwnedHandle(pi.hProcess);
    let _thread_guard = OwnedHandle(pi.hThread);

    if let Some(j) = job {
        if let Err(e) = unsafe { AssignProcessToJobObject(j, pi.hProcess) } {
            log::warn!("directlook job atanamadı: {e}");
        }
    }
    let prev = unsafe { ResumeThread(pi.hThread) };
    if prev == u32::MAX {
        log::warn!("directlook thread devam ettirilemedi: {}", std::io::Error::last_os_error());
    }
    Ok(pi.dwProcessId)
}

/// directlook.exe: bu programın yanında.
pub fn exe() -> Option<PathBuf> {
    let me = std::env::current_exe().ok()?;
    let p = me.with_file_name("directlook.exe");
    p.exists().then_some(p)
}

/// İletiyi DirectLook'a gönderir; çalışmıyorsa (ve `start` ise) onu bu iletiyle başlatır.
/// Hiç beklemez: arka planda yapılır.
pub fn send(msg: Msg, start: bool) {
    std::thread::spawn(move || {
        let text = msg.encode();
        if rf_win::single_instance::send_to(&app_name(), &text) {
            return;
        }
        if !start {
            return;
        }
        let Some(exe) = exe() else {
            log::warn!("directlook.exe bulunamadı");
            return;
        };
        let args: Vec<&str> = if text.is_empty() { vec!["--background"] } else { vec!["--msg", &text] };
        if let Err(e) = spawn_in_job(&exe, &args, directlook_job()) {
            log::warn!("directlook başlatılamadı: {e}");
        }
    });
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Msg, OwnedHandle, ToApp, create_job_object_with_limits, job_limits, quote_win_arg, spawn_in_job};
    use crate::look::ShowOpts;

    #[test]
    fn messages_round_trip() {
        let p = PathBuf::from(r"C:\a b\ş|x.mp4");
        for m in [
            Msg::Show(p.clone(), ShowOpts { topmost: true, pin: false }),
            Msg::Toggle(p.clone()),
            Msg::Follow(p.clone()),
            Msg::Close,
            Msg::Reload,
            Msg::Quit,
            Msg::Wake,
            Msg::TrayAgain,
        ] {
            assert_eq!(Msg::decode(&m.encode()), Some(m.clone()), "{m:?}");
        }
        assert_eq!(Msg::decode(r"C:\klasör"), None);
        assert_eq!(Msg::decode(""), Some(Msg::Wake));
    }

    #[test]
    fn messages_to_rustyfiles() {
        for m in [ToApp::LookClosed, ToApp::OpenSettings, ToApp::Step(true), ToApp::Step(false)] {
            assert_eq!(ToApp::decode(&m.encode()), Some(m));
        }
        assert_eq!(ToApp::decode(r"C:\Windows"), None);
    }

    #[test]
    fn job_limits_has_kill_on_close_and_4gib_without_active_process_limit() {
        use windows::Win32::System::JobObjects::{
            JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        };

        let limits = job_limits();
        let flags = limits.BasicLimitInformation.LimitFlags;
        assert!(flags.contains(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE));
        assert!(flags.contains(JOB_OBJECT_LIMIT_PROCESS_MEMORY));
        assert!(!flags.contains(JOB_OBJECT_LIMIT_ACTIVE_PROCESS));
        assert_eq!(limits.ProcessMemoryLimit, 4usize * 1024 * 1024 * 1024);
    }

    #[test]
    fn quote_win_arg_handles_spaces_and_quotes() {
        assert_eq!(quote_win_arg("--background"), "--background");
        assert_eq!(quote_win_arg(""), r#""""#);
        assert_eq!(quote_win_arg(r"C:\a b\x.mp4"), r#""C:\a b\x.mp4""#);
        assert_eq!(quote_win_arg(r#"say "hi""#), r#""say \"hi\"""#);
    }

    #[test]
    fn spawn_in_job_assigns_process_and_kills_on_job_close() {
        use windows::Win32::Foundation::WAIT_OBJECT_0;
        use windows::Win32::System::JobObjects::{
            JOBOBJECT_BASIC_PROCESS_ID_LIST, JobObjectBasicProcessIdList, QueryInformationJobObject,
        };
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
        };

        let job = OwnedHandle(create_job_object_with_limits().expect("CreateJobObjectW failed"));
        let cmd_path = std::env::var_os("ComSpec")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let pid = spawn_in_job(&cmd_path, &["/C", "ping -n 30 127.0.0.1 >nul"], Some(job.0))
            .expect("spawn_in_job failed");

        let proc_handle = OwnedHandle(
            unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
                .expect("OpenProcess failed"),
        );

        let mut buf = [0usize; 32];
        unsafe {
            QueryInformationJobObject(
                Some(job.0),
                JobObjectBasicProcessIdList,
                buf.as_mut_ptr().cast(),
                std::mem::size_of_val(&buf) as u32,
                None,
            )
        }
        .expect("QueryInformationJobObject failed");
        let list = unsafe { &*(buf.as_ptr() as *const JOBOBJECT_BASIC_PROCESS_ID_LIST) };
        let count = list.NumberOfProcessIdsInList as usize;
        let pids = unsafe { std::slice::from_raw_parts(list.ProcessIdList.as_ptr(), count) };
        assert!(pids.contains(&(pid as usize)), "spawned pid {pid} not found in job pids {pids:?}");

        drop(job);
        let wait = unsafe { WaitForSingleObject(proc_handle.0, 5000) };
        assert_eq!(wait, WAIT_OBJECT_0, "process was not terminated on job close");
    }
}
