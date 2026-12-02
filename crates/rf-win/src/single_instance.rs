//! Single-instance plumbing: the first process owns a named mutex and serves a named pipe;
//! later launches forward their arguments (paths) through the pipe and exit.

use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_WRITE,
    GetLastError, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_NONE, OPEN_EXISTING,
    PIPE_ACCESS_INBOUND, ReadFile, WriteFile,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
};
use windows::Win32::System::Threading::{
    CreateEventW, CreateMutexW, INFINITE, OpenMutexW, ReleaseMutex, ResetEvent, SYNCHRONIZATION_SYNCHRONIZE, WaitForSingleObject,
};
use windows::core::PCWSTR;

use crate::wide::wide;

/// Groups whose names carry the session number as well. The mutex is in the `Local\` namespace, which is per session already, but a
/// named PIPE lives in one namespace for the whole machine: two sessions of one user name (the console and a remote one, fast user
/// switching) would find each other's pipe, and a second `--dock` or `--shell` in session 2 would greet (and a `stop` would end) the
/// first one in session 1. The shell host is the one group that must be right here, because it can be somebody's whole desktop; the
/// others keep their names so that a copy of rustyfiles from before this change is still found by a newer one.
///
/// The FIRST interactive session (0 and 1: the console of a single-user PC) keeps the name it always had, with no session in it, for
/// the same reason: after an update the old main app that is still running sends `stop`, `reload` and `ping` to the name it knows, and
/// a dock that listens under a new one would be deaf to it (and a second dock would be started beside it). Two sessions can still not
/// meet, because every other session carries its number.
const SESSION_SCOPED: &[&str] = &["rustyfiles-dock"];

/// The sessions that keep the old, session-less names of the scoped groups.
const LEGACY_SESSIONS: u32 = 1;

/// The Windows session this process lives in (0 for the services session, 1 for the console on a single-user PC). 0 when it cannot be read.
pub fn session_id() -> u32 {
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::GetCurrentProcessId;
    let mut id = 0u32;
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut id) }.is_ok() { id } else { 0 }
}

/// (kilit adı, boru adı) bir uygulama için: rustyfiles ve DirectLook ayrı örnek gruplarıdır.
pub(crate) fn names_for(app: &str) -> (String, String) {
    names_in_session(app, session_id())
}

/// [`names_for`] for a given session (the tests need to ask for another one).
fn names_in_session(app: &str, session: u32) -> (String, String) {
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".into());
    // A separate settings folder (tests, portable copies) is a separate instance group:
    // its second launch must not land in the user's everyday window.
    let suffix = match std::env::var_os("RUSTYFILES_CONFIG_DIR") {
        Some(dir) => {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            dir.to_string_lossy().to_lowercase().hash(&mut h);
            format!("-{:08x}", h.finish() as u32)
        }
        None => String::new(),
    };
    let session = if SESSION_SCOPED.contains(&app) && session > LEGACY_SESSIONS { format!("-s{session}") } else { String::new() };
    (format!("Local\\{app}-{user}{suffix}{session}"), format!(r"\\.\pipe\{app}-{user}{suffix}{session}"))
}

pub enum Role {
    /// We are the first instance. Keep the guard alive for the process lifetime.
    Primary(InstanceGuard),
    /// Another instance is running and received our message.
    Forwarded,
}

pub struct InstanceGuard(pub(crate) HANDLE);
unsafe impl Send for InstanceGuard {}
impl Drop for InstanceGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// A sign that another program of the bundle can see and wait on: "`what` is there now". A named mutex that the thread which made it
/// owns for as long as it keeps this guard, so the other side learns that it is gone on a release and on the owner's death alike (a
/// quit, a crash, a kill), without asking again and again. Made and dropped on the same thread (a mutex belongs to a thread).
pub struct Presence(HANDLE);
impl Drop for Presence {
    fn drop(&mut self) {
        unsafe {
            let _ = ReleaseMutex(self.0);
            let _ = CloseHandle(self.0);
        }
    }
}

fn presence_name(what: &str) -> Vec<u16> {
    wide(&format!("{}-here", names_for(what).0))
}

/// Says "`what` is there" until the guard is dropped. `None` when the sign could not be made ours.
pub fn announce(what: &str) -> Option<Presence> {
    let w = presence_name(what);
    unsafe {
        let h = CreateMutexW(None, true, PCWSTR(w.as_ptr())).ok()?;
        // (it was there already: a waiter of the last one holds it for a moment before letting go; ours once that is done)
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let got = WaitForSingleObject(h, 1000);
            if got != WAIT_OBJECT_0 && got != WAIT_ABANDONED {
                let _ = CloseHandle(h);
                return None;
            }
        }
        Some(Presence(h))
    }
}

/// Is `what` announced (see [`announce`]) at this moment?
pub fn is_announced(what: &str) -> bool {
    let w = presence_name(what);
    unsafe {
        match OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(w.as_ptr())) {
            Ok(h) => {
                let _ = CloseHandle(h);
                true
            }
            Err(_) => false,
        }
    }
}

/// Blocks until the announcement of `what` is taken back or its owner is gone. `false` at once when nothing is announced.
pub fn wait_until_gone(what: &str) -> bool {
    let w = presence_name(what);
    unsafe {
        let Ok(h) = OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(w.as_ptr())) else { return false };
        let got = WaitForSingleObject(h, INFINITE);
        if got == WAIT_OBJECT_0 || got == WAIT_ABANDONED {
            let _ = ReleaseMutex(h);
        }
        let _ = CloseHandle(h);
        true
    }
}

/// Decides the role. `message` is sent to the primary when one exists ("" = just focus a new window/tab).
pub fn acquire(message: &str) -> Role {
    acquire_app(&instance_name(), message)
}

/// "rustyfiles", or "rustyfiles-NAME" with `RUSTYFILES_INSTANCE=NAME`: a copy that is a single
/// instance of its own (the speed test's "already running" copy) and never forwards to, or
/// receives from, the user's.
pub fn instance_name() -> String {
    match std::env::var("RUSTYFILES_INSTANCE") {
        Ok(n) if !n.is_empty() => format!("rustyfiles-{n}"),
        _ => "rustyfiles".to_string(),
    }
}

/// [`acquire`] for another application of the bundle (e.g. "directlook").
pub fn acquire_app(app: &str, message: &str) -> Role {
    let (mutex_name, pipe_name) = names_for(app);
    let w = wide(&mutex_name);
    let handle = unsafe { CreateMutexW(None, false, PCWSTR(w.as_ptr())) };
    let exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    match handle {
        Ok(h) if !exists => Role::Primary(InstanceGuard(h)),
        Ok(h) => {
            // Primary may still be starting its pipe: retry briefly.
            for _ in 0..40 {
                if send(&pipe_name, message) {
                    unsafe {
                        let _ = CloseHandle(h);
                    }
                    return Role::Forwarded;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            // Primary unresponsive (hung or exiting): run on our own.
            Role::Primary(InstanceGuard(h))
        }
        Err(_) => Role::Primary(InstanceGuard(HANDLE::default())),
    }
}

/// Sends `message` to the running instance of `app` (false if none answers). Never waits long: a pipe that does not exist is
/// answered at once, and one whose every instance is taken at this moment is waited for, at most [`BUSY_TRIES`] times
/// [`BUSY_WAIT_MS`].
pub fn send_to(app: &str, message: &str) -> bool {
    send(&names_for(app).1, message)
}

/// How long one wait for a free instance of a busy pipe may take, and how many such waits a send makes.
const BUSY_WAIT_MS: u32 = 200;
const BUSY_TRIES: u32 = 5;

fn send(pipe: &str, message: &str) -> bool {
    let w = wide(pipe);
    unsafe {
        // A BUSY PIPE IS NOT AN ABSENT ONE. The server accepts a client on the one instance that listens and makes the next
        // instance after that, so a message that follows another at once finds every instance taken (`ERROR_PIPE_BUSY`). That
        // used to be read as "nobody there" and the message was dropped: the main app asks the dock "ping" and then tells it
        // "stop", and the stop was the one that got lost (issue 18: the Dock switch went off and the dock stayed; measured with
        // the test below, 199 of 200 such pairs lost a message). The pipe's own wait is for exactly this.
        let mut tries = 0;
        let h = loop {
            match CreateFileW(PCWSTR(w.as_ptr()), GENERIC_WRITE.0, FILE_SHARE_NONE, None, OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES(0), None) {
                Ok(h) => break h,
                Err(e) if e.code() == ERROR_PIPE_BUSY.to_hresult() && tries < BUSY_TRIES => {
                    tries += 1;
                    // (returns as soon as an instance listens; an error when none came in the time, and then the next try says so)
                    let _ = WaitNamedPipeW(PCWSTR(w.as_ptr()), BUSY_WAIT_MS);
                }
                Err(_) => return false,
            }
        };
        let mut bytes = message.as_bytes().to_vec();
        bytes.push(b'\n');
        let ok = WriteFile(h, Some(&bytes), None, None).is_ok();
        let _ = CloseHandle(h);
        ok
    }
}

/// Serves the pipe on a background thread; each received line is passed to `on_message`.
pub fn serve(on_message: impl Fn(String) + Send + Sync + 'static) {
    // the pipe of the group the mutex was taken in (`acquire` uses `instance_name`): with RUSTYFILES_INSTANCE set, a copy used to
    // take the mutex of its own group and serve the pipe of the user's everyday one
    serve_app(&instance_name(), on_message)
}

const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const MAX_READ_THREADS: usize = 16;

struct EventGuard(HANDLE);
impl Drop for EventGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

struct Semaphore {
    permits: std::sync::Mutex<usize>,
    ready: std::sync::Condvar,
}

struct Permit(std::sync::Arc<Semaphore>);

impl Semaphore {
    fn new(max: usize) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            permits: std::sync::Mutex::new(max),
            ready: std::sync::Condvar::new(),
        })
    }

    fn acquire(self: &std::sync::Arc<Self>) -> Permit {
        let mut count = self.permits.lock().unwrap();
        while *count == 0 {
            count = self.ready.wait(count).unwrap();
        }
        *count -= 1;
        Permit(self.clone())
    }

    #[cfg(test)]
    fn available(&self) -> usize {
        *self.permits.lock().unwrap()
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut count = self.0.permits.lock().unwrap();
        *count += 1;
        self.0.ready.notify_one();
    }
}

fn create_pipe(pipe_name: &str, first: bool, sd: &crate::statepipe::OwnedSd) -> Option<HANDLE> {
    let w = wide(pipe_name);
    let mut open_mode = PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let attrs = sd.as_attrs();
    let pipe = unsafe {
        CreateNamedPipeW(
            PCWSTR(w.as_ptr()),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            0,
            64 * 1024,
            0,
            Some(&attrs),
        )
    };
    if pipe.is_invalid() { None } else { Some(pipe) }
}

fn connect_overlapped(pipe: HANDLE) -> bool {
    let Ok(ev) = (unsafe { CreateEventW(None, true, false, None) }) else {
        return false;
    };
    let _ev = EventGuard(ev);
    let mut ov = OVERLAPPED { hEvent: ev, ..Default::default() };
    match unsafe { ConnectNamedPipe(pipe, Some(&mut ov)) } {
        Ok(()) => true,
        // ERROR_NO_DATA: client connected, wrote, and closed its handle before ConnectNamedPipe ran; buffered bytes remain readable.
        Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() || e.code() == ERROR_NO_DATA.to_hresult() => true,
        Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {
            if unsafe { WaitForSingleObject(ev, INFINITE) } != WAIT_OBJECT_0 {
                unsafe {
                    let _ = CancelIoEx(pipe, Some(&ov));
                }
                let mut transferred = 0u32;
                let _ = unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, true) };
                return false;
            }
            let mut transferred = 0u32;
            match unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, false) } {
                Ok(()) => true,
                Err(e) if e.code() == ERROR_NO_DATA.to_hresult() => true,
                Err(_) => false,
            }
        }
        Err(_) => false,
    }
}

fn read_pipe_with_timeout(pipe: HANDLE, timeout: std::time::Duration) -> Vec<u8> {
    let Ok(ev) = (unsafe { CreateEventW(None, true, false, None) }) else {
        return Vec::new();
    };
    let _ev = EventGuard(ev);
    let mut buf = vec![0u8; 16 * 1024];
    let mut total = Vec::new();
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(std::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        let wait_ms = rem.as_millis().min(u32::MAX as u128).max(1) as u32;
        unsafe {
            let _ = ResetEvent(ev);
        }
        let mut ov = OVERLAPPED { hEvent: ev, ..Default::default() };
        let mut n = 0u32;
        match unsafe { ReadFile(pipe, Some(&mut buf), Some(&mut n), Some(&mut ov)) } {
            Ok(()) => {
                if n == 0 {
                    break;
                }
                total.extend_from_slice(&buf[..n as usize]);
            }
            Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {
                if unsafe { WaitForSingleObject(ev, wait_ms) } != WAIT_OBJECT_0 {
                    unsafe {
                        let _ = CancelIoEx(pipe, Some(&ov));
                        let _ = GetOverlappedResult(pipe, &ov, &mut n, true);
                    }
                    break;
                }
                if unsafe { GetOverlappedResult(pipe, &ov, &mut n, false) }.is_err() || n == 0 {
                    break;
                }
                total.extend_from_slice(&buf[..n as usize]);
            }
            Err(_) => break,
        }
        if total.len() > 64 * 1024 {
            break;
        }
    }
    total
}

/// [`serve`] for another application of the bundle.
pub fn serve_app(app: &str, on_message: impl Fn(String) + Send + Sync + 'static) {
    let Some(sd) = crate::statepipe::current_user_only_sd() else {
        log::error!("single instance pipe failed: could not build current-user security descriptor");
        return;
    };
    let on_message = std::sync::Arc::new(on_message);
    let (_, pipe_name) = names_for(app);
    std::thread::Builder::new()
        .name("rf-instance-pipe".into())
        .spawn(move || {
            let sem = Semaphore::new(MAX_READ_THREADS);
            let mut listening = create_pipe(&pipe_name, true, &sd);
            if listening.is_none() {
                log::error!(
                    "single instance pipe failed on initial create (pipe may already be claimed by another same-user process): {:?}",
                    unsafe { GetLastError() }
                );
                return;
            }
            loop {
                let Some(pipe) = listening else {
                    log::warn!("single instance pipe failed");
                    return;
                };
                if !connect_overlapped(pipe) {
                    listening = create_pipe(&pipe_name, false, &sd);
                    unsafe {
                        let _ = CloseHandle(pipe);
                    }
                    continue;
                }
                // The NEXT instance is made before this client is served: while this one is read and closed there is always a pipe
                // of this name (busy for a moment, which a sender waits out; never gone, which a sender takes for "nobody there").
                listening = create_pipe(&pipe_name, false, &sd);
                // Acquire semaphore permit before spawning so stalled clients cannot cause unbounded thread growth.
                let permit = sem.acquire();
                let raw = pipe.0 as isize;
                let cb = on_message.clone();
                std::thread::spawn(move || {
                    let _permit = permit;
                    let pipe = HANDLE(raw as *mut _);
                    let total = read_pipe_with_timeout(pipe, READ_TIMEOUT);
                    unsafe {
                        let _ = DisconnectNamedPipe(pipe);
                        let _ = CloseHandle(pipe);
                    }
                    for line in String::from_utf8_lossy(&total).lines() {
                        cb(line.to_string());
                    }
                });
            }
        })
        .ok();
}

#[cfg(test)]
mod app_tests {
    use super::*;

    #[test]
    fn apps_have_separate_names() {
        let (m1, p1) = names_for("rustyfiles");
        let (m2, p2) = names_for("directlook");
        assert_ne!(m1, m2);
        assert_ne!(p1, p2);
        assert!(p2.contains("directlook"));
    }

    #[test]
    fn the_shell_host_group_is_told_apart_by_session_and_the_others_are_not() {
        let (m1, p1) = names_in_session("rustyfiles-dock", 1);
        let (m2, p2) = names_in_session("rustyfiles-dock", 2);
        let (m3, p3) = names_in_session("rustyfiles-dock", 3);
        assert_ne!(p1, p2, "a pipe is machine-wide: it must carry the session");
        assert_ne!(p2, p3);
        assert_ne!(m1, m2);
        assert_ne!(m2, m3);
        assert!(m1.starts_with("Local\\"), "the mutex stays in the per-session namespace");
        // the console session keeps the name an older copy computes, so that an old main app still reaches a newer dock
        assert_eq!(names_in_session("rustyfiles-dock", 0), (m1.clone(), p1.clone()));
        assert!(!p1.contains("-s1"), "{p1}");
        // the same session, the same name: a second --dock or --shell finds the first
        assert_eq!(names_in_session("rustyfiles-dock", 1), (m1, p1));
        // the main app and DirectLook keep the names older copies know
        assert_eq!(names_in_session("rustyfiles", 1), names_in_session("rustyfiles", 2));
        assert_eq!(names_in_session("directlook", 1), names_in_session("directlook", 5));
        assert!(session_id() < 1_000_000);
    }

    #[test]
    fn send_reaches_a_serving_app_and_fails_without_one() {
        let app = format!("rf-test-{}", std::process::id());
        assert!(!send_to(&app, "yok"));
        let (tx, rx) = std::sync::mpsc::channel();
        let tx = std::sync::Mutex::new(tx);
        serve_app(&app, move |m| {
            let _ = tx.lock().unwrap().send(m);
        });
        let t = std::time::Instant::now();
        while !send_to(&app, "merhaba") {
            assert!(t.elapsed().as_secs() < 3, "pipe never came up");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap(), "merhaba");
    }

    /// Issue 18: the main app asks the dock "are you there?" and, when it is, tells it "stop" right after. The server takes one
    /// client and only then makes the pipe for the next, so the second message found every pipe busy and was dropped: the switch
    /// went off and the dock stayed. Every message of a quick run must arrive.
    #[test]
    fn messages_sent_one_right_after_the_other_all_arrive() {
        let app = format!("rf-test-burst-{}", std::process::id());
        let (tx, rx) = std::sync::mpsc::channel();
        let tx = std::sync::Mutex::new(tx);
        serve_app(&app, move |m| {
            let _ = tx.lock().unwrap().send(m);
        });
        let t = std::time::Instant::now();
        while !send_to(&app, "up") {
            assert!(t.elapsed().as_secs() < 3, "pipe never came up");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut refused = 0;
        for i in 0..200 {
            // (a ping and a stop, as `sync_process` sends them)
            if !send_to(&app, "ping") || !send_to(&app, &format!("stop {i}")) {
                refused += 1;
            }
        }
        assert_eq!(refused, 0, "a message that follows another at once must not be lost");
        let mut got = 0;
        while let Ok(m) = rx.recv_timeout(std::time::Duration::from_secs(2)) {
            got += usize::from(m.starts_with("stop "));
            if got == 200 {
                break;
            }
        }
        assert_eq!(got, 200);
    }

    #[test]
    fn a_presence_is_seen_and_its_end_is_waited_for() {
        let what = format!("rf-test-here-{}", std::process::id());
        assert!(!is_announced(&what));
        assert!(!wait_until_gone(&what), "nothing announced: no wait");
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let (up, is_up) = std::sync::mpsc::channel::<()>();
        // (a mutex belongs to its thread: the owner is a thread of its own, as the app's main thread is)
        let owner = {
            let what = what.clone();
            std::thread::spawn(move || {
                let here = announce(&what).expect("announced");
                up.send(()).unwrap();
                wait.recv().unwrap();
                drop(here);
            })
        };
        is_up.recv().unwrap();
        assert!(is_announced(&what));
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let waiter = {
            let what = what.clone();
            std::thread::spawn(move || {
                let t = std::time::Instant::now();
                started_tx.send(()).unwrap();
                assert!(wait_until_gone(&what));
                t.elapsed()
            })
        };
        started_rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert!(!waiter.is_finished(), "it waits while the owner keeps the sign");
        go.send(()).unwrap();
        owner.join().unwrap();
        assert!(waiter.join().unwrap() >= std::time::Duration::from_millis(100));
        assert!(!is_announced(&what));
        // an owner that dies without taking the sign back is an end too
        let dies = {
            let what = what.clone();
            std::thread::spawn(move || std::mem::forget(announce(&what).expect("announced again")))
        };
        dies.join().unwrap();
        assert!(wait_until_gone(&what));
    }

    #[test]
    fn pipe_dacl_allows_only_current_user_system_and_admins() {
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT};
        use windows::Win32::Security::{
            ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION, GetAce,
            GetAclInformation, PSECURITY_DESCRIPTOR, PSID,
        };
        use windows::core::PWSTR;

        let sd = crate::statepipe::current_user_only_sd().expect("sd");
        let pipe_name = format!(r"\\.\pipe\rf-test-dacl-{}", std::process::id());
        let pipe = create_pipe(&pipe_name, true, &sd).expect("first pipe");
        // FILE_FLAG_FIRST_PIPE_INSTANCE must reject a second first-instance handle on the same name.
        assert!(create_pipe(&pipe_name, true, &sd).is_none());

        unsafe {
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut psd = PSECURITY_DESCRIPTOR::default();
            GetSecurityInfo(
                pipe,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(&mut dacl),
                None,
                Some(&mut psd),
            )
            .ok().expect("GetSecurityInfo");
            assert!(!dacl.is_null());

            let mut info = ACL_SIZE_INFORMATION::default();
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
            .expect("GetAclInformation");
            assert_eq!(info.AceCount, 3);

            let me = crate::dock::startuser::current_sid().expect("current_sid");
            let mut sids = Vec::new();
            for i in 0..info.AceCount {
                let mut ace_ptr = std::ptr::null_mut();
                GetAce(dacl, i, &mut ace_ptr).expect("GetAce");
                let ace = &*(ace_ptr as *const ACCESS_ALLOWED_ACE);
                let sid_ptr = PSID((&ace.SidStart as *const u32).cast_mut().cast());
                let mut text = PWSTR::null();
                ConvertSidToStringSidW(sid_ptr, &mut text).expect("ConvertSidToStringSidW");
                sids.push(text.to_string().unwrap());
                let _ = LocalFree(Some(HLOCAL(text.0.cast())));
            }
            assert!(sids.contains(&me), "missing user sid {me} in {sids:?}");
            assert!(sids.contains(&"S-1-5-18".to_string()), "missing SYSTEM in {sids:?}");
            assert!(sids.contains(&"S-1-5-32-544".to_string()), "missing BA in {sids:?}");

            let _ = LocalFree(Some(HLOCAL(psd.0)));
            let _ = CloseHandle(pipe);
        }
    }

    #[test]
    fn read_pipe_times_out_when_client_stalls() {
        let sd = crate::statepipe::current_user_only_sd().expect("sd");
        let pipe_name = format!(r"\\.\pipe\rf-test-timeout-{}", std::process::id());
        let pipe = create_pipe(&pipe_name, true, &sd).expect("pipe");
        let w = wide(&pipe_name);
        let client = unsafe {
            CreateFileW(
                PCWSTR(w.as_ptr()),
                GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
        }
        .expect("client connect");
        assert!(connect_overlapped(pipe));
        let started = std::time::Instant::now();
        let data = read_pipe_with_timeout(pipe, std::time::Duration::from_millis(80));
        assert!(data.is_empty());
        assert!(started.elapsed() < std::time::Duration::from_millis(400));
        unsafe {
            let _ = CloseHandle(client);
            let _ = DisconnectNamedPipe(pipe);
            let _ = CloseHandle(pipe);
        }
    }

    #[test]
    fn semaphore_bounds_concurrent_permits() {
        let sem = Semaphore::new(2);
        assert_eq!(sem.available(), 2);
        let p1 = sem.acquire();
        assert_eq!(sem.available(), 1);
        let p2 = sem.acquire();
        assert_eq!(sem.available(), 0);

        let (tx, rx) = std::sync::mpsc::channel();
        let sem2 = sem.clone();
        let waiter = std::thread::spawn(move || {
            let _p3 = sem2.acquire();
            let _ = tx.send(());
        });
        assert!(rx.recv_timeout(std::time::Duration::from_millis(50)).is_err());
        drop(p1);
        rx.recv_timeout(std::time::Duration::from_secs(1)).unwrap();
        waiter.join().unwrap();
        drop(p2);
        assert_eq!(sem.available(), 2);
    }
}
