//! The built-in terminal's shells on Windows: each tab or pane is a shell
//! on its own ConPTY (Windows' pseudo console), in the user's folder, with
//! Kiri's tools first on the PATH. PowerShell 7, Windows PowerShell, cmd,
//! and each WSL distro except Kiri's own. What goes to and from the page is
//! in termwire.rs, shared with the Mac and Linux (crates/kiri/src/ui/term.rs).

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::Value;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, S_OK};
use windows_sys::Win32::System::Console::{COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole};
use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::termwire::{self, Shell};

pub use crate::termwire::{COPY_MAX, paste as paste_event, web_link};

/// A pseudo console, closed once: by the page closing it, or after its
/// shell exits.
struct Console(Mutex<Option<HPCON>>);

impl Console {
    fn close(&self) {
        if let Some(h) = self.0.lock().unwrap_or_else(PoisonError::into_inner).take() {
            // SAFETY: h came from CreatePseudoConsole and is closed only here.
            unsafe { ClosePseudoConsole(h) };
        }
    }

    fn resize(&self, cols: u16, rows: u16) {
        if let Some(h) = *self.0.lock().unwrap_or_else(PoisonError::into_inner) {
            // SAFETY: h is open while it is in the mutex.
            unsafe { ResizePseudoConsole(h, COORD { X: cols as i16, Y: rows as i16 }) };
        }
    }
}

static NEXT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

enum State {
    Opening { size: (u16, u16), pending: Vec<Vec<u8>> },
    Running { console: Arc<Console>, process: Arc<OwnedHandle>, input: Sender<Vec<u8>> },
}

struct Session {
    seq: u64,
    state: State,
}

static SESSIONS: Mutex<Option<HashMap<String, Session>>> = Mutex::new(None);
static SHELL_CACHE: Mutex<Option<(std::time::Instant, Vec<Shell>)>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut HashMap<String, Session>) -> R) -> R {
    f(SESSIONS.lock().unwrap_or_else(PoisonError::into_inner).get_or_insert_with(HashMap::new))
}

fn live(id: &str, seq: u64) -> bool {
    with(|s| s.get(id).is_some_and(|s| s.seq == seq))
}

fn cached_shells(max_age: std::time::Duration) -> Option<Vec<Shell>> {
    SHELL_CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .filter(|(at, _)| at.elapsed() < max_age)
        .map(|(_, list)| list.clone())
}

fn refresh_shells() -> Vec<Shell> {
    let list = shells();
    *SHELL_CACHE.lock().unwrap_or_else(PoisonError::into_inner) = Some((std::time::Instant::now(), list.clone()));
    list
}

/// Resolves shells for `open` without spawning `wsl.exe -l -q` when opening a
/// Windows host shell (`pwsh`, `powershell`, `cmd`) or when a recent WSL list
/// is already cached.
fn shells_for_open(asked: &str) -> Vec<Shell> {
    if !asked.starts_with("wsl:") {
        return host_shells();
    }
    if let Some(list) = cached_shells(std::time::Duration::from_secs(60))
        && list.iter().any(|s| s.id == asked)
    {
        return list;
    }
    refresh_shells()
}

/// One `term` command from the page (copy, paste and links are engine.rs's).
pub fn handle(action: &str, id: &str, value: &Value, emit: fn(String)) {
    match action {
        "shells" => {
            if let Some(list) = cached_shells(std::time::Duration::from_secs(10)) {
                let default = list.first().map_or_else(String::new, |s| s.id.clone());
                emit(termwire::shells(&list, &default));
                return;
            }
            // Answer at once with Windows' own shells so the first tab opens
            // immediately without waiting 1–2 s for `wsl.exe -l -q`, then send
            // the full list with WSL distros once `wsl.exe` answers.
            let quick = host_shells();
            let default = quick.first().map_or_else(String::new, |s| s.id.clone());
            emit(termwire::shells(&quick, &default));
            crate::win::spawn_logged("kiri-term-shells", move || {
                let list = refresh_shells();
                let default = list.first().map_or_else(String::new, |s| s.id.clone());
                emit(termwire::shells(&list, &default));
            });
        }
        "open" if termwire::valid_id(id) => {
            let asked = value["shell"].as_str().unwrap_or("").to_owned();
            start_open(id, value, emit, move || shells_for_open(&asked));
        }
        "input" => {
            if let Some(bytes) = value.as_str().and_then(termwire::unb64) {
                with(|s| {
                    if let Some(slot) = s.get_mut(id) {
                        match &mut slot.state {
                            State::Opening { pending, .. } => pending.push(bytes),
                            State::Running { input, .. } => {
                                let _ = input.send(bytes);
                            }
                        }
                    }
                });
            }
        }
        "resize" => {
            let (cols, rows) = termwire::size(value);
            let console = with(|s| match s.get_mut(id).map(|slot| &mut slot.state) {
                Some(State::Opening { size, .. }) => {
                    *size = (cols, rows);
                    None
                }
                Some(State::Running { console, .. }) => Some(console.clone()),
                None => None,
            });
            if let Some(c) = console {
                c.resize(cols, rows);
            }
        }
        "close" => {
            if let Some(s) = with(|s| s.remove(id)) {
                end(s);
            }
        }
        "closeall" => {
            for (_, s) in with(std::mem::take) {
                end(s);
            }
        }
        _ => {}
    }
}

/// Closes a session's console, which ends what runs in it, and its shell.
fn end(s: Session) {
    let State::Running { console, process, .. } = s.state else { return };
    end_running(console, process);
}

fn start_open(id: &str, value: &Value, emit: fn(String), list_shells: impl FnOnce() -> Vec<Shell> + Send + 'static) {
    let (cols, rows) = termwire::size(value);
    let asked = value["shell"].as_str().unwrap_or("").to_owned();
    let seq = NEXT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Some(old) = with(|s| s.insert(id.to_owned(), Session { seq, state: State::Opening { size: (cols, rows), pending: Vec::new() } })) {
        end(old);
    }
    let id = id.to_owned();
    let id_err = id.clone();
    // Listing WSL's distros runs wsl.exe: not on the window's thread.
    if !crate::win::spawn_logged("kiri-term-open", move || {
        let list = list_shells();
        if !live(&id, seq) {
            return;
        }
        // Only a shell from the list: the page never names a program.
        let Some(shell) = list.iter().find(|s| s.id == asked).or(list.first()) else {
            if with(|s| s.get(&id).is_some_and(|s| s.seq == seq) && s.remove(&id).is_some()) {
                emit(termwire::exit(&id, None, Some("No shell found")));
            }
            return;
        };
        if let Err(e) = open(&id, seq, &command_line(&shell.id), emit)
            && with(|s| s.get(&id).is_some_and(|s| s.seq == seq) && s.remove(&id).is_some())
        {
            emit(termwire::exit(&id, None, Some(&e.to_string())));
        }
    }) && with(|s| s.get(&id_err).is_some_and(|s| s.seq == seq) && s.remove(&id_err).is_some())
    {
        emit(termwire::exit(&id_err, None, Some("Could not start terminal thread")));
    }
}

fn end_running(console: Arc<Console>, process: Arc<OwnedHandle>) {
    // ClosePseudoConsole can wait for its output to be read: off the window's thread.
    let proc_fallback = process.clone();
    let con_fallback = console.clone();
    if !crate::win::spawn_logged("kiri-term-close", move || {
        console.close();
        // SAFETY: the process handle is open while process holds it.
        unsafe { TerminateProcess(process.as_raw_handle() as HANDLE, 1) };
    }) {
        // SAFETY: the process handle is open while proc_fallback holds it.
        unsafe { TerminateProcess(proc_fallback.as_raw_handle() as HANDLE, 1) };
        con_fallback.close();
    }
}

/// A program on its own pseudo console, for a sign-in that wants a terminal
/// (weblogin.rs): what it prints, what to type to it, a way to stop it, and
/// its exit code.
#[allow(clippy::type_complexity)]
pub fn captured(program: &std::path::Path, args: &[&str]) -> std::io::Result<(std::sync::mpsc::Receiver<Vec<u8>>, Sender<Vec<u8>>, Box<dyn Fn() + Send + Sync>, std::sync::mpsc::Receiver<Option<i32>>)> {
    let quote = |s: &str| if s.is_empty() || s.contains([' ', '\t', '"']) { format!("\"{}\"", s.replace('"', "\\\"")) } else { s.to_owned() };
    let command = std::iter::once(quote(&program.to_string_lossy())).chain(args.iter().map(|a| quote(a))).collect::<Vec<_>>().join(" ");
    let (con_in, typed_w) = pipe()?;
    let (screen_r, con_out) = pipe()?;
    let mut hpc: HPCON = 0;
    // Wide, so a long line (a code and its page) isn't wrapped.
    // SAFETY: the console duplicates both handles; ours are closed after.
    let hr = unsafe { CreatePseudoConsole(COORD { X: 240, Y: 40 }, con_in.as_raw_handle() as HANDLE, con_out.as_raw_handle() as HANDLE, 0, &mut hpc) };
    drop((con_in, con_out));
    if hr != S_OK {
        return Err(std::io::Error::other(format!("CreatePseudoConsole failed ({hr:#x})")));
    }
    let console = Arc::new(Console(Mutex::new(Some(hpc))));
    let process = match spawn(&command, hpc) {
        Ok(p) => Arc::new(p),
        Err(e) => {
            console.close();
            return Err(e);
        }
    };
    let (input, typed) = channel::<Vec<u8>>();
    let mut writer = File::from(typed_w);
    if let Err(e) = crate::win::spawn_thread("kiri-term-cap-in", move || {
        for bytes in typed {
            if writer.write_all(&bytes).is_err() {
                break;
            }
        }
    }) {
        // SAFETY: the process handle is open while process holds it.
        unsafe { TerminateProcess(process.as_raw_handle() as HANDLE, 1) };
        console.close();
        return Err(e);
    }
    let (exit_tx, exit) = channel();
    {
        let (console_w, process_w) = (console.clone(), process.clone());
        if let Err(e) = crate::win::spawn_thread("kiri-term-cap-wait", move || {
            let h = process_w.as_raw_handle() as HANDLE;
            let mut c = 0u32;
            // SAFETY: the handle stays open while process_w is held.
            unsafe {
                WaitForSingleObject(h, INFINITE);
                GetExitCodeProcess(h, &mut c);
            }
            console_w.close();
            let _ = exit_tx.send(Some(c as i32));
        }) {
            // SAFETY: the process handle is open while process holds it.
            unsafe { TerminateProcess(process.as_raw_handle() as HANDLE, 1) };
            console.close();
            return Err(e);
        }
    }
    let (out_tx, output) = channel();
    let mut screen = File::from(screen_r);
    if let Err(e) = crate::win::spawn_thread("kiri-term-cap-out", move || {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match screen.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    }) {
        // SAFETY: the process handle is open while process holds it.
        unsafe { TerminateProcess(process.as_raw_handle() as HANDLE, 1) };
        console.close();
        return Err(e);
    }
    let stop = Box::new(move || {
        // SAFETY: the process handle is open while this closure holds it.
        unsafe { TerminateProcess(process.as_raw_handle() as HANDLE, 1) };
    });
    Ok((output, input, stop, exit))
}

fn system32(exe: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    root.join("System32").join(exe)
}

fn pwsh() -> Option<PathBuf> {
    let installed = std::env::var_os("ProgramFiles").map(|p| PathBuf::from(p).join(r"PowerShell\7\pwsh.exe")).filter(|p| p.is_file());
    installed.or_else(|| std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).map(|d| d.join("pwsh.exe")).find(|p| p.is_file())))
}

/// Host shells on this PC (no `wsl.exe` spawn), the first one the default.
fn host_shells() -> Vec<Shell> {
    let mut list = Vec::new();
    if pwsh().is_some() {
        list.push(Shell { id: "pwsh".into(), label: "PowerShell 7".into(), group: "" });
    }
    list.push(Shell { id: "powershell".into(), label: "Windows PowerShell".into(), group: "" });
    list.push(Shell { id: "cmd".into(), label: "Command Prompt".into(), group: "" });
    list
}

/// The shells this PC has, the first one the default.
fn shells() -> Vec<Shell> {
    let mut list = host_shells();
    // Kiri's own distro runs the engine; Docker Desktop's aren't for logging into.
    for d in crate::setup::distros().unwrap_or_default() {
        let lower = d.to_ascii_lowercase();
        if !lower.starts_with("kiri") && !lower.starts_with("docker-desktop") && d.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
            list.push(Shell { id: format!("wsl:{d}"), label: format!("WSL · {d}"), group: "WSL" });
        }
    }
    list
}

/// The command line for a listed shell's id.
fn command_line(id: &str) -> String {
    let quoted = |p: PathBuf| format!("\"{}\"", p.display());
    match id {
        "pwsh" => pwsh().map_or_else(|| quoted(system32(r"WindowsPowerShell\v1.0\powershell.exe")), quoted) + " -NoLogo",
        "powershell" => quoted(system32(r"WindowsPowerShell\v1.0\powershell.exe")) + " -NoLogo",
        // Distro names were checked to be plain in shells().
        _ if id.starts_with("wsl:") => format!("{} -d {} --cd ~", quoted(system32("wsl.exe")), &id[4..]),
        _ => quoted(system32("cmd.exe")),
    }
}

/// This process's environment with Kiri's tools first on the PATH, as a
/// CreateProcessW block: `name=value` UTF-16 strings, sorted, each ending
/// in a NUL, and one more NUL at the end.
fn environment() -> Vec<u16> {
    let ours = std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join(r"Kiri\bin")).filter(|d| d.is_dir());
    let exe_dir = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.to_path_buf()));
    let mut vars: Vec<(String, String)> = std::env::vars_os().map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned())).collect();
    let path_at = vars.iter().position(|(k, _)| k.eq_ignore_ascii_case("PATH"));
    let old = path_at.map(|i| vars[i].1.clone()).unwrap_or_default();
    let dirs: Vec<PathBuf> = ours.into_iter().chain(exe_dir.map(|d| d.join("bin")).filter(|d| d.is_dir())).chain(std::env::split_paths(&old)).collect();
    let path = std::env::join_paths(dirs).map(|p| p.to_string_lossy().into_owned()).unwrap_or(old);
    match path_at {
        Some(i) => vars[i].1 = path,
        None => vars.push(("PATH".into(), path)),
    }
    vars.sort_by_key(|(k, _)| k.to_uppercase());
    let mut block: Vec<u16> = Vec::new();
    for (k, v) in vars {
        block.extend(format!("{k}={v}").encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

fn pipe() -> std::io::Result<(OwnedHandle, OwnedHandle)> {
    let (mut r, mut w): (HANDLE, HANDLE) = (0, 0);
    // SAFETY: CreatePipe fills both handles on success; each is owned once.
    unsafe {
        if CreatePipe(&mut r, &mut w, std::ptr::null(), 0) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok((OwnedHandle::from_raw_handle(r as _), OwnedHandle::from_raw_handle(w as _)))
    }
}

fn open(id: &str, seq: u64, command: &str, emit: fn(String)) -> std::io::Result<()> {
    let Some((cols, rows)) = with(|s| match s.get(id) {
        Some(Session { seq: cur, state: State::Opening { size, .. } }) if *cur == seq => Some(*size),
        _ => None,
    }) else {
        return Ok(());
    };
    // The console reads what's typed from one pipe and writes the screen to the other.
    let (con_in, typed_w) = pipe()?;
    let (screen_r, con_out) = pipe()?;
    let mut hpc: HPCON = 0;
    // SAFETY: the console duplicates both handles; ours are closed after.
    let hr = unsafe { CreatePseudoConsole(COORD { X: cols as i16, Y: rows as i16 }, con_in.as_raw_handle() as HANDLE, con_out.as_raw_handle() as HANDLE, 0, &mut hpc) };
    drop((con_in, con_out));
    if hr != S_OK {
        return Err(std::io::Error::other(format!("CreatePseudoConsole failed ({hr:#x})")));
    }
    let console = Arc::new(Console(Mutex::new(Some(hpc))));

    let process = match spawn(command, hpc) {
        Ok(p) => Arc::new(p),
        Err(e) => {
            console.close();
            return Err(e);
        }
    };

    let (input, typed) = channel::<Vec<u8>>();
    let attached = with(|s| {
        let slot = s.get_mut(id).filter(|slot| slot.seq == seq)?;
        let (latest_size, pending) = match &mut slot.state {
            State::Opening { size, pending } => (*size, std::mem::take(pending)),
            _ => ((cols, rows), Vec::new()),
        };
        for bytes in pending {
            let _ = input.send(bytes);
        }
        slot.state = State::Running { console: console.clone(), process: process.clone(), input };
        Some(latest_size)
    });
    let Some(latest_size) = attached else {
        end_running(console, process);
        return Ok(());
    };
    if latest_size != (cols, rows) {
        console.resize(latest_size.0, latest_size.1);
    }

    let mut writer = File::from(typed_w);
    if let Err(e) = crate::win::spawn_thread("kiri-term-in", move || {
        for bytes in typed {
            if writer.write_all(&bytes).is_err() {
                break;
            }
        }
    }) {
        end_running(console, process);
        return Err(e);
    }

    // The shell ending: close its console, which ends the screen pipe.
    let code = Arc::new(Mutex::new(None));
    let waiter = {
        let (code, console_w, process_w) = (code.clone(), console.clone(), process.clone());
        match crate::win::spawn_thread("kiri-term-wait", move || {
            let h = process_w.as_raw_handle() as HANDLE;
            let mut c = 0u32;
            // SAFETY: the handle stays open while process_w is held.
            unsafe {
                WaitForSingleObject(h, INFINITE);
                GetExitCodeProcess(h, &mut c);
            }
            *code.lock().unwrap_or_else(PoisonError::into_inner) = Some(c as i32);
            console_w.close();
        }) {
            Ok(h) => h,
            Err(e) => {
                end_running(console, process);
                return Err(e);
            }
        }
    };

    let id = id.to_owned();
    let mut screen = File::from(screen_r);
    if let Err(e) = crate::win::spawn_thread("kiri-term-out", move || {
        let mut buf = vec![0u8; 64 * 1024];
        'read: loop {
            let mut filled = match screen.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) if live(&id, seq) => n,
                Ok(_) => break,
            };
            if filled >= 512 {
                let deadline = std::time::Instant::now() + std::time::Duration::from_millis(3);
                while filled < buf.len() && !deadline.saturating_duration_since(std::time::Instant::now()).is_zero() {
                    if !pipe_has_bytes(screen.as_raw_handle() as HANDLE) {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                        if !pipe_has_bytes(screen.as_raw_handle() as HANDLE) {
                            break;
                        }
                    }
                    match screen.read(&mut buf[filled..]) {
                        Ok(0) | Err(_) => {
                            if live(&id, seq) {
                                emit(termwire::data(&id, &buf[..filled]));
                            }
                            break 'read;
                        }
                        Ok(n) => filled += n,
                    }
                }
            }
            if !live(&id, seq) {
                break;
            }
            emit(termwire::data(&id, &buf[..filled]));
        }
        let _ = waiter.join();
        let mine = with(|s| {
            let mine = s.get(&id).is_some_and(|s| s.seq == seq);
            if mine {
                s.remove(&id);
            }
            mine
        });
        if mine {
            emit(termwire::exit(&id, *code.lock().unwrap_or_else(PoisonError::into_inner), None));
        }
    }) {
        end_running(console, process);
        return Err(e);
    }
    Ok(())
}

fn pipe_has_bytes(pipe: HANDLE) -> bool {
    let mut avail = 0u32;
    // SAFETY: `pipe` is held open by `screen` on this thread.
    unsafe { PeekNamedPipe(pipe, std::ptr::null_mut(), 0, std::ptr::null_mut(), &mut avail, std::ptr::null_mut()) != 0 && avail > 0 }
}

/// Starts `command` attached to the pseudo console `hpc`, in the user's folder.
fn spawn(command: &str, hpc: HPCON) -> std::io::Result<OwnedHandle> {
    let mut cmdline: Vec<u16> = command.encode_utf16().chain([0]).collect();
    let cwd: Option<Vec<u16>> = std::env::var_os("USERPROFILE").map(|p| p.to_string_lossy().encode_utf16().chain([0]).collect());
    let env = environment();
    // SAFETY: the attribute list is sized by the first call and lives in
    // `list` until after CreateProcessW; every pointer passed outlives the
    // call that takes it.
    unsafe {
        let mut size = 0usize;
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
        let mut list = vec![0u8; size];
        let attrs = list.as_mut_ptr().cast();
        if InitializeProcThreadAttributeList(attrs, 1, 0, &mut size) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let ok = UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize, hpc as *const _, std::mem::size_of::<HPCON>(), std::ptr::null_mut(), std::ptr::null());
        if ok == 0 {
            let e = std::io::Error::last_os_error();
            DeleteProcThreadAttributeList(attrs);
            return Err(e);
        }
        let mut si: STARTUPINFOEXW = std::mem::zeroed();
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        // No standard handles of the window's: the shell's are the console's.
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.lpAttributeList = attrs;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessW(
            std::ptr::null(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr().cast(),
            cwd.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            &si.StartupInfo,
            &mut pi,
        );
        let e = std::io::Error::last_os_error();
        DeleteProcThreadAttributeList(attrs);
        if ok == 0 {
            return Err(e);
        }
        CloseHandle(pi.hThread);
        Ok(OwnedHandle::from_raw_handle(pi.hProcess as _))
    }
}

/// The clipboard's text, handed to `done` on a thread of its own.
pub fn paste(done: impl FnOnce(String) + Send + 'static) {
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
    const CF_UNICODETEXT: u32 = 13;
    crate::win::spawn_logged("kiri-term-paste", move || {
        // SAFETY: the clipboard is opened, read and closed here; the locked
        // memory is a NUL-terminated UTF-16 string while it stays locked.
        let text = unsafe {
            // Another program may have it open for a moment.
            let mut opened = false;
            for _ in 0..10 {
                if OpenClipboard(0) != 0 {
                    opened = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if !opened {
                return;
            }
            let h = GetClipboardData(CF_UNICODETEXT);
            let mut text = String::new();
            if h != 0 {
                let p = GlobalLock(h as _) as *const u16;
                if !p.is_null() {
                    let len = (0..).take_while(|&i| *p.add(i) != 0).count();
                    text = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
                    GlobalUnlock(h as _);
                }
            }
            CloseClipboard();
            text
        };
        done(text);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::Receiver;
    use std::time::{Duration, Instant};

    static EVENTS: Mutex<Vec<Sender<String>>> = Mutex::new(Vec::new());

    #[test]
    fn a_captured_program_has_a_console_reads_what_is_typed_and_says_its_exit_code() {
        let cmd = system32("cmd.exe");
        let (output, input, _stop, exit) = captured(&cmd, &["/d", "/q", "/c", "echo code: ABCD-EFGH& set /p x=& call echo got:%x%& exit 3"]).unwrap();
        input.send(b"yes\r".to_vec()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut seen = String::new();
        while let Ok(b) = output.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            seen.push_str(&String::from_utf8_lossy(&b));
            if seen.contains("got:yes") {
                break;
            }
        }
        assert!(seen.contains("code: ABCD-EFGH") && seen.contains("got:yes"), "{seen:?}");
        assert_eq!(exit.recv_timeout(Duration::from_secs(10)).unwrap(), Some(3));
    }

    #[test]
    fn a_captured_program_stops_when_asked() {
        let (_output, _input, stop, exit) = captured(&system32("ping.exe"), &["-n", "30", "127.0.0.1"]).unwrap();
        stop();
        assert!(exit.recv_timeout(Duration::from_secs(5)).is_ok());
    }

    #[test]
    #[ignore = "runs the real docker login (Kiri's docker.exe), which reaches Docker's sign-in service"]
    fn live_docker_login_shows_its_device_code_on_a_captured_console() {
        let docker = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap()).join(r"Kiri\bin\docker.exe");
        let dir = std::env::temp_dir().join(format!("kiri-weblogin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.json"), "{}").unwrap();
        // SAFETY: an ignored test, run on its own.
        unsafe { std::env::set_var("DOCKER_CONFIG", &dir) };
        let (output, _input, stop, _exit) = captured(&docker, &["login"]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut seen = String::new();
        while let Ok(b) = output.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            seen.push_str(&String::from_utf8_lossy(&b));
            if seen.contains("login.docker.com/activate") || seen.contains("Login Succeeded") {
                break;
            }
        }
        stop();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(seen.contains("Login Succeeded") || (seen.contains("device confirmation code") && seen.contains("login.docker.com/activate")), "{seen:?}");
    }


    fn record(json: String) {
        for tx in EVENTS.lock().unwrap().iter() {
            let _ = tx.send(json.clone());
        }
    }

    fn output_until(rx: &Receiver<String>, id: &str, want: &str) -> (String, Option<Value>) {
        let mut out = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(20);
        while let Ok(ev) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            let ev: Value = serde_json::from_str(&ev).unwrap();
            if ev["id"] != id {
                continue;
            }
            match ev["ev"].as_str() {
                Some("data") => {
                    out.extend(termwire::unb64(ev["b64"].as_str().unwrap()).unwrap());
                    if String::from_utf8_lossy(&out).contains(want) {
                        return (String::from_utf8_lossy(&out).into_owned(), None);
                    }
                }
                Some("exit") => return (String::from_utf8_lossy(&out).into_owned(), Some(ev)),
                _ => {}
            }
        }
        panic!("no {want:?} in {:?}", String::from_utf8_lossy(&out));
    }

    #[test]
    fn cmd_runs_on_a_pseudo_console_and_says_when_it_ends() {
        let (tx, rx) = channel();
        EVENTS.lock().unwrap().push(tx);
        handle("open", "w1", &serde_json::json!({"shell": "cmd", "cols": 100, "rows": 20}), record);
        let typed = |s: &str| handle("input", "w1", &Value::String(termwire::b64(s.as_bytes())), record);
        // cmd's banner: its prompt is the user's own (Clink's AutoRun draws `❯`, not `>`),
        // and what is typed before it shows waits in the console's input.
        output_until(&rx, "w1", "Microsoft Corporation");
        typed("set /a 40+2 & echo. & echo DONE\r");
        let (out, _) = output_until(&rx, "w1", "DONE");
        assert!(out.contains("42"), "{out}");
        typed("exit 7\r");
        let (_, exit) = output_until(&rx, "w1", "\u{0}never");
        assert_eq!(exit.unwrap()["code"], 7);
    }

    #[test]
    fn the_list_never_offers_kiris_own_distro() {
        let list = shells();
        assert!(list.iter().any(|s| s.id == "cmd"));
        assert!(!list.iter().any(|s| s.id.to_ascii_lowercase().starts_with("wsl:kiri")));
        assert!(command_line("wsl:Ubuntu").ends_with("-d Ubuntu --cd ~"));
    }

    #[test]
    fn closing_or_replacing_a_shell_while_it_opens_drops_the_stale_open() {
        let (tx, rx) = channel();
        EVENTS.lock().unwrap().push(tx);
        let cmd_shell = || vec![Shell { id: "cmd".into(), label: "Command Prompt".into(), group: "" }];

        // 1. Open -> close while shells() is still running -> release stale open -> no shell spawned.
        let (entered1, entered1_rx) = channel();
        let (release1, release1_rx) = channel();
        let (done1, done1_rx) = channel();
        start_open("w2", &serde_json::json!({"shell": "cmd", "cols": 80, "rows": 20}), record, move || {
            entered1.send(()).unwrap();
            release1_rx.recv().unwrap();
            let list = cmd_shell();
            let _ = done1.send(());
            list
        });
        entered1_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        handle("close", "w2", &serde_json::json!({}), record);
        release1.send(()).unwrap();
        done1_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        // 2. Stale open#1 finishing after newer open#2 must not replace open#2; early input while opening arrives.
        let (entered_a, entered_a_rx) = channel();
        let (release_a, release_a_rx) = channel();
        start_open("w3", &serde_json::json!({"shell": "cmd", "cols": 80, "rows": 20}), record, move || {
            entered_a.send(()).unwrap();
            release_a_rx.recv().unwrap();
            cmd_shell()
        });
        entered_a_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        let (entered_b, entered_b_rx) = channel();
        let (release_b, release_b_rx) = channel();
        start_open("w3", &serde_json::json!({"shell": "cmd", "cols": 100, "rows": 25}), record, move || {
            entered_b.send(()).unwrap();
            release_b_rx.recv().unwrap();
            cmd_shell()
        });
        entered_b_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        handle("input", "w3", &Value::String(termwire::b64(b"echo EARLY_OK\r")), record);
        release_b.send(()).unwrap();
        output_until(&rx, "w3", "EARLY_OK");

        // Now release stale open#1 and verify open#2 still answers on w3.
        release_a.send(()).unwrap();
        handle("input", "w3", &Value::String(termwire::b64(b"set /a 19+23 & echo KEPT_W3\r")), record);
        let (out, _) = output_until(&rx, "w3", "KEPT_W3");
        assert!(out.contains("42"), "{out}");
        handle("close", "w3", &serde_json::json!({}), record);

        assert!(!with(|s| s.contains_key("w2")), "closed pending w2 must not remain in SESSIONS");
    }
}
