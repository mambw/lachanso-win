use std::sync::mpsc::Sender;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, HWND, RECT};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetAncestor, GetForegroundWindow, GetMessageW, GetWindowRect,
    GetWindowTextW, GetWindowThreadProcessId, TranslateMessage, EVENT_OBJECT_CREATE,
    EVENT_OBJECT_LOCATIONCHANGE, EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_SCROLLINGEND, GA_ROOT, MSG,
    WINEVENT_OUTOFCONTEXT, WINEVENT_SKIPOWNPROCESS,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppKind {
    NativeChat,
    Browser,
    Other,
}

#[derive(Clone, Debug)]
pub struct ForegroundWindowInfo {
    pub hwnd: isize,
    pub process_name: String,
    pub title: String,
    pub rect: [i32; 4], // left, top, right, bottom
    pub kind: AppKind,
}

static HOOK_EVENT_TX: OnceLock<Sender<(isize, u32)>> = OnceLock::new();

pub fn classify_process(exe_name_lower: &str) -> AppKind {
    match exe_name_lower {
        "zalo.exe"
        | "messenger.exe"
        | "telegram.exe"
        | "whatsapp.exe"
        | "discord.exe"
        | "discordptb.exe"
        | "discordcanary.exe"
        | "vesktop.exe"
        | "viber.exe"
        | "skype.exe"
        | "slack.exe"
        | "teams.exe"
        | "ms-teams.exe"
        | "signal.exe"
        | "line.exe" => AppKind::NativeChat,
        "browser.exe" | "chrome.exe" | "msedge.exe" | "firefox.exe" | "brave.exe" => {
            AppKind::Browser
        }
        _ => AppKind::Other,
    }
}

pub fn inspect_foreground_window() -> Option<ForegroundWindowInfo> {
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.0.is_null() {
        return None;
    }
    inspect_window(hwnd)
}

pub fn inspect_window(hwnd: HWND) -> Option<ForegroundWindowInfo> {
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    if pid == 0 {
        return None;
    }

    let process_name = query_process_exe_name(pid)?;
    let kind = classify_process(&process_name.to_lowercase());

    let mut title_buf = [0u16; 256];
    let title_len = unsafe { GetWindowTextW(hwnd, &mut title_buf) };
    let title = if title_len > 0 {
        String::from_utf16_lossy(&title_buf[..title_len as usize])
    } else {
        String::new()
    };

    let mut r = RECT::default();
    let _ = unsafe { GetWindowRect(hwnd, &mut r) };

    Some(ForegroundWindowInfo {
        hwnd: hwnd.0 as isize,
        process_name,
        title,
        rect: [r.left, r.top, r.right, r.bottom],
        kind,
    })
}

fn query_process_exe_name(pid: u32) -> Option<String> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
    }
    .is_ok();
    let _ = unsafe { CloseHandle(handle) };
    if !ok || len == 0 {
        return None;
    }
    let full = String::from_utf16_lossy(&buf[..len as usize]);
    let name = full.rsplit('\\').next().unwrap_or(&full).to_string();
    Some(name)
}

unsafe extern "system" fn win_event_callback(
    _hook: HWINEVENTHOOK,
    event: u32,
    hwnd: HWND,
    _id_object: i32,
    _id_child: i32,
    _id_event_thread: u32,
    _dwms_event_time: u32,
) {
    if hwnd.0.is_null() {
        return;
    }
    // Resolve child render HWND (e.g. Chrome_RenderWidgetHostHWND in Discord/Zalo) to top-level owner
    let root = GetAncestor(hwnd, GA_ROOT);
    let target = if root.0.is_null() { hwnd } else { root };
    let fg = GetForegroundWindow();
    if fg.0 != target.0 && event != EVENT_SYSTEM_FOREGROUND {
        return;
    }
    if let Some(tx) = HOOK_EVENT_TX.get() {
        let _ = tx.send((target.0 as isize, event));
    }
}

/// Spawns an event-driven `SetWinEventHook` loop (zero CPU polling!) with 180 ms scroll/redraw
/// debounce before signalling the UIA batch evaluator.
pub fn spawn_win_event_listener(on_scan_trigger: Sender<ForegroundWindowInfo>) {
    let (raw_tx, raw_rx) = std::sync::mpsc::channel::<(isize, u32)>();
    let _ = HOOK_EVENT_TX.set(raw_tx);

    // Debouncer thread: 50 ms leading-edge throttle for responsive scroll/message tracking
    thread::Builder::new()
        .name("lachanso-hook-debounce".to_string())
        .spawn(move || {
            let mut pending: Option<(isize, Instant)> = None;
            loop {
                let wait = if let Some((_, at)) = pending {
                    let elapsed = at.elapsed();
                    if elapsed >= Duration::from_millis(50) {
                        Duration::from_millis(0)
                    } else {
                        Duration::from_millis(50) - elapsed
                    }
                } else {
                    Duration::from_secs(60)
                };

                match raw_rx.recv_timeout(wait) {
                    Ok((hwnd_val, ev)) => {
                        if ev == EVENT_SYSTEM_FOREGROUND {
                            if let Some(info) = inspect_window(HWND(hwnd_val as *mut _)) {
                                let _ = on_scan_trigger.send(info);
                            }
                            pending = None;
                        } else if pending.is_none() {
                            pending = Some((hwnd_val, Instant::now()));
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        if let Some((hwnd_val, at)) = pending {
                            if at.elapsed() >= Duration::from_millis(50) {
                                pending = None;
                                if let Some(info) = inspect_window(HWND(hwnd_val as *mut _)) {
                                    if info.kind != AppKind::Other {
                                        let _ = on_scan_trigger.send(info);
                                    }
                                }
                            }
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        })
        .ok();

    // Win32 SetWinEventHook message pump thread
    thread::Builder::new()
        .name("lachanso-win-hooks".to_string())
        .spawn(move || unsafe {
            let flags = WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS;
            let h1 = SetWinEventHook(
                EVENT_SYSTEM_FOREGROUND,
                EVENT_SYSTEM_SCROLLINGEND,
                None,
                Some(win_event_callback),
                0,
                0,
                flags,
            );
            let h2 = SetWinEventHook(
                EVENT_OBJECT_CREATE,
                EVENT_OBJECT_LOCATIONCHANGE,
                None,
                Some(win_event_callback),
                0,
                0,
                flags,
            );

            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            if !h1.is_invalid() {
                let _ = UnhookWinEvent(h1);
            }
            if !h2.is_invalid() {
                let _ = UnhookWinEvent(h2);
            }
        })
        .ok();
}
