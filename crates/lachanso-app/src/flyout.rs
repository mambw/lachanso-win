use crate::tray::TrayStatus;
use lachanso_core::{
    evaluate, evaluate_with_kill_chain, EvaluateOptions, KillChainTracker, SemanticModel,
    StateStore,
};
use lachanso_driver::native_host::{is_valid_extension_id, register_native_messaging_host};
use lachanso_driver::now_epoch_ms;
use lachanso_driver::updater::{is_autostart_enabled, set_autostart_enabled};
use serde::Deserialize;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tao::dpi::{LogicalSize, PhysicalPosition};
use tao::event_loop::{EventLoopProxy, EventLoopWindowTarget};
use tao::platform::windows::{WindowBuilderExtWindows, WindowExtWindows};
use tao::window::{Window, WindowBuilder};
use windows::Win32::Foundation::{COLORREF, HWND, RECT};
use windows::Win32::Graphics::Gdi::CreateSolidBrush;
use windows::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetWindowThreadProcessId, SetClassLongPtrW, SetForegroundWindow,
    ShowWindow, SystemParametersInfoW, GCLP_HBRBACKGROUND, SPI_GETWORKAREA, SW_SHOW,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
};
use wry::{WebContext, WebView, WebViewBuilder};

pub const FLYOUT_W: f64 = 400.0;
pub const FLYOUT_H: f64 = 515.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcOutcome {
    Continue,
    CheckUpdate,
    ApplyUpdate,
    Quit,
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum IpcCommand {
    Ready,
    HideFlyout,
    ToggleProtection,
    OpenExtensionFolder,
    RegisterExtensionId { extension_id: String },
    CheckText {
        text: String,
        #[serde(default)]
        thread_id: Option<String>,
    },
    ResetKillChain {
        #[serde(default)]
        thread_id: Option<String>,
    },
    SpeakText { text: String },
    SetFlag { key: String, value: bool },
    SetAutostart { enabled: bool },
    CheckUpdate,
    ApplyUpdate,
    AddWhitelist { host: String },
    RemoveWhitelist { host: String },
    QuitApp,
}

pub struct FlyoutWindow {
    window: Window,
    webview: WebView,
    _web_ctx: WebContext,
    visible: bool,
    was_focused: bool,
    last_shown_at: Instant,
    status_note: String,
    model_ready: bool,
    model_vocab: usize,
    model_version: u32,
    piper_available: bool,
    kill_chain: KillChainTracker,
}

impl FlyoutWindow {
    pub fn build<E: 'static>(
        event_loop: &EventLoopWindowTarget<E>,
        proxy: EventLoopProxy<E>,
        wrap_ipc: fn(String) -> E,
        model_ready: bool,
        model_vocab: usize,
        model_version: u32,
        piper_available: bool,
    ) -> Result<Self, String> {
        let window = WindowBuilder::new()
            .with_title("Lá Chắn Số — Bảo vệ máy tính")
            .with_inner_size(LogicalSize::new(FLYOUT_W, FLYOUT_H))
            .with_decorations(false)
            .with_always_on_top(true)
            .with_resizable(false)
            .with_skip_taskbar(true)
            .with_visible(false)
            .build(event_loop)
            .map_err(|e| format!("Tao WindowBuilder failed: {e}"))?;

        position_above_clock(&window);
        unsafe {
            let hwnd = HWND(window.hwnd() as *mut _);
            let brush = CreateSolidBrush(COLORREF(0x002A_170F));
            let _ = SetClassLongPtrW(hwnd, GCLP_HBRBACKGROUND, brush.0 as isize);
        }

        let web_data = std::env::temp_dir().join("lachanso-webview2");
        let _ = std::fs::create_dir_all(&web_data);
        let mut web_ctx = WebContext::new(Some(web_data));

        let app_svg = include_str!("app_logo.svg").replace(
            "<svg ",
            "<svg style=\"width:28px;height:28px;display:block;\" ",
        );
        let html = include_str!("ui_shell.html")
            .replace("/*__EXT_CSS__*/", include_str!("extension_styles.css"))
            .replace("/*__APP_LOGO_SVG__*/", &app_svg);

        let webview = WebViewBuilder::with_web_context(&mut web_ctx)
            .with_background_color((15, 23, 42, 255))
            .with_html(html)
            .with_ipc_handler(move |req| {
                let body = req.body().clone();
                let _ = proxy.send_event(wrap_ipc(body));
            })
            .build(&window)
            .map_err(|e| format!("Wry WebViewBuilder failed: {e}"))?;

        Ok(Self {
            window,
            webview,
            _web_ctx: web_ctx,
            visible: false,
            was_focused: false,
            last_shown_at: Instant::now(),
            status_note: String::new(),
            model_ready,
            model_vocab,
            model_version,
            piper_available,
            kill_chain: KillChainTracker::new(),
        })
    }

    pub fn window_id(&self) -> tao::window::WindowId {
        self.window.id()
    }

    pub fn is_visible(&self) -> bool {
        self.visible
    }

    pub fn show(&mut self, state: &Arc<Mutex<StateStore>>) {
        position_above_clock(&self.window);
        self.window.set_visible(true);
        self.window.set_focus();
        unsafe {
            let hwnd = HWND(self.window.hwnd() as *mut _);
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = SetForegroundWindow(hwnd);
        }
        self.visible = true;
        self.was_focused = false;
        self.last_shown_at = Instant::now();
        self.push_state(state);
    }

    pub fn hide(&mut self) {
        self.window.set_visible(false);
        self.visible = false;
        self.was_focused = false;
    }

    pub fn toggle(&mut self, state: &Arc<Mutex<StateStore>>) {
        if self.visible {
            self.hide();
        } else {
            self.show(state);
        }
    }

    pub fn on_focus_gained(&mut self) {
        self.visible = true;
        self.was_focused = true;
    }

    pub fn on_focus_lost(&mut self) {
        if !self.visible || !self.was_focused || self.last_shown_at.elapsed() <= Duration::from_millis(800) {
            return;
        }
        // Do not auto-hide when focus moves into our own WebView2 child HWND
        unsafe {
            let fg = GetForegroundWindow();
            if !fg.0.is_null() {
                let mut fg_pid = 0u32;
                GetWindowThreadProcessId(fg, Some(&mut fg_pid));
                if fg_pid == std::process::id() {
                    return;
                }
            }
        }
        self.hide();
    }

    pub fn switch_tab(&self, tab: &str) {
        let js = format!("if (window.__LCS_SWITCH_TAB__) window.__LCS_SWITCH_TAB__({:?});", tab);
        let _ = self.webview.evaluate_script(&js);
    }

    pub fn push_state(&self, state: &Arc<Mutex<StateStore>>) {
        let payload = {
            let g = state.lock().unwrap();
            let ext_active = g.extension_active(now_epoch_ms());
            serde_json::json!({
                "computer_protection_enabled": g.data.computer_protection_enabled,
                "clipboard_guard_enabled": g.data.clipboard_guard_enabled,
                "browser_fallback_enabled": g.data.browser_fallback_enabled,
                "tts_enabled": g.data.tts_enabled,
                "extension_active": ext_active,
                "extension_id": g.data.extension_id,
                "whitelist": g.data.whitelist,
                "recent_alerts": g.data.recent_alerts,
                "status_note": self.status_note,
                "autostart_enabled": is_autostart_enabled(),
                "app_version": env!("CARGO_PKG_VERSION"),
                "model_ready": self.model_ready,
                "model_vocab": self.model_vocab,
                "model_version": self.model_version,
                "piper_available": self.piper_available,
            })
        };
        let js = format!("if (window.__LCS_UPDATE__) window.__LCS_UPDATE__({payload});");
        let _ = self.webview.evaluate_script(&js);
    }

    pub fn push_update_status(&self, payload: &serde_json::Value) {
        let js = format!("if (window.__LCS_UPDATE_STATUS__) window.__LCS_UPDATE_STATUS__({payload});");
        let _ = self.webview.evaluate_script(&js);
    }

    /// Handles IPC JSON commands from the WebView UI; returns `IpcOutcome`.
    pub fn handle_ipc(
        &mut self,
        raw: &str,
        state: &Arc<Mutex<StateStore>>,
        model: Option<&Arc<SemanticModel>>,
        speak_fn: impl Fn(&str),
    ) -> IpcOutcome {
        let Ok(cmd) = serde_json::from_str::<IpcCommand>(raw) else {
            return IpcOutcome::Continue;
        };
        match cmd {
            IpcCommand::Ready => {
                self.push_state(state);
            }
            IpcCommand::HideFlyout => {
                self.hide();
            }
            IpcCommand::ToggleProtection => {
                {
                    let mut g = state.lock().unwrap();
                    g.data.computer_protection_enabled = !g.data.computer_protection_enabled;
                    let _ = g.save();
                }
                self.push_state(state);
            }
            IpcCommand::OpenExtensionFolder => {
                open_extension_folder();
            }
            IpcCommand::RegisterExtensionId { extension_id } => {
                if let Ok(exe) = std::env::current_exe() {
                    let trimmed = extension_id.trim().to_string();
                    let extras = if is_valid_extension_id(&trimmed) {
                        vec![trimmed]
                    } else {
                        vec![]
                    };
                    match register_native_messaging_host(&exe, &extras) {
                        Ok((_, ids)) => {
                            self.status_note = if ids.is_empty() {
                                "Đã lưu manifest. Hãy dán đúng ID Extension 32 ký tự từ Cốc Cốc / Chrome.".to_string()
                            } else {
                                format!("Đã đăng ký thành công ({} ID Extension). Hãy reload Extension trong trình duyệt.", ids.len())
                            };
                        }
                        Err(e) => {
                            self.status_note = e;
                        }
                    }
                }
                self.push_state(state);
            }
            IpcCommand::CheckText { text, thread_id } => {
                let raw = text.trim();
                if !raw.is_empty() {
                    let is_url = raw.starts_with("http://") || raw.starts_with("https://");
                    let opts = EvaluateOptions {
                        url: if is_url { raw.to_string() } else { String::new() },
                        text: raw.to_string(),
                        thread_id: thread_id.clone(),
                        now_ms: Some(now_epoch_ms()),
                        ..Default::default()
                    };
                    let res = if thread_id.is_some() {
                        evaluate_with_kill_chain(&opts, model.map(|m| m.as_ref()), Some(&mut self.kill_chain))
                    } else {
                        evaluate(&opts, model.map(|m| m.as_ref()))
                    };
                    if let Ok(json) = serde_json::to_string(&res) {
                        let js = format!("if (window.__LCS_CHECK_RESULT__) window.__LCS_CHECK_RESULT__({json});");
                        let _ = self.webview.evaluate_script(&js);
                    }
                }
            }
            IpcCommand::ResetKillChain { thread_id } => {
                self.kill_chain.reset(thread_id.as_deref());
                let js = "if (window.__LCS_KC_RESET__) window.__LCS_KC_RESET__();";
                let _ = self.webview.evaluate_script(js);
            }
            IpcCommand::SpeakText { text } => {
                speak_fn(&text);
            }
            IpcCommand::SetFlag { key, value } => {
                {
                    let mut g = state.lock().unwrap();
                    match key.as_str() {
                        "computer_protection_enabled" => g.data.computer_protection_enabled = value,
                        "clipboard_guard_enabled" => g.data.clipboard_guard_enabled = value,
                        "browser_fallback_enabled" => g.data.browser_fallback_enabled = value,
                        "tts_enabled" => g.data.tts_enabled = value,
                        _ => {}
                    }
                    let _ = g.save();
                }
                self.push_state(state);
            }
            IpcCommand::SetAutostart { enabled } => {
                if let Ok(exe) = std::env::current_exe() {
                    match set_autostart_enabled(enabled, &exe) {
                        Ok(()) => self.status_note.clear(),
                        Err(e) => self.status_note = e,
                    }
                }
                self.push_state(state);
            }
            IpcCommand::CheckUpdate => return IpcOutcome::CheckUpdate,
            IpcCommand::ApplyUpdate => return IpcOutcome::ApplyUpdate,
            IpcCommand::AddWhitelist { host } => {
                {
                    let mut g = state.lock().unwrap();
                    g.add_whitelist(&host);
                    let _ = g.save();
                }
                self.push_state(state);
            }
            IpcCommand::RemoveWhitelist { host } => {
                {
                    let mut g = state.lock().unwrap();
                    g.data.whitelist.retain(|x| x != &host);
                    let _ = g.save();
                }
                self.push_state(state);
            }
            IpcCommand::QuitApp => return IpcOutcome::Quit,
        }
        IpcOutcome::Continue
    }
}

pub fn compute_tray_status(state: &Arc<Mutex<StateStore>>) -> TrayStatus {
    let g = state.lock().unwrap();
    if !g.data.computer_protection_enabled {
        TrayStatus::Paused
    } else if g.extension_active(now_epoch_ms()) {
        TrayStatus::ProtectedWithExtension
    } else {
        TrayStatus::ProtectedStandalone
    }
}

fn position_above_clock(window: &Window) {
    let mut work = RECT::default();
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some(&mut work as *mut RECT as *mut _),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    }
    .is_ok();
    if ok {
        let outer = window.outer_size();
        let scale = window.scale_factor().max(1.0);
        let phys_w = if outer.width > 0 {
            outer.width as i32
        } else {
            (FLYOUT_W * scale).round() as i32
        };
        let phys_h = if outer.height > 0 {
            outer.height as i32
        } else {
            (FLYOUT_H * scale).round() as i32
        };
        let x = (work.right - phys_w - 12).max(work.left + 8);
        let y = (work.bottom - phys_h - 10).max(work.top + 8);
        window.set_outer_position(PhysicalPosition::new(x, y));
    }
}

fn open_extension_folder() {
    let exe_dir_ext = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("extension")))
        .filter(|p| p.exists());
    let workspace_ext = PathBuf::from(r"D:\Workspace\AntiScamGuard");
    if let Some(target) = exe_dir_ext.or_else(|| workspace_ext.exists().then_some(workspace_ext)) {
        let _ = Command::new("explorer.exe").arg(target).spawn();
    } else {
        let _ = Command::new("cmd")
            .args([
                "/C",
                "start",
                "",
                "https://github.com/mambw/lachanso-desktop/releases/latest",
            ])
            .spawn();
    }
}
