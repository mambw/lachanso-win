use lachanso_driver::OverlayPillAlert;
use serde::Deserialize;
use std::collections::HashSet;
use std::time::{Duration, Instant};
use tao::dpi::{LogicalSize, PhysicalPosition};
use tao::event_loop::{EventLoopProxy, EventLoopWindowTarget};
use tao::platform::windows::{WindowBuilderExtWindows, WindowExtWindows};
use tao::window::{Window, WindowBuilder};
use windows::Win32::Foundation::{COLORREF, HWND, RECT};
use windows::Win32::Graphics::Gdi::{
    CreateSolidBrush, DeleteObject, GetDC, GetPixel, ReleaseDC, HBRUSH, HGDIOBJ,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetWindowLongPtrW, SetClassLongPtrW, SetWindowLongPtrW, SetWindowPos, ShowWindow,
    SystemParametersInfoW, GCLP_HBRBACKGROUND, GWL_EXSTYLE, HWND_TOPMOST, SPI_GETWORKAREA,
    SWP_NOACTIVATE, SWP_NOSIZE, SWP_SHOWWINDOW, SW_HIDE, SW_SHOWNOACTIVATE,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
};
use wry::{WebContext, WebView, WebViewBuilder};

const PILL_W: f64 = 276.0;
const PILL_H: f64 = 28.0;
const CARD_W: f64 = 314.0;
const CARD_DEFAULT_H: f64 = 272.0;
const MAX_SLOTS: usize = 4;

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum AlertIpcCmd {
    AlertReady,
    AlertToggleExpand {
        expanded: bool,
        #[serde(default)]
        w: f64,
        #[serde(default)]
        h: f64,
    },
    AlertClose,
    AlertSpeak,
}

struct AlertOverlaySlot {
    window: Window,
    webview: WebView,
    current_alert: Option<OverlayPillAlert>,
    expanded: bool,
    visible: bool,
    auto_dismiss: bool,
    shown_at: Instant,
    size_override: Option<(f64, f64)>,
    bg_rgb: (u8, u8, u8),
    bg_brush: Option<HBRUSH>,
    last_pos: Option<(i32, i32)>,
}

impl AlertOverlaySlot {
    fn build<E: 'static>(
        slot_idx: usize,
        web_ctx: &mut WebContext,
        event_loop: &EventLoopWindowTarget<E>,
        proxy: EventLoopProxy<E>,
        wrap_ipc: fn(usize, String) -> E,
    ) -> Result<Self, String> {
        let window = WindowBuilder::new()
            .with_title("Lá Chắn Số — Cảnh báo")
            .with_inner_size(LogicalSize::new(PILL_W, PILL_H))
            .with_decorations(false)
            .with_undecorated_shadow(false)
            .with_always_on_top(true)
            .with_resizable(false)
            .with_skip_taskbar(true)
            .with_visible(false)
            .build(event_loop)
            .map_err(|e| format!("Alert WindowBuilder[{slot_idx}] failed: {e}"))?;

        unsafe {
            let hwnd = HWND(window.hwnd() as *mut _);
            let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            let _ = SetWindowLongPtrW(
                hwnd,
                GWL_EXSTYLE,
                ex | (WS_EX_NOACTIVATE.0 as isize) | (WS_EX_TOOLWINDOW.0 as isize),
            );
        }

        let webview = WebViewBuilder::with_web_context(web_ctx)
            .with_background_color((49, 51, 56, 255))
            .with_html(include_str!("alert_overlay.html"))
            .with_ipc_handler(move |req| {
                let _ = proxy.send_event(wrap_ipc(slot_idx, req.body().clone()));
            })
            .build(&window)
            .map_err(|e| format!("Alert WebViewBuilder[{slot_idx}] failed: {e}"))?;

        Ok(Self {
            window,
            webview,
            current_alert: None,
            expanded: false,
            visible: false,
            auto_dismiss: true,
            shown_at: Instant::now(),
            size_override: None,
            bg_rgb: (49, 51, 56),
            bg_brush: None,
            last_pos: None,
        })
    }

    fn show_alert(&mut self, alert: OverlayPillAlert, initial_expanded: bool, auto_dismiss: bool) {
        let app_changed = self
            .current_alert
            .as_ref()
            .map(|c| c.app_name != alert.app_name)
            .unwrap_or(true);
        if !self.visible || app_changed {
            let sampled = sample_host_bg_rgb(alert.anchor_rect, alert.win_rect, &alert.app_name);
            self.apply_host_bg(sampled);
        }
        self.current_alert = Some(alert);
        self.expanded = initial_expanded;
        self.auto_dismiss = auto_dismiss;
        self.size_override = None;
        self.shown_at = Instant::now();
        self.visible = true;

        self.apply_geometry_and_show();
        self.push_alert();
    }

    fn hide(&mut self) {
        if !self.visible {
            return;
        }
        self.visible = false;
        self.last_pos = None;
        unsafe {
            let hwnd = HWND(self.window.hwnd() as *mut _);
            let _ = ShowWindow(hwnd, SW_HIDE);
        }
        self.window.set_visible(false);
    }

    fn apply_host_bg(&mut self, rgb: (u8, u8, u8)) {
        self.bg_rgb = rgb;
        let colorref_val = (rgb.0 as u32) | ((rgb.1 as u32) << 8) | ((rgb.2 as u32) << 16);
        unsafe {
            let hwnd = HWND(self.window.hwnd() as *mut _);
            let new_brush = CreateSolidBrush(COLORREF(colorref_val));
            let _ = SetClassLongPtrW(hwnd, GCLP_HBRBACKGROUND, new_brush.0 as isize);
            if let Some(old) = self.bg_brush.replace(new_brush) {
                let _ = DeleteObject(HGDIOBJ(old.0));
            }
        }
    }

    fn current_phys_size(&self) -> ((f64, f64), (i32, i32)) {
        let (lw, lh) = if let Some((w, h)) = self.size_override {
            (w.clamp(160.0, 380.0), h.clamp(24.0, 380.0))
        } else if self.expanded {
            (CARD_W, CARD_DEFAULT_H)
        } else {
            (PILL_W, PILL_H)
        };
        let scale = self.window.scale_factor().max(1.0);
        let phys_w = (lw * scale).round() as i32;
        let phys_h = (lh * scale).round() as i32;
        ((lw, lh), (phys_w, phys_h))
    }

    fn anchor_coords(&self, phys_w: i32, phys_h: i32) -> (i32, i32) {
        let Some(ref a) = self.current_alert else {
            return (100, 100);
        };
        let ar = a.anchor_rect;
        let wr = a.win_rect;
        let win_w = wr[2] - wr[0];
        let is_discord = a.app_name.to_lowercase().contains("discord")
            || a.app_name.eq_ignore_ascii_case("vesktop.exe");
        let chat_right_limit = if is_discord && win_w >= 1100 {
            wr[2] - 290
        } else {
            wr[2] - 18
        };
        let chat_left_limit = if win_w >= 1100 {
            wr[0] + 415
        } else {
            wr[0] + 255
        };
        let (raw_x, raw_y) = if !self.expanded {
            if ar[2] + 10 + phys_w <= chat_right_limit {
                (ar[2] + 10, (ar[1] - 2).max(wr[1] + 44))
            } else if ar[0] - 10 - phys_w >= chat_left_limit {
                (ar[0] - 10 - phys_w, (ar[1] - 2).max(wr[1] + 44))
            } else {
                (
                    ar[0].clamp(chat_left_limit, (chat_right_limit - phys_w).max(chat_left_limit)),
                    ar[3] + 2,
                )
            }
        } else {
            (
                ar[0].clamp(chat_left_limit, (chat_right_limit - phys_w).max(chat_left_limit)),
                ar[3] + 2,
            )
        };
        clamp_to_workarea(raw_x, raw_y, phys_w, phys_h)
    }

    fn reposition_only(&mut self) {
        let (_, (phys_w, phys_h)) = self.current_phys_size();
        let (x, y) = self.anchor_coords(phys_w, phys_h);
        if self.last_pos == Some((x, y)) {
            return;
        }
        self.last_pos = Some((x, y));
        self.window.set_outer_position(PhysicalPosition::new(x, y));
        unsafe {
            let hwnd = HWND(self.window.hwnd() as *mut _);
            let _ = SetWindowPos(hwnd, HWND_TOPMOST, x, y, 0, 0, SWP_NOACTIVATE | SWP_NOSIZE);
        }
    }

    fn apply_geometry_and_show(&mut self) {
        let ((lw, lh), (phys_w, phys_h)) = self.current_phys_size();
        let (x, y) = self.anchor_coords(phys_w, phys_h);
        self.last_pos = Some((x, y));
        self.window.set_inner_size(LogicalSize::new(lw, lh));
        self.window.set_outer_position(PhysicalPosition::new(x, y));

        unsafe {
            let hwnd = HWND(self.window.hwnd() as *mut _);
            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            let _ = SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                x,
                y,
                phys_w,
                phys_h,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
        }
    }

    fn push_alert(&self) {
        let Some(ref a) = self.current_alert else {
            return;
        };
        let (r, g, b) = self.bg_rgb;
        let bg_hex = format!("#{r:02x}{g:02x}{b:02x}");
        let luma = (0.299 * r as f32) + (0.587 * g as f32) + (0.114 * b as f32);
        let is_light_bg = luma > 155.0;

        let payload = serde_json::json!({
            "title": a.title,
            "score": a.score,
            "level": a.level,
            "snippet": a.snippet,
            "reasons": a.reasons,
            "xai_tokens": a.xai_tokens,
            "kill_chain": a.kill_chain,
            "app_name": a.app_name,
            "expanded": self.expanded,
            "bg_hex": bg_hex,
            "is_light_bg": is_light_bg,
        });
        let js = format!("if (window.__LCS_SET_ALERT__) window.__LCS_SET_ALERT__({payload});");
        let _ = self.webview.evaluate_script(&js);
    }
}

impl Drop for AlertOverlaySlot {
    fn drop(&mut self) {
        if let Some(brush) = self.bg_brush.take() {
            unsafe {
                let _ = DeleteObject(HGDIOBJ(brush.0));
            }
        }
    }
}

pub struct AlertOverlayPool {
    web_ctx: WebContext,
    slots: Vec<AlertOverlaySlot>,
    dismissed_snippets: HashSet<String>,
    fast_scroll_until: Option<Instant>,
    pending_alerts: Option<Vec<OverlayPillAlert>>,
}

impl AlertOverlayPool {
    pub fn build<E: 'static>(
        event_loop: &EventLoopWindowTarget<E>,
        proxy: EventLoopProxy<E>,
        wrap_ipc: fn(usize, String) -> E,
    ) -> Result<Self, String> {
        let web_data = std::env::temp_dir().join("lachanso-webview2-alert");
        let _ = std::fs::create_dir_all(&web_data);
        let mut web_ctx = WebContext::new(Some(web_data));
        let slot0 = AlertOverlaySlot::build(0, &mut web_ctx, event_loop, proxy, wrap_ipc)?;

        Ok(Self {
            web_ctx,
            slots: vec![slot0],
            dismissed_snippets: HashSet::new(),
            fast_scroll_until: None,
            pending_alerts: None,
        })
    }

    pub fn any_visible(&self) -> bool {
        self.slots.iter().any(|s| s.visible)
    }

    pub fn show_transient(&mut self, alert: OverlayPillAlert, initial_expanded: bool) {
        self.fast_scroll_until = None;
        self.pending_alerts = None;
        if let Some(slot) = self.slots.get_mut(0) {
            self.dismissed_snippets.remove(&alert.snippet);
            slot.show_alert(alert, initial_expanded, !initial_expanded);
        }
    }

    pub fn sync_alerts<E: 'static>(
        &mut self,
        alerts: Vec<OverlayPillAlert>,
        event_loop: &EventLoopWindowTarget<E>,
        proxy: &EventLoopProxy<E>,
        wrap_ipc: fn(usize, String) -> E,
    ) {
        let active: Vec<OverlayPillAlert> = alerts
            .into_iter()
            .filter(|a| !self.dismissed_snippets.contains(&a.snippet))
            .take(MAX_SLOTS)
            .collect();

        // Detect fast scrolling across currently visible flagged messages
        let mut max_dy = 0;
        for alert in &active {
            if let Some(prev) = self
                .slots
                .iter()
                .filter(|s| s.visible)
                .filter_map(|s| s.current_alert.as_ref())
                .find(|c| c.snippet == alert.snippet)
            {
                let dy = (alert.anchor_rect[1] - prev.anchor_rect[1]).abs();
                max_dy = max_dy.max(dy);
            }
        }
        if max_dy >= 30 || (self.fast_scroll_until.is_some() && max_dy >= 10) {
            self.fast_scroll_until = Some(Instant::now() + Duration::from_millis(150));
            self.pending_alerts = Some(active);
            for slot in &mut self.slots {
                slot.hide();
            }
            return;
        }
        if self.fast_scroll_until.is_some() {
            self.pending_alerts = Some(active);
            return;
        }

        self.apply_active_alerts(active, event_loop, proxy, wrap_ipc);
    }

    fn apply_active_alerts<E: 'static>(
        &mut self,
        active: Vec<OverlayPillAlert>,
        event_loop: &EventLoopWindowTarget<E>,
        proxy: &EventLoopProxy<E>,
        wrap_ipc: fn(usize, String) -> E,
    ) {
        let mut used_slots = vec![false; self.slots.len()];
        let mut unmatched: Vec<OverlayPillAlert> = Vec::new();

        // Pass 1: reuse slots already displaying the same visible snippet cleanly
        for alert in active {
            let mut matched_idx = None;
            for (idx, slot) in self.slots.iter().enumerate() {
                if !used_slots[idx]
                    && slot.visible
                    && slot
                        .current_alert
                        .as_ref()
                        .map(|c| c.snippet == alert.snippet)
                        .unwrap_or(false)
                {
                    matched_idx = Some(idx);
                    break;
                }
            }
            if let Some(idx) = matched_idx {
                used_slots[idx] = true;
                self.slots[idx].current_alert = Some(alert);
                self.slots[idx].reposition_only();
            } else {
                unmatched.push(alert);
            }
        }

        // Pass 2: assign unmatched alerts to unused existing slots or spawn lazily up to MAX_SLOTS
        for alert in unmatched {
            if let Some(free_idx) = used_slots.iter().position(|&u| !u) {
                used_slots[free_idx] = true;
                self.slots[free_idx].show_alert(alert, false, false);
            } else if self.slots.len() < MAX_SLOTS {
                let new_idx = self.slots.len();
                if let Ok(mut slot) = AlertOverlaySlot::build(
                    new_idx,
                    &mut self.web_ctx,
                    event_loop,
                    proxy.clone(),
                    wrap_ipc,
                ) {
                    slot.show_alert(alert, false, false);
                    self.slots.push(slot);
                    used_slots.push(true);
                }
            }
        }

        // Pass 3: hide any slots no longer corresponding to a visible message
        for (idx, used) in used_slots.into_iter().enumerate() {
            if !used {
                self.slots[idx].hide();
            }
        }
    }

    pub fn hide_all(&mut self) {
        self.fast_scroll_until = None;
        self.pending_alerts = None;
        for slot in &mut self.slots {
            slot.hide();
        }
    }

    pub fn flush_pending_scroll<E: 'static>(
        &mut self,
        event_loop: &EventLoopWindowTarget<E>,
        proxy: &EventLoopProxy<E>,
        wrap_ipc: fn(usize, String) -> E,
    ) -> Option<Instant> {
        if let Some(deadline) = self.fast_scroll_until {
            if Instant::now() >= deadline {
                self.fast_scroll_until = None;
                if let Some(pending) = self.pending_alerts.take() {
                    self.apply_active_alerts(pending, event_loop, proxy, wrap_ipc);
                }
                return None;
            }
        }
        self.fast_scroll_until
    }

    pub fn dismiss_if_expired(&mut self) {
        for slot in &mut self.slots {
            if !slot.visible || !slot.auto_dismiss {
                continue;
            }
            let ttl = if slot.expanded {
                Duration::from_secs(24)
            } else {
                Duration::from_secs(11)
            };
            if slot.shown_at.elapsed() >= ttl {
                slot.hide();
            }
        }
    }

    pub fn handle_ipc(&mut self, slot_idx: usize, raw: &str, speak_fn: impl Fn(&str)) {
        let Ok(cmd) = serde_json::from_str::<AlertIpcCmd>(raw) else {
            return;
        };
        let Some(slot) = self.slots.get_mut(slot_idx) else {
            return;
        };
        match cmd {
            AlertIpcCmd::AlertReady => {
                slot.push_alert();
            }
            AlertIpcCmd::AlertToggleExpand { expanded, w, h } => {
                slot.expanded = expanded;
                if w > 20.0 && h > 16.0 {
                    slot.size_override = Some((w, h));
                } else {
                    slot.size_override = None;
                }
                slot.shown_at = Instant::now();
                if slot.visible {
                    slot.apply_geometry_and_show();
                }
            }
            AlertIpcCmd::AlertClose => {
                if let Some(ref a) = slot.current_alert {
                    if self.dismissed_snippets.len() > 64 {
                        self.dismissed_snippets.clear();
                    }
                    self.dismissed_snippets.insert(a.snippet.clone());
                }
                slot.hide();
            }
            AlertIpcCmd::AlertSpeak => {
                if let Some(ref a) = slot.current_alert {
                    let msg = if a.snippet.is_empty() {
                        format!("Cảnh báo Lá Chắn Số trên {}: {}", a.app_name, a.title)
                    } else {
                        format!(
                            "Cảnh báo Lá Chắn Số trên {}: {}. Đoạn nghi vấn: {}",
                            a.app_name, a.title, a.snippet
                        )
                    };
                    speak_fn(&msg);
                }
            }
        }
    }
}

fn sample_host_bg_rgb(anchor_rect: [i32; 4], win_rect: [i32; 4], app_name: &str) -> (u8, u8, u8) {
    let is_discord =
        app_name.to_lowercase().contains("discord") || app_name.eq_ignore_ascii_case("vesktop.exe");
    let sx = if !is_discord && anchor_rect[2] > win_rect[2] - 320 {
        (anchor_rect[0] - 14).clamp(win_rect[0] + 10, (win_rect[2] - 12).max(win_rect[0] + 10))
    } else {
        (anchor_rect[2] + 8).clamp(win_rect[0] + 10, (win_rect[2] - 12).max(win_rect[0] + 10))
    };
    let sy = (anchor_rect[1] + 4).clamp(win_rect[1] + 48, (win_rect[3] - 12).max(win_rect[1] + 48));
    unsafe {
        let hdc = GetDC(None);
        if hdc.is_invalid() {
            return (49, 51, 56);
        }
        let px = GetPixel(hdc, sx, sy);
        let _ = ReleaseDC(None, hdc);
        if px.0 == 0xFFFF_FFFF {
            return (49, 51, 56);
        }
        let r = (px.0 & 0xFF) as u8;
        let g = ((px.0 >> 8) & 0xFF) as u8;
        let b = ((px.0 >> 16) & 0xFF) as u8;
        (r, g, b)
    }
}

fn clamp_to_workarea(x: i32, y: i32, w: i32, h: i32) -> (i32, i32) {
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
    if !ok {
        return (x.max(12), y.max(40));
    }
    let clamped_x = x.clamp(work.left + 8, (work.right - w - 8).max(work.left + 8));
    let clamped_y = y.clamp(work.top + 8, (work.bottom - h - 8).max(work.top + 8));
    (clamped_x, clamped_y)
}
