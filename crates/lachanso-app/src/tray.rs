use std::mem::size_of;
use std::sync::OnceLock;
use tao::event_loop::EventLoopProxy;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::{CreateBitmap, DeleteObject, HGDIOBJ};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DestroyWindow, GetCursorPos, PostMessageW, RegisterClassW,
    RegisterWindowMessageW, SetForegroundWindow, TrackPopupMenu, HICON, ICONINFO, MF_SEPARATOR,
    MF_STRING, TPM_BOTTOMALIGN, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTALIGN, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_APP, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSW,
};

const WM_TRAY_CALLBACK: u32 = WM_APP + 42;
const IDM_OPEN: usize = 1001;
const IDM_TOGGLE: usize = 1002;
const IDM_EXT: usize = 1003;
const IDM_QUIT: usize = 1004;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayStatus {
    ProtectedWithExtension,
    ProtectedStandalone,
    Paused,
}

#[derive(Clone, Debug)]
pub enum TrayAction {
    OpenFlyout,
    ToggleFlyout,
    ToggleComputerProtection,
    OpenExtensionSection,
    Quit,
}

static TRAY_DISPATCH: OnceLock<Box<dyn Fn(TrayAction) + Send + Sync>> = OnceLock::new();
static TASKBAR_CREATED_MSG: OnceLock<u32> = OnceLock::new();
static TRAY_ICON_STATUS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(1);

pub struct TrayController {
    hwnd: HWND,
    hicon: HICON,
    current_status: TrayStatus,
}

impl TrayController {
    pub fn new<E: 'static + Send>(
        initial_status: TrayStatus,
        proxy: EventLoopProxy<E>,
        wrap: fn(TrayAction) -> E,
    ) -> Result<Self, String> {
        let _ = TRAY_DISPATCH.set(Box::new(move |act| {
            let _ = proxy.send_event(wrap(act));
        }));

        unsafe {
            let class_name: Vec<u16> = "LaChanSoNativeTrayWnd\0".encode_utf16().collect();
            let hmod = GetModuleHandleW(None).unwrap_or_default();
            let wc = WNDCLASSW {
                lpfnWndProc: Some(tray_wnd_proc),
                hInstance: HINSTANCE::from(hmod),
                lpszClassName: PCWSTR(class_name.as_ptr()),
                ..Default::default()
            };
            RegisterClassW(&wc);

            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_name.as_ptr()),
                PCWSTR::null(),
                WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                None,
                None,
                HINSTANCE::from(hmod),
                None,
            )
            .map_err(|e| format!("CreateWindowExW tray failed: {e}"))?;

            let tb_name: Vec<u16> = "TaskbarCreated\0".encode_utf16().collect();
            let _ = TASKBAR_CREATED_MSG.set(RegisterWindowMessageW(PCWSTR(tb_name.as_ptr())));
            TRAY_ICON_STATUS.store(status_to_u8(initial_status), std::sync::atomic::Ordering::Relaxed);

            let hicon = create_shield_hicon(initial_status)?;
            let mut nid = build_nid(hwnd, hicon, tooltip_for(initial_status));
            if !Shell_NotifyIconW(NIM_ADD, &mut nid).as_bool() {
                let err = std::io::Error::last_os_error();
                let _ = DestroyIcon(hicon);
                let _ = DestroyWindow(hwnd);
                return Err(format!("Shell_NotifyIconW(NIM_ADD) failed: {err}"));
            }

            Ok(Self {
                hwnd,
                hicon,
                current_status: initial_status,
            })
        }
    }

    pub fn set_status(&mut self, status: TrayStatus) {
        if self.current_status == status {
            return;
        }
        let Ok(new_icon) = create_shield_hicon(status) else {
            return;
        };
        unsafe {
            let mut nid = build_nid(self.hwnd, new_icon, tooltip_for(status));
            if Shell_NotifyIconW(NIM_MODIFY, &mut nid).as_bool() {
                let _ = DestroyIcon(self.hicon);
                self.hicon = new_icon;
                self.current_status = status;
                TRAY_ICON_STATUS.store(status_to_u8(status), std::sync::atomic::Ordering::Relaxed);
            } else {
                let _ = DestroyIcon(new_icon);
            }
        }
    }
}

impl Drop for TrayController {
    fn drop(&mut self) {
        unsafe {
            let mut nid = NOTIFYICONDATAW {
                cbSize: size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: self.hwnd,
                uID: 1,
                ..Default::default()
            };
            let _ = Shell_NotifyIconW(NIM_DELETE, &mut nid);
            let _ = DestroyIcon(self.hicon);
            let _ = DestroyWindow(self.hwnd);
        }
    }
}

fn build_nid(hwnd: HWND, hicon: HICON, tip: &str) -> NOTIFYICONDATAW {
    let mut sz_tip = [0u16; 128];
    for (i, unit) in tip.encode_utf16().take(127).enumerate() {
        sz_tip[i] = unit;
    }
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: WM_TRAY_CALLBACK,
        hIcon: hicon,
        szTip: sz_tip,
        ..Default::default()
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_TRAY_CALLBACK {
        let mouse_msg = (lparam.0 & 0xFFFF) as u32;
        if mouse_msg == WM_LBUTTONUP {
            if let Some(dispatch) = TRAY_DISPATCH.get() {
                dispatch(TrayAction::ToggleFlyout);
            }
        } else if mouse_msg == WM_RBUTTONUP {
            show_context_menu(hwnd);
        }
        return LRESULT(0);
    }
    if let Some(&tb_msg) = TASKBAR_CREATED_MSG.get() {
        if tb_msg != 0 && msg == tb_msg {
            let st = u8_to_status(TRAY_ICON_STATUS.load(std::sync::atomic::Ordering::Relaxed));
            if let Ok(icon) = create_shield_hicon(st) {
                let mut nid = build_nid(hwnd, icon, tooltip_for(st));
                let _ = Shell_NotifyIconW(NIM_ADD, &mut nid);
                let _ = DestroyIcon(icon);
            }
            return LRESULT(0);
        }
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

unsafe fn show_context_menu(hwnd: HWND) {
    let Ok(hmenu) = CreatePopupMenu() else {
        return;
    };
    let s_open: Vec<u16> = "Mở bảng điều khiển\0".encode_utf16().collect();
    let s_toggle: Vec<u16> = "Bật / Tắt Bảo vệ máy tính\0".encode_utf16().collect();
    let s_ext: Vec<u16> = "Kết nối Extension trình duyệt\0".encode_utf16().collect();
    let s_quit: Vec<u16> = "Thoát Lá Chắn Số\0".encode_utf16().collect();

    let _ = AppendMenuW(hmenu, MF_STRING, IDM_OPEN, PCWSTR(s_open.as_ptr()));
    let _ = AppendMenuW(hmenu, MF_STRING, IDM_TOGGLE, PCWSTR(s_toggle.as_ptr()));
    let _ = AppendMenuW(hmenu, MF_STRING, IDM_EXT, PCWSTR(s_ext.as_ptr()));
    let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(hmenu, MF_STRING, IDM_QUIT, PCWSTR(s_quit.as_ptr()));

    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(hwnd);
    let selected = TrackPopupMenu(
        hmenu,
        TPM_RIGHTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
        pt.x,
        pt.y,
        0,
        hwnd,
        None,
    )
    .0 as usize;
    let _ = PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0));
    let _ = DestroyMenu(hmenu);

    let act = match selected {
        IDM_OPEN => Some(TrayAction::OpenFlyout),
        IDM_TOGGLE => Some(TrayAction::ToggleComputerProtection),
        IDM_EXT => Some(TrayAction::OpenExtensionSection),
        IDM_QUIT => Some(TrayAction::Quit),
        _ => None,
    };
    if let Some(a) = act {
        if let Some(dispatch) = TRAY_DISPATCH.get() {
            dispatch(a);
        }
    }
}

fn status_to_u8(s: TrayStatus) -> u8 {
    match s {
        TrayStatus::ProtectedWithExtension => 0,
        TrayStatus::ProtectedStandalone => 1,
        TrayStatus::Paused => 2,
    }
}

fn u8_to_status(v: u8) -> TrayStatus {
    match v {
        0 => TrayStatus::ProtectedWithExtension,
        2 => TrayStatus::Paused,
        _ => TrayStatus::ProtectedStandalone,
    }
}

fn tooltip_for(status: TrayStatus) -> &'static str {
    match status {
        TrayStatus::ProtectedWithExtension => "Lá Chắn Số — Song song Extension",
        TrayStatus::ProtectedStandalone => "Lá Chắn Số — Bảo vệ máy tính",
        TrayStatus::Paused => "Lá Chắn Số — Đang tạm dừng",
    }
}

fn create_shield_hicon(status: TrayStatus) -> Result<HICON, String> {
    const LOGO_BGRA: &[u8] = include_bytes!("app_logo_32.bgra");
    let w = 32usize;
    let h = 32usize;
    let mut bgra = LOGO_BGRA.to_vec();
    if bgra.len() != w * h * 4 {
        bgra.resize(w * h * 4, 0);
    }

    // Small status dot in bottom-right corner for Parallel Extension / Paused state
    let dot_rgb: Option<(u8, u8, u8)> = match status {
        TrayStatus::ProtectedWithExtension => Some((22, 163, 74)),
        TrayStatus::ProtectedStandalone => None,
        TrayStatus::Paused => Some((100, 116, 139)),
    };
    if let Some((r, g, b)) = dot_rgb {
        let cx = 25.5_f32;
        let cy = 25.5_f32;
        for y in 20..32 {
            for x in 20..32 {
                let d2 = (x as f32 - cx).powi(2) + (y as f32 - cy).powi(2);
                let idx = (y * w + x) * 4;
                if d2 <= 20.25 {
                    bgra[idx] = b;
                    bgra[idx + 1] = g;
                    bgra[idx + 2] = r;
                    bgra[idx + 3] = 255;
                } else if d2 <= 30.25 {
                    bgra[idx] = 255;
                    bgra[idx + 1] = 255;
                    bgra[idx + 2] = 255;
                    bgra[idx + 3] = 255;
                }
            }
        }
    }

    unsafe {
        let color_bmp = CreateBitmap(w as i32, h as i32, 1, 32, Some(bgra.as_ptr() as *const _));
        let mask_bytes = vec![0u8; (w * h) / 8];
        let mask_bmp = CreateBitmap(w as i32, h as i32, 1, 1, Some(mask_bytes.as_ptr() as *const _));
        let info = ICONINFO {
            fIcon: true.into(),
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask_bmp,
            hbmColor: color_bmp,
        };
        let res = CreateIconIndirect(&info).map_err(|e| format!("CreateIconIndirect failed: {e}"));
        let _ = DeleteObject(HGDIOBJ(color_bmp.0));
        let _ = DeleteObject(HGDIOBJ(mask_bmp.0));
        res
    }
}
