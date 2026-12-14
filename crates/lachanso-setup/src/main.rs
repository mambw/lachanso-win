#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use lachanso_driver::updater::{
    check_for_update, download_and_launch_update, is_autostart_enabled, set_autostart_enabled,
};
use std::cell::RefCell;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use windows::core::{Interface, PCWSTR};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    CreateFontW, DeleteObject, GetSysColorBrush, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS,
    COLOR_BTNFACE, DEFAULT_CHARSET, DEFAULT_PITCH, FF_SWISS, HFONT, OUT_DEFAULT_PRECIS,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
    KEY_SET_VALUE, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, GetSystemMetrics,
    GetWindowLongPtrW, LoadCursorW, MessageBoxW, PostQuitMessage, RegisterClassW, SendMessageW,
    SetWindowLongPtrW, SetWindowTextW, ShowWindow, TranslateMessage, BM_GETCHECK, BM_SETCHECK,
    BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, GWLP_USERDATA,
    IDC_ARROW, IDYES, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION, MB_OK, MB_YESNO,
    MESSAGEBOX_STYLE, MSG, SM_CXSCREEN, SM_CYSCREEN, SW_SHOW, WINDOW_EX_STYLE, WINDOW_STYLE,
    WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_SETFONT, WNDCLASSW, WS_CAPTION, WS_CHILD, WS_OVERLAPPED,
    WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const APP_TITLE: &str = "Lá Chắn Số — Bảo vệ máy tính";
const SHORTCUT_FILE: &str = "Lá Chắn Số.lnk";
const UNINSTALL_REG_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\LaChanSo";
const BST_CHECKED_VAL: usize = 1;
const BST_UNCHECKED_VAL: usize = 0;

const IDC_CHK_START_MENU: i32 = 101;
const IDC_CHK_DESKTOP: i32 = 102;
const IDC_CHK_AUTOSTART: i32 = 103;
const IDC_CHK_EXTENSION: i32 = 104;
const IDC_CHK_LAUNCH: i32 = 105;
const IDC_BTN_CHECK_UPDATE: i32 = 201;
const IDC_BTN_INSTALL: i32 = 202;
const IDC_BTN_CANCEL: i32 = 203;
const IDC_LBL_STATUS: i32 = 301;

const PAYLOAD_EXE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/payload_exe.bin"));
const ASSET_MODEL_BIN: &[u8] = include_bytes!("../../../assets/semantic_model.bin");
const ASSET_VOCAB_JSON: &[u8] = include_bytes!("../../../assets/semantic_vocab.json");
const ASSET_ICON_ICO: &[u8] = include_bytes!("../../../assets/lachanso.ico");
const ASSET_README_MD: &[u8] = include_bytes!("../../../README.md");

#[derive(Clone, Debug, PartialEq, Eq)]
struct SetupOptions {
    uninstall: bool,
    silent: bool,
    update: bool,
    check_update: bool,
    install_dir: Option<PathBuf>,
    shortcut_dir: Option<PathBuf>,
    start_menu: bool,
    desktop_shortcut: bool,
    autostart: bool,
    register_extension: bool,
    no_shortcuts: bool,
    no_registry: bool,
    no_launch: bool,
}

fn parse_args<I, S>(args: I) -> SetupOptions
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut opts = SetupOptions {
        uninstall: false,
        silent: false,
        update: false,
        check_update: false,
        install_dir: None,
        shortcut_dir: None,
        start_menu: true,
        desktop_shortcut: true,
        autostart: true,
        register_extension: true,
        no_shortcuts: false,
        no_registry: false,
        no_launch: false,
    };
    let list: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    let mut i = 1usize;
    while i < list.len() {
        match list[i].as_str() {
            "--uninstall" => opts.uninstall = true,
            "--silent" => opts.silent = true,
            "--update" => opts.update = true,
            "--check-update" => opts.check_update = true,
            "--no-start-menu" => opts.start_menu = false,
            "--no-desktop" => opts.desktop_shortcut = false,
            "--autostart" => opts.autostart = true,
            "--no-autostart" => opts.autostart = false,
            "--no-extension" => opts.register_extension = false,
            "--no-shortcuts" => {
                opts.no_shortcuts = true;
                opts.start_menu = false;
                opts.desktop_shortcut = false;
            }
            "--no-registry" => opts.no_registry = true,
            "--no-launch" => opts.no_launch = true,
            "--install-dir" if i + 1 < list.len() => {
                opts.install_dir = Some(PathBuf::from(&list[i + 1]));
                i += 1;
            }
            "--shortcut-dir" if i + 1 < list.len() => {
                opts.shortcut_dir = Some(PathBuf::from(&list[i + 1]));
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    opts
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn show_msg(text: &str, style: MESSAGEBOX_STYLE) -> i32 {
    let title_w = to_wide_null("Cài đặt Lá Chắn Số");
    let body_w = to_wide_null(text);
    unsafe { MessageBoxW(None, PCWSTR(body_w.as_ptr()), PCWSTR(title_w.as_ptr()), style).0 }
}

fn default_install_dir() -> Result<PathBuf, String> {
    let local_app_data = std::env::var("LOCALAPPDATA")
        .map_err(|_| "Không xác định được biến môi trường LOCALAPPDATA.".to_string())?;
    Ok(PathBuf::from(local_app_data).join("Programs").join("LaChanSo"))
}

fn resolve_shortcut_paths(opts: &SetupOptions) -> Vec<PathBuf> {
    if opts.no_shortcuts || (!opts.start_menu && !opts.desktop_shortcut) {
        return Vec::new();
    }
    if let Some(ref dir) = opts.shortcut_dir {
        return vec![dir.join(SHORTCUT_FILE)];
    }
    let mut out = Vec::new();
    if opts.start_menu {
        if let Ok(app_data) = std::env::var("APPDATA") {
            out.push(
                PathBuf::from(app_data)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
                    .join(SHORTCUT_FILE),
            );
        }
    }
    if opts.desktop_shortcut {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            out.push(PathBuf::from(profile).join("Desktop").join(SHORTCUT_FILE));
        }
    }
    out
}

fn resolve_all_shortcut_paths(opts: &SetupOptions) -> Vec<PathBuf> {
    if opts.no_shortcuts {
        return Vec::new();
    }
    if let Some(ref dir) = opts.shortcut_dir {
        return vec![dir.join(SHORTCUT_FILE)];
    }
    let mut clone = opts.clone();
    clone.start_menu = true;
    clone.desktop_shortcut = true;
    resolve_shortcut_paths(&clone)
}

#[derive(Default)]
struct DialogState {
    opts: Option<SetupOptions>,
    install_dir: PathBuf,
    accepted: bool,
    launched_newer_setup: bool,
    hwnd_start_menu: HWND,
    hwnd_desktop: HWND,
    hwnd_autostart: HWND,
    hwnd_extension: HWND,
    hwnd_launch: HWND,
    hwnd_status: HWND,
}

unsafe fn set_ctrl_font(hwnd: HWND, font: HFONT) {
    if !font.0.is_null() {
        let _ = SendMessageW(hwnd, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));
    }
}

unsafe fn create_child_control(
    parent: HWND,
    class_name: &str,
    text: &str,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: i32,
    font: HFONT,
) -> HWND {
    let cls_w = to_wide_null(class_name);
    let txt_w = to_wide_null(text);
    let ctrl = CreateWindowExW(
        WINDOW_EX_STYLE(0),
        PCWSTR(cls_w.as_ptr()),
        PCWSTR(txt_w.as_ptr()),
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | style),
        x,
        y,
        w,
        h,
        parent,
        windows::Win32::UI::WindowsAndMessaging::HMENU(id as isize as *mut _),
        None,
        None,
    )
    .unwrap_or_default();
    set_ctrl_font(ctrl, font);
    ctrl
}

unsafe fn is_checked(hwnd: HWND) -> bool {
    SendMessageW(hwnd, BM_GETCHECK, WPARAM(0), LPARAM(0)).0 as usize == BST_CHECKED_VAL
}

unsafe fn set_checked(hwnd: HWND, checked: bool) {
    let val = if checked {
        BST_CHECKED_VAL
    } else {
        BST_UNCHECKED_VAL
    };
    let _ = SendMessageW(hwnd, BM_SETCHECK, WPARAM(val), LPARAM(0));
}

unsafe extern "system" fn setup_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<DialogState>;
    match msg {
        WM_COMMAND => {
            let id = (wparam.0 & 0xFFFF) as i32;
            if !ptr.is_null() {
                let state_cell = &*ptr;
                match id {
                    IDC_BTN_INSTALL => {
                        {
                            let mut st = state_cell.borrow_mut();
                            let start_menu = is_checked(st.hwnd_start_menu);
                            let desktop = is_checked(st.hwnd_desktop);
                            let autostart = is_checked(st.hwnd_autostart);
                            let extension = is_checked(st.hwnd_extension);
                            let launch = is_checked(st.hwnd_launch);
                            if let Some(ref mut opts) = st.opts {
                                opts.start_menu = start_menu;
                                opts.desktop_shortcut = desktop;
                                opts.autostart = autostart;
                                opts.register_extension = extension;
                                opts.no_launch = !launch;
                            }
                            st.accepted = true;
                        }
                        let _ = DestroyWindow(hwnd);
                        return LRESULT(0);
                    }
                    IDC_BTN_CANCEL => {
                        state_cell.borrow_mut().accepted = false;
                        let _ = DestroyWindow(hwnd);
                        return LRESULT(0);
                    }
                    IDC_BTN_CHECK_UPDATE => {
                        let status_hwnd = state_cell.borrow().hwnd_status;
                        let install_dir = state_cell.borrow().install_dir.clone();
                        let checking_w = to_wide_null("Đang kiểm tra bản mới trên GitHub...");
                        let _ = SetWindowTextW(status_hwnd, PCWSTR(checking_w.as_ptr()));
                        match check_for_update(env!("CARGO_PKG_VERSION")) {
                            Ok(Some(manifest)) => {
                                let msg_w = to_wide_null(&format!(
                                    "Có bản mới v{}: {}",
                                    manifest.version, manifest.notes
                                ));
                                let _ = SetWindowTextW(status_hwnd, PCWSTR(msg_w.as_ptr()));
                                let prompt = format!(
                                    "Đã tìm thấy bản cài đặt mới hơn: v{}\n{}\n\nBạn có muốn tải, xác thực SHA-256 và cài đặt bản mới này ngay không?",
                                    manifest.version, manifest.notes
                                );
                                if MessageBoxW(
                                    hwnd,
                                    PCWSTR(to_wide_null(&prompt).as_ptr()),
                                    PCWSTR(to_wide_null("Cập nhật Lá Chắn Số").as_ptr()),
                                    MB_YESNO | MB_ICONQUESTION,
                                ) == IDYES
                                {
                                    let _ = SetWindowTextW(
                                        status_hwnd,
                                        PCWSTR(to_wide_null("Đang tải bản cài đặt mới...").as_ptr()),
                                    );
                                    match download_and_launch_update(&manifest, &install_dir) {
                                        Ok(_) => {
                                            state_cell.borrow_mut().launched_newer_setup = true;
                                            let _ = DestroyWindow(hwnd);
                                        }
                                        Err(e) => {
                                            let _ = MessageBoxW(
                                                hwnd,
                                                PCWSTR(to_wide_null(&e).as_ptr()),
                                                PCWSTR(to_wide_null("Lỗi cập nhật").as_ptr()),
                                                MB_OK | MB_ICONERROR,
                                            );
                                        }
                                    }
                                }
                            }
                            Ok(None) => {
                                let ok_txt = format!(
                                    "Bạn đang dùng phiên bản mới nhất (v{}).",
                                    env!("CARGO_PKG_VERSION")
                                );
                                let _ = SetWindowTextW(
                                    status_hwnd,
                                    PCWSTR(to_wide_null(&ok_txt).as_ptr()),
                                );
                                let _ = MessageBoxW(
                                    hwnd,
                                    PCWSTR(to_wide_null(&ok_txt).as_ptr()),
                                    PCWSTR(to_wide_null("Kiểm tra cập nhật").as_ptr()),
                                    MB_OK | MB_ICONINFORMATION,
                                );
                            }
                            Err(e) => {
                                let _ = SetWindowTextW(
                                    status_hwnd,
                                    PCWSTR(to_wide_null(&e).as_ptr()),
                                );
                                let _ = MessageBoxW(
                                    hwnd,
                                    PCWSTR(to_wide_null(&e).as_ptr()),
                                    PCWSTR(to_wide_null("Kiểm tra cập nhật").as_ptr()),
                                    MB_OK | MB_ICONERROR,
                                );
                            }
                        }
                        return LRESULT(0);
                    }
                    _ => {}
                }
            }
        }
        WM_CLOSE => {
            if !ptr.is_null() {
                (*ptr).borrow_mut().accepted = false;
            }
            let _ = DestroyWindow(hwnd);
            return LRESULT(0);
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            return LRESULT(0);
        }
        _ => {}
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

enum OptionsDialogResult {
    Install,
    Cancel,
    LaunchedNewerVersion,
}

fn show_options_dialog(opts: &mut SetupOptions, install_dir: &Path) -> OptionsDialogResult {
    unsafe {
        let hinst = GetModuleHandleW(None).unwrap_or_default();
        let class_w = to_wide_null("LaChanSoSetupOptionsWnd");
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(setup_wnd_proc),
            hInstance: hinst.into(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: GetSysColorBrush(COLOR_BTNFACE),
            lpszClassName: PCWSTR(class_w.as_ptr()),
            ..Default::default()
        };
        RegisterClassW(&wc);

        let win_w = 480;
        let win_h = 360;
        let screen_w = GetSystemMetrics(SM_CXSCREEN);
        let screen_h = GetSystemMetrics(SM_CYSCREEN);
        let x = ((screen_w - win_w) / 2).max(40);
        let y = ((screen_h - win_h) / 2).max(40);

        let title_w = to_wide_null("Cài đặt Lá Chắn Số — Bảo vệ máy tính");
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
            x,
            y,
            win_w,
            win_h,
            None,
            None,
            hinst,
            None,
        )
        .unwrap_or_default();

        if hwnd.0.is_null() {
            return OptionsDialogResult::Cancel;
        }

        let font = CreateFontW(
            -14,
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            DEFAULT_CHARSET.0 as u32,
            OUT_DEFAULT_PRECIS.0 as u32,
            CLIP_DEFAULT_PRECIS.0 as u32,
            CLEARTYPE_QUALITY.0 as u32,
            (DEFAULT_PITCH.0 | FF_SWISS.0) as u32,
            PCWSTR(to_wide_null("Segoe UI").as_ptr()),
        );

        let header_txt = format!(
            "Lá Chắn Số v{} — Bảo vệ máy tính (THPT Trần Kỳ Phong)\nThư mục cài đặt: {}",
            env!("CARGO_PKG_VERSION"),
            install_dir.display()
        );
        let _ = create_child_control(hwnd, "STATIC", &header_txt, 0, 20, 16, 430, 38, 300, font);

        let chk_start = create_child_control(
            hwnd,
            "BUTTON",
            "Tạo lối tắt trong Start Menu",
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP.0,
            24,
            68,
            420,
            24,
            IDC_CHK_START_MENU,
            font,
        );
        let chk_desk = create_child_control(
            hwnd,
            "BUTTON",
            "Tạo biểu tượng trên màn hình chính (Desktop)",
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP.0,
            24,
            98,
            420,
            24,
            IDC_CHK_DESKTOP,
            font,
        );
        let chk_auto = create_child_control(
            hwnd,
            "BUTTON",
            "Khởi động cùng Windows",
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP.0,
            24,
            128,
            420,
            24,
            IDC_CHK_AUTOSTART,
            font,
        );
        let chk_ext = create_child_control(
            hwnd,
            "BUTTON",
            "Tự động kết nối Extension trình duyệt (Cốc Cốc / Chrome / Edge)",
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP.0,
            24,
            158,
            420,
            24,
            IDC_CHK_EXTENSION,
            font,
        );
        let chk_launch = create_child_control(
            hwnd,
            "BUTTON",
            "Mở Lá Chắn Số ngay sau khi cài đặt",
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP.0,
            24,
            188,
            420,
            24,
            IDC_CHK_LAUNCH,
            font,
        );

        set_checked(chk_start, opts.start_menu);
        set_checked(chk_desk, opts.desktop_shortcut);
        set_checked(chk_auto, opts.autostart);
        set_checked(chk_ext, opts.register_extension);
        set_checked(chk_launch, !opts.no_launch);

        let lbl_status = create_child_control(
            hwnd,
            "STATIC",
            "Sẵn sàng cài đặt ngoại tuyến hoặc kiểm tra bản vá mới trên GitHub.",
            0,
            20,
            226,
            430,
            34,
            IDC_LBL_STATUS,
            font,
        );

        let _ = create_child_control(
            hwnd,
            "BUTTON",
            "Kiểm tra bản mới",
            BS_PUSHBUTTON as u32 | WS_TABSTOP.0,
            20,
            274,
            145,
            32,
            IDC_BTN_CHECK_UPDATE,
            font,
        );
        let _ = create_child_control(
            hwnd,
            "BUTTON",
            "Cài đặt",
            BS_DEFPUSHBUTTON as u32 | WS_TABSTOP.0,
            258,
            274,
            96,
            32,
            IDC_BTN_INSTALL,
            font,
        );
        let _ = create_child_control(
            hwnd,
            "BUTTON",
            "Hủy",
            BS_PUSHBUTTON as u32 | WS_TABSTOP.0,
            364,
            274,
            86,
            32,
            IDC_BTN_CANCEL,
            font,
        );

        let state = RefCell::new(DialogState {
            opts: Some(opts.clone()),
            install_dir: install_dir.to_path_buf(),
            accepted: false,
            launched_newer_setup: false,
            hwnd_start_menu: chk_start,
            hwnd_desktop: chk_desk,
            hwnd_autostart: chk_auto,
            hwnd_extension: chk_ext,
            hwnd_launch: chk_launch,
            hwnd_status: lbl_status,
        });
        SetWindowLongPtrW(
            hwnd,
            GWLP_USERDATA,
            &state as *const RefCell<DialogState> as isize,
        );

        let _ = ShowWindow(hwnd, SW_SHOW);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, HWND(std::ptr::null_mut()), 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        if !font.0.is_null() {
            let _ = DeleteObject(font);
        }

        let st = state.into_inner();
        if st.launched_newer_setup {
            return OptionsDialogResult::LaunchedNewerVersion;
        }
        if st.accepted {
            if let Some(updated) = st.opts {
                *opts = updated;
            }
            return OptionsDialogResult::Install;
        }
        OptionsDialogResult::Cancel
    }
}

fn create_shortcut(
    lnk_path: &Path,
    target_exe: &Path,
    working_dir: &Path,
    icon_path: &Path,
    description: &str,
) -> Result<(), String> {
    if let Some(parent) = lnk_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Không tạo được thư mục shortcut {}: {e}", parent.display()))?;
    }
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let res = (|| -> Result<(), String> {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| format!("CoCreateInstance ShellLink failed: {e}"))?;

            let target_w = to_wide_null(&target_exe.to_string_lossy());
            let dir_w = to_wide_null(&working_dir.to_string_lossy());
            let desc_w = to_wide_null(description);
            let icon_w = to_wide_null(&icon_path.to_string_lossy());
            let lnk_w = to_wide_null(&lnk_path.to_string_lossy());

            link.SetPath(PCWSTR(target_w.as_ptr()))
                .map_err(|e| format!("SetPath failed: {e}"))?;
            link.SetWorkingDirectory(PCWSTR(dir_w.as_ptr()))
                .map_err(|e| format!("SetWorkingDirectory failed: {e}"))?;
            link.SetDescription(PCWSTR(desc_w.as_ptr()))
                .map_err(|e| format!("SetDescription failed: {e}"))?;
            link.SetIconLocation(PCWSTR(icon_w.as_ptr()), 0)
                .map_err(|e| format!("SetIconLocation failed: {e}"))?;

            let persist: IPersistFile = link
                .cast()
                .map_err(|e| format!("Cast IPersistFile failed: {e}"))?;
            persist
                .Save(PCWSTR(lnk_w.as_ptr()), true)
                .map_err(|e| format!("IPersistFile::Save failed: {e}"))?;
            Ok(())
        })();
        CoUninitialize();
        res
    }
}

fn stop_running_daemon() {
    let _ = Command::new("taskkill")
        .args(["/IM", "lachanso-win.exe", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    thread::sleep(Duration::from_millis(500));
}

fn write_with_retry(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut last_err = None;
    for attempt in 0..5 {
        match fs::write(path, bytes) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 4 {
                    thread::sleep(Duration::from_millis(500));
                }
            }
        }
    }
    Err(format!(
        "Không ghi được {}: {}",
        path.display(),
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

fn set_reg_sz(hkey: HKEY, name: &str, value: &str) {
    let name_w = to_wide_null(name);
    let val_w = to_wide_null(value);
    let bytes = unsafe {
        std::slice::from_raw_parts(val_w.as_ptr() as *const u8, val_w.len() * 2)
    };
    unsafe {
        let _ = RegSetValueExW(hkey, PCWSTR(name_w.as_ptr()), 0, REG_SZ, Some(bytes));
    }
}

fn set_reg_dword(hkey: HKEY, name: &str, value: u32) {
    let name_w = to_wide_null(name);
    let bytes = value.to_le_bytes();
    unsafe {
        let _ = RegSetValueExW(hkey, PCWSTR(name_w.as_ptr()), 0, REG_DWORD, Some(&bytes));
    }
}

fn register_uninstall_entry(
    install_dir: &Path,
    icon_path: &Path,
    uninstall_exe: &Path,
    estimated_kb: u32,
) -> Result<(), String> {
    let subkey_w = to_wide_null(UNINSTALL_REG_SUBKEY);
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
    };
    if status.is_err() {
        return Err(format!("Không ghi được HKCU\\{UNINSTALL_REG_SUBKEY}: {status:?}"));
    }

    set_reg_sz(hkey, "DisplayName", APP_TITLE);
    set_reg_sz(hkey, "DisplayVersion", env!("CARGO_PKG_VERSION"));
    set_reg_sz(hkey, "Publisher", "THPT Trần Kỳ Phong — Lá Chắn Số");
    set_reg_sz(hkey, "InstallLocation", &install_dir.to_string_lossy());
    set_reg_sz(hkey, "DisplayIcon", &icon_path.to_string_lossy());
    set_reg_sz(
        hkey,
        "UninstallString",
        &format!("\"{}\" --uninstall", uninstall_exe.to_string_lossy()),
    );
    set_reg_sz(
        hkey,
        "QuietUninstallString",
        &format!("\"{}\" --uninstall --silent", uninstall_exe.to_string_lossy()),
    );
    set_reg_dword(hkey, "NoModify", 1);
    set_reg_dword(hkey, "NoRepair", 1);
    set_reg_dword(hkey, "EstimatedSize", estimated_kb);

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    Ok(())
}

fn remove_registry_entries() {
    for subkey in [
        UNINSTALL_REG_SUBKEY,
        r"Software\Google\Chrome\NativeMessagingHosts\com.lachanso.guard",
        r"Software\Microsoft\Edge\NativeMessagingHosts\com.lachanso.guard",
        r"Software\CocCoc\Browser\NativeMessagingHosts\com.lachanso.guard",
    ] {
        let subkey_w = to_wide_null(subkey);
        unsafe {
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(subkey_w.as_ptr()));
        }
    }
    let _ = set_autostart_enabled(false, Path::new(""));
}

fn install_app(opts: &mut SetupOptions) -> Result<(), String> {
    if !cfg!(has_embedded_exe) || PAYLOAD_EXE.is_empty() {
        return Err(
            "Trình cài đặt này chưa nhúng tệp lachanso-win.exe (cần build qua scripts/build_release.ps1)."
                .to_string(),
        );
    }

    let install_dir = match opts.install_dir {
        Some(ref p) => p.clone(),
        None => default_install_dir()?,
    };

    if !opts.silent && !opts.update {
        match show_options_dialog(opts, &install_dir) {
            OptionsDialogResult::Install => {}
            OptionsDialogResult::Cancel | OptionsDialogResult::LaunchedNewerVersion => return Ok(()),
        }
    }

    if !opts.no_registry {
        stop_running_daemon();
    }

    let assets_dir = install_dir.join("assets");
    fs::create_dir_all(&assets_dir)
        .map_err(|e| format!("Không tạo được thư mục cài đặt {}: {e}", assets_dir.display()))?;

    let installed_exe = install_dir.join("lachanso-win.exe");
    let model_path = assets_dir.join("semantic_model.bin");
    let vocab_path = assets_dir.join("semantic_vocab.json");
    let icon_path = assets_dir.join("lachanso.ico");
    let readme_path = install_dir.join("README.md");
    let uninstall_exe = install_dir.join("uninstall.exe");

    write_with_retry(&installed_exe, PAYLOAD_EXE)?;
    fs::write(&model_path, ASSET_MODEL_BIN)
        .map_err(|e| format!("Không ghi được {}: {e}", model_path.display()))?;
    fs::write(&vocab_path, ASSET_VOCAB_JSON)
        .map_err(|e| format!("Không ghi được {}: {e}", vocab_path.display()))?;
    fs::write(&icon_path, ASSET_ICON_ICO)
        .map_err(|e| format!("Không ghi được {}: {e}", icon_path.display()))?;
    fs::write(&readme_path, ASSET_README_MD)
        .map_err(|e| format!("Không ghi được {}: {e}", readme_path.display()))?;

    if let Ok(cur_exe) = std::env::current_exe() {
        if cur_exe != uninstall_exe {
            let _ = fs::copy(&cur_exe, &uninstall_exe);
        }
    }

    if !opts.update {
        for lnk in resolve_shortcut_paths(opts) {
            create_shortcut(&lnk, &installed_exe, &install_dir, &icon_path, APP_TITLE)?;
        }
    }

    if !opts.no_registry {
        let total_bytes = PAYLOAD_EXE.len()
            + ASSET_MODEL_BIN.len()
            + ASSET_VOCAB_JSON.len()
            + ASSET_ICON_ICO.len()
            + ASSET_README_MD.len();
        let estimated_kb = (total_bytes / 1024).max(1) as u32;
        register_uninstall_entry(&install_dir, &icon_path, &uninstall_exe, estimated_kb)?;
        if opts.register_extension {
            lachanso_driver::native_host::register_native_messaging_host(&installed_exe, &[])?;
        }
        if opts.update {
            // Preserve user's autostart preference on OTA update; refresh path only if already enabled
            if is_autostart_enabled() {
                set_autostart_enabled(true, &installed_exe)?;
            }
        } else {
            set_autostart_enabled(opts.autostart, &installed_exe)?;
        }
    }

    if !opts.no_launch {
        let _ = Command::new(&installed_exe)
            .current_dir(&install_dir)
            .spawn();
    }

    if !opts.silent && !opts.update {
        show_msg(
            &format!(
                "Cài đặt Lá Chắn Số thành công!\n\nBạn có thể mở ứng dụng từ Start Menu hoặc khay hệ thống.\nThư mục: {}",
                install_dir.display()
            ),
            MB_OK | MB_ICONINFORMATION,
        );
    }

    Ok(())
}

fn uninstall_app(opts: &SetupOptions) -> Result<(), String> {
    let install_dir = match opts.install_dir {
        Some(ref p) => p.clone(),
        None => default_install_dir()?,
    };

    if !opts.silent {
        let prompt = format!(
            "Bạn có chắc muốn gỡ cài đặt Lá Chắn Số khỏi:\n{}?",
            install_dir.display()
        );
        if show_msg(&prompt, MB_YESNO | MB_ICONQUESTION) != IDYES.0 {
            return Ok(());
        }
    }

    if !(opts.no_registry && opts.silent) {
        stop_running_daemon();
    }

    for lnk in resolve_all_shortcut_paths(opts) {
        if lnk.exists() {
            let _ = fs::remove_file(&lnk);
        }
    }

    if !opts.no_registry {
        remove_registry_entries();
    }

    if install_dir.exists() {
        let cur_inside = std::env::current_exe()
            .map(|p| p.starts_with(&install_dir))
            .unwrap_or(false);
        if cur_inside {
            let cmd = format!(
                "ping 127.0.0.1 -n 3 >NUL & rmdir /S /Q \"{}\"",
                install_dir.to_string_lossy()
            );
            let _ = Command::new("cmd")
                .args(["/C", &cmd])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        } else {
            fs::remove_dir_all(&install_dir)
                .map_err(|e| format!("Không xoá được thư mục {}: {e}", install_dir.display()))?;
        }
    }

    if !opts.silent {
        show_msg("Đã gỡ cài đặt Lá Chắn Số.", MB_OK | MB_ICONINFORMATION);
    }
    Ok(())
}

fn main() {
    let mut opts = parse_args(std::env::args());
    if opts.check_update {
        match check_for_update(env!("CARGO_PKG_VERSION")) {
            Ok(Some(m)) => {
                println!("UPDATE_AVAILABLE={} {}", m.version, m.setup_url);
                std::process::exit(0);
            }
            Ok(None) => {
                println!("UP_TO_DATE={}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("UPDATE_CHECK_ERROR={e}");
                std::process::exit(1);
            }
        }
    }

    let res = if opts.uninstall {
        uninstall_app(&opts)
    } else {
        install_app(&mut opts)
    };
    if let Err(err) = res {
        if !opts.silent && !opts.update {
            show_msg(&format!("Lỗi cài đặt / gỡ cài đặt:\n{err}"), MB_OK | MB_ICONERROR);
        } else {
            eprintln!("SETUP ERROR: {err}");
        }
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cli_flags_works() {
        let opts = parse_args([
            "lachanso-win-setup.exe",
            "--uninstall",
            "--silent",
            "--no-registry",
            "--no-launch",
            "--install-dir",
            r"E:\Temp\test-install",
            "--shortcut-dir",
            r"E:\Temp\test-start",
        ]);
        assert!(opts.uninstall);
        assert!(opts.silent);
        assert!(opts.no_registry);
        assert!(opts.no_launch);
        assert!(!opts.no_shortcuts);
        assert_eq!(opts.install_dir.unwrap(), PathBuf::from(r"E:\Temp\test-install"));
        assert_eq!(opts.shortcut_dir.unwrap(), PathBuf::from(r"E:\Temp\test-start"));
    }

    #[test]
    fn parse_update_and_autostart_flags_work() {
        let upd = parse_args(["setup.exe", "--update", "--no-autostart", "--no-desktop", "--no-start-menu"]);
        assert!(upd.update);
        assert!(!upd.autostart);
        assert!(!upd.desktop_shortcut);
        assert!(!upd.start_menu);
        assert!(resolve_shortcut_paths(&upd).is_empty());

        let auto_on = parse_args(["setup.exe", "--autostart", "--check-update"]);
        assert!(auto_on.autostart);
        assert!(auto_on.check_update);
        assert!(auto_on.start_menu);
        assert!(auto_on.desktop_shortcut);
    }

    #[test]
    fn shell_link_shortcut_creation_writes_valid_lnk() {
        let base = std::env::temp_dir().join("lachanso-setup-unit-test");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let lnk = base.join(SHORTCUT_FILE);
        let dummy_exe = base.join("lachanso-win.exe");
        let dummy_ico = base.join("lachanso.ico");
        fs::write(&dummy_exe, b"MZ").unwrap();
        fs::write(&dummy_ico, ASSET_ICON_ICO).unwrap();

        create_shortcut(&lnk, &dummy_exe, &base, &dummy_ico, APP_TITLE).unwrap();
        let bytes = fs::read(&lnk).unwrap();
        assert!(bytes.len() >= 76, "lnk file too small: {}", bytes.len());
        assert_eq!(&bytes[0..4], &[0x4C, 0x00, 0x00, 0x00], "invalid .lnk header");
        let _ = fs::remove_dir_all(&base);
    }
}
