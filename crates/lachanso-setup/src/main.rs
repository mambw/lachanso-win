#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use windows::core::{Interface, PCWSTR};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
    KEY_SET_VALUE, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, IDYES, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION, MB_OK, MB_YESNO,
    MESSAGEBOX_STYLE,
};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const APP_TITLE: &str = "Lá Chắn Số — Bảo vệ máy tính";
const SHORTCUT_FILE: &str = "Lá Chắn Số.lnk";
const UNINSTALL_REG_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\LaChanSo";

const PAYLOAD_EXE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/payload_exe.bin"));
const ASSET_MODEL_BIN: &[u8] = include_bytes!("../../../assets/semantic_model.bin");
const ASSET_VOCAB_JSON: &[u8] = include_bytes!("../../../assets/semantic_vocab.json");
const ASSET_ICON_ICO: &[u8] = include_bytes!("../../../assets/lachanso.ico");
const ASSET_README_MD: &[u8] = include_bytes!("../../../README.md");

#[derive(Clone, Debug, PartialEq, Eq)]
struct SetupOptions {
    uninstall: bool,
    silent: bool,
    install_dir: Option<PathBuf>,
    shortcut_dir: Option<PathBuf>,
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
        install_dir: None,
        shortcut_dir: None,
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
            "--no-shortcuts" => opts.no_shortcuts = true,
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

fn default_shortcut_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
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
    if let Ok(profile) = std::env::var("USERPROFILE") {
        out.push(PathBuf::from(profile).join("Desktop").join(SHORTCUT_FILE));
    }
    out
}

fn resolve_shortcut_paths(opts: &SetupOptions) -> Vec<PathBuf> {
    if opts.no_shortcuts {
        return Vec::new();
    }
    if let Some(ref dir) = opts.shortcut_dir {
        return vec![dir.join(SHORTCUT_FILE)];
    }
    default_shortcut_paths()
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
    thread::sleep(Duration::from_millis(400));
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
}

fn install_app(opts: &SetupOptions) -> Result<(), String> {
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

    if !opts.silent {
        let prompt = format!(
            "Cài đặt Lá Chắn Số — Bảo vệ máy tính (v{})?\n\n\
             • Thư mục cài đặt: {}\n\
             • Tạo biểu tượng mở trong Start Menu & Desktop\n\
             • Tự động kết nối Native Messaging với Extension trình duyệt\n\
             • Hỗ trợ gỡ cài đặt trong Windows Settings",
            env!("CARGO_PKG_VERSION"),
            install_dir.display()
        );
        if show_msg(&prompt, MB_YESNO | MB_ICONINFORMATION) != IDYES.0 {
            return Ok(());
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

    fs::write(&installed_exe, PAYLOAD_EXE)
        .map_err(|e| format!("Không ghi được {}: {e}", installed_exe.display()))?;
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
            fs::copy(&cur_exe, &uninstall_exe)
                .map_err(|e| format!("Không tạo được trình gỡ cài đặt {}: {e}", uninstall_exe.display()))?;
        }
    }

    for lnk in resolve_shortcut_paths(opts) {
        create_shortcut(&lnk, &installed_exe, &install_dir, &icon_path, APP_TITLE)?;
    }

    if !opts.no_registry {
        let total_bytes = PAYLOAD_EXE.len()
            + ASSET_MODEL_BIN.len()
            + ASSET_VOCAB_JSON.len()
            + ASSET_ICON_ICO.len()
            + ASSET_README_MD.len();
        let estimated_kb = (total_bytes / 1024).max(1) as u32;
        register_uninstall_entry(&install_dir, &icon_path, &uninstall_exe, estimated_kb)?;
        lachanso_driver::native_host::register_native_messaging_host(&installed_exe, &[])?;
    }

    if !opts.no_launch {
        let _ = Command::new(&installed_exe)
            .current_dir(&install_dir)
            .spawn();
    }

    if !opts.silent {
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

    for lnk in resolve_shortcut_paths(opts) {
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
    let opts = parse_args(std::env::args());
    let res = if opts.uninstall {
        uninstall_app(&opts)
    } else {
        install_app(&opts)
    };
    if let Err(err) = res {
        if !opts.silent {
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
