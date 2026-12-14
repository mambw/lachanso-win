use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};

pub const NATIVE_HOST_NAME: &str = "com.lachanso.guard";
pub const PIPE_NAME: &str = r"\\.\pipe\LaChanSoGuard";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeFlaggedEntry {
    pub host: String,
    pub score: u32,
    #[serde(default)]
    pub reasons: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NativeMessage {
    Hello {
        #[serde(rename = "extensionId", default)]
        extension_id: String,
        #[serde(default)]
        whitelist: Vec<String>,
        #[serde(default)]
        at: u64,
    },
    Heartbeat {
        #[serde(rename = "extensionId", default)]
        extension_id: String,
        #[serde(default)]
        whitelist: Vec<String>,
        #[serde(default)]
        at: u64,
    },
    WhitelistUpdate {
        #[serde(default)]
        whitelist: Vec<String>,
    },
    FlaggedHosts {
        #[serde(default)]
        entries: Vec<NativeFlaggedEntry>,
    },
    AlertEvent {
        #[serde(default)]
        hostname: String,
        #[serde(default)]
        level: String,
        #[serde(default)]
        score: u32,
        #[serde(rename = "levelLabel", default)]
        level_label: String,
    },
    SpeakAlert {
        #[serde(default)]
        text: String,
    },
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Discovers installed Extension IDs for "Lá Chắn Số" from browser profile JSONs (read-only).
pub fn discover_extension_ids() -> Vec<String> {
    let mut ids = HashSet::new();
    let Ok(local_app_data) = std::env::var("LOCALAPPDATA") else {
        return Vec::new();
    };
    let bases = [
        PathBuf::from(&local_app_data).join(r"CocCoc\Browser\User Data"),
        PathBuf::from(&local_app_data).join(r"Google\Chrome\User Data"),
        PathBuf::from(&local_app_data).join(r"Microsoft\Edge\User Data"),
    ];
    let profiles = ["Default", "Profile 1", "Profile 2", "Profile 3"];

    for base in bases {
        for prof in profiles {
            for file in ["Secure Preferences", "Preferences"] {
                let p = base.join(prof).join(file);
                if let Ok(raw) = fs::read_to_string(&p) {
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) {
                        if let Some(settings) = json
                            .get("extensions")
                            .and_then(|e| e.get("settings"))
                            .and_then(|s| s.as_object())
                        {
                            for (ext_id, entry) in settings {
                                if ext_id.len() != 32 {
                                    continue;
                                }
                                let path_str = entry
                                    .get("path")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_lowercase();
                                let name_str = entry
                                    .get("manifest")
                                    .and_then(|m| m.get("name"))
                                    .and_then(|n| n.as_str())
                                    .unwrap_or("")
                                    .to_lowercase();
                                if path_str.contains("antiscamguard")
                                    || path_str.contains("lachanso")
                                    || name_str.contains("lá chắn số")
                                    || name_str.contains("la chan so")
                                {
                                    ids.insert(ext_id.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut out: Vec<String> = ids.into_iter().collect();
    out.sort();
    out
}

pub fn is_valid_extension_id(id: &str) -> bool {
    let t = id.trim();
    t.len() == 32 && t.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// Writes `com.lachanso.guard.json` inside `<exe_dir>\data\native-host\` and registers HKCU keys
/// for Chrome, Edge, and Cốc Cốc without placing files on `C:`.
pub fn register_native_messaging_host(
    exe_path: &Path,
    extra_extension_ids: &[String],
) -> Result<(PathBuf, Vec<String>), String> {
    let exe_dir = exe_path
        .parent()
        .ok_or_else(|| "Không xác định được thư mục chứa exe.".to_string())?;
    let host_dir = exe_dir.join("data").join("native-host");
    fs::create_dir_all(&host_dir).map_err(|e| format!("Tạo thư mục native-host thất bại: {e}"))?;

    let mut allowed_ids: Vec<String> = discover_extension_ids();
    for id in extra_extension_ids {
        let trimmed = id.trim().to_string();
        if is_valid_extension_id(&trimmed) && !allowed_ids.iter().any(|x| x == &trimmed) {
            allowed_ids.push(trimmed);
        }
    }

    let mut origins: Vec<String> = allowed_ids
        .iter()
        .map(|id| format!("chrome-extension://{id}/"))
        .collect();
    if origins.is_empty() {
        // Placeholder keeps manifest syntactically valid until an unpacked Extension ID is linked
        origins.push("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".to_string());
    }

    let manifest_path = host_dir.join("com.lachanso.guard.json");
    let manifest = serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "Lá Chắn Số Windows Native Companion Host",
        "path": exe_path.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": origins,
    });
    let body = serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("Serialize manifest lỗi: {e}"))?;
    fs::write(&manifest_path, body).map_err(|e| format!("Ghi manifest lỗi: {e}"))?;

    let manifest_wide = to_wide_null(&manifest_path.to_string_lossy());
    let reg_paths = [
        format!(r"Software\Google\Chrome\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
        format!(r"Software\Microsoft\Edge\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
        format!(r"Software\CocCoc\Browser\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
    ];

    for subkey in reg_paths {
        let subkey_wide = to_wide_null(&subkey);
        let mut hkey = HKEY::default();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey_wide.as_ptr()),
                0,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut hkey,
                None,
            )
        };
        if rc.is_ok() {
            let byte_len = (manifest_wide.len() * 2) as u32;
            let bytes = unsafe {
                std::slice::from_raw_parts(manifest_wide.as_ptr() as *const u8, byte_len as usize)
            };
            let _ = unsafe {
                RegSetValueExW(hkey, PCWSTR::null(), 0, REG_SZ, Some(bytes))
            };
            let _ = unsafe { RegCloseKey(hkey) };
        }
    }

    Ok((manifest_path, allowed_ids))
}

/// Starts the background Named Pipe server (`\\.\pipe\LaChanSoGuard`) receiving Native Messaging
/// JSON lines relayed from browser `--native-host` child processes.
pub fn spawn_pipe_server(tx: Sender<NativeMessage>) {
    thread::Builder::new()
        .name("lachanso-pipe-srv".to_string())
        .spawn(move || {
            let pipe_wide = to_wide_null(PIPE_NAME);
            loop {
                let handle: HANDLE = unsafe {
                    CreateNamedPipeW(
                        PCWSTR(pipe_wide.as_ptr()),
                        PIPE_ACCESS_DUPLEX,
                        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                        PIPE_UNLIMITED_INSTANCES,
                        65536,
                        65536,
                        0,
                        None,
                    )
                };
                if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
                    thread::sleep(Duration::from_millis(500));
                    continue;
                }

                let connected = unsafe { ConnectNamedPipe(handle, None) }.is_ok();
                if !connected {
                    // ERROR_PIPE_CONNECTED is treated cleanly if client connected before ConnectNamedPipe
                    let err = unsafe { windows::Win32::Foundation::GetLastError() };
                    if err.0 != 535 {
                        let _ = unsafe { CloseHandle(handle) };
                        continue;
                    }
                }

                let tx_clone = tx.clone();
                let raw_handle = handle.0 as isize;
                thread::spawn(move || {
                    handle_pipe_client(HANDLE(raw_handle as *mut _), tx_clone);
                });
            }
        })
        .ok();
}

fn handle_pipe_client(handle: HANDLE, tx: Sender<NativeMessage>) {
    let mut acc = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        let mut read = 0u32;
        let ok = unsafe { ReadFile(handle, Some(&mut chunk), Some(&mut read), None) }.is_ok();
        if !ok || read == 0 {
            break;
        }
        acc.extend_from_slice(&chunk[..read as usize]);
        while let Some(pos) = acc.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = acc.drain(..=pos).collect();
            if let Ok(text) = std::str::from_utf8(&line) {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    if let Ok(msg) = serde_json::from_str::<NativeMessage>(trimmed) {
                        let _ = tx.send(msg);
                    }
                }
            }
        }
    }
    let _ = unsafe { DisconnectNamedPipe(handle) };
    let _ = unsafe { CloseHandle(handle) };
}

fn connect_to_pipe_with_retry() -> Option<HANDLE> {
    let pipe_wide = to_wide_null(PIPE_NAME);
    for _ in 0..5 {
        let h = unsafe {
            CreateFileW(
                PCWSTR(pipe_wide.as_ptr()),
                FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        };
        if let Ok(handle) = h {
            if !handle.is_invalid() {
                return Some(handle);
            }
        }
        thread::sleep(Duration::from_millis(200));
    }
    None
}

/// Entry point when Chrome/Edge/CocCoc spawns `lachanso-win.exe` as a Native Messaging host.
/// Reads 4-byte little-endian length-prefixed JSON from stdin, forwards to daemon named pipe,
/// and writes acknowledgements back to stdout.
pub fn run_native_host_stdio() -> i32 {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut pipe = connect_to_pipe_with_retry();

    loop {
        let mut len_buf = [0u8; 4];
        if stdin.read_exact(&mut len_buf).is_err() {
            break;
        }
        let msg_len = u32::from_le_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > 1_048_576 {
            break;
        }
        let mut payload = vec![0u8; msg_len];
        if stdin.read_exact(&mut payload).is_err() {
            break;
        }

        if pipe.is_none() {
            pipe = connect_to_pipe_with_retry();
        }
        if let Some(h) = pipe {
            let mut line = Vec::with_capacity(payload.len() + 1);
            line.extend_from_slice(&payload);
            line.push(b'\n');
            let mut written = 0u32;
            let ok = unsafe { WriteFile(h, Some(&line), Some(&mut written), None) }.is_ok();
            if !ok {
                let _ = unsafe { CloseHandle(h) };
                pipe = None;
            }
        }

        let ack = br#"{"ok":true,"host":"lachanso-win"}"#;
        let _ = write_native_frame(&mut stdout, ack);
    }

    if let Some(h) = pipe {
        let _ = unsafe { CloseHandle(h) };
    }
    0
}

fn write_native_frame(stdout: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    let len = (payload.len() as u32).to_le_bytes();
    stdout.write_all(&len)?;
    stdout.write_all(payload)?;
    stdout.flush()
}

pub fn should_run_native_host(args: &[String]) -> bool {
    args.iter().any(|a| {
        a == "--native-host"
            || a.starts_with("chrome-extension://")
            || a.starts_with("extension://")
    })
}

pub fn read_pipe_lines_dummy(_r: BufReader<io::Empty>) -> Vec<String> {
    let mut out = Vec::new();
    for line in _r.lines().map_while(Result::ok) {
        out.push(line);
    }
    out
}
