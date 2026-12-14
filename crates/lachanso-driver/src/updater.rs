use serde::{Deserialize, Serialize};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use windows::core::PCWSTR;
use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
};

const CREATE_NO_WINDOW: u32 = 0x08000000;

pub const UPDATE_MANIFEST_URL: &str =
    "https://github.com/mambw/lachanso-win/releases/latest/download/version.json";
pub const RUN_REG_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const RUN_VALUE_NAME: &str = "LaChanSo";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateManifest {
    pub version: String,
    #[serde(rename = "setupUrl")]
    pub setup_url: String,
    pub sha256: String,
    #[serde(default)]
    pub notes: String,
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches('v').trim_start_matches('V');
    let core = trimmed.split(['-', '+']).next()?.trim();
    if core.is_empty() {
        return None;
    }
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(remote: &str, current: &str) -> bool {
    match (parse_semver_tuple(remote), parse_semver_tuple(current)) {
        (Some(r), Some(c)) => r > c,
        _ => false,
    }
}

pub fn is_allowed_github_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("https://github.com/")
        || lower.starts_with("https://objects.githubusercontent.com/")
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Computes lowercase SHA-256 hex digest (FIPS 180-4) without extra dependencies.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

pub fn parse_update_manifest(
    json_text: &str,
    current_version: &str,
) -> Result<Option<UpdateManifest>, String> {
    let clean = json_text.trim_start_matches('\u{feff}');
    let mut parsed: UpdateManifest =
        serde_json::from_str(clean).map_err(|e| format!("Manifest JSON không hợp lệ: {e}"))?;
    parsed.version = parsed.version.trim().to_string();
    parsed.setup_url = parsed.setup_url.trim().to_string();
    parsed.sha256 = parsed.sha256.trim().to_ascii_lowercase();
    parsed.notes = parsed.notes.trim().to_string();

    if parse_semver_tuple(&parsed.version).is_none() {
        return Err("Manifest thiếu version hợp lệ.".to_string());
    }
    if !is_allowed_github_url(&parsed.setup_url) {
        return Err("setupUrl không thuộc GitHub Releases hợp lệ.".to_string());
    }
    if !is_valid_sha256_hex(&parsed.sha256) {
        return Err("Mã SHA-256 trong manifest không hợp lệ.".to_string());
    }
    if !is_newer_version(&parsed.version, current_version) {
        return Ok(None);
    }
    Ok(Some(parsed))
}

pub fn check_for_update(current_version: &str) -> Result<Option<UpdateManifest>, String> {
    let output = Command::new("curl.exe")
        .args([
            "-fsSL",
            "--max-time",
            "15",
            "--proto",
            "=https",
            "-H",
            "User-Agent: LaChanSo-Win",
            UPDATE_MANIFEST_URL,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Không chạy được curl.exe để kiểm tra cập nhật: {e}"))?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "Không thể kết nối GitHub để kiểm tra cập nhật.".to_string()
        } else {
            format!("Lỗi kiểm tra cập nhật từ GitHub: {err}")
        });
    }

    let body = String::from_utf8(output.stdout)
        .map_err(|_| "Phản hồi version.json không phải UTF-8 hợp lệ.".to_string())?;
    parse_update_manifest(&body, current_version)
}

pub fn download_and_launch_update(
    manifest: &UpdateManifest,
    install_dir: &Path,
) -> Result<PathBuf, String> {
    if !is_allowed_github_url(&manifest.setup_url) {
        return Err("Liên kết tải xuống không thuộc GitHub Releases hợp lệ.".to_string());
    }
    if !is_valid_sha256_hex(&manifest.sha256) {
        return Err("Mã SHA-256 trong manifest không hợp lệ.".to_string());
    }

    let safe_ver: String = manifest
        .version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    let dest = std::env::temp_dir().join(format!("lachanso-win-setup-{safe_ver}.exe"));
    let _ = fs::remove_file(&dest);

    let output = Command::new("curl.exe")
        .args([
            "-fsSL",
            "--max-time",
            "120",
            "--proto",
            "=https",
            "-H",
            "User-Agent: LaChanSo-Win",
            "-o",
            &dest.to_string_lossy(),
            &manifest.setup_url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Không chạy được curl.exe để tải bản cập nhật: {e}"))?;

    if !output.status.success() {
        let _ = fs::remove_file(&dest);
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!("Tải bản cập nhật thất bại: {err}"));
    }

    let bytes =
        fs::read(&dest).map_err(|e| format!("Không đọc được tệp cập nhật vừa tải: {e}"))?;
    let actual_sha = sha256_hex(&bytes);
    if !actual_sha.eq_ignore_ascii_case(&manifest.sha256) {
        let _ = fs::remove_file(&dest);
        return Err("Mã kiểm tra SHA-256 không khớp — đã huỷ cập nhật để đảm bảo an toàn.".to_string());
    }

    Command::new(&dest)
        .args(["--update", "--install-dir", &install_dir.to_string_lossy()])
        .spawn()
        .map_err(|e| format!("Không khởi chạy được trình cập nhật: {e}"))?;

    Ok(dest)
}

pub fn is_autostart_enabled() -> bool {
    let subkey_w = to_wide_null(RUN_REG_SUBKEY);
    let val_w = to_wide_null(RUN_VALUE_NAME);
    let mut hkey = HKEY::default();
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if opened.is_err() {
        return false;
    }
    let exists = unsafe {
        RegQueryValueExW(hkey, PCWSTR(val_w.as_ptr()), None, None, None, None).is_ok()
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    exists
}

pub fn set_autostart_enabled(enabled: bool, exe_path: &Path) -> Result<(), String> {
    let subkey_w = to_wide_null(RUN_REG_SUBKEY);
    let val_w = to_wide_null(RUN_VALUE_NAME);
    if enabled {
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
            return Err(format!("Không ghi được khóa khởi động cùng Windows: {status:?}"));
        }
        let quoted = format!("\"{}\"", exe_path.to_string_lossy());
        let quoted_w = to_wide_null(&quoted);
        let bytes = unsafe {
            std::slice::from_raw_parts(quoted_w.as_ptr() as *const u8, quoted_w.len() * 2)
        };
        let res = unsafe { RegSetValueExW(hkey, PCWSTR(val_w.as_ptr()), 0, REG_SZ, Some(bytes)) };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if res.is_err() {
            return Err(format!("Không lưu được giá trị khởi động cùng Windows: {res:?}"));
        }
        Ok(())
    } else {
        let mut hkey = HKEY::default();
        let opened = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey_w.as_ptr()),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if opened.is_err() {
            return Ok(());
        }
        let del = unsafe { RegDeleteValueW(hkey, PCWSTR(val_w.as_ptr())) };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if del.is_err() && del != ERROR_FILE_NOT_FOUND {
            return Err(format!("Không xoá được khóa khởi động cùng Windows: {del:?}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn sha256_matches_nist_abc_vector() {
        assert_eq!(sha256_hex(b"abc"), TEST_SHA);
    }

    #[test]
    fn semver_comparison_handles_normal_and_prefixed_versions() {
        assert!(is_newer_version("1.0.2", "1.0.1"));
        assert!(is_newer_version("v1.1.0", "1.0.9"));
        assert!(!is_newer_version("1.0.1", "1.0.1"));
        assert!(!is_newer_version("1.0.0", "1.0.1"));
        assert!(!is_newer_version("invalid", "1.0.1"));
    }

    #[test]
    fn parse_manifest_accepts_valid_and_rejects_untrusted_or_stale() {
        let json_newer = format!(
            r#"{{"version":"1.0.2","setupUrl":"https://github.com/mambw/lachanso-win/releases/download/v1.0.2/lachanso-win-setup-v1.0.2.exe","sha256":"{}","notes":"Bản vá mới"}}"#,
            TEST_SHA.to_uppercase()
        );
        let parsed = parse_update_manifest(&json_newer, "1.0.1").unwrap().unwrap();
        assert_eq!(parsed.version, "1.0.2");
        assert_eq!(parsed.sha256, TEST_SHA);
        assert!(parse_update_manifest(&format!("\u{feff}{json_newer}"), "1.0.1").unwrap().is_some());

        assert_eq!(parse_update_manifest(&json_newer, "1.0.2").unwrap(), None);

        let bad_host = format!(
            r#"{{"version":"1.0.3","setupUrl":"https://evil.example.com/setup.exe","sha256":"{TEST_SHA}","notes":""}}"#
        );
        assert!(parse_update_manifest(&bad_host, "1.0.1").is_err());

        let bad_sha = r#"{"version":"1.0.3","setupUrl":"https://github.com/mambw/lachanso-win/releases/download/v1.0.3/a.exe","sha256":"1234","notes":""}"#;
        assert!(parse_update_manifest(bad_sha, "1.0.1").is_err());
    }
}
