use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use windows::core::PCWSTR;
use windows::Win32::Media::Audio::{PlaySoundW, SND_ASYNC, SND_FILENAME, SND_NODEFAULT};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const VOICE_MODEL_FILE: &str = "vi_VN-vais1000-medium.onnx";

#[derive(Clone)]
pub struct TtsSpeaker {
    tx: mpsc::Sender<String>,
}

fn find_piper_in_dir(dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let exe_candidates = [dir.join("piper.exe"), dir.join("piper").join("piper.exe")];
    let model_candidates = [
        dir.join("models").join(VOICE_MODEL_FILE),
        dir.join(VOICE_MODEL_FILE),
        dir.join("piper").join("models").join(VOICE_MODEL_FILE),
    ];
    let exe = exe_candidates.into_iter().find(|p| p.is_file())?;
    let model = model_candidates.into_iter().find(|p| p.is_file())?;
    Some((exe, model))
}

fn resolve_piper_paths() -> Option<(PathBuf, PathBuf)> {
    if let Ok(env_dir) = std::env::var("LACHANSO_PIPER_DIR") {
        let p = PathBuf::from(env_dir);
        if let Some(found) = find_piper_in_dir(&p) {
            return Some(found);
        }
    }
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            let local_tts = exe_dir.join("tts");
            if let Some(found) = find_piper_in_dir(&local_tts) {
                return Some(found);
            }
        }
    }
    let shared = Path::new(r"E:\DevTools\piper-tts");
    find_piper_in_dir(shared)
}

fn clean_text_for_speech(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    for suffix in [".exe", ".EXE"] {
        s = s.replace(suffix, "");
    }
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(420)
        .collect()
}

pub fn piper_available() -> bool {
    resolve_piper_paths().is_some()
}

impl TtsSpeaker {
    pub fn spawn() -> Self {
        let (tx, rx) = mpsc::channel::<String>();
        thread::Builder::new()
            .name("lachanso-tts".to_string())
            .spawn(move || {
                let wav_path = std::env::temp_dir().join("lachanso-tts.wav");
                while let Ok(mut raw_msg) = rx.recv() {
                    while let Ok(newer) = rx.try_recv() {
                        raw_msg = newer;
                    }
                    let clean = clean_text_for_speech(&raw_msg);
                    if clean.is_empty() {
                        continue;
                    }
                    unsafe {
                        let _ = PlaySoundW(PCWSTR::null(), None, SND_ASYNC);
                    }
                    let Some((piper_exe, model_onnx)) = resolve_piper_paths() else {
                        continue;
                    };
                    let mut cmd = Command::new(&piper_exe);
                    cmd.arg("--model")
                        .arg(&model_onnx)
                        .arg("--output_file")
                        .arg(&wav_path)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .creation_flags(CREATE_NO_WINDOW);
                    if let Some(parent) = piper_exe.parent() {
                        cmd.current_dir(parent);
                    }
                    let Ok(mut child) = cmd.spawn() else {
                        continue;
                    };
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(clean.as_bytes());
                        let _ = stdin.write_all(b"\n");
                        let _ = stdin.flush();
                        drop(stdin);
                    }
                    if let Ok(status) = child.wait() {
                        if status.success() && wav_path.is_file() {
                            let wide: Vec<u16> = wav_path
                                .to_string_lossy()
                                .encode_utf16()
                                .chain(std::iter::once(0))
                                .collect();
                            unsafe {
                                let _ = PlaySoundW(
                                    PCWSTR(wide.as_ptr()),
                                    None,
                                    SND_FILENAME | SND_ASYNC | SND_NODEFAULT,
                                );
                            }
                        }
                    }
                }
            })
            .ok();
        Self { tx }
    }

    pub fn speak(&self, text: &str) {
        let clean = text.trim();
        if !clean.is_empty() {
            let _ = self.tx.send(clean.to_string());
        }
    }
}
