use std::sync::mpsc;
use std::thread;
use windows::core::PCWSTR;
use windows::Win32::Media::Speech::{ISpVoice, SpVoice, SPF_ASYNC, SPF_PURGEBEFORESPEAK};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_APARTMENTTHREADED,
};

#[derive(Clone)]
pub struct TtsSpeaker {
    tx: mpsc::Sender<String>,
}

impl TtsSpeaker {
    pub fn spawn() -> Self {
        let (tx, rx) = mpsc::channel::<String>();
        thread::Builder::new()
            .name("lachanso-tts".to_string())
            .spawn(move || unsafe {
                let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
                let voice: Option<ISpVoice> = CoCreateInstance(&SpVoice, None, CLSCTX_ALL).ok();
                if let Some(v) = voice {
                    while let Ok(msg) = rx.recv() {
                        let wide: Vec<u16> = msg.encode_utf16().chain(std::iter::once(0)).collect();
                        let flags = (SPF_ASYNC.0 | SPF_PURGEBEFORESPEAK.0) as u32;
                        let _ = v.Speak(PCWSTR(wide.as_ptr()), flags, None);
                    }
                }
                CoUninitialize();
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
