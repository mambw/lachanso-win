use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AlertLogEntry {
    pub timestamp: String,
    pub source: String,
    pub app_name: String,
    pub score: u32,
    pub level: String,
    pub level_label: String,
    pub snippet_redacted: String,
    pub reasons: Vec<String>,
    pub hostname: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlaggedHostEntry {
    pub host: String,
    pub score: u32,
    pub level_label: String,
    pub reasons: Vec<String>,
    pub updated_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AppStateData {
    pub computer_protection_enabled: bool,
    pub clipboard_guard_enabled: bool,
    pub browser_fallback_enabled: bool,
    pub tts_enabled: bool,
    pub extension_connected: bool,
    pub extension_id: Option<String>,
    pub last_extension_heartbeat_ms: u64,
    pub whitelist: Vec<String>,
    pub flagged_hosts: Vec<FlaggedHostEntry>,
    pub recent_alerts: Vec<AlertLogEntry>,
}

impl Default for AppStateData {
    fn default() -> Self {
        Self {
            computer_protection_enabled: true,
            clipboard_guard_enabled: true,
            browser_fallback_enabled: true,
            tts_enabled: true,
            extension_connected: false,
            extension_id: None,
            last_extension_heartbeat_ms: 0,
            whitelist: Vec::new(),
            flagged_hosts: Vec::new(),
            recent_alerts: Vec::new(),
        }
    }
}

pub struct StateStore {
    path: PathBuf,
    pub data: AppStateData,
}

impl StateStore {
    pub fn default_path() -> PathBuf {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from(r"D:\Workspace\AntiScamGuardWin\dist"));
        exe_dir.join("data").join("state.json")
    }

    pub fn load_or_default(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let data = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<AppStateData>(&s).ok())
            .unwrap_or_default();
        Self { path, data }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn save(&self) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let payload = serde_json::to_string_pretty(&self.data)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        fs::write(&tmp, payload)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    pub fn push_alert(&mut self, entry: AlertLogEntry) {
        self.data.recent_alerts.insert(0, entry);
        if self.data.recent_alerts.len() > 50 {
            self.data.recent_alerts.truncate(50);
        }
    }

    pub fn add_whitelist(&mut self, host: &str) -> bool {
        let bare = host.trim().to_lowercase();
        let bare = bare.strip_prefix("www.").unwrap_or(&bare).to_string();
        if bare.is_empty() {
            return false;
        }
        if !self.data.whitelist.iter().any(|h| h == &bare) {
            self.data.whitelist.push(bare);
            return true;
        }
        false
    }

    pub fn is_whitelisted(&self, host: &str) -> bool {
        let clean = host.trim().to_lowercase();
        let bare = clean.strip_prefix("www.").unwrap_or(&clean);
        !bare.is_empty() && self.data.whitelist.iter().any(|h| h == bare || h == &clean)
    }

    pub fn extension_active(&self, now_ms: u64) -> bool {
        self.data.extension_connected
            && now_ms.saturating_sub(self.data.last_extension_heartbeat_ms) <= 30_000
    }
}
