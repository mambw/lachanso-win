use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};

const MAX_THREADS: usize = 16;
const MAX_TURNS: usize = 10;
const TTL_MS: u64 = 15 * 60 * 1000;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KillChainState {
    pub active: bool,
    pub stages: Vec<String>,
    pub stage_labels: Vec<String>,
    pub turn_count: usize,
    pub escalation_bonus: u32,
    pub summary: String,
}

#[derive(Clone, Debug)]
struct TurnEvent {
    at_ms: u64,
    stages: Vec<String>,
}

#[derive(Clone, Debug)]
struct ThreadSlot {
    id: String,
    turns: VecDeque<TurnEvent>,
}

pub struct KillChainTracker {
    threads: VecDeque<ThreadSlot>,
}

impl Default for KillChainTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl KillChainTracker {
    pub fn new() -> Self {
        Self {
            threads: VecDeque::with_capacity(MAX_THREADS),
        }
    }

    fn prune(&mut self, now_ms: u64) {
        self.threads.retain_mut(|slot| {
            slot.turns
                .retain(|t| now_ms.saturating_sub(t.at_ms) <= TTL_MS);
            !slot.turns.is_empty()
        });
        while self.threads.len() > MAX_THREADS {
            self.threads.pop_front();
        }
    }

    pub fn record_and_compute(
        &mut self,
        thread_id: &str,
        stages: Vec<String>,
        now_ms: u64,
    ) -> KillChainState {
        self.prune(now_ms);
        if thread_id.is_empty() || stages.is_empty() {
            return KillChainState::default();
        }
        let key: String = thread_id.chars().take(128).collect();
        let mut slot = if let Some(pos) = self.threads.iter().position(|s| s.id == key) {
            self.threads.remove(pos).unwrap()
        } else {
            ThreadSlot {
                id: key,
                turns: VecDeque::with_capacity(MAX_TURNS),
            }
        };

        slot.turns.push_back(TurnEvent {
            at_ms: now_ms,
            stages,
        });
        while slot.turns.len() > MAX_TURNS {
            slot.turns.pop_front();
        }

        let mut distinct_stages: Vec<String> = Vec::new();
        let mut turns_with_stages = 0usize;
        let mut weighted_age_sum = 0.0_f64;

        for turn in &slot.turns {
            if !turn.stages.is_empty() {
                turns_with_stages += 1;
                let age_min = (now_ms.saturating_sub(turn.at_ms) as f64) / 60_000.0;
                weighted_age_sum += age_min;
                for st in &turn.stages {
                    if !distinct_stages.contains(st) {
                        distinct_stages.push(st.clone());
                    }
                }
            }
        }

        self.threads.push_back(slot);
        while self.threads.len() > MAX_THREADS {
            self.threads.pop_front();
        }

        let stage_labels: Vec<String> = distinct_stages
            .iter()
            .map(|s| stage_label_vi(s).to_string())
            .collect();

        if turns_with_stages < 2 || distinct_stages.len() < 2 {
            return KillChainState {
                active: false,
                stages: distinct_stages,
                stage_labels,
                turn_count: turns_with_stages,
                escalation_bonus: 0,
                summary: String::new(),
            };
        }

        let st_set: HashSet<&str> = distinct_stages.iter().map(|s| s.as_str()).collect();
        let mut raw_bonus: f64 = 28.0;
        if st_set.contains("ISOLATION_SECRECY")
            && (st_set.contains("LURE_IMPERSONATION")
                || st_set.contains("MONEY_OTP_APK")
                || st_set.contains("URGENCY_FEAR"))
        {
            raw_bonus = 42.0;
        } else if st_set.contains("GAMBLING_FUNNEL")
            && (st_set.contains("EXTERNAL_LINK") || st_set.contains("MONEY_OTP_APK"))
        {
            raw_bonus = 38.0;
        } else if st_set.contains("LURE_IMPERSONATION")
            && (st_set.contains("MONEY_OTP_APK") || st_set.contains("EXTERNAL_LINK"))
        {
            raw_bonus = 36.0;
        }
        if distinct_stages.len() >= 3 {
            raw_bonus += 10.0;
        }

        let avg_age_min = weighted_age_sum / (turns_with_stages.max(1) as f64);
        let decay = 0.5_f64.powf(avg_age_min / 10.0);
        let escalation_bonus = (raw_bonus * decay).round() as u32;
        let summary = format!(
            "Chuỗi leo thang rủi ro ({turns_with_stages} lượt): {}",
            stage_labels.join(" → ")
        );

        KillChainState {
            active: escalation_bonus >= 20,
            stages: distinct_stages,
            stage_labels,
            turn_count: turns_with_stages,
            escalation_bonus,
            summary,
        }
    }

    pub fn reset(&mut self, thread_id: Option<&str>) {
        if let Some(id) = thread_id {
            let key: String = id.chars().take(128).collect();
            self.threads.retain(|s| s.id != key);
        } else {
            self.threads.clear();
        }
    }

    pub fn active_thread_count(&mut self, now_ms: u64) -> usize {
        self.prune(now_ms);
        self.threads.len()
    }
}

pub fn stage_label_vi(stage: &str) -> &'static str {
    match stage {
        "LURE_IMPERSONATION" => "Mạo danh / Dẫn dụ",
        "ISOLATION_SECRECY" => "Cô lập / Giữ bí mật",
        "URGENCY_FEAR" => "Thúc ép / Đe dọa",
        "MONEY_OTP_APK" => "Tiền / OTP / Tệp APK",
        "GAMBLING_FUNNEL" => "Kéo cá độ / Cờ bạc",
        "EXTERNAL_LINK" => "Đẩy liên kết lạ",
        _ => "Dấu hiệu bất thường",
    }
}
