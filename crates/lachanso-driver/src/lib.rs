pub mod clipboard;
pub mod native_host;
pub mod uia_batch;
pub mod updater;
pub mod win_hooks;

use chrono::Local;
use lachanso_core::{
    check_navigation_url, evaluate, evaluate_with_kill_chain, fold_vietnamese, redact_sensitive,
    AlertLogEntry, EvaluateOptions, EvaluationResult, KillChainState, KillChainTracker,
    SemanticModel, StateStore, TokenAttribution,
};
use lru::LruCache;
use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uia_batch::{fnv1a_64, UiaBatchScanner};
use win_hooks::{inspect_foreground_window, spawn_win_event_listener, AppKind, ForegroundWindowInfo};

#[derive(Clone, Debug)]
pub struct OverlayPillAlert {
    pub title: String,
    pub score: u32,
    pub level: String,
    pub snippet: String,
    pub reasons: Vec<String>,
    pub xai_tokens: Vec<TokenAttribution>,
    pub kill_chain: Option<KillChainState>,
    pub anchor_rect: [i32; 4], // x, y right next to target message or window corner
    pub win_rect: [i32; 4],
    pub app_name: String,
}

#[derive(Clone, Debug)]
pub enum DriverEvent {
    AlertRecorded(AlertLogEntry),
    OverlayAlert(OverlayPillAlert),
    OverlaysSync {
        alerts: Vec<OverlayPillAlert>,
        newly_flagged: Vec<OverlayPillAlert>,
    },
    OverlayHide,
    SpeakText(String),
    ExtensionStatusChanged,
    StateUpdated,
}

pub fn is_discord_non_chat_title(title: &str) -> bool {
    let low = title.trim().to_lowercase();
    low == "discord" || low.starts_with("bạn bè") || low.starts_with("friends")
}

/// Returns true when two bounding rectangles overlap by at least 50% of the smaller rectangle's area.
pub fn rects_overlap_significantly(a: [i32; 4], b: [i32; 4]) -> bool {
    let ix1 = a[0].max(b[0]);
    let iy1 = a[1].max(b[1]);
    let ix2 = a[2].min(b[2]);
    let iy2 = a[3].min(b[3]);
    if ix2 <= ix1 || iy2 <= iy1 {
        return false;
    }
    let inter_area = (ix2 - ix1) as i64 * (iy2 - iy1) as i64;
    let area_a = (a[2] - a[0]).max(1) as i64 * (a[3] - a[1]).max(1) as i64;
    let area_b = (b[2] - b[0]).max(1) as i64 * (b[3] - b[1]).max(1) as i64;
    let min_area = area_a.min(area_b);
    inter_area * 100 >= min_area * 50
}

fn extract_url_brand_stem(text: &str) -> Option<String> {
    let lower = text.to_lowercase();
    let idx = lower.find("http://").or_else(|| lower.find("https://"))?;
    let after = if lower[idx..].starts_with("https://") {
        &lower[idx + 8..]
    } else {
        &lower[idx + 7..]
    };
    let host = after
        .split(['/', '?', '#', ' ', '\t', '\r', '\n'])
        .next()
        .unwrap_or("")
        .trim_start_matches("www.");
    let parts: Vec<&str> = host.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    let idx_stem = if parts.len() >= 3
        && parts[parts.len() - 1].len() == 2
        && matches!(
            parts[parts.len() - 2],
            "com" | "net" | "org" | "edu" | "gov" | "co"
        ) {
        parts.len() - 3
    } else {
        parts.len() - 2
    };
    let stem = parts[idx_stem];
    if stem.len() >= 3 {
        Some(stem.to_string())
    } else {
        None
    }
}

/// Returns true when two vertically stacked UIA nodes belong to the same link preview card
/// (e.g. Zalo's URL header + preview title + preview description around an embedded thumbnail).
pub fn is_same_preview_card(
    top_rect: [i32; 4],
    top_text: &str,
    bottom_rect: [i32; 4],
    bottom_text: &str,
) -> bool {
    if (bottom_rect[0] - top_rect[0]).abs() > 24 || bottom_rect[1] < top_rect[1] {
        return false;
    }
    let gap = bottom_rect[1] - top_rect[3];
    let top_w = top_rect[2] - top_rect[0];
    let bot_w = bottom_rect[2] - bottom_rect[0];

    // Case A: adjacent lines within the same wide preview block (e.g. preview title + description)
    if gap >= -8 && gap <= 22 && top_w >= 190 && bot_w >= 190 {
        return true;
    }

    // Case B: URL line above a preview block separated by a thumbnail image
    if gap >= -8 && gap <= 360 {
        if let Some(stem) = extract_url_brand_stem(top_text) {
            let folded_bottom = fold_vietnamese(bottom_text);
            if folded_bottom.contains(&stem) {
                return true;
            }
        }
    }

    false
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Runs the background protection worker combining:
/// 1) Native Messaging Named Pipe (`\\.\pipe\LaChanSoGuard`)
/// 2) SetWinEventHook (180 ms debounced) + single-COM-call UIA CacheRequest for native chats
///    & browser-fallback when Extension is disconnected
/// 3) AddClipboardFormatListener (`WM_CLIPBOARDUPDATE`)
pub fn spawn_protection_runtime(
    state: Arc<Mutex<StateStore>>,
    model: Option<Arc<SemanticModel>>,
    ui_notify: mpsc::Sender<DriverEvent>,
) {
    let (pipe_tx, pipe_rx) = mpsc::channel::<native_host::NativeMessage>();
    native_host::spawn_pipe_server(pipe_tx);

    let (hook_tx, hook_rx) = mpsc::channel::<ForegroundWindowInfo>();
    spawn_win_event_listener(hook_tx);

    let (clip_tx, clip_rx) = mpsc::channel::<String>();
    clipboard::spawn_clipboard_listener(clip_tx);

    // Pipe event handler thread
    {
        let st = Arc::clone(&state);
        let tx = ui_notify.clone();
        thread::Builder::new()
            .name("lachanso-pipe-rx".to_string())
            .spawn(move || {
                while let Ok(msg) = pipe_rx.recv() {
                    let mut changed_ext = false;
                    {
                        let mut guard = st.lock().unwrap();
                        let now = now_epoch_ms();
                        match msg {
                            native_host::NativeMessage::Hello {
                                extension_id,
                                whitelist,
                                ..
                            }
                            | native_host::NativeMessage::Heartbeat {
                                extension_id,
                                whitelist,
                                ..
                            } => {
                                if !guard.data.extension_connected {
                                    changed_ext = true;
                                }
                                guard.data.extension_connected = true;
                                guard.data.last_extension_heartbeat_ms = now;
                                if !extension_id.is_empty() {
                                    guard.data.extension_id = Some(extension_id);
                                }
                                for h in whitelist {
                                    guard.add_whitelist(&h);
                                }
                            }
                            native_host::NativeMessage::WhitelistUpdate { whitelist } => {
                                for h in whitelist {
                                    guard.add_whitelist(&h);
                                }
                            }
                            native_host::NativeMessage::FlaggedHosts { entries } => {
                                for e in entries {
                                    if e.score >= 40 {
                                        guard.data.flagged_hosts.retain(|x| x.host != e.host);
                                        guard.data.flagged_hosts.insert(
                                            0,
                                            lachanso_core::FlaggedHostEntry {
                                                host: e.host,
                                                score: e.score,
                                                level_label: "Liên kết cảnh báo từ Extension"
                                                    .to_string(),
                                                reasons: e.reasons,
                                                updated_ms: now,
                                            },
                                        );
                                        if guard.data.flagged_hosts.len() > 200 {
                                            guard.data.flagged_hosts.truncate(200);
                                        }
                                    }
                                }
                            }
                            native_host::NativeMessage::AlertEvent {
                                hostname,
                                level,
                                score,
                                level_label,
                            } => {
                                guard.push_alert(AlertLogEntry {
                                    timestamp: Local::now().format("%H:%M:%S").to_string(),
                                    source: "Extension".to_string(),
                                    app_name: "Trình duyệt".to_string(),
                                    score,
                                    level,
                                    level_label,
                                    snippet_redacted: hostname.clone(),
                                    reasons: vec![],
                                    hostname,
                                });
                            }
                            native_host::NativeMessage::SpeakAlert { text } => {
                                let clean = text.trim();
                                if !clean.is_empty() {
                                    let _ = tx.send(DriverEvent::SpeakText(clean.to_string()));
                                }
                            }
                        }
                        let _ = guard.save();
                    }
                    let _ = tx.send(if changed_ext {
                        DriverEvent::ExtensionStatusChanged
                    } else {
                        DriverEvent::StateUpdated
                    });
                }
            })
            .ok();
    }

    // Clipboard evaluator thread
    {
        let st = Arc::clone(&state);
        let md = model.clone();
        let tx = ui_notify.clone();
        thread::Builder::new()
            .name("lachanso-clip-eval".to_string())
            .spawn(move || {
                let mut seen_clip = LruCache::<u64, u8>::new(NonZeroUsize::new(64).unwrap());
                while let Ok(text) = clip_rx.recv() {
                    let (enabled, clip_enabled) = {
                        let guard = st.lock().unwrap();
                        (
                            guard.data.computer_protection_enabled,
                            guard.data.clipboard_guard_enabled,
                        )
                    };
                    if !enabled || !clip_enabled {
                        continue;
                    }
                    let hash = fnv1a_64(text.as_bytes());
                    if seen_clip.contains(&hash) {
                        continue;
                    }
                    seen_clip.put(hash, 1);

                    let trimmed = text.trim();
                    let is_url = trimmed.starts_with("http://") || trimmed.starts_with("https://");
                    let res: EvaluationResult = if is_url {
                        evaluate(
                            &EvaluateOptions {
                                url: trimmed.to_string(),
                                text: trimmed.to_string(),
                                ..Default::default()
                            },
                            md.as_deref(),
                        )
                    } else {
                        evaluate(
                            &EvaluateOptions {
                                text: trimmed.to_string(),
                                ..Default::default()
                            },
                            md.as_deref(),
                        )
                    };

                    if res.score >= 30 {
                        let whitelisted = {
                            let guard = st.lock().unwrap();
                            !res.hostname.is_empty() && guard.is_whitelisted(&res.hostname)
                        };
                        if whitelisted {
                            continue;
                        }
                        let entry = AlertLogEntry {
                            timestamp: Local::now().format("%H:%M:%S").to_string(),
                            source: "Clipboard".to_string(),
                            app_name: "Bảng tạm Windows".to_string(),
                            score: res.score,
                            level: res.level.clone(),
                            level_label: res.level_label.clone(),
                            snippet_redacted: redact_sensitive(trimmed)
                                .chars()
                                .take(90)
                                .collect(),
                            reasons: res.signals.iter().map(|s| s.title.clone()).collect(),
                            hostname: res.hostname.clone(),
                        };
                        {
                            let mut guard = st.lock().unwrap();
                            guard.push_alert(entry.clone());
                            let _ = guard.save();
                        }
                        let _ = tx.send(DriverEvent::AlertRecorded(entry.clone()));
                        if let Some(fg) = inspect_foreground_window() {
                            let _ = tx.send(DriverEvent::OverlayAlert(OverlayPillAlert {
                                title: entry.level_label,
                                score: entry.score,
                                level: entry.level,
                                snippet: entry.snippet_redacted,
                                reasons: entry.reasons,
                                xai_tokens: res.xai_tokens.clone(),
                                kill_chain: res.kill_chain.clone(),
                                anchor_rect: [
                                    fg.rect[2] - 320,
                                    fg.rect[1] + 72,
                                    fg.rect[2] - 20,
                                    fg.rect[1] + 108,
                                ],
                                win_rect: fg.rect,
                                app_name: "Clipboard".to_string(),
                            }));
                        }
                    }
                }
            })
            .ok();
    }

    // COM STA UIA Batch Evaluator thread (SetWinEventHook consumer)
    {
        let st = Arc::clone(&state);
        let md = model.clone();
        let tx = ui_notify;
        thread::Builder::new()
            .name("lachanso-uia-sta".to_string())
            .spawn(move || {
                #[derive(Clone)]
                struct CachedEval {
                    score: u32,
                    level: String,
                    level_label: String,
                    snippet_redacted: String,
                    reasons: Vec<String>,
                    xai_tokens: Vec<TokenAttribution>,
                    kill_chain: Option<KillChainState>,
                    hostname: String,
                }

                let Ok(mut scanner) = UiaBatchScanner::init() else {
                    return;
                };
                let mut seen_urls = LruCache::<u64, Instant>::new(NonZeroUsize::new(128).unwrap());
                let mut eval_cache = LruCache::<u64, CachedEval>::new(NonZeroUsize::new(512).unwrap());
                let mut logged_hashes = LruCache::<u64, u8>::new(NonZeroUsize::new(512).unwrap());
                let mut kill_chain_tracker = KillChainTracker::new();
                let mut last_visible_hashes: HashSet<u64> = HashSet::new();

                loop {
                    let fg = if !last_visible_hashes.is_empty() {
                        // Active tracking heartbeat while pills are visible (handles GPU-composited wheel scroll)
                        match hook_rx.recv_timeout(Duration::from_millis(120)) {
                            Ok(info) => info,
                            Err(mpsc::RecvTimeoutError::Timeout) => {
                                if let Some(info) = inspect_foreground_window() {
                                    info
                                } else {
                                    last_visible_hashes.clear();
                                    let _ = tx.send(DriverEvent::OverlayHide);
                                    continue;
                                }
                            }
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    } else {
                        match hook_rx.recv() {
                            Ok(info) => info,
                            Err(_) => break,
                        }
                    };
                    let (comp_on, browser_fb_on, ext_active, wl) = {
                        let guard = st.lock().unwrap();
                        (
                            guard.data.computer_protection_enabled,
                            guard.data.browser_fallback_enabled,
                            guard.extension_active(now_epoch_ms()),
                            guard.data.whitelist.clone(),
                        )
                    };
                    if !comp_on {
                        if !last_visible_hashes.is_empty() {
                            last_visible_hashes.clear();
                            let _ = tx.send(DriverEvent::OverlayHide);
                        }
                        continue;
                    }

                    match fg.kind {
                        AppKind::NativeChat => {
                            let proc_low = fg.process_name.to_lowercase();
                            let win_w = fg.rect[2] - fg.rect[0];
                            let is_discord = proc_low.contains("discord") || proc_low == "vesktop.exe";
                            if is_discord && is_discord_non_chat_title(&fg.title) {
                                if !last_visible_hashes.is_empty() {
                                    last_visible_hashes.clear();
                                    let _ = tx.send(DriverEvent::OverlayHide);
                                }
                                continue;
                            }
                            let left_sidebar_px = if win_w >= 1100 {
                                if proc_low.contains("zalo") {
                                    410
                                } else if is_discord {
                                    380
                                } else {
                                    280
                                }
                            } else {
                                250
                            };
                            let right_sidebar_px = if is_discord && win_w >= 1100 { 280 } else { 0 };
                            let nodes = scanner.scan_chat_nodes(
                                fg.hwnd,
                                fg.rect,
                                left_sidebar_px,
                                right_sidebar_px,
                            );
                            let mut visible_flagged: Vec<(u64, CachedEval, [i32; 4], String)> =
                                Vec::new();

                            let thread_key = format!("{}|{}", fg.process_name, fg.title);
                            for node in nodes {
                                let hash = fnv1a_64(format!("{}|{}", thread_key, node.text).as_bytes());
                                let cached = if let Some(hit) = eval_cache.get(&hash) {
                                    hit.clone()
                                } else {
                                    let res = evaluate_with_kill_chain(
                                        &EvaluateOptions {
                                            text: node.text.clone(),
                                            semantic_only: true,
                                            thread_id: Some(thread_key.clone()),
                                            now_ms: Some(now_epoch_ms()),
                                            ..Default::default()
                                        },
                                        md.as_deref(),
                                        Some(&mut kill_chain_tracker),
                                    );
                                    let item = CachedEval {
                                        score: res.score,
                                        level: res.level,
                                        level_label: res.level_label,
                                        snippet_redacted: redact_sensitive(&node.text)
                                            .chars()
                                            .take(90)
                                            .collect(),
                                        reasons: res.signals.into_iter().map(|s| s.title).collect(),
                                        xai_tokens: res.xai_tokens,
                                        kill_chain: res.kill_chain,
                                        hostname: res.hostname,
                                    };
                                    eval_cache.put(hash, item.clone());
                                    item
                                };

                                if cached.score >= 30 {
                                    visible_flagged.push((hash, cached, node.rect, node.text));
                                }
                            }

                            // Deduplicate nested UIA containers (e.g. Discord ListItem/Group wrapping Text)
                            // by keeping the smallest bounding rect (highest score on ties) first.
                            let rect_area = |r: &[i32; 4]| -> i64 {
                                (r[2] - r[0]).max(1) as i64 * (r[3] - r[1]).max(1) as i64
                            };
                            visible_flagged.sort_by(|a, b| {
                                rect_area(&a.2)
                                    .cmp(&rect_area(&b.2))
                                    .then_with(|| b.1.score.cmp(&a.1.score))
                            });
                            let mut deduped: Vec<(u64, CachedEval, [i32; 4], String)> = Vec::new();
                            for item in visible_flagged {
                                if deduped
                                    .iter()
                                    .any(|kept| rects_overlap_significantly(item.2, kept.2))
                                {
                                    continue;
                                }
                                deduped.push(item);
                            }

                            // Merge sibling text nodes belonging to the same rich link-preview card
                            // (e.g. Zalo URL + preview title + description) into a single alert.
                            deduped.sort_by(|a, b| a.2[1].cmp(&b.2[1]));
                            struct MergedCard {
                                hash: u64,
                                cached: CachedEval,
                                anchor_rect: [i32; 4],
                                anchor_text: String,
                                tail_rect: [i32; 4],
                                tail_text: String,
                            }
                            let mut merged: Vec<MergedCard> = Vec::new();
                            for (hash, cached, rect, raw_text) in deduped {
                                if let Some(card) = merged.iter_mut().rev().find(|c| {
                                    is_same_preview_card(c.anchor_rect, &c.anchor_text, rect, &raw_text)
                                        || is_same_preview_card(c.tail_rect, &c.tail_text, rect, &raw_text)
                                }) {
                                    if cached.score > card.cached.score {
                                        card.cached.score = cached.score;
                                        card.cached.level = cached.level;
                                        card.cached.level_label = cached.level_label;
                                    }
                                    for r in cached.reasons {
                                        if card.cached.reasons.len() < 4
                                            && !card.cached.reasons.contains(&r)
                                        {
                                            card.cached.reasons.push(r);
                                        }
                                    }
                                    card.tail_rect = rect;
                                    card.tail_text = raw_text;
                                } else {
                                    merged.push(MergedCard {
                                        hash,
                                        cached,
                                        anchor_rect: rect,
                                        anchor_text: raw_text.clone(),
                                        tail_rect: rect,
                                        tail_text: raw_text,
                                    });
                                }
                            }

                            // Prioritize newest/lowest visible flagged messages on screen (up to 4)
                            merged.sort_by(|a, b| b.anchor_rect[3].cmp(&a.anchor_rect[3]));
                            merged.truncate(4);

                            if !merged.is_empty() {
                                let mut next_hashes = HashSet::new();
                                let mut alerts = Vec::with_capacity(merged.len());
                                let mut newly_flagged = Vec::new();

                                for card in merged {
                                    let hash = card.hash;
                                    let cached = card.cached;
                                    let rect = card.anchor_rect;
                                    if !logged_hashes.contains(&hash) {
                                        logged_hashes.put(hash, 1);
                                        let entry = AlertLogEntry {
                                            timestamp: Local::now().format("%H:%M:%S").to_string(),
                                            source: "NativeApp".to_string(),
                                            app_name: fg.process_name.clone(),
                                            score: cached.score,
                                            level: cached.level.clone(),
                                            level_label: cached.level_label.clone(),
                                            snippet_redacted: cached.snippet_redacted.clone(),
                                            reasons: cached.reasons.clone(),
                                            hostname: cached.hostname.clone(),
                                        };
                                        {
                                            let mut guard = st.lock().unwrap();
                                            guard.push_alert(entry.clone());
                                            let _ = guard.save();
                                        }
                                        let _ = tx.send(DriverEvent::AlertRecorded(entry));
                                    }

                                    next_hashes.insert(hash);
                                    let alert = OverlayPillAlert {
                                        title: cached.level_label,
                                        score: cached.score,
                                        level: cached.level,
                                        snippet: cached.snippet_redacted,
                                        reasons: cached.reasons,
                                        xai_tokens: cached.xai_tokens,
                                        kill_chain: cached.kill_chain,
                                        anchor_rect: rect,
                                        win_rect: fg.rect,
                                        app_name: fg.process_name.clone(),
                                    };
                                    if !last_visible_hashes.contains(&hash) {
                                        newly_flagged.push(alert.clone());
                                    }
                                    alerts.push(alert);
                                }
                                last_visible_hashes = next_hashes;
                                let _ = tx.send(DriverEvent::OverlaysSync {
                                    alerts,
                                    newly_flagged,
                                });
                            } else if !last_visible_hashes.is_empty() {
                                last_visible_hashes.clear();
                                let _ = tx.send(DriverEvent::OverlayHide);
                            }
                        }
                        AppKind::Browser => {
                            if !last_visible_hashes.is_empty() {
                                last_visible_hashes.clear();
                                let _ = tx.send(DriverEvent::OverlayHide);
                            }
                            // Parallel companion contract: yield browser page scanning to Extension when connected!
                            if ext_active || !browser_fb_on {
                                continue;
                            }
                            if let Some(addr) = scanner.read_browser_address_bar(fg.hwnd) {
                                let url_candidate = if addr.starts_with("http") {
                                    addr.clone()
                                } else {
                                    format!("https://{addr}")
                                };
                                let h = fnv1a_64(url_candidate.as_bytes());
                                if let Some(prev) = seen_urls.get(&h) {
                                    if prev.elapsed() < Duration::from_secs(25) {
                                        continue;
                                    }
                                }
                                seen_urls.put(h, Instant::now());

                                let gate = check_navigation_url(&url_candidate);
                                if gate.score >= 30 {
                                    let bare = gate
                                        .hostname
                                        .strip_prefix("www.")
                                        .unwrap_or(&gate.hostname)
                                        .to_string();
                                    if wl.iter().any(|w| w == &bare || w == &gate.hostname) {
                                        continue;
                                    }
                                    let entry = AlertLogEntry {
                                        timestamp: Local::now().format("%H:%M:%S").to_string(),
                                        source: "BrowserFallback".to_string(),
                                        app_name: fg.process_name.clone(),
                                        score: gate.score,
                                        level: gate.level.clone(),
                                        level_label: gate.level_label.clone(),
                                        snippet_redacted: gate.hostname.clone(),
                                        reasons: gate.reasons.clone(),
                                        hostname: gate.hostname.clone(),
                                    };
                                    {
                                        let mut guard = st.lock().unwrap();
                                        guard.push_alert(entry.clone());
                                        let _ = guard.save();
                                    }
                                    let _ = tx.send(DriverEvent::AlertRecorded(entry.clone()));
                                    let _ = tx.send(DriverEvent::OverlayAlert(OverlayPillAlert {
                                        title: entry.level_label,
                                        score: entry.score,
                                        level: entry.level,
                                        snippet: entry.snippet_redacted,
                                        reasons: entry.reasons,
                                        xai_tokens: vec![],
                                        kill_chain: None,
                                        anchor_rect: [
                                            fg.rect[2] - 340,
                                            fg.rect[1] + 92,
                                            fg.rect[2] - 20,
                                            fg.rect[1] + 128,
                                        ],
                                        win_rect: fg.rect,
                                        app_name: fg.process_name.clone(),
                                    }));
                                }
                            }
                        }
                        AppKind::Other => {
                            if !fg.process_name.eq_ignore_ascii_case("lachanso-win.exe")
                                && !last_visible_hashes.is_empty()
                            {
                                last_visible_hashes.clear();
                                let _ = tx.send(DriverEvent::OverlayHide);
                            }
                        }
                    }
                }
            })
            .ok();
    }
}
