#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod flyout;
mod pill_overlay;
mod tray;
mod tts;

use flyout::{compute_tray_status, FlyoutWindow, IpcOutcome};
use lachanso_core::{evaluate, EvaluateOptions, SemanticModel, StateStore};
use lachanso_driver::native_host::{
    register_native_messaging_host, run_native_host_stdio, should_run_native_host,
};
use lachanso_driver::updater::{check_for_update, download_and_launch_update, UpdateManifest};
use lachanso_driver::{spawn_protection_runtime, DriverEvent, OverlayPillAlert};
use pill_overlay::AlertOverlayPool;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray::{TrayAction, TrayController};
use tts::TtsSpeaker;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow, ShowWindow, SW_SHOW};

#[derive(Debug)]
enum UserEvent {
    Tray(TrayAction),
    Driver(DriverEvent),
    Ipc(String),
    AlertIpc(usize, String),
    AlertTick,
    UpdateState(serde_json::Value),
    UpdateExit,
}

fn resolve_assets_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let bundled = dir.join("assets");
            if bundled.join("semantic_model.bin").exists() {
                return bundled;
            }
        }
    }
    let rel = PathBuf::from("assets");
    if rel.join("semantic_model.bin").exists() {
        return rel;
    }
    PathBuf::from(r"D:\Workspace\AntiScamGuardWin\assets")
}

fn ensure_single_instance() -> bool {
    let name: Vec<u16> = "Local\\LaChanSoWinSingleInstance\0".encode_utf16().collect();
    unsafe {
        let handle = CreateMutexW(None, false, PCWSTR(name.as_ptr()));
        if handle.is_err() {
            return true;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let title: Vec<u16> = "Lá Chắn Số — Bảo vệ máy tính\0".encode_utf16().collect();
            if let Ok(hwnd) = FindWindowW(PCWSTR::null(), PCWSTR(title.as_ptr())) {
                if !hwnd.0.is_null() {
                    let _ = ShowWindow(hwnd, SW_SHOW);
                    let _ = SetForegroundWindow(hwnd);
                }
            }
            return false;
        }
    }
    true
}

fn run_self_check() -> i32 {
    let assets_dir = resolve_assets_dir();
    let model = match SemanticModel::load_from_dir(&assets_dir) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("SELF-CHECK FAILED: cannot load LCS1 from {}: {e}", assets_dir.display());
            return 1;
        }
    };

    let t0 = Instant::now();
    let res = evaluate(
        &EvaluateOptions {
            text: "Tối nay vào kèo nhà cái xanh chín nạp rút 1 phút".to_string(),
            semantic_only: true,
            ..Default::default()
        },
        Some(&model),
    );
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let safe_res = evaluate(
        &EvaluateOptions {
            url: "https://viettelstore.vn/dien-thoai".to_string(),
            text: "Viettel Store chinh hang".to_string(),
            ..Default::default()
        },
        Some(&model),
    );

    let exe = std::env::current_exe()
        .unwrap_or_else(|_| PathBuf::from(r"D:\Workspace\AntiScamGuardWin\dist\lachanso-win.exe"));
    let manifest_info = register_native_messaging_host(&exe, &[]);

    println!("=== LÁ CHẮN SỐ WINDOWS NATIVE SELF-CHECK ===");
    println!("Assets dir      : {}", assets_dir.display());
    println!("LCS1 vocab/dim  : {} tokens / {} dims", model.vocab_size(), model.dim());
    println!(
        "Vietnamese TTS  : {}",
        if tts::piper_available() { "Piper vi_VN ready" } else { "not configured" }
    );
    println!("Gambling score  : {}/100 ({}) in {:.2} ms", res.score, res.level_label, elapsed_ms);
    println!("Trusted domain  : viettelstore.vn -> {}/100 ({})", safe_res.score, safe_res.level);
    match manifest_info {
        Ok((path, ids)) => {
            println!("Native manifest : {}", path.display());
            println!("Discovered IDs  : {:?}", ids);
        }
        Err(e) => {
            eprintln!("SELF-CHECK FAILED: native host manifest error: {e}");
            return 1;
        }
    }

    for benign in [
        "Giỡn chứ ví dụ mà k bt xài skill đi",
        "Dương Sú",
        "họp đầu buổi sáng nhé",
        "hỗ trợ thui ạ. Vì đây là dự án của anh\n20:53",
    ] {
        let b_res = evaluate(
            &EvaluateOptions {
                text: benign.to_string(),
                semantic_only: true,
                ..Default::default()
            },
            Some(&model),
        );
        if b_res.score != 0 {
            eprintln!("SELF-CHECK FAILED: false positive on '{}': {}", benign, b_res.score);
            return 1;
        }
    }

    if res.score < 42 || safe_res.score != 0 {
        eprintln!("SELF-CHECK FAILED: unexpected detector thresholds");
        return 1;
    }
    println!("SELF-CHECK PASSED");
    0
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if should_run_native_host(&args) {
        let code = run_native_host_stdio();
        std::process::exit(code);
    }

    if args.iter().any(|a| a == "--self-check") {
        let code = run_self_check();
        std::process::exit(code);
    }

    let test_alert_mode = args.iter().any(|a| a == "--test-alert");

    if !test_alert_mode && !ensure_single_instance() {
        std::process::exit(0);
    }

    let assets_dir = resolve_assets_dir();
    let model = Arc::new(
        SemanticModel::load_from_dir(&assets_dir).expect("Failed to load semantic_model.bin"),
    );
    let state = Arc::new(Mutex::new(StateStore::load_or_default(
        StateStore::default_path(),
    )));

    if let Ok(exe) = std::env::current_exe() {
        let _ = register_native_messaging_host(&exe, &[]);
    }

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let mut tray = if !test_alert_mode {
        TrayController::new(compute_tray_status(&state), proxy.clone(), UserEvent::Tray).ok()
    } else {
        None
    };

    let mut flyout = FlyoutWindow::build(&event_loop, proxy.clone(), UserEvent::Ipc)
        .expect("Failed to create WebView2 flyout");
    let flyout_id = flyout.window_id();
    let mut alert_pool = AlertOverlayPool::build(&event_loop, proxy.clone(), UserEvent::AlertIpc)
        .expect("Failed to create WebView2 alert overlay pool");

    let tts = TtsSpeaker::spawn();
    let pending_update: Arc<Mutex<Option<UpdateManifest>>> = Arc::new(Mutex::new(None));

    let (driver_tx, driver_rx) = mpsc::channel::<DriverEvent>();
    let proxy_drv = proxy.clone();
    thread::Builder::new()
        .name("lachanso-drv-relay".to_string())
        .spawn(move || {
            while let Ok(ev) = driver_rx.recv() {
                let _ = proxy_drv.send_event(UserEvent::Driver(ev));
            }
        })
        .ok();

    let proxy_tick = proxy.clone();
    thread::Builder::new()
        .name("lachanso-alert-tick".to_string())
        .spawn(move || loop {
            thread::sleep(Duration::from_secs(1));
            if proxy_tick.send_event(UserEvent::AlertTick).is_err() {
                break;
            }
        })
        .ok();

    if !test_alert_mode {
        spawn_protection_runtime(Arc::clone(&state), Arc::clone(&model), driver_tx);
        flyout.show(&state);
    } else {
        alert_pool.show_transient(
            OverlayPillAlert {
                title: "Nguy hiểm cao — Cá độ / Vi phạm pháp luật".to_string(),
                score: 100,
                level: "high".to_string(),
                snippet: "Tối nay vào kèo nhà cái xanh chín https://may88.attorney/".to_string(),
                reasons: vec![
                    "Tên miền / đường dẫn chứa dấu hiệu trang cá độ hoặc cờ bạc trực tuyến".to_string(),
                    "AI ngữ nghĩa (Tầng 1B · BGE-M3) dự đoán 94% thuộc nhóm Cá độ / Vi phạm pháp luật".to_string(),
                ],
                anchor_rect: [520, 420, 900, 460],
                win_rect: [100, 80, 1400, 900],
                app_name: "Discord.exe".to_string(),
            },
            true,
        );
    }

    event_loop.run(move |event, elwt, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::NewEvents(StartCause::Init) => {}
            Event::WindowEvent {
                window_id,
                event: WindowEvent::CloseRequested,
                ..
            } if window_id == flyout_id => {
                flyout.hide();
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Focused(true),
                ..
            } if window_id == flyout_id => {
                flyout.on_focus_gained();
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Focused(false),
                ..
            } if window_id == flyout_id => {
                flyout.on_focus_lost();
            }
            Event::UserEvent(user_ev) => match user_ev {
                UserEvent::AlertTick => {
                    if !test_alert_mode && alert_pool.any_visible() {
                        alert_pool.dismiss_if_expired();
                    }
                }
                UserEvent::Tray(act) => match act {
                    TrayAction::OpenFlyout => {
                        flyout.show(&state);
                    }
                    TrayAction::ToggleFlyout => {
                        flyout.toggle(&state);
                    }
                    TrayAction::ToggleComputerProtection => {
                        {
                            let mut g = state.lock().unwrap();
                            g.data.computer_protection_enabled =
                                !g.data.computer_protection_enabled;
                            let _ = g.save();
                        }
                        if let Some(ref mut t) = tray {
                            t.set_status(compute_tray_status(&state));
                        }
                        if flyout.is_visible() {
                            flyout.push_state(&state);
                        }
                    }
                    TrayAction::OpenExtensionSection => {
                        flyout.switch_tab("pc");
                        flyout.show(&state);
                    }
                    TrayAction::Quit => {
                        *control_flow = ControlFlow::Exit;
                    }
                },
                UserEvent::Driver(ev) => {
                    match ev {
                        DriverEvent::OverlayAlert(alert) => {
                            let tts_on = { state.lock().unwrap().data.tts_enabled };
                            if tts_on && alert.level == "high" {
                                let clean_app = alert.app_name.strip_suffix(".exe").unwrap_or(&alert.app_name);
                                tts.speak(&format!(
                                    "Cảnh báo Lá Chắn Số trên {}: {}",
                                    clean_app, alert.title
                                ));
                            }
                            alert_pool.show_transient(alert, false);
                        }
                        DriverEvent::OverlaysSync {
                            alerts,
                            newly_flagged,
                        } => {
                            let tts_on = { state.lock().unwrap().data.tts_enabled };
                            if tts_on {
                                if let Some(first_high) =
                                    newly_flagged.iter().find(|a| a.level == "high")
                                {
                                    let clean_app = first_high
                                        .app_name
                                        .strip_suffix(".exe")
                                        .unwrap_or(&first_high.app_name);
                                    tts.speak(&format!(
                                        "Cảnh báo Lá Chắn Số trên {}: {}",
                                        clean_app, first_high.title
                                    ));
                                }
                            }
                            alert_pool.sync_alerts(alerts, elwt, &proxy, UserEvent::AlertIpc);
                        }
                        DriverEvent::OverlayHide => {
                            alert_pool.hide_all();
                        }
                        DriverEvent::SpeakText(text) => {
                            let tts_on = { state.lock().unwrap().data.tts_enabled };
                            if tts_on {
                                tts.speak(&text);
                            }
                        }
                        DriverEvent::AlertRecorded(_)
                        | DriverEvent::ExtensionStatusChanged
                        | DriverEvent::StateUpdated => {}
                    }
                    if let Some(ref mut t) = tray {
                        t.set_status(compute_tray_status(&state));
                    }
                    if flyout.is_visible() {
                        flyout.push_state(&state);
                    }
                }
                UserEvent::Ipc(body) => {
                    let tts_ref = tts.clone();
                    let outcome = flyout.handle_ipc(&body, &state, &model, move |msg| {
                        tts_ref.speak(msg);
                    });
                    if let Some(ref mut t) = tray {
                        t.set_status(compute_tray_status(&state));
                    }
                    match outcome {
                        IpcOutcome::Continue => {}
                        IpcOutcome::Quit => *control_flow = ControlFlow::Exit,
                        IpcOutcome::CheckUpdate => {
                            let proxy_u = proxy.clone();
                            let pending_u = Arc::clone(&pending_update);
                            thread::Builder::new()
                                .name("lachanso-upd-check".to_string())
                                .spawn(move || {
                                    let payload = match check_for_update(env!("CARGO_PKG_VERSION")) {
                                        Ok(Some(m)) => {
                                            let p = serde_json::json!({
                                                "status": "available",
                                                "version": m.version,
                                                "notes": m.notes,
                                            });
                                            *pending_u.lock().unwrap() = Some(m);
                                            p
                                        }
                                        Ok(None) => {
                                            *pending_u.lock().unwrap() = None;
                                            serde_json::json!({
                                                "status": "up_to_date",
                                                "message": format!("Bạn đang dùng phiên bản mới nhất (v{}).", env!("CARGO_PKG_VERSION")),
                                            })
                                        }
                                        Err(e) => serde_json::json!({
                                            "status": "error",
                                            "message": e,
                                        }),
                                    };
                                    let _ = proxy_u.send_event(UserEvent::UpdateState(payload));
                                })
                                .ok();
                        }
                        IpcOutcome::ApplyUpdate => {
                            let maybe_manifest = pending_update.lock().unwrap().clone();
                            let Some(manifest) = maybe_manifest else {
                                flyout.push_update_status(&serde_json::json!({
                                    "status": "error",
                                    "message": "Chưa có bản cập nhật mới — hãy bấm Kiểm tra cập nhật trước.",
                                }));
                                return;
                            };
                            let install_dir = std::env::current_exe()
                                .ok()
                                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                                .unwrap_or_else(|| PathBuf::from("."));
                            flyout.push_update_status(&serde_json::json!({
                                "status": "downloading",
                                "message": format!("Đang tải v{} và kiểm tra SHA-256...", manifest.version),
                            }));
                            let proxy_u = proxy.clone();
                            thread::Builder::new()
                                .name("lachanso-upd-apply".to_string())
                                .spawn(move || {
                                    match download_and_launch_update(&manifest, &install_dir) {
                                        Ok(_) => {
                                            let _ = proxy_u.send_event(UserEvent::UpdateExit);
                                        }
                                        Err(e) => {
                                            let _ = proxy_u.send_event(UserEvent::UpdateState(
                                                serde_json::json!({
                                                    "status": "error",
                                                    "message": e,
                                                }),
                                            ));
                                        }
                                    }
                                })
                                .ok();
                        }
                    }
                }
                UserEvent::UpdateState(payload) => {
                    flyout.push_update_status(&payload);
                }
                UserEvent::UpdateExit => {
                    *control_flow = ControlFlow::Exit;
                }
                UserEvent::AlertIpc(slot_idx, body) => {
                    let tts_ref = tts.clone();
                    alert_pool.handle_ipc(slot_idx, &body, move |msg| {
                        tts_ref.speak(msg);
                    });
                }
            },
            Event::MainEventsCleared => {
                if let Some(deadline) =
                    alert_pool.flush_pending_scroll(elwt, &proxy, UserEvent::AlertIpc)
                {
                    *control_flow = ControlFlow::WaitUntil(deadline);
                }
            }
            _ => {}
        }
    });
}
