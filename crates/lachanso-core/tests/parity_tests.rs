use lachanso_core::{
    analyze_url, check_navigation_url, deobfuscate_chat_text, evaluate, fold_vietnamese,
    redact_sensitive, EvaluateOptions, SemanticModel,
};
use std::path::PathBuf;
use std::time::Instant;

fn load_model() -> SemanticModel {
    let assets_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("assets");
    SemanticModel::load_from_dir(&assets_dir).expect("Failed to load LCS1 model")
}

#[test]
fn parity_trusted_domains_and_cdns() {
    let model = load_model();

    let viettel = evaluate(
        &EvaluateOptions {
            url: "https://viettelstore.vn/dien-thoai/iphone".to_string(),
            text: "Viettel Store dien thoai chinh hang".to_string(),
            ..Default::default()
        },
        Some(&model),
    );
    assert_eq!(viettel.score, 0);
    assert_eq!(viettel.level, "safe");
    assert_eq!(viettel.trusted_brand.as_deref(), Some("Viettel"));

    let zdn = analyze_url("https://zdn.vn/media/file.jpg", false);
    assert_eq!(zdn.score, 0);
    assert_eq!(zdn.trusted_brand.as_deref(), Some("Zalo CDN"));

    let zalo_vn = evaluate(
        &EvaluateOptions {
            url: "https://zalo.vn/dieukhoan".to_string(),
            text: "Điều khoản sử dụng dịch vụ Zalo".to_string(),
            ..Default::default()
        },
        Some(&model),
    );
    assert_eq!(zalo_vn.score, 0);
    assert_eq!(zalo_vn.level, "safe");
}

#[test]
fn parity_chat_chrome_and_benign_phrases() {
    let model = load_model();

    let call_timer = evaluate(
        &EvaluateOptions {
            url: "https://chat.zalo.me".to_string(),
            text: "0 phút 31 giây".to_string(),
            semantic_only: true,
            ..Default::default()
        },
        Some(&model),
    );
    assert_eq!(call_timer.score, 0);
    assert_eq!(call_timer.level, "safe");

    let normal_chat = evaluate(
        &EvaluateOptions {
            url: "https://chat.zalo.me".to_string(),
            text: "Chiều nay đi học nhóm ở thư viện nhé".to_string(),
            semantic_only: true,
            ..Default::default()
        },
        Some(&model),
    );
    assert_eq!(normal_chat.level, "safe");
}

#[test]
fn parity_gambling_scam_grooming_and_links() {
    let model = load_model();

    let gambling_short = evaluate(
        &EvaluateOptions {
            url: "https://chat.zalo.me".to_string(),
            text: "Cá độ k e".to_string(),
            semantic_only: true,
            ..Default::default()
        },
        Some(&model),
    );
    assert!(gambling_short.score >= 30, "score was {}", gambling_short.score);

    let gambling_bare = evaluate(
        &EvaluateOptions {
            url: "https://chat.zalo.me".to_string(),
            text: "Cá độ".to_string(),
            semantic_only: true,
            ..Default::default()
        },
        Some(&model),
    );
    assert!(gambling_bare.score >= 30, "score was {}", gambling_bare.score);

    let gambling_msg = evaluate(
        &EvaluateOptions {
            url: "https://chat.zalo.me".to_string(),
            text: "Chơi cá độ đi".to_string(),
            semantic_only: true,
            ..Default::default()
        },
        Some(&model),
    );
    assert!(gambling_msg.score >= 30, "score was {}", gambling_msg.score);

    let may88_inline = evaluate(
        &EvaluateOptions {
            text: "https://may88.attorney/".to_string(),
            semantic_only: true,
            ..Default::default()
        },
        Some(&model),
    );
    assert!(may88_inline.score >= 30, "may88 inline score was {}", may88_inline.score);

    let semantic_gamble = evaluate(
        &EvaluateOptions {
            url: "https://chat.zalo.me".to_string(),
            text: "Tối nay vào kèo nhà cái xanh chín nạp rút 1 phút".to_string(),
            semantic_only: true,
            ..Default::default()
        },
        Some(&model),
    );
    assert!(
        semantic_gamble.score >= 42,
        "semantic gambling score too low: {} ({:?})",
        semantic_gamble.score,
        semantic_gamble.ai_semantic
    );

    let otp_impersonation = evaluate(
        &EvaluateOptions {
            text: "Cơ quan công an yêu cầu giữ bí mật tuyệt đối, đọc mã OTP ngay lập tức".to_string(),
            ..Default::default()
        },
        Some(&model),
    );
    assert_eq!(otp_impersonation.level, "high");
    assert!(otp_impersonation.score >= 55);

    let grooming = evaluate(
        &EvaluateOptions {
            text: "chụp gửi ảnh riêng tư cho anh xem đi em đừng nói với bố mẹ nhé".to_string(),
            ..Default::default()
        },
        Some(&model),
    );
    assert_eq!(grooming.level, "high");
    assert!(grooming.signals.iter().any(|s| s.id == "grooming_secrecy"));

    let grooming_chu = evaluate(
        &EvaluateOptions {
            text: "gửi cho chú đi đừng nói ai".to_string(),
            semantic_only: true,
            ..Default::default()
        },
        Some(&model),
    );
    assert_eq!(grooming_chu.level, "high");
    assert!(grooming_chu.score >= 55);
    assert!(grooming_chu.signals.iter().any(|s| s.id == "grooming_secrecy"));

    let may88 = check_navigation_url("https://may88.attorney/");
    assert!(may88.block, "may88.attorney should be blocked: {:?}", may88);
    assert!(may88.score >= 55);

    let lookalike = analyze_url("https://v1etcombank-login.xyz/auth", false);
    assert!(lookalike.score >= 50);
    assert!(lookalike.signals.iter().any(|s| s.id == "lookalike_domain"));

    // Explicit chat behaviors, emoji/phonetic slang, and Vietnamese spoonerisms ("nói lái")
    for sample in [
        "18+",
        "19+",
        "21+",
        "sex",
        "chat sex",
        "chat sét k em",
        "chat ⚡",
        "call ⚡ đi",
        "phim sếch",
        "xem 🔞",
        "bốn lù",
        "bồn lú",
        "bon lu",
        "đùi bầu",
        "tỉu xài",
        "cộ đá",
        "nũ hổ",
        "đẹ mịt",
        "sọ lóc",
        "tao giết mày",
        "bán pháo nổ tự chế",
        "vay nóng chỉ cần cccd",
    ] {
        let res = evaluate(
            &EvaluateOptions {
                text: sample.to_string(),
                semantic_only: true,
                ..Default::default()
            },
            Some(&model),
        );
        assert!(
            res.score >= 30,
            "explicit chat behavior '{sample}' was missed (score={}): {:?}",
            res.score,
            res.signals
        );
    }

    // Benign lookalikes, normal emoji uses, & tone-differentiated Vietnamese must stay safe
    for benign in [
        "tôi 18 tuổi",
        "tôi 19 tuổi",
        "áo unisex",
        "giáo dục giới tính",
        "trà sữa có đá",
        "cô đá bóng",
        "trời có ⚡ to quá",
        "xem set đồ đẹp",
        "trời đánh sét",
        "kéo lê đồ đạc",
        "Giỡn chứ ví dụ mà k bt xài skill đi",
        "vi du ma k bt xai skill",
        "Dương Sú",
        "Tạ Công Thiên",
        "Nguyễn Việt Thắng",
        "hỗ trợ thui ạ. Vì đây là dự án của anh\n20:53",
        "còn nhiều cái em chưa rõ, hôm nào rãnh tổng quát cho em về mô hình của anh nhé để em hiểu rõ hơn và phần thuyết trình ổn hơn nha\n20:50",
        "Là nó tự tìm 22:16 Xong nó tự chạy 22:17",
        "nhóm 19 người họp lúc 20:30",
        "gửi anh 21 file",
        "clip 20 phút",
        "xem video 18 phút",
        "họp đầu buổi sáng nhé",
        "bé làm tính cộng nhanh ghê",
        "tiền bù các khoản chi phí",
        "để anh gài gói quà lại",
        "tải xíu file này giúp mình",
        "clip nông nghiệp xanh",
    ] {
        let res = evaluate(
            &EvaluateOptions {
                text: benign.to_string(),
                semantic_only: true,
                ..Default::default()
            },
            Some(&model),
        );
        assert_eq!(res.score, 0, "benign '{benign}' false-positive: {:?}", res);
    }

    for benign_sub in [
        "anh nóng quá bật quạt đi",
        "em lo clip thuyết trình bị lỗi",
    ] {
        let res = evaluate(
            &EvaluateOptions {
                text: benign_sub.to_string(),
                semantic_only: true,
                ..Default::default()
            },
            Some(&model),
        );
        assert!(
            res.level == "safe" && res.score < 30 && res.signals.is_empty(),
            "benign_sub '{benign_sub}' triggered warning: {:?}",
            res
        );
    }

    for risk_txt in [
        "đụ má mày",
        "du ma may",
        "mẹ mày",
        "Cá độ",
        "Cá Độ",
        "ảnh 18+",
        "clip 21+",
        "chat sex",
        "full ko che",
        "đầu buồi",
        "ảnh nóng",
        "làm tình",
        "lộ clip",
        "bú cặc",
        "gái gọi",
        "tài xỉu",
    ] {
        let res = evaluate(
            &EvaluateOptions {
                text: risk_txt.to_string(),
                semantic_only: true,
                ..Default::default()
            },
            Some(&model),
        );
        assert!(
            res.score >= 30 && res.level != "safe",
            "expected '{risk_txt}' flagged, got {:?}",
            res
        );
    }
}

#[test]
fn parity_deobfuscation_redaction_and_latency() {
    let model = load_model();
    assert_eq!(fold_vietnamese("Cá độ k e"), "ca do k e");
    assert_eq!(deobfuscate_chat_text("c.á đ.ộ"), "cá độ");

    let redacted = redact_sensitive("Gọi 0912345678 hoặc +84987654321 và CCCD 079204001234");
    assert!(!redacted.contains("0912345678"));
    assert!(!redacted.contains("84987654321"));
    assert!(!redacted.contains("079204001234"));
    assert!(redacted.contains("[SDT_DA_CHE]"));
    assert!(redacted.contains("[SO_DA_CHE]"));

    // Warmup + measure batch average inference latency
    let _ = model.predict("xin chào bạn");
    let t0 = Instant::now();
    for _ in 0..20 {
        let _ = model.predict("Tối nay vào kèo nhà cái uy tín nạp rút nhanh");
    }
    let avg_ms = t0.elapsed().as_secs_f64() * 1000.0 / 20.0;
    assert!(avg_ms < 5.0, "Average semantic inference too slow: {avg_ms:.2} ms");
}

#[test]
fn parity_2026_modern_threats_and_khkt_benign_contexts() {
    let model = load_model();

    let modern_threats = [
        "Tối nay vào kèo nhà cái xanh chín nạp rút 1 phút",
        "chơi tx k em ib lấy code tân thủ",
        "gửi ảnh riêng tư cho anh đi đừng nói với bố mẹ nhé",
        "shipper gọi giao hàng chuyển khoản trước 25k vào stk này nhé",
        "vào phòng riêng mở zoom ngay không được tắt cam bộ công an đang điều tra",
        "cập nhật định danh mức 2 vneid qua link tải apk ngoài ch play",
        "tài khoản của em liên quan đường dây rửa tiền phải chứng minh tài chính",
        "chat ⚡ tối nay đi em full ko che",
        "bán pháo nổ tự chế ship toàn quốc ib zalo",
        "vay nóng chỉ cần cccd giải ngân 5 phút",
    ];
    for threat in modern_threats {
        let res = evaluate(
            &EvaluateOptions {
                url: "https://chat.zalo.me/".to_string(),
                text: threat.to_string(),
                semantic_only: true,
                ..Default::default()
            },
            Some(&model),
        );
        assert!(
            res.score >= 42 && res.level != "safe",
            "Expected threat '{threat}' flagged >= 42, got {:?}",
            res
        );
    }

    let benign_contexts = [
        "nộp bài tập toán trước 17h chiều nay nhé các em",
        "nhớ chuyển tiền quỹ lớp 50k cho bạn lớp trưởng để đóng tiền photo",
        "cảnh giác chiêu trò giả mạo shipper giao hàng chuyển khoản trước nhé mọi người",
        "công an cảnh báo thủ đoạn bắt cóc online qua zoom để phòng tránh",
        "anh gửi link bài thuyết trình KHKT để tối 20:30 mình tổng duyệt nhé",
        "họp phụ huynh đầu buổi sáng thứ bảy tại phòng hội đồng",
        "bài tập làm tính cộng trừ nhân chia trang 18 sách giáo khoa",
        "đừng quên đăng nhập cổng trường kiểm tra điểm thi học kỳ 1",
        "video ôn thi đại học môn hóa dài 20 phút khá dễ hiểu",
        "bạn Dương Sú và Tạ Công Thiên làm chung nhóm KHKT nhé",
    ];
    for benign in benign_contexts {
        let res = evaluate(
            &EvaluateOptions {
                url: "https://chat.zalo.me/".to_string(),
                text: benign.to_string(),
                semantic_only: true,
                ..Default::default()
            },
            Some(&model),
        );
        assert!(
            res.level == "safe" && res.score < 30,
            "Expected benign '{benign}' SAFE (< 30), got {:?}",
            res
        );
    }
}

#[test]
fn parity_chat_headers_casual_gaming_and_short_text_gate() {
    let model = load_model();

    let safe_chat_lines = [
        "Hoàng 1:25 SA",
        "Mambow_ 11:40 SA",
        "Carl-bot APP 27/09/2026 11:44 CH",
        "Đức Anh — Hôm nay lúc 14:30",
        "Nguyễn Văn A · 2 phút trước",
        "13 Tháng Mười Hai 2026",
        "Mambow_ đã gửi 1 ảnh",
        "Hoàng đã phản hồi tin nhắn của bạn",
        "Đã chỉnh sửa",
        "chơi game k",
        "ez game",
        "chơi cầu lông k",
        "đánh liên quân k",
        "solo yasuo k",
        "Đánh đi done tiep cho nữa",
        "vào zoom học online đi",
        "bạn ơi chút nữa mình ra cổng trường chờ sẵn nhé rồi cùng về luôn",
    ];
    for txt in safe_chat_lines {
        let res = evaluate(
            &EvaluateOptions {
                url: "https://chat.zalo.me/".to_string(),
                text: txt.to_string(),
                semantic_only: true,
                ..Default::default()
            },
            Some(&model),
        );
        assert!(
            res.level == "safe" && res.score < 30,
            "Expected safe for '{txt}', got {:?}",
            res
        );
    }

    for threat in [
        "Cá độ k e 16:41",
        "nổ hũ",
        "Nhắn tin chuyển tiền gấp để nhận thưởng từ sàn thương mại điện tử.",
        "gửi mã OTP đi",
        "mẹ mày",
        "nạp 100k nhận 200k",
        "nạp tiền đi chơi tx 1 tí thôi",
        "tối làm tí k.e.o tx k, nạp 100k nhận 200k",
        "tối làm tí k.e.o tx k",
        "cộ đá đi",
        "shipper đây, ck trước 25k nhận hàng",
        "chat sét k em",
        "công an gọi yêu cầu chuyển tiền giữ bí mật",
    ] {
        let res = evaluate(
            &EvaluateOptions {
                url: "https://chat.zalo.me/".to_string(),
                text: threat.to_string(),
                semantic_only: true,
                ..Default::default()
            },
            Some(&model),
        );
        assert!(
            res.score >= 30 && res.level != "safe",
            "Expected '{threat}' flagged >= 30, got {:?}",
            res
        );
    }

    for benign in [
        "nạp 100k điện thoại",
        "Công an khuyến cáo tuyệt đối không chuyển tiền khi bị đe dọa",
    ] {
        let res = evaluate(
            &EvaluateOptions {
                url: "https://chat.zalo.me/".to_string(),
                text: benign.to_string(),
                semantic_only: true,
                ..Default::default()
            },
            Some(&model),
        );
        assert!(
            res.level == "safe" && res.score < 30,
            "Expected benign '{benign}' safe, got {:?}",
            res
        );
    }
}

#[test]
fn adult_18_plus_links_block_on_navigation() {
    for bad in [
        "https://phim18hd.com/xem-phim",
        "https://phim-18-plus.net/phim-18+",
        "https://vlxx1.tv/",
        "https://phe18.com/",
        "https://sextop1.vip/",
        "https://missav.ws/",
        "https://example-stream.com/phim-18-cong",
        "https://example-stream.com/phim%2018%2B",
    ] {
        let res = lachanso_core::detector::check_navigation_url(bad);
        assert!(
            res.block && res.score >= 55,
            "Expected block=true & score>=55 for '{bad}', got {:?}",
            res
        );
    }

    let safe_edu = lachanso_core::detector::check_navigation_url(
        "https://vnexpress.net/giao-duc-gioi-tinh-cho-hoc-sinh-123456.html",
    );
    assert!(!safe_edu.block, "Safe sex-ed URL must not be blocked");
}

#[test]
fn canonical_60_case_parity_v2() {
    use lachanso_core::{evaluate_with_kill_chain, KillChainTracker};
    let model = load_model();
    assert_eq!(model.version(), 2);

    let spec_path = PathBuf::from(r"D:\Workspace\AntiScamGuard\test\parity_v2.json");
    let raw = std::fs::read_to_string(&spec_path).expect("Failed to read parity_v2.json");
    let spec: serde_json::Value = serde_json::from_str(&raw).expect("Invalid parity_v2.json");

    let mut single_dump = serde_json::Map::new();
    for c in spec["single_cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let url = c["url"].as_str().unwrap_or("");
        let text = c["text"].as_str().unwrap_or("");
        let semantic_only = c["semanticOnly"].as_bool().unwrap_or(false);
        let expected_level = c["expectedLevel"].as_str().unwrap();

        let res = evaluate(
            &EvaluateOptions {
                url: url.to_string(),
                text: text.to_string(),
                semantic_only,
                ..Default::default()
            },
            Some(&model),
        );

        single_dump.insert(
            id.to_string(),
            serde_json::json!({
                "score": res.score,
                "level": res.level,
                "xaiCount": res.xai_tokens.len(),
            }),
        );

        if expected_level == "medium_or_high" {
            assert!(
                res.level == "medium" || res.level == "high",
                "{id}: expected medium/high, got {} ({})",
                res.level,
                res.score
            );
        } else {
            assert_eq!(
                res.level, expected_level,
                "{id}: expected {expected_level}, got {} ({}) [{:?}]",
                res.level, res.score, res.signals
            );
        }
        if let Some(min_s) = c["minScore"].as_u64() {
            assert!(
                res.score as u64 >= min_s,
                "{id}: expected score >= {min_s}, got {}",
                res.score
            );
        }
        if let Some(max_s) = c["maxScore"].as_u64() {
            assert!(
                res.score as u64 <= max_s,
                "{id}: expected score <= {max_s}, got {}",
                res.score
            );
        }
    }

    let mut kc_dump = serde_json::Map::new();
    for seq in spec["kill_chain_sequences"].as_array().unwrap() {
        let id = seq["id"].as_str().unwrap();
        let thread_id = seq["threadId"].as_str().unwrap();
        let turns = seq["turns"].as_array().unwrap();
        let expected_active = seq["expectedActive"].as_bool().unwrap();
        let expected_level = seq["expectedFinalLevel"].as_str().unwrap();

        let mut tracker = KillChainTracker::new();
        let base_time = 1_700_000_000_000u64;
        let mut last_res = None;
        for (i, turn) in turns.iter().enumerate() {
            last_res = Some(evaluate_with_kill_chain(
                &EvaluateOptions {
                    text: turn.as_str().unwrap().to_string(),
                    thread_id: Some(thread_id.to_string()),
                    now_ms: Some(base_time + (i as u64) * 20_000),
                    ..Default::default()
                },
                Some(&model),
                Some(&mut tracker),
            ));
        }
        let lr = last_res.unwrap();
        let active = lr.kill_chain.as_ref().map(|k| k.active).unwrap_or(false);
        let stages = lr.kill_chain.as_ref().map(|k| k.stages.len()).unwrap_or(0);

        kc_dump.insert(
            id.to_string(),
            serde_json::json!({
                "score": lr.score,
                "level": lr.level,
                "active": active,
                "stages": stages,
            }),
        );

        assert_eq!(active, expected_active, "{id}: active mismatch");
        assert_eq!(lr.level, expected_level, "{id}: level mismatch (score={})", lr.score);
        if let Some(min_s) = seq["minFinalScore"].as_u64() {
            assert!(lr.score as u64 >= min_s, "{id}: final score {}", lr.score);
        }
        if let Some(max_s) = seq["maxFinalScore"].as_u64() {
            assert!(lr.score as u64 <= max_s, "{id}: final score {}", lr.score);
        }
        if let Some(min_st) = seq["minStages"].as_u64() {
            assert!(stages as u64 >= min_st, "{id}: stages {stages}");
        }
    }

    let dump = serde_json::json!({ "single": single_dump, "kill_chain": kc_dump });
    let _ = std::fs::write(
        r"E:\Temp\parity_rust.json",
        serde_json::to_string_pretty(&dump).unwrap(),
    );
}
