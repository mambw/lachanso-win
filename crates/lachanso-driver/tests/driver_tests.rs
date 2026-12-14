use lachanso_driver::native_host::{is_valid_extension_id, should_run_native_host, NativeMessage};
use lachanso_driver::{is_discord_non_chat_title, is_same_preview_card, rects_overlap_significantly};
use lachanso_driver::uia_batch::is_benign_attachment_or_chrome;
use lachanso_driver::win_hooks::{classify_process, AppKind};

#[test]
fn driver_process_classification_and_native_host_args() {
    assert_eq!(classify_process("zalo.exe"), AppKind::NativeChat);
    assert_eq!(classify_process("discord.exe"), AppKind::NativeChat);
    assert_eq!(classify_process("discordptb.exe"), AppKind::NativeChat);
    assert_eq!(classify_process("slack.exe"), AppKind::NativeChat);
    assert_eq!(classify_process("viber.exe"), AppKind::NativeChat);
    assert_eq!(classify_process("messenger.exe"), AppKind::NativeChat);
    assert_eq!(classify_process("telegram.exe"), AppKind::NativeChat);
    assert_eq!(classify_process("whatsapp.exe"), AppKind::NativeChat);

    assert_eq!(classify_process("browser.exe"), AppKind::Browser);
    assert_eq!(classify_process("chrome.exe"), AppKind::Browser);
    assert_eq!(classify_process("msedge.exe"), AppKind::Browser);

    assert_eq!(classify_process("notepad.exe"), AppKind::Other);

    assert!(should_run_native_host(&[
        "lachanso-win.exe".to_string(),
        "--native-host".to_string(),
    ]));
    assert!(should_run_native_host(&[
        "lachanso-win.exe".to_string(),
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_string(),
    ]));
    assert!(!should_run_native_host(&["lachanso-win.exe".to_string()]));

    assert!(is_valid_extension_id("abcdefghijklmnopabcdefghijklmnop"));
    assert!(!is_valid_extension_id("short"));
    assert!(!is_valid_extension_id("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"));

    let parsed: NativeMessage =
        serde_json::from_str(r#"{"type":"HEARTBEAT","extensionId":"abcdefghijklmnopabcdefghijklmnop","whitelist":["example.com"],"at":123}"#)
            .expect("parse native heartbeat");
    match parsed {
        NativeMessage::Heartbeat {
            extension_id,
            whitelist,
            at,
        } => {
            assert_eq!(extension_id, "abcdefghijklmnopabcdefghijklmnop");
            assert_eq!(whitelist, vec!["example.com"]);
            assert_eq!(at, 123);
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // Discord bot & chrome labels must be ignored to avoid false alarms
    assert!(is_benign_attachment_or_chrome(
        "You have received an automatic warning. Reason: Automatic action carried out for posting links (1/1s).."
    ));
    assert!(is_benign_attachment_or_chrome("Báo Cáo Spam"));
    assert!(is_benign_attachment_or_chrome("Server Info"));
    assert!(!is_benign_attachment_or_chrome(
        "Tối nay vào kèo nhà cái xanh chín nạp rút 1 phút"
    ));

    // Nested UIA parent container vs inner leaf text node deduplication
    assert!(rects_overlap_significantly(
        [360, 815, 1180, 875],
        [415, 845, 580, 868]
    ));
    assert!(!rects_overlap_significantly(
        [415, 608, 460, 630],
        [415, 845, 580, 868]
    ));
    assert!(!rects_overlap_significantly(
        [415, 600, 520, 620],
        [415, 622, 520, 642]
    ));

    // Same link-preview card merging (URL + title below thumbnail, title + description)
    assert!(is_same_preview_card(
        [1502, 480, 1780, 502],
        "https://may88.attorney/",
        [1502, 718, 1890, 742],
        "May88 - Nhà Cái May88 Chuyên Cá Cược Bóng Đá, Soi..."
    ));
    assert!(is_same_preview_card(
        [1502, 718, 1890, 742],
        "May88 - Nhà Cái May88 Chuyên Cá Cược Bóng Đá, Soi...",
        [1502, 746, 1890, 796],
        "Tỷ lệ kèo cá cược. Soi kèo trực tuyến cùng nhiều dòng game HOT nhất"
    ));
    // Distinct right-aligned chat bubbles must remain separate alerts
    assert!(!is_same_preview_card(
        [1840, 380, 1905, 410],
        "Cá độ",
        [1795, 425, 1905, 455],
        "Chơi cá độ đi"
    ));

    // Skip Discord Friends / Online directory tabs, allow DM / channel titles
    assert!(is_discord_non_chat_title("Bạn bè - Discord"));
    assert!(is_discord_non_chat_title("Friends - Discord"));
    assert!(is_discord_non_chat_title("Discord"));
    assert!(!is_discord_non_chat_title("@Carl-bot - Discord"));
    assert!(!is_discord_non_chat_title("#chung - Discord"));

    let speak_msg: NativeMessage =
        serde_json::from_str(r#"{"type":"SPEAK_ALERT","text":"Cảnh báo thử nghiệm"}"#)
            .expect("parse speak alert");
    assert!(matches!(speak_msg, NativeMessage::SpeakAlert { .. }));
}
