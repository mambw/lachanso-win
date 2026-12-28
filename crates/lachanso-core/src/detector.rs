use crate::kill_chain::{KillChainState, KillChainTracker};
use crate::semantic_ai::{SemanticModel, SemanticPrediction, TokenAttribution};
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use unicode_normalization::UnicodeNormalization;
use url::Url;

#[derive(Clone, Debug)]
pub struct TrustedBrand {
    pub name: &'static str,
    pub domains: &'static [&'static str],
    pub ugc: bool,
    pub search_engine: bool,
    pub spoof_target: bool,
    pub is_official_suffix: bool,
}

pub static TRUSTED_BRANDS: Lazy<Vec<TrustedBrand>> = Lazy::new(|| {
    vec![
        TrustedBrand {
            name: "Vietcombank",
            domains: &["vietcombank.com.vn", "vcbdigibank.vietcombank.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "BIDV",
            domains: &["bidv.com.vn", "smartbanking.bidv.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Techcombank",
            domains: &["techcombank.com", "techcombank.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "MB Bank",
            domains: &["mbbank.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Agribank",
            domains: &["agribank.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "VietinBank",
            domains: &["vietinbank.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "ACB",
            domains: &["acb.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "VPBank",
            domains: &["vpbank.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "TPBank",
            domains: &["tpb.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "MoMo",
            domains: &["momo.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Zalo",
            domains: &["zalo.me", "chat.zalo.me", "id.zalo.me"],
            ugc: true,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Zalo CDN",
            domains: &["zdn.vn", "zadn.vn", "zaloapp.com", "zalo.vn", "zalo.cloud"],
            ugc: false,
            search_engine: false,
            spoof_target: false,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Facebook",
            domains: &["facebook.com", "fb.com"],
            ugc: true,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Messenger",
            domains: &["messenger.com"],
            ugc: true,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Telegram Web",
            domains: &["web.telegram.org"],
            ugc: true,
            search_engine: false,
            spoof_target: false,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Google Tìm kiếm",
            domains: &["google.com", "google.com.vn"],
            ugc: false,
            search_engine: true,
            spoof_target: false,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Google Services",
            domains: &[
                "accounts.google.com",
                "myaccount.google.com",
                "mail.google.com",
                "docs.google.com",
                "drive.google.com",
                "calendar.google.com",
                "classroom.google.com",
                "meet.google.com",
                "gemini.google.com",
                "play.google.com",
                "photos.google.com",
                "translate.google.com",
            ],
            ugc: false,
            search_engine: false,
            spoof_target: false,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Cốc Cốc",
            domains: &["coccoc.com"],
            ugc: false,
            search_engine: true,
            spoof_target: false,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Bing",
            domains: &["bing.com"],
            ugc: false,
            search_engine: true,
            spoof_target: false,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "DuckDuckGo",
            domains: &["duckduckgo.com"],
            ugc: false,
            search_engine: true,
            spoof_target: false,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Yahoo Tìm kiếm",
            domains: &["search.yahoo.com"],
            ugc: false,
            search_engine: true,
            spoof_target: false,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Shopee",
            domains: &["shopee.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Dịch vụ công Quốc gia",
            domains: &["dichvucong.gov.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Bộ Công an",
            domains: &["bocongan.gov.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Chính phủ",
            domains: &["chinhphu.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Bộ GD&ĐT",
            domains: &["moet.gov.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "VNeID",
            domains: &["vneid.gov.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Tổng cục Thuế",
            domains: &["gdt.gov.vn", "thuedientu.gdt.gov.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "BHXH Việt Nam",
            domains: &["baohiemxahoi.gov.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "EVN Điện lực",
            domains: &["evn.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "ZaloPay",
            domains: &["zalopay.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Viettel",
            domains: &[
                "viettel.vn",
                "vietteltelecom.vn",
                "viettelstore.vn",
                "viettelpost.vn",
                "viettelmoney.vn",
                "viettelpay.vn",
                "viettelidc.com.vn",
            ],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "VNPT",
            domains: &["vnpt.com.vn", "vnpt.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "MobiFone",
            domains: &["mobifone.vn", "mobifone.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Sacombank",
            domains: &["sacombank.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "SHB",
            domains: &["shb.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "VIB",
            domains: &["vib.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "MSB",
            domains: &["msb.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "OCB",
            domains: &["ocb.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "HDBank",
            domains: &["hdbank.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "VNPAY",
            domains: &["vnpay.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Nền tảng Công nghệ & Thương mại chính thống",
            domains: &[
                "youtube.com",
                "youtu.be",
                "tiktok.com",
                "instagram.com",
                "github.com",
                "apple.com",
                "icloud.com",
                "microsoft.com",
                "live.com",
                "outlook.com",
                "office.com",
                "chatgpt.com",
                "openai.com",
                "claude.ai",
                "canva.com",
                "notion.so",
                "figma.com",
                "stackoverflow.com",
                "yahoo.com",
                "tiki.vn",
                "lazada.vn",
                "thegioididong.com",
                "dienmayxanh.com",
                "fptshop.com.vn",
                "cellphones.com.vn",
                "hoanghamobile.com",
                "grab.com",
            ],
            ugc: false,
            search_engine: false,
            spoof_target: false,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "VnExpress",
            domains: &["vnexpress.net"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Tuổi Trẻ",
            domains: &["tuoitre.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Thanh Niên",
            domains: &["thanhnien.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Dân Trí",
            domains: &["dantri.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "VTV",
            domains: &["vtv.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Báo Chính phủ",
            domains: &["baochinhphu.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Công an nhân dân",
            domains: &["cand.com.vn"],
            ugc: false,
            search_engine: false,
            spoof_target: true,
            is_official_suffix: false,
        },
        TrustedBrand {
            name: "Báo chí & Bách khoa chính thống",
            domains: &[
                "vietnamnet.vn",
                "sggp.org.vn",
                "laodong.vn",
                "vietnamplus.vn",
                "nhandan.vn",
                "qdnd.vn",
                "tienphong.vn",
                "nld.com.vn",
                "kenh14.vn",
                "soha.vn",
                "cafef.vn",
                "znews.vn",
                "24h.com.vn",
                "baomoi.com",
                "baovephapluat.vn",
                "plo.vn",
                "congan.com.vn",
                "baophapluat.vn",
                "vov.vn",
                "vtcnews.vn",
                "anninhthudo.vn",
                "tapchitoaan.vn",
                "baotintuc.vn",
                "suckhoedoisong.vn",
                "nguoiduatin.vn",
                "danviet.vn",
                "congly.vn",
                "baodautu.vn",
                "kienthuc.net.vn",
                "wikipedia.org",
                "wiktionary.org",
            ],
            ugc: false,
            search_engine: false,
            spoof_target: false,
            is_official_suffix: false,
        },
    ]
});

static RISKY_TLDS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "vip", "icu", "buzz", "work",
        "monster", "cam", "lol", "bet", "win", "club",
    ]
    .into_iter()
    .collect()
});

static ADULT_TLDS: Lazy<HashSet<&'static str>> =
    Lazy::new(|| ["xxx", "porn", "sex", "adult", "sexy", "tube", "webcam"].into_iter().collect());

static SHORTENER_HOSTS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "rebrand.ly",
        "rb.gy",
        "shorturl.at",
        "is.gd",
    ]
    .into_iter()
    .collect()
});

static VALID_TLDS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "com", "vn", "net", "org", "gov", "edu", "io", "co", "me", "xyz", "top", "site", "click",
        "vip", "bet", "win", "club", "asia", "online", "store", "shop", "app", "dev", "ai", "gg",
        "tv", "cc", "info", "biz", "pro", "live", "fun", "icu", "work", "link", "xxx", "sex",
        "porn", "adult", "attorney", "uk", "us", "jp", "kr", "cn", "de", "fr", "au", "ca", "sg",
        "in", "ru", "to", "ly", "be", "gl", "at", "gd", "gy", "tk", "ml", "ga", "cf", "gq", "tech",
        "cloud", "space", "today", "world", "news", "page", "blog", "mobi", "name", "tel", "mil",
        "int", "id", "my", "th", "ph", "tw", "hk", "eu", "ch", "nl", "se", "no", "es", "it", "br",
        "mx", "za", "nz", "pl", "cz", "fi", "dk", "ie", "pt", "gr", "tr", "ua", "ro", "hu", "sk",
        "bg", "la", "kh",
    ]
    .into_iter()
    .collect()
});

pub struct BehaviorGroup {
    pub id: &'static str,
    pub label: &'static str,
    pub weight: u32,
    pub patterns: &'static [&'static str],
}

pub static BEHAVIOR_GROUPS: Lazy<Vec<BehaviorGroup>> = Lazy::new(|| {
    vec![
        BehaviorGroup {
            id: "impersonation",
            label: "Mạo danh cơ quan quyền lực / ngân hàng",
            weight: 28,
            patterns: &[
                "co quan cong an", "vien kiem sat", "toa an nhan dan", "bo cong an",
                "cong an kinh te", "doi hinh su", "lenh bat", "lenh truy na",
                "khoi to bi can", "phong chong ma tuy", "rua tien", "tai khoan bi khoa",
                "dinh chi tai khoan", "xac minh vneid", "canh bao bao mat ngan hang", "tong dai vien",
                "cong an phuong", "can bo dieu tra", "cuc an ninh", "giay trieu tap",
                "trieu tap khan", "dinh chi sim", "khoa sim 2 chieu", "bien ban vi pham",
                "su co tai khoan", "xac thuc sinh trac",
                "gia danh shipper", "goi hoi vien", "huy goi hoi vien", "cat dien sau", "no cuoc dien",
                "phat nguoi", "hoan thue", "cap nhat vneid", "cai dat ung dung vneid", "cai file apk",
                "account has been suspended", "account is suspended", "account will be locked",
                "police cybercrime", "verify your account", "bank support", "tax office", "customs notice",
                "microsoft security warning", "apple id", "paypal account is limited",
            ],
        },
        BehaviorGroup {
            id: "isolation",
            label: "Cô lập nạn nhân — dấu hiệu bẫy \"bắt cóc online\" / cô lập học đường",
            weight: 35,
            patterns: &[
                "tuyet doi giu bi mat", "giu bi mat", "khong duoc noi voi ai",
                "khong bao gia dinh", "khong noi voi bo me", "cam noi voi thay co",
                "ra nha nghi", "thue khach san mot minh", "tat dien thoai",
                "ngat lien lac", "quay video tu troi", "khong duoc cup may",
                "dung noi ai", "dung ke ai", "dung cho bo me biet", "khong bao ai",
                "o mot minh", "giu kin chuyen nay", "vao phong rieng", "tat chuong dien thoai",
                "khong ai them choi voi may", "ca lop tay chay", "tay chay no di", "dung choi voi no",
                "xoa het lich su tin nhan", "xoa tin nhan di", "chuyen sang telegram",
                "qua telegram noi chuyen", "tat dinh vi", "rut sim ra", "dung nghe may bo me",
                "khong duoc bao cong an", "cam ke voi ai", "dung he lo", "tiet lo cho phu huynh", "im lang giu kin",
                "keep this secret", "keep this strictly secret", "do not tell your parents",
                "dont tell your parents", "stay alone in a hotel", "do not speak to anyone",
            ],
        },
        BehaviorGroup {
            id: "urgency",
            label: "Thúc ép thời gian khẩn cấp",
            weight: 20,
            patterns: &[
                "trong 30 phut", "trong 15 phut", "ngay lap tuc", "khan cap",
                "qua han se bi", "truy to ngay", "het han hom nay", "xu ly gap", "truoc 17h",
                "chuyen lien", "chuyen gap", "lam lien", "lam gap", "het han ngay",
                "sau 15 phut", "keo muon",
                "within 15 minutes", "within 30 minutes", "act immediately", "verify immediately",
                "final warning", "limited time offer", "will be deleted today",
            ],
        },
        BehaviorGroup {
            id: "credential_or_money",
            label: "Yêu cầu OTP, mật khẩu, CCCD hoặc chuyển tiền",
            weight: 25,
            patterns: &[
                "chuyen tien chung minh", "chung minh vo toi", "chung minh trong sach",
                "tien bao lanh", "ma otp", "nhap mat khau", "chup cccd", "2 mat cccd",
                "thong tin the ngan hang", "dong phi nhan hoc bong", "nop phi ho so",
                "phi coc giu cho", "nap tien lam nhiem vu", "viec nhe luong cao", "hoa hong moi don",
                "gui otp", "doc otp", "doc ma otp", "nhap otp", "chuyen truoc", "gui stk",
                "ban stk", "stk nhan tien", "phi xac minh", "nap truoc", "chuyen khoan gap",
                "nop tien ngay", "hoan tien gap",
                "tru tu dong hang thang", "chuyen nham tai khoan", "dat don hoan tien",
                "lam nhiem vu tiktok", "lam nhiem vu shopee", "nap tien mo khoa", "cam ket lai suat", "chuyen gap tien vien phi",
                "chuyen tien ky quy", "dien mat khau", "dien thong tin the", "nhap thong tin the", "truy cap link nay",
                "enter your otp", "send your 6-digit otp", "6-digit otp", "bank card details",
                "wire transfer", "transfer funds", "prepay", "processing fee", "redelivery fee",
                "credit card number and cvv", "usdt daily", "deposit 50 usdt", "pay clearance tax",
            ],
        },
        BehaviorGroup {
            id: "gambling_illegal",
            label: "Dụ dỗ cá độ, cờ bạc hoặc tiếp tay vi phạm pháp luật",
            weight: 42,
            patterns: &[
                "tai xiu", "no hu", "soi keo", "keo nha cai", "ca do", "ca do bong da",
                "ca cuoc", "ca cuoc the thao", "danh bac", "xoc dia online", "lo de truc tuyen", "game bai doi thuong",
                "sanh casino", "code tan thu", "ho lenh baccarat", "cho thue tai khoan ngan hang",
                "ban tai khoan ngan hang", "mua tai khoan ngan hang", "mo ho tai khoan ngan hang", "ban sim chinh chu",
                "cho thue the atm", "cho muon the atm", "pod chill", "thuoc la dien tu", "keo ngu",
                "nha cai", "nha cai uy tin", "trang ca do", "trang ca cuoc", "ty le keo", "keo bong da",
                "cuoc bong da", "xanh chin", "nap rut", "tang cuoc", "hoan tra cuoc", "da ga truc tiep",
                "da ga thomo", "ban ca doi thuong", "danh bai doi thuong", "cong game doi thuong",
                "app ca do", "web ca do", "vao keo", "chot keo", "keo thom", "keo chau a",
                "keo rung", "keo xien", "danh de", "lo de", "soi cau", "tai xiu md5", "chap nua trai", "xuong xac", "keo goc",
                "ban lai tai khoan", "muon sim dien thoai", "cho ben minh muon sim",
                "ban ca", "da ga", "xoc dia", "danh bai", "game bai", "no hu doi thuong", "link tai game",
                "online casino", "sportsbook", "free bonus bet", "football betting", "fixed match betting",
                "rent out your unused bank account", "fast cash loan online", "no collateral",
                "kubet", "8xbet", "jun88", "hi88", "new88", "shbet", "f8bet", "789bet",
                "fb88", "fun88", "sunwin", "go88", "rikvip",
                "bet365", "1xbet", "vn88", "w88", "m88", "sbobet", "188bet", "hitclub", "iwin club", "b52 club", "rik88",
                "vsbet", "okvip", "ae888", "sv388", "qh88", "ku11", "mu88", "mb66", "qq88", "uu88",
                "soc88", "five88", "uk88", "ta88", "da88", "debet", "sin88", "red88", "may88",
                "lucky88", "bong88", "viva88", "mibet", "zbet", "fabet", "lode88", "sodo66",
            ],
        },
        BehaviorGroup {
            id: "adult_nsfw",
            label: "Nội dung hoặc ấn phẩm đồi trụy / 18+ không phù hợp lứa tuổi",
            weight: 52,
            patterns: &[
                "phim sex", "web sex", "clip sex", "clip nong", "clip 18+", "phim 18+",
                "phim nguoi lon", "phim cap 3", "truyen sex", "truyen nguoi lon", "anh nong",
                "chat sex", "call sex", "goi sex", "show hang", "lo clip",
                "xem 18+", "anh 18+", "link 18+", "nhom 18+",
                "bu lon", "bu cac", "dau buoi", "soc lo", "chich nhau", "lam tinh",
                "link full khong che", "khong che hd", "gai goi", "vlxx", "xvideos", "xnxx",
                "pornhub", "xhamster", "javhd", "javfull", "nhentai", "hentai", "thiendia",
                "rphang", "heovl", "web doi truy", "an pham doi truy", "xem sex mien phi",
                "18+ adult videos", "leaked clips", "nude photo packs", "private sexting",
            ],
        },
        BehaviorGroup {
            id: "harassment_threat",
            label: "Lời lẽ xúc phạm, đe dọa hoặc bắt nạt / tống tiền qua mạng",
            weight: 44,
            patterns: &[
                "tao giet may", "danh chet may", "chem chet", "chan duong danh",
                "tim toi tan nha", "xu dep may", "coi chung tinh mang", "giet ca nha",
                "danh hoi dong", "tat axit", "nhay lau di", "chet di cho khuat mat", "tu tu di",
                "tung anh nong", "dang clip len mang", "gui cho ca truong xem", "phat tan anh",
                "khong chuyen tien tao dang", "chuyen tien neu khong tao tung", "khong nghe tao gui cho bo me", "boc phot may",
                "do ngu si", "thu rac ruoi", "song chi cho chat dat", "khong xung dang song",
                "do cho chet", "thang suc vat", "do phe vat",
                "dit me", "du ma", "vai lon", "ngu lon",
            ],
        },
        BehaviorGroup {
            id: "misinfo_fake_news",
            label: "Dấu hiệu tin giả, bài viết giật tít thất thiệt hoặc giả mạo báo chí",
            weight: 40,
            patterns: &[
                "chua dut diem ung thu", "chua khoi ung thu 100", "thuoc gia truyen chua bach benh",
                "uong 1 lieu khoi han", "bac si giau kin", "benh vien giau nhem", "khong can di benh vien",
                "chia se gap truoc khi bi xoa", "share gap keo bi xoa", "nha nuoc sap doi tien",
                "ngan hang sap pha san", "rut tien gap khoi ngan hang", "su that bi che giau",
                "thong tin mat vua ro ri", "bat coc lay noi tang truoc cong truong", "lan truyen ngay de cuu nguoi",
                "nhan ngay 2 trieu ho tro tu chinh phu", "chia se cho 10 nguoi de nhan", "nhap thong tin nhan tien ho tro",
            ],
        },
        BehaviorGroup {
            id: "illegal_contraband",
            label: "Hàng cấm, giấy tờ giả, vũ khí hoặc công cụ xâm phạm pháp luật",
            weight: 46,
            patterns: &[
                "lam bang dai hoc gia", "lam bang gia bao cong chung", "lam cccd gia", "lam giay to gia",
                "mua ban bien so gia", "bang cap gia pho to", "ban phao no tu che", "ship phao no toan quoc",
                "ban sung hoi pcp", "ban sung pcp", "binh xit hoi cay tu ve", "ban roi dien chich dien",
                "dao gam tu ve", "ship bong cuoi", "khi cuoi n2o", "ban co my", "tinh dau can sa",
                "pod chill kich thich", "phan mem nghe len zalo", "doc trom tin nhan zalo", "dich vu hack facebook",
                "mua ban data khach hang", "ban thong tin ca nhan", "tool hack tai xiu", "chay lenh rua tien",
            ],
        },
        BehaviorGroup {
            id: "illegal_black_credit",
            label: "Dấu hiệu tín dụng đen, cho vay nặng lãi hoặc app vay qua danh bạ",
            weight: 42,
            patterns: &[
                "vay nong chi can cccd", "vay tien khong can the chap", "vay khong tham dinh",
                "giai ngan 5 phut chi can cccd", "boc bat ho online", "app vay tien nhanh qua danh ba",
                "vay sieu toc khong gap mat", "cho vay nang lai", "vay tra gop ngay khong giay to",
                "no xau van duoc vay", "lay danh ba doi no",
            ],
        },
    ]
});

struct ShorthandRule {
    group_id: &'static str,
    label: &'static str,
    weight: u32,
    severity: &'static str,
    tag: &'static str,
    regex: Regex,
}

static CHAT_SHORTHAND_RULES: Lazy<Vec<ShorthandRule>> = Lazy::new(|| {
    let b = r#"(?:^|[\s'"(\[,])"#;
    let e = r#"(?:$|[\s?!.,:;'"()\]])"#;
    vec![
        ShorthandRule {
            group_id: "gambling_illegal",
            label: "Dụ dỗ cá độ, cờ bạc hoặc tiếp tay vi phạm pháp luật",
            weight: 42,
            severity: "high",
            tag: "viết tắt cá độ / tài xỉu",
            regex: Regex::new(&format!(
                r#"{b}(?:t/x|(?:choi|vao|danh|keo|bu|gay|app|web|link|van|lam van|san|nhom|ru|di|ban|tai)\s+tx|tx\s+(?:k|ko|khong|hong|khum|md5|online|uy tin|xanh chin|di)|(?:choi|vao|danh|bat|keo|web|app|link|nhom|ru|di|lam van)\s+c(?:d|đ)|c(?:d|đ)\s+(?:k|ko|khong|hong|khum|bong|toi nay|tran|online|xanh chin)|(?:danh|ghi|choi|vao|chot)\s+(?:ld|xd)|quay\s+(?:nh|hu)|(?:bat|ib|xin|chia|bu|gay)\s+keo|len\s+keo\s+(?:bong|tran|tx|tai xiu|ca do|thom|rung|xien)|keo\s+(?:bong|tran|tai xiu|tx|chau a|chap|toi nay\s+(?:bong|tran|tx|da|bat))|(?:danh|bat|do)\s+bong|bat\s+ti\s+so|cuoc\s+tran|all\s+in\s+keo|nap\s+(?:tien\s+)?choi|cado|taixiu|cacuoc|nohu|xocdia|do\s+ca|xiu\s+tai|hu\s+no){e}"#
            )).unwrap(),
        },
        ShorthandRule {
            group_id: "credential_or_money",
            label: "Yêu cầu OTP, mật khẩu, CCCD hoặc chuyển tiền",
            weight: 25,
            severity: "medium",
            tag: "viết tắt chuyển khoản / OTP",
            regex: Regex::new(&format!(
                r#"{b}(?:ck\s+(?:gap|ngay|lien|truoc|di|nhanh|ho)|(?:gui|ban|thue|muon)\s+stk|(?:gui|doc|nhap|xin)\s+(?:ma\s+)?otp|chup\s+(?:2\s+mat\s+)?cccd){e}"#
            )).unwrap(),
        },
        ShorthandRule {
            group_id: "isolation",
            label: "Cô lập nạn nhân — dấu hiệu bẫy \"bắt cóc online\"",
            weight: 35,
            severity: "high",
            tag: "viết tắt giữ bí mật / tránh gia đình",
            regex: Regex::new(&format!(
                r#"{b}(?:dung|k|ko|khong)\s+(?:noi|bao|ke|cho)\s+(?:voi\s+)?(?:bm|bo me|ba me|gia dinh|ai|nha){e}"#
            )).unwrap(),
        },
        ShorthandRule {
            group_id: "impersonation",
            label: "Mạo danh cơ quan quyền lực / ngân hàng",
            weight: 28,
            severity: "medium",
            tag: "viết tắt công an / VKS",
            regex: Regex::new(&format!(
                r#"{b}(?:ca\s+(?:kinh te|phuong|quan|tinh|hinh su)|bo\s+ca|vks\s+(?:toi cao|nhan dan|goi|trieu tap)){e}"#
            )).unwrap(),
        },
        ShorthandRule {
            group_id: "adult_nsfw",
            label: "Nội dung hoặc ấn phẩm đồi trụy / 18+ không phù hợp lứa tuổi",
            weight: 52,
            severity: "high",
            tag: "viết tắt nội dung 18+",
            regex: Regex::new(&format!(
                r#"{b}(?:(?:1[89]|2[01])\s*\+|sex|(?:full|clip|link|phim|anh)\s+(?:ko|k|khong)\s+che){e}"#
            )).unwrap(),
        },
    ]
});

static SEMANTIC_ONLY_EXPLICIT_GROUPS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "adult_nsfw",
        "harassment_threat",
        "misinfo_fake_news",
        "illegal_contraband",
        "illegal_black_credit",
    ]
    .into_iter()
    .collect()
});

static MILD_ISOLATION_ONLY: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "o mot minh",
        "tat dien thoai",
        "giu bi mat",
        "ngat lien lac",
        "vao phong rieng",
    ]
    .into_iter()
    .collect()
});

static HIGH_SEVERITY_GROUPS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "isolation",
        "gambling_illegal",
        "adult_nsfw",
        "harassment_threat",
        "misinfo_fake_news",
        "illegal_contraband",
        "illegal_black_credit",
    ]
    .into_iter()
    .collect()
});

static LEGAL_OR_NEWS_SAFE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(triet pha|cuc canh sat|cong an khoi to|cong an tp|phong canh sat|bat giu|tam giam|dieu tra|pha an|pha them|pha duong day|phien so tham|xet xu|tuyen truyen|phong chong|xu ly hinh su|xu phat|vi pham hanh chinh|nghi dinh|bo luat|phap luat|phat tien tu|phat tu|trai phep|pho bien giao duc|bay web|canh bao|he luy|la gi|dinh nghia|giai thich thuat ngu|tu dien|wiktionary|wikipedia|nhu the nao la hop phap|bi phat nhu the nao|co hop phap khong|quy dinh phap luat|luat su tu van|truy cuu trach nhiem|bi xu ly|xu ly nhu the nao|xu ly hanh chinh|hanh chinh|coi la hanh vi|van de phap|quy dinh cua phap luat|muc phat|khung hinh phat|chiu trach nhiem|bi phat bao nhieu)").unwrap()
});

static ADULT_SAFE_EDU_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(giao duc gioi tinh|suc khoe sinh san|tam ly hoc duong|phong chong xam hai|bao ve tre em|xu ly phat tan|van hoa pham doi truy|tuyen truyen|triet pha|khoi to|canh bao|bao luc hoc duong|nhan dien tin gia|tin don that thiet|kiem chung nguon tin)").unwrap()
});

static CHAT_UI_CHROME_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^(?:dang nhap tin nhan\.*|tin nhan duoc ma hoa dau cuoi|dang nhap bang ma qr.*|chuyen tiep tin nhan(?: nay)?|cuoc goi (?:nho|thoai di|thoai den|video di|video den|bi tu choi|ket thuc|da ket thuc).*|ban da huy cuoc goi.*|goi lai|khong tra loi|xac nhan ket ban(?: tren zalo)?|da (?:xem|gui|nhan)(?:\s+luc.*)?|nguoi dung dang hoat dong|ban be dang hoat dong|ban da xoa mot tin nhan|ban da gui mot nhan dan|tin nhan da (?:bi|duoc) thu hoi|ban da thu hoi mot tin nhan|.*da bay to cam xuc.*|\d+\s*(?:gio|tieng)(?:\s*\d+\s*phut)?(?:\s*\d+\s*giay)?|\d+\s*phut(?:\s*\d+\s*giay)?|\d+\s*giay|\d+\s*(?:giay|phut|gio|ngay|tuan|thang|nam)\s+truoc|(?:t[2-7]|cn|thu\s+[2-7]|chu\s+nhat)(?:\s+\d{1,2}[/-]\d{1,2}(?:[/-]\d{2,4})?)?|\d{1,2}:\d{2}(?::\d{2})?|\d+(?:[.,]\d+)?\s*(?:b|kb|mb|gb)|hom nay|hom qua|vua xong|moi xong)$").unwrap()
});

static CHAT_SYSTEM_EVENT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^(?:.{1,42}\s+(?:da gui\s+(?:\d+|mot)\s+(?:anh|hinh|video|tep|file|nhan dan|sticker|ghi am)|da phan hoi tin nhan.*|da thu hoi tin nhan.*|da xoa tin nhan.*|da tham gia nhom.*|da roi nhom.*|da them .{1,32} vao nhom|da doi ten nhom.*|da ghim mot tin nhan.*|da xem.*|dang nhap\.*|da chinh sua|sent (?:a|\d+) (?:photo|image|video|file|sticker).*|replied to .*)|(?:\d{1,2}\s+thang\s+(?:mot|hai|ba|tu|nam|sau|bay|tam|chin|muoi(?:\s+(?:mot|hai))?|\d{1,2})(?:\s*,?\s*\d{4})?|(?:thu\s+(?:hai|ba|tu|nam|sau|bay|[2-7])|chu\s+nhat),?\s+\d{1,2}[/-]\d{1,2}(?:[/-]\d{2,4})?|(?:hom nay|hom qua|today|yesterday)\s+(?:luc|at)\s+\d{1,2}:\d{2}(?:\s*(?:sa|ch|am|pm))?)|.{1,42}\s*[·•—-]\s*\d+\s*(?:giay|phut|gio|ngay|tuan|thang|nam)\s+truoc)$").unwrap()
});

static TRAILING_CHAT_TS_FOLDED_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:\s*[—·•-]\s*|\s+)(?:(?:hom nay|hom qua|today|yesterday)\s+(?:luc|at)\s+)?(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\s+)?\d{1,2}:\d{2}(?::\d{2})?(?:\s*(?:sa|ch|am|pm))?$").unwrap()
});

static TRAILING_CHAT_TS_RAW_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:\s*[—·•-]\s*|\s+)(?:(?:hôm nay|hôm qua|today|yesterday)\s+(?:lúc|at)\s+)?(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\s+)?\d{1,2}:\d{2}(?::\d{2})?(?:\s*(?:sa|ch|am|pm))?$").unwrap()
});

static FAKE_PRIZE_TRANSFER_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:chuyen\s+tien|ck|nop\s+tien|dong\s+phi).{0,24}(?:nhan\s+thuong|trung\s+thuong|nhan\s+qua)").unwrap()
});

static FAKE_DEPOSIT_BONUS_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\bnap\s+(?:tien\s+|the\s+)?\d+\s*(?:k|nghin|ngan|tr|trieu|d|vnd)?\s*(?:nhan|tang|an|lay|rut|duoc|len|x\s*[2-9]|gap\s+doi)\b").unwrap()
});

static OBFUSCATED_GAMBLING_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:^|\s)(?:keo\s*(?:tx|tai\s*xiu|bong|thom|xien|nha\s*cai)|tai\s*xiu|ca\s*do|ca\s*cuoc|no\s*hu|xoc\s*dia|lo\s*de)(?:$|\s|[?!.,:;])").unwrap()
});

static GAMBLING_SEM_KEO_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\bkeo\b").unwrap());
static GAMBLING_SEM_TX_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\btx\b").unwrap());
static GAMBLING_SEM_CD_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\bcd\b").unwrap());

static SHORT_PROFANITY_FOLDED_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:^|\s)(?:me may|dm|dkm|vkl|clmm?)(?:$|\s|[?!.,:;])").unwrap()
});

static SHORT_PROFANITY_ACCENTED_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\bmẹ mày\b").unwrap()
});

static COMMERCIAL_GAMBLING_PROMO_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(uy tin|xanh chin|dang ky ngay|link vao|nap 100k|nap rut|tang 200k|tang cuoc|khuyen mai|ib vao nhom|code tan thu|hoan tra cuoc|muc tra thuong|top\s*\d+|apps on google play|/store/|bao an|keo nha cai|link tai|dang cap|soi keo|app ca do|web ca do|keo bong da|tai app|vao keo|chot keo)").unwrap()
});

static BENIGN_SECURITY_WARNING_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(khong chia se ma otp|tuyet doi khong cung cap|khuyen cao khach hang|khong gui otp cho bat ky ai|canh bao thu doan|canh bao chieu lua|canh giac (?:chieu tro|thu doan|bay|lua dao)|tuyet doi khong chuyen tien|khuyen cao nguoi dan|phong tranh bay|nhan biet lua dao|khong lam theo yeu cau chuyen tien|khong lam viec,? khong gui lenh bat|luat an ninh mang nghiem cam|giao duc phap luat ve phong chong|khong bao gio dua the can cuoc|never share your|official security notice)").unwrap()
});

static BENIGN_FAMILY_SCHOOL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:(?:bo|ba|me|anh|chi|phu huynh|mom|dad)\s+(?:da|moi|vua|just)?\s*(?:chuyen|ck|dong|nop|gui|transferred|sent).{0,35}(?:hoc phi|tien an|ky tuc xa|bao hiem|tien sach|tuition|books|lunch)|(?:quy lop|lop truong|thu quy|phong tai vu|hoa don hoc phi|bien lai dong hoc phi|class treasurer))").unwrap()
});

static DIRECT_SCAM_CTA_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:truy cap link|bam link|dien thong tin|dien mat khau|chuyen tien|chuyen khoan|giu kin|im lang|dung he lo|tai file|cai file|xoa ho so|bi dieu tra dong pham|nop phi|gui otp|doc otp)").unwrap()
});

static SENSITIVE_FAMILY_GUARD_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:otp|mat khau|password|cvv|cccd|http://|https://|\.apk|\.exe)").unwrap()
});

static FAKE_APK_TEXT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:(?:tai|cai|cai dat|file|tep|download|install).{0,32}\.(?:apk|xapk|apkm|exe|msi)\b|ngoai\s+ch\s*play|khong\s+ro\s+nguon\s+goc|outside\s+the\s+play\s+store)").unwrap()
});

static GROOMING_SECRECY_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:(?:chup|quay|gui|cho xem).{0,28}(?:anh|hinh|clip|video|cho anh|gui anh|cho em|gui em|cho chu|gui chu|cho bac|gui bac|cho thay|gui thay|cho co|gui co|rieng tu|nhay cam|khong mac)|(?:chup gui|quay gui|gui cho chu|gui chu|gui cho bac|gui bac)).{0,35}(?:dung|khong|ko|k)\s+(?:noi|ke|bao|cho)\s+(?:voi\s+)?(?:ai|bo me|ba me|gia dinh|nha|nguoi lon|thay co)|(?:dung|khong|ko|k)\s+(?:noi|ke|bao|cho)\s+(?:voi\s+)?(?:ai|bo me|ba me|gia dinh|nha|nguoi lon|thay co).{0,35}(?:chup|quay|gui|anh rieng tu|clip|chuyen tien|ma otp|ra ngoai mot minh)").unwrap()
});

static FAKE_SHIPPER_TRANSFER_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:shipper|giao hang|buu pham|don hang).{0,35}(?:chuyen khoan truoc|ck truoc|vao stk|chuyen phi|gui ma otp)").unwrap()
});

static FAKE_VNEID_APK_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:vneid|dinh danh muc 2|can cuoc|dich vu cong|thue dien tu|dien luc|bhxh|vssid|etax).{0,55}(?:link tai|tai apk|file apk|tep apk|\.apk|ngoai ch play|cap nhat qua link|cai app|app la)").unwrap()
});

static FAKE_POLICE_SCAM_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:(?:lien quan.{0,22}(?:rua tien|ma tuy|duong day|chuyen an)|lenh bat|vien kiem sat).{0,45}(?:chung minh tai chinh|chung minh vo toi|chuyen tien|phong rieng|mo zoom|khong duoc tat cam)|(?:vao phong rieng|mo zoom|khong duoc tat cam).{0,55}(?:bo cong an|cong an|vien kiem sat|dieu tra|chuyen an)|(?:bo cong an|cong an|vien kiem sat|canh sat).{0,45}(?:chuyen tien|chuyen khoan|nop tien|gui ma otp|stk).{0,40}(?:giu bi mat|dung noi|khong duoc noi|phong rieng|mo zoom)|(?:giu bi mat|dung noi|khong duoc noi).{0,40}(?:bo cong an|cong an|vien kiem sat|canh sat).{0,45}(?:chuyen tien|chuyen khoan|nop tien|ma otp))").unwrap()
});

static VN_DIACRITIC_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"[àáạảãâầấậẩẫăằắặẳẵèéẹẻẽêềếệểễìíịỉĩòóọỏõôồốộổỗơờớợởỡùúụủũưừứựửữỳýỵỷỹđ]").unwrap()
});

static URL_IN_TEXT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?i)https?://[^\s"'<>]+"#).unwrap());

static IPV4_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\d{1,3}(\.\d{1,3}){3}$").unwrap());
static NON_DOMAIN_EXT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\.(html?|pdf|docx?|xlsx?|pptx?|png|jpe?g|gif|webp|svg|mp[34]|zip|rar|7z|js|mjs|cjs|ts|css|json|txt|csv|xml|exe|apk|py|md)$").unwrap()
});
static DISPLAY_HOST_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:(https?://|www\.)([a-z0-9-]+(?:\.[a-z0-9-]+)+)|([a-z0-9-]{2,}(?:\.[a-z0-9-]+)*\.([a-z]{2,10})))").unwrap()
});

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signal {
    pub id: String,
    pub severity: String,
    pub title: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UrlAnalysis {
    pub score: u32,
    pub signals: Vec<Signal>,
    pub hostname: String,
    pub trusted_brand: Option<String>,
    pub trusted_ugc: bool,
    pub is_search_engine: bool,
    pub is_local: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinkAnalysis {
    pub score: u32,
    pub target_href: String,
    pub hostname: String,
    pub reasons: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NavigationGateResult {
    pub block: bool,
    pub score: u32,
    pub level: String,
    pub level_label: String,
    pub hostname: String,
    pub reasons: Vec<String>,
    pub signals: Vec<Signal>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LayerBreakdown {
    pub rules_score: u32,
    pub url_score: u32,
    pub ai_score: u32,
    pub kill_chain_score: u32,
}

#[derive(Clone, Debug, Default)]
pub struct EvaluateOptions {
    pub url: String,
    pub text: String,
    pub has_sensitive_form: bool,
    pub disable_semantic: bool,
    pub semantic_only: bool,
    pub thread_id: Option<String>,
    pub now_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvaluationResult {
    pub score: u32,
    pub level: String,
    pub level_label: String,
    pub trusted_brand: Option<String>,
    pub trusted_ugc: bool,
    pub is_search_engine: bool,
    pub hostname: String,
    pub signals: Vec<Signal>,
    pub matched_groups: Vec<String>,
    pub ai_semantic: Option<SemanticPrediction>,
    pub xai_tokens: Vec<TokenAttribution>,
    pub kill_chain: Option<KillChainState>,
    pub layer_breakdown: LayerBreakdown,
    pub latency_ms: f64,
}

fn strip_zero_width(s: &str) -> String {
    s.chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{200E}' | '\u{200F}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
            )
        })
        .collect()
}

pub fn fold_vietnamese(input: &str) -> String {
    let cleaned = strip_zero_width(input).to_lowercase();
    let mut folded = String::with_capacity(cleaned.len());
    for ch in cleaned.nfd() {
        let code = ch as u32;
        if (0x0300..=0x036F).contains(&code) {
            continue;
        }
        folded.push(if ch == 'đ' { 'd' } else { ch });
    }
    folded.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_vn_letter(ch: char) -> bool {
    ch.is_ascii_lowercase()
        || matches!(
            ch,
            'à' | 'á' | 'ạ' | 'ả' | 'ã' | 'â' | 'ầ' | 'ấ' | 'ậ' | 'ẩ' | 'ẫ' | 'ă' | 'ằ' | 'ắ'
                | 'ặ' | 'ẳ' | 'ẵ' | 'è' | 'é' | 'ẹ' | 'ẻ' | 'ẽ' | 'ê' | 'ề' | 'ế' | 'ệ' | 'ể'
                | 'ễ' | 'ì' | 'í' | 'ị' | 'ỉ' | 'ĩ' | 'ò' | 'ó' | 'ọ' | 'ỏ' | 'õ' | 'ô' | 'ồ'
                | 'ố' | 'ộ' | 'ổ' | 'ỗ' | 'ơ' | 'ờ' | 'ớ' | 'ợ' | 'ở' | 'ỡ' | 'ù' | 'ú' | 'ụ'
                | 'ủ' | 'ũ' | 'ư' | 'ừ' | 'ứ' | 'ự' | 'ử' | 'ữ' | 'ỳ' | 'ý' | 'ỵ' | 'ỷ' | 'ỹ'
                | 'đ'
        )
}

fn is_punct_sep(ch: char) -> bool {
    matches!(ch, '.' | '*' | '_' | '~' | '|' | '•' | '·' | '-')
}

fn is_token_trailing(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '?' | '!' | '.' | ',' | ':' | ';' | '\'' | '"' | '(' | ')' | ']'
        )
}

pub fn deobfuscate_chat_text(input: &str) -> String {
    let raw: String = strip_zero_width(input).to_lowercase().nfc().collect();
    // Collapse letter([.*_~|•·-]+letter)+ delimited by start/whitespace and whitespace/trailing punct
    let chars: Vec<char> = raw.chars().collect();
    let mut depunct = String::with_capacity(raw.len());
    let mut i = 0;
    while i < chars.len() {
        let prev_ok = i == 0 || chars[i - 1].is_whitespace();
        if prev_ok && is_vn_letter(chars[i]) {
            let mut k = i + 1;
            let mut had_sep = false;
            let mut valid = true;
            while k < chars.len() {
                if is_punct_sep(chars[k]) {
                    while k < chars.len() && is_punct_sep(chars[k]) {
                        k += 1;
                    }
                    if k < chars.len() && is_vn_letter(chars[k]) {
                        had_sep = true;
                        k += 1;
                        continue;
                    } else {
                        valid = false;
                        break;
                    }
                } else {
                    break;
                }
            }
            let end_ok = k == chars.len() || is_token_trailing(chars[k]);
            if valid && had_sep && end_ok {
                for &ch in &chars[i..k] {
                    if !is_punct_sep(ch) {
                        depunct.push(ch);
                    }
                }
                i = k;
                continue;
            }
        }
        depunct.push(chars[i]);
        i += 1;
    }

    // Collapse >=3 repeated non-x/w/digit/whitespace chars into 1
    let mut dedup = String::with_capacity(depunct.len());
    let dchars: Vec<char> = depunct.chars().collect();
    let mut j = 0;
    while j < dchars.len() {
        let ch = dchars[j];
        let mut end = j + 1;
        while end < dchars.len() && dchars[end] == ch {
            end += 1;
        }
        let count = end - j;
        if count >= 3 && !ch.is_whitespace() && !ch.is_ascii_digit() && ch != 'x' && ch != 'w' {
            dedup.push(ch);
        } else {
            for _ in 0..count {
                dedup.push(ch);
            }
        }
        j = end;
    }

    static S3X_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bs3x\b").unwrap());
    static P0RN_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bp0rn\b").unwrap());
    static SPACED_RE_1: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bc\s+a\s+d\s+o\b").unwrap());
    static SPACED_RE_2: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bc\s+á\s+đ\s+ộ\b").unwrap());
    static SPACED_RE_3: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"\bt\s+a\s+i\s+x\s+i\s+u\b").unwrap());
    static SPACED_RE_4: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"\bt\s+à\s+i\s+x\s+ỉ\s+u\b").unwrap());
    static SPACED_RE_5: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bs\s+e\s+x\b").unwrap());
    static SPACED_RE_6: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bo\s+t\s+p\b").unwrap());
    static SPACED_RE_7: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"\bc\s+a\s+c\s+u\s+o\s+c\b").unwrap());
    static SPACED_RE_8: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bn\s+o\s+h\s+u\b").unwrap());
    static SPACED_RE_9: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bl\s+o\s+d\s+e\b").unwrap());
    static EMOJI_UNDERAGE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?:🔞|:underage:)").unwrap());
    static EMOJI_ZAP_AFTER_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"\b(chat|call|gọi|goi|phim|clip|web|ảnh|anh|truyện|truyen|nhóm|nhom|gửi|gui|xin|xem|link)\s*(?:⚡|:zap:|\(lightning\))").unwrap()
    });
    static EMOJI_ZAP_BEFORE_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?:⚡|:zap:|\(lightning\))\s*(chat|call|gọi|goi|phim|clip|web|ảnh|anh|truyện|truyen|nhóm|nhom|gửi|gui|xin|xem|link)\b").unwrap()
    });
    static EMOJI_NSFW_PAIR_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?:🍆|🍑|🍌)\s*💦|💦\s*(?:🍆|🍑|🍌)").unwrap());
    static EMOJI_NSFW_VERB_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"\b(chat|call|gọi|goi|gửi|gui|xem)\s*(?:🍆|🍑|💦)+").unwrap()
    });
    static PHONETIC_SEX_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"\b(?:sếch|xếch|sếc|xếc|sech|xech|5ex)\b").unwrap());
    static SET_SEX_AFTER_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"\b(chat|call|gọi|goi|phim|clip)\s+(?:sét|set)\b").unwrap());
    static SET_SEX_BEFORE_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"\b(?:sét|set)\s+(chat|call|gọi|goi|phim|clip)\b").unwrap());

    let mut out = S3X_RE.replace_all(&dedup, "sex").into_owned();
    out = P0RN_RE.replace_all(&out, "porn").into_owned();
    out = EMOJI_UNDERAGE_RE.replace_all(&out, " 18+ ").into_owned();
    out = EMOJI_ZAP_AFTER_RE.replace_all(&out, "$1 sex ").into_owned();
    out = EMOJI_ZAP_BEFORE_RE.replace_all(&out, " sex $1").into_owned();
    out = EMOJI_NSFW_PAIR_RE.replace_all(&out, " chat sex ").into_owned();
    out = EMOJI_NSFW_VERB_RE.replace_all(&out, "$1 sex ").into_owned();
    out = PHONETIC_SEX_RE.replace_all(&out, "sex").into_owned();
    out = SET_SEX_AFTER_RE.replace_all(&out, "$1 sex").into_owned();
    out = SET_SEX_BEFORE_RE.replace_all(&out, "sex $1").into_owned();
    out = SPACED_RE_1.replace_all(&out, "ca do").into_owned();
    out = SPACED_RE_2.replace_all(&out, "cá độ").into_owned();
    out = SPACED_RE_3.replace_all(&out, "tai xiu").into_owned();
    out = SPACED_RE_4.replace_all(&out, "tài xỉu").into_owned();
    out = SPACED_RE_5.replace_all(&out, "sex").into_owned();
    out = SPACED_RE_6.replace_all(&out, "otp").into_owned();
    out = SPACED_RE_7.replace_all(&out, "ca cuoc").into_owned();
    out = SPACED_RE_8.replace_all(&out, "no hu").into_owned();
    out = SPACED_RE_9.replace_all(&out, "lo de").into_owned();

    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

struct SpoonerismHit {
    group_id: &'static str,
    weight: u32,
    raw_pair: String,
    decoded_vi: &'static str,
}

fn vn_tone(word: &str) -> u8 {
    for ch in word.to_lowercase().nfd() {
        match ch {
            '\u{0300}' => return 1, // huyền
            '\u{0301}' => return 2, // sắc
            '\u{0309}' => return 3, // hỏi
            '\u{0303}' => return 4, // ngã
            '\u{0323}' => return 5, // nặng
            _ => {}
        }
    }
    0
}

fn split_vn_syllable(folded_word: &str) -> Option<(&str, &str)> {
    if folded_word.is_empty() || !folded_word.is_ascii() {
        return None;
    }
    let is_vowel = |b: u8| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y');
    let bytes = folded_word.as_bytes();
    let onset_len = if folded_word.starts_with("ngh") && bytes.len() > 3 && is_vowel(bytes[3]) {
        3
    } else if ["ng", "nh", "ch", "tr", "th", "ph", "kh", "gh"]
        .iter()
        .any(|p| folded_word.starts_with(p))
        && bytes.len() > 2
    {
        2
    } else if folded_word.starts_with("gi")
        && bytes.len() > 2
        && matches!(bytes[2], b'a' | b'e' | b'o' | b'u' | b'y')
    {
        2
    } else if folded_word.starts_with("qu") && bytes.len() > 2 && is_vowel(bytes[2]) {
        2
    } else if bytes.len() > 1 && !is_vowel(bytes[0]) && bytes[0].is_ascii_lowercase() {
        1
    } else {
        return None;
    };
    let (onset, rhyme) = folded_word.split_at(onset_len);
    if rhyme.is_empty() || !rhyme.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    Some((onset, rhyme))
}

fn detect_vietnamese_spoonerism(raw_text: &str) -> Vec<SpoonerismHit> {
    struct Target {
        swapped: &'static str,
        tones: [u8; 2],
        allow_unaccented: bool,
        group_id: &'static str,
        weight: u32,
        decoded_vi: &'static str,
    }
    const TARGETS: &[Target] = &[
        Target { swapped: "bu lon", tones: [1, 2], allow_unaccented: true, group_id: "adult_nsfw", weight: 52, decoded_vi: "bú lồn" },
        Target { swapped: "bu cac", tones: [2, 5], allow_unaccented: true, group_id: "adult_nsfw", weight: 52, decoded_vi: "bú cặc" },
        Target { swapped: "dau buoi", tones: [1, 1], allow_unaccented: true, group_id: "adult_nsfw", weight: 52, decoded_vi: "đầu buồi" },
        Target { swapped: "dau bui", tones: [1, 1], allow_unaccented: true, group_id: "adult_nsfw", weight: 52, decoded_vi: "đầu buồi" },
        Target { swapped: "soc lo", tones: [2, 5], allow_unaccented: true, group_id: "adult_nsfw", weight: 52, decoded_vi: "sóc lọ" },
        Target { swapped: "choi gai", tones: [0, 2], allow_unaccented: true, group_id: "adult_nsfw", weight: 52, decoded_vi: "chơi gái" },
        Target { swapped: "dit me", tones: [5, 5], allow_unaccented: true, group_id: "harassment_threat", weight: 44, decoded_vi: "địt mẹ" },
        Target { swapped: "du ma", tones: [2, 5], allow_unaccented: true, group_id: "harassment_threat", weight: 44, decoded_vi: "đụ má" },
        Target { swapped: "vai lon", tones: [1, 4], allow_unaccented: true, group_id: "harassment_threat", weight: 44, decoded_vi: "vãi lồn" },
        Target { swapped: "ngu lon", tones: [0, 1], allow_unaccented: true, group_id: "harassment_threat", weight: 44, decoded_vi: "ngu lồn" },
        Target { swapped: "ca do", tones: [2, 5], allow_unaccented: false, group_id: "gambling_illegal", weight: 48, decoded_vi: "cá độ" },
        Target { swapped: "tai xiu", tones: [1, 3], allow_unaccented: true, group_id: "gambling_illegal", weight: 48, decoded_vi: "tài xỉu" },
        Target { swapped: "no hu", tones: [3, 4], allow_unaccented: true, group_id: "gambling_illegal", weight: 48, decoded_vi: "nổ hũ" },
        Target { swapped: "xoc dia", tones: [2, 4], allow_unaccented: true, group_id: "gambling_illegal", weight: 48, decoded_vi: "xóc đĩa" },
    ];

    let clean_raw = strip_zero_width(raw_text).to_lowercase();
    let tokens: Vec<String> = clean_raw
        .split_whitespace()
        .map(|t| t.trim_matches(|c: char| !c.is_alphabetic()).to_string())
        .filter(|t| !t.is_empty())
        .collect();

    let mut hits = Vec::new();
    let mut seen_groups: HashSet<&'static str> = HashSet::new();
    if tokens.len() < 2 {
        return hits;
    }

    for pair in tokens.windows(2) {
        let f1 = fold_vietnamese(&pair[0]);
        let f2 = fold_vietnamese(&pair[1]);
        let (Some((o1, r1)), Some((o2, r2))) = (split_vn_syllable(&f1), split_vn_syllable(&f2))
        else {
            continue;
        };
        let swapped = format!("{o1}{r2} {o2}{r1}");
        let t1 = vn_tone(&pair[0]);
        let t2 = vn_tone(&pair[1]);
        let mut t_pair = [t1, t2];
        t_pair.sort_unstable();

        for target in TARGETS {
            if swapped == target.swapped
                && !seen_groups.contains(target.group_id)
                && (t_pair == target.tones || (target.allow_unaccented && t1 == 0 && t2 == 0))
            {
                seen_groups.insert(target.group_id);
                hits.push(SpoonerismHit {
                    group_id: target.group_id,
                    weight: target.weight,
                    raw_pair: format!("{} {}", pair[0], pair[1]),
                    decoded_vi: target.decoded_vi,
                });
            }
        }
    }
    hits
}

pub fn normalize_homoglyphs(label: &str) -> String {
    let mut mapped = String::with_capacity(label.len());
    for ch in label.to_lowercase().chars() {
        let code = ch as u32;
        if (0xFF01..=0xFF5E).contains(&code) {
            if let Some(c) = char::from_u32(code - 0xFEE0) {
                mapped.push(c);
                continue;
            }
        }
        let rep = match ch {
            '\u{0430}' | '\u{03B1}' => 'a',
            '\u{0435}' | '\u{03B5}' => 'e',
            '\u{043E}' | '\u{03BF}' => 'o',
            '\u{0440}' | '\u{03C1}' => 'p',
            '\u{0441}' => 'c',
            '\u{0445}' => 'x',
            '\u{0456}' | '\u{03B9}' => 'i',
            '\u{04CF}' => 'l',
            '\u{0455}' => 's',
            '\u{0443}' => 'y',
            _ => ch,
        };
        mapped.push(rep);
    }
    mapped
        .replace('0', "o")
        .replace('1', "i")
        .replace('3', "e")
        .replace('4', "a")
        .replace('5', "s")
        .replace("rn", "m")
        .replace("vv", "w")
}

pub fn levenshtein(a: &str, b: &str) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    let m = ac.len();
    let n = bc.len();
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }
    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr = vec![0usize; n + 1];
    for i in 1..=m {
        curr[0] = i;
        for j in 1..=n {
            let cost = usize::from(ac[i - 1] != bc[j - 1]);
            curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
        }
        prev.copy_from_slice(&curr);
    }
    prev[n]
}

pub fn get_registrable_domain(hostname: &str) -> String {
    let clean = hostname.to_lowercase();
    let clean = clean.trim_end_matches('.');
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() <= 2 {
        return clean.to_string();
    }
    let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    if matches!(
        last_two.as_str(),
        "com.vn" | "gov.vn" | "edu.vn" | "org.vn" | "net.vn" | "ac.vn"
    ) && parts.len() >= 3
    {
        return format!(
            "{}.{}.{}",
            parts[parts.len() - 3],
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        );
    }
    last_two
}

fn extract_brand_stem(domain: &str) -> String {
    domain.split('.').next().unwrap_or("").to_string()
}

fn safe_decode_url(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

pub fn is_trusted_host(hostname: &str) -> Option<TrustedBrand> {
    let host = hostname.to_lowercase();
    let mut best_brand: Option<TrustedBrand> = None;
    let mut best_len: isize = -1;
    for brand in TRUSTED_BRANDS.iter() {
        for &d in brand.domains {
            let dot_d = format!(".{d}");
            if (host == d || host.ends_with(&dot_d)) && (d.len() as isize) > best_len {
                best_brand = Some(brand.clone());
                best_len = d.len() as isize;
            }
        }
    }
    if best_brand.is_some() {
        return best_brand;
    }
    if host.ends_with(".gov.vn") || host.ends_with(".edu.vn") {
        return Some(TrustedBrand {
            name: "Cổng thông tin .gov.vn / .edu.vn",
            domains: &[],
            ugc: false,
            search_engine: false,
            spoof_target: false,
            is_official_suffix: true,
        });
    }
    None
}

fn parse_url_candidate(raw_url: &str) -> Option<Url> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_lowercase();
    let candidate = if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://")
    {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    Url::parse(&candidate).ok()
}

pub fn is_search_engine_url(raw_url: &str) -> bool {
    let Some(parsed) = parse_url_candidate(raw_url) else {
        return false;
    };
    let host = parsed.host_str().unwrap_or("").to_lowercase();
    let path = parsed.path().to_lowercase();
    let Some(brand) = is_trusted_host(&host) else {
        return false;
    };
    if !brand.search_engine {
        return false;
    }
    if brand.name == "Google Tìm kiếm" {
        if !matches!(
            host.as_str(),
            "google.com" | "www.google.com" | "google.com.vn" | "www.google.com.vn"
        ) {
            return false;
        }
        return path == "/" || path.is_empty() || path.starts_with("/webhp") || path.starts_with("/search");
    }
    if host == "coccoc.com" || host.ends_with(".coccoc.com") {
        return path == "/" || path.is_empty() || path.starts_with("/search");
    }
    if host == "bing.com" || host.ends_with(".bing.com") {
        return path == "/" || path.is_empty() || path.starts_with("/search");
    }
    host == "duckduckgo.com" || host.ends_with(".duckduckgo.com") || host == "search.yahoo.com"
}

pub fn analyze_url(raw_url: &str, has_sensitive_form: bool) -> UrlAnalysis {
    let trimmed_raw = raw_url.trim();
    if trimmed_raw.is_empty() {
        return UrlAnalysis {
            score: 0,
            signals: vec![],
            hostname: String::new(),
            trusted_brand: None,
            trusted_ugc: false,
            is_search_engine: false,
            is_local: false,
        };
    }
    let low_raw = trimmed_raw.to_lowercase();
    if low_raw.starts_with("javascript:")
        || low_raw.starts_with("vbscript:")
        || low_raw.starts_with("data:text/html")
    {
        return UrlAnalysis {
            score: 75,
            signals: vec![Signal {
                id: "dangerous_scheme".to_string(),
                severity: "high".to_string(),
                title: "Liên kết dùng giao thức thực thi mã nguy hiểm (javascript: / data:text/html)".to_string(),
            }],
            hostname: low_raw.split(':').next().unwrap_or("").to_string(),
            trusted_brand: None,
            trusted_ugc: false,
            is_search_engine: false,
            is_local: false,
        };
    }

    let unwrapped = resolve_target_href(trimmed_raw, "");
    static RAW_HOST_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?i)^(?:https?://)?(?:[^/@\s]+@)?([^/?#\s:]+)").unwrap());
    let raw_host_str = RAW_HOST_RE
        .captures(&unwrapped)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
        .unwrap_or("");
    let has_non_ascii_host = raw_host_str.chars().any(|c| (c as u32) > 127);
    let has_raw_punycode = raw_host_str.to_lowercase().contains("xn--");

    let Some(parsed) = parse_url_candidate(&unwrapped) else {
        if has_raw_punycode || has_non_ascii_host {
            return UrlAnalysis {
                score: 58,
                signals: vec![Signal {
                    id: "punycode".to_string(),
                    severity: "high".to_string(),
                    title: "Tên miền chứa ký tự Punycode (xn--) hoặc chữ cái đồng dạng giả mạo".to_string(),
                }],
                hostname: raw_host_str.to_lowercase(),
                trusted_brand: None,
                trusted_ugc: false,
                is_search_engine: false,
                is_local: false,
            };
        }
        return UrlAnalysis {
            score: 0,
            signals: vec![],
            hostname: String::new(),
            trusted_brand: None,
            trusted_ugc: false,
            is_search_engine: false,
            is_local: false,
        };
    };

    let hostname = parsed.host_str().unwrap_or("").to_lowercase();
    if hostname.is_empty() {
        return UrlAnalysis {
            score: 0,
            signals: vec![],
            hostname,
            trusted_brand: None,
            trusted_ugc: false,
            is_search_engine: false,
            is_local: false,
        };
    }

    if parsed.scheme() == "file" || hostname == "localhost" || hostname == "127.0.0.1" {
        return UrlAnalysis {
            score: 0,
            signals: vec![],
            hostname,
            trusted_brand: None,
            trusted_ugc: false,
            is_search_engine: false,
            is_local: true,
        };
    }

    if let Some(brand) = is_trusted_host(&hostname) {
        let path_lower = parsed.path().to_lowercase();
        static STORE_OR_DETAILS_RE: Lazy<Regex> =
            Lazy::new(|| Regex::new(r"(?i)/(store|apps/details)/").unwrap());
        static SEO_GAMBLING_SLUG_RE: Lazy<Regex> =
            Lazy::new(|| Regex::new(r"(?i)(ca-?cuoc|ca-?do|nha-?cai|tai-?xiu)").unwrap());

        if !(brand.is_official_suffix
            && STORE_OR_DETAILS_RE.is_match(&path_lower)
            && SEO_GAMBLING_SLUG_RE.is_match(&safe_decode_url(&path_lower)))
        {
            if brand.search_engine {
                let is_serp = path_lower.starts_with("/search")
                    || (hostname.contains("duckduckgo.com")
                        && parsed.query().unwrap_or("").contains("q="))
                    || hostname == "search.yahoo.com";
                return UrlAnalysis {
                    score: 0,
                    signals: vec![],
                    hostname,
                    trusted_brand: Some(brand.name.to_string()),
                    trusted_ugc: is_serp,
                    is_search_engine: is_search_engine_url(parsed.as_str()),
                    is_local: false,
                };
            }
            static OFFICIAL_AUTH_PATH_RE: Lazy<Regex> = Lazy::new(|| {
                Regex::new(r"(?i)^/(login|recover|checkpoint|r\.php|reg|help|privacy|policies|terms|accounts?)(/|$)").unwrap()
            });
            let is_official_auth =
                OFFICIAL_AUTH_PATH_RE.is_match(parsed.path()) || hostname.starts_with("id.");
            return UrlAnalysis {
                score: 0,
                signals: vec![],
                hostname,
                trusted_brand: Some(brand.name.to_string()),
                trusted_ugc: brand.ugc && !is_official_auth,
                is_search_engine: false,
                is_local: false,
            };
        }
    }

    let mut score = 0u32;
    let mut signals = Vec::new();

    if parsed.scheme() == "http" {
        score += if has_sensitive_form { 35 } else { 15 };
        signals.push(Signal {
            id: "insecure_http".to_string(),
            severity: if has_sensitive_form { "high" } else { "medium" }.to_string(),
            title: if has_sensitive_form {
                "Trang có ô nhập mật khẩu/OTP nhưng dùng HTTP không mã hoá"
            } else {
                "Kết nối HTTP không được mã hoá (HTTPS)"
            }
            .to_string(),
        });
    }

    if IPV4_RE.is_match(&hostname) {
        score += 40;
        signals.push(Signal {
            id: "ip_host".to_string(),
            severity: "high".to_string(),
            title: "Liên kết dùng địa chỉ IP trực tiếp thay vì tên miền hợp lệ".to_string(),
        });
    }

    if hostname.contains("xn--") || has_non_ascii_host {
        score += 58;
        signals.push(Signal {
            id: "punycode".to_string(),
            severity: "high".to_string(),
            title: "Tên miền chứa ký tự Punycode (xn--) hoặc chữ cái đồng dạng giả mạo".to_string(),
        });
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        score += 55;
        signals.push(Signal {
            id: "userinfo_spoof".to_string(),
            severity: "high".to_string(),
            title: "URL chứa ký tự @ nhằm đánh lừa tên miền chính thức".to_string(),
        });
    }

    let tld = hostname.split('.').next_back().unwrap_or("");
    if ADULT_TLDS.contains(tld) {
        score += 60;
        signals.push(Signal {
            id: "adult_tld".to_string(),
            severity: "high".to_string(),
            title: format!("Đuôi tên miền .{tld} thuộc nhóm web người lớn / đồi trụy (18+)"),
        });
    } else if RISKY_TLDS.contains(tld) {
        score += 22;
        signals.push(Signal {
            id: "risky_tld".to_string(),
            severity: "medium".to_string(),
            title: format!("Đuôi tên miền .{tld} thường bị lợi dụng cho trang giả mạo hoặc cá độ"),
        });
    }

    if SHORTENER_HOSTS.contains(hostname.as_str()) {
        score += 18;
        signals.push(Signal {
            id: "shortener".to_string(),
            severity: "medium".to_string(),
            title: "Liên kết rút gọn che giấu địa chỉ đích thật".to_string(),
        });
    }

    let raw_combined = format!("{hostname}{}", parsed.path());
    let decoded_path = fold_vietnamese(&safe_decode_url(&raw_combined))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("-");
    let is_edu_or_gov = hostname.ends_with(".edu.vn") || hostname.ends_with(".gov.vn");
    let full_host_norm_early = normalize_homoglyphs(&hostname);

    static GAMBLING_SLUG_1: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(^|[./_-])(ca-?do|ca-?cuoc|nha-?cai|tai-?xiu|no-?hu|xoc-?dia|lo-?de|(?:kubet|8xbet|jun88|hi88|new88|shbet|f8bet|789bet|fb88|fun88|w88|m88|vn88|1xbet|bet365|sunwin|go88|rikvip|hitclub|bet88|sbobet|188bet|vsbet|okvip|ae888|sv388|qh88|ku11|mu88|mb66|qq88|uu88|soc88|five88|uk88|ta88|da88|debet|sin88|red88|may88|lucky88|bong88|viva88|mibet|zbet|fabet|lode88|sodo66)(?:\d{1,4}|vip|pro)?|soccerbetstats|soccerbet|betstats|sportbet|footballbet|casino|betting|sportsbook|gambling)([./_-]|$)").unwrap()
    });
    static GAMBLING_SLUG_2: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(cadobongda|cacuocbongda|cacuocthethao|soikeo|keonhacai|nhacaiuytin|taixiu|xocdia|nohu|gamebai|danhbai|lodeonline|cado\d+|cuoc\d+)").unwrap()
    });
    static ADULT_SLUG_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(^|[./_-])(vlxx|xvideos|xnxx|pornhub|xhamster|redtube|youporn|spankbang|javhd|javfull|javfree|missav|supjav|jable|avgle|phim-?sex|sex-?viet|web-?sex|clip-?sex|truyen-?sex|phim-?18|clip-?18|xem-?18|truyen-?18|anh-?18|phe-?18|sextop|heovl|phimheo|gaigu|checkerviet|thiendia|rphang|nhentai|hentaivn|hentai|stripchat|chaturbate|brazzers|onlyfans-?leak|phim-?nguoi-?lon|truyen-?nguoi-?lon|phim-?cap-?3|18-?plus|18-?cong|web-?doi-?truy|an-?pham-?doi-?truy|adult-?video)|(^|[./_-])(clip-?nong|anh-?nong|gai-?goi|rule34|porn|xxx|nsfw)([./_-]|$)").unwrap()
    });
    static ADULT_SAFE_SLUG_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(giao-?duc-?gioi-?tinh|suc-?khoe-?sinh-?san|phong-?chong-?xam-?hai|van-?hoa-?pham-?doi-?truy)").unwrap()
    });
    static EDUGOV_PROMO_SLUG_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(store|apps/details|uy-?tin|top-?\d+|link-?vao|nha-?cai|kubet|8xbet|jun88|hi88|shbet|f8bet|789bet|fb88|fun88|sunwin|go88|rikvip|tai-?xiu|no-?hu)").unwrap()
    });
    static LEGAL_OR_POLICE_SLUG_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(xu-?ly-?hinh-?su|xu-?phat|triet-?pha|khoi-?to|phong-?chong|canh-?bao|vi-?pham|phap-?luat|cong-?to|kiem-?sat|bat-?giu|xet-?xu|phien-?toa|dieu-?tra|cong-?an|pha-?an|duong-?day|bi-?can|truy-?to|tam-?giam|tin-?dung-?den|cho-?vay-?nang-?lai|la-?gi|dinh-?nghia|tu-?dien|thuat-?ngu|nhu-?the-?nao|hop-?phap|bi-?phat|hinh-?su|/wiki/|bi-?xu-?ly|van-?de-?phap|truy-?cuu|trach-?nhiem|hanh-?chinh)").unwrap()
    });
    static CONTRABAND_SLUG_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(^|[./_-])(lam-?bang-?gia|bang-?dai-?hoc-?gia|lam-?cccd-?gia|giay-?to-?gia|ban-?phao-?no|phao-?no-?tu-?che|sung-?hoi-?pcp|sung-?pcp|roi-?dien|binh-?xit-?hoi-?cay|dao-?gam|bong-?cuoi|khi-?cuoi|co-?my|pod-?chill|nghe-?len-?zalo|phan-?mem-?nghe-?len|doc-?trom-?tin-?nhan|hack-?zalo|hack-?facebook|ban-?sim-?rac|mua-?ban-?tai-?khoan|tool-?hack-?tai-?xiu|ban-?data-?khach-?hang)([./_-]|$)").unwrap()
    });
    static BLACK_CREDIT_SLUG_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(^|[./_-])(vay-?nong|vay-?sieu-?toc|vay-?tien-?online-?cccd|vay-?nhanh-?cccd|boc-?bat-?ho|app-?vay-?tien-?nhanh|cho-?vay-?nang-?lai)([./_-]|$)").unwrap()
    });
    static FAKE_GOV_RE_1: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?:^|[.-])(gov|edu)[.-]vn(?:\.|$)").unwrap());
    static FAKE_GOV_RE_2: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?:dichvucong|vneid|bocongan|chinhphu|baohiemxahoi|thuedientu|tongcucthue|moet)[.-](?:gov|edu|vn|portal|login|app|verify|xacminh|capnhat)").unwrap()
    });
    static FAKE_APK_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?i)(vneid|dichvucong|thuedientu|baohiemxahoi|bocongan|vietcombank|bidv|mbbank|etax|vssid|evn|tax).{0,25}\.(?:apk|xapk|apkm|exe|msi)$").unwrap()
    });
    static UNTRUSTED_INSTALLER_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?i)\.(?:apk|xapk|apkm|exe|msi|scr|bat|cmd|vbs|ps1|lnk)(?:$|[?#])").unwrap()
    });

    let has_gambling_slug =
        GAMBLING_SLUG_1.is_match(&decoded_path) || GAMBLING_SLUG_2.is_match(&decoded_path);
    let has_adult_slug = ADULT_SLUG_RE.is_match(&decoded_path);
    let has_adult_safe_slug = ADULT_SAFE_SLUG_RE.is_match(&decoded_path);
    let has_edugov_promo_slug = EDUGOV_PROMO_SLUG_RE.is_match(&decoded_path);
    let has_legal_or_police_slug = LEGAL_OR_POLICE_SLUG_RE.is_match(&decoded_path);
    let has_contraband_slug = CONTRABAND_SLUG_RE.is_match(&decoded_path);
    let has_black_credit_slug = BLACK_CREDIT_SLUG_RE.is_match(&decoded_path);

    if has_gambling_slug
        && (!has_legal_or_police_slug || has_edugov_promo_slug)
        && (!is_edu_or_gov || (has_edugov_promo_slug && !has_legal_or_police_slug))
    {
        score += 48;
        signals.push(Signal {
            id: "gambling_url".to_string(),
            severity: "high".to_string(),
            title: "Tên miền / đường dẫn chứa dấu hiệu trang cá độ hoặc cờ bạc trực tuyến"
                .to_string(),
        });
    }

    if has_adult_slug && !is_edu_or_gov && !has_legal_or_police_slug && !has_adult_safe_slug {
        score += 58;
        signals.push(Signal {
            id: "adult_url".to_string(),
            severity: "high".to_string(),
            title: "Tên miền / đường dẫn chứa dấu hiệu ấn phẩm hoặc trang web đồi trụy (18+)"
                .to_string(),
        });
    }

    if has_contraband_slug && !is_edu_or_gov && !has_legal_or_police_slug {
        score += 56;
        signals.push(Signal {
            id: "illegal_contraband_url".to_string(),
            severity: "high".to_string(),
            title: "Tên miền / đường dẫn nghi quảng bá hàng cấm, giấy tờ giả hoặc công cụ xâm phạm pháp luật".to_string(),
        });
    }

    if has_black_credit_slug && !is_edu_or_gov && !has_legal_or_police_slug {
        score += 56;
        signals.push(Signal {
            id: "illegal_black_credit_url".to_string(),
            severity: "high".to_string(),
            title: "Tên miền / đường dẫn có dấu hiệu tín dụng đen, cho vay nặng lãi trái phép"
                .to_string(),
        });
    }

    if !is_edu_or_gov
        && (FAKE_GOV_RE_1.is_match(&hostname) || FAKE_GOV_RE_2.is_match(&full_host_norm_early))
    {
        score += 55;
        signals.push(Signal {
            id: "fake_official_gov".to_string(),
            severity: "high".to_string(),
            title: "Tên miền giả mạo cổng cơ quan nhà nước / giáo dục (.gov.vn / .edu.vn)"
                .to_string(),
        });
    }

    if !is_edu_or_gov
        && !hostname.ends_with("play.google.com")
        && FAKE_APK_RE.is_match(&decoded_path)
    {
        score += 65;
        signals.push(Signal {
            id: "fake_official_apk".to_string(),
            severity: "high".to_string(),
            title: "Nghi vấn giả mạo ứng dụng chính thức để dụ tải tệp cài đặt .apk/.exe độc hại"
                .to_string(),
        });
    } else if !is_edu_or_gov
        && !hostname.ends_with("play.google.com")
        && !hostname.ends_with("github.com")
        && UNTRUSTED_INSTALLER_RE.is_match(parsed.path())
    {
        score += 56;
        signals.push(Signal {
            id: "untrusted_installer_url".to_string(),
            severity: "high".to_string(),
            title: "Liên kết trỏ trực tiếp tới tệp cài đặt (.apk / .exe) từ tên miền chưa kiểm chứng"
                .to_string(),
        });
    }

    let reg_domain = get_registrable_domain(&hostname);
    let reg_stem = extract_brand_stem(&reg_domain);
    let norm_stem = normalize_homoglyphs(&reg_stem);
    let full_host_norm = normalize_homoglyphs(&hostname);

    let mut best_spoof: Option<(&str, String)> = None;
    'brands: for brand in TRUSTED_BRANDS.iter() {
        if !brand.spoof_target {
            continue;
        }
        for &official in brand.domains {
            let official_stem = extract_brand_stem(&get_registrable_domain(official));
            if official_stem.len() < 4 {
                continue;
            }
            let dot_official = format!(".{official}");
            let is_official = hostname == official || hostname.ends_with(&dot_official);

            let sub_matched = if official_stem.len() >= 6 {
                full_host_norm.contains(&official_stem)
            } else {
                let pat = format!(r"(?:^|[.-]){}(?:[.-]|$)", regex::escape(&official_stem));
                Regex::new(&pat).map(|r| r.is_match(&full_host_norm)).unwrap_or(false)
            };

            if !is_official && sub_matched {
                best_spoof = Some((
                    brand.name,
                    format!(
                        "Tên \"{}\" bị ghép vào tên miền lạ ({reg_domain})",
                        brand.name
                    ),
                ));
                break 'brands;
            }

            let dist = levenshtein(&norm_stem, &official_stem);
            let max_dist = if official_stem.len() >= 8 {
                2
            } else if official_stem.len() >= 5 {
                1
            } else {
                0
            };
            let homoglyph_match = norm_stem == official_stem && reg_stem != official_stem;
            if !is_official
                && (homoglyph_match
                    || (dist > 0
                        && dist <= max_dist
                        && norm_stem.len().abs_diff(official_stem.len()) <= 1))
            {
                let reason = if homoglyph_match {
                    format!("Tên miền \"{reg_domain}\" dùng ký tự giả dạng \"{official}\"")
                } else {
                    format!(
                        "Tên miền \"{reg_domain}\" rất giống \"{official}\" (khoảng cách Levenshtein = {dist})"
                    )
                };
                best_spoof = Some((brand.name, reason));
                break 'brands;
            }
        }
    }

    if let Some((brand_name, reason)) = best_spoof {
        score += 50;
        signals.push(Signal {
            id: "lookalike_domain".to_string(),
            severity: "high".to_string(),
            title: format!("Nghi vấn giả mạo {brand_name}: {reason}"),
        });
    }

    UrlAnalysis {
        score,
        signals,
        hostname,
        trusted_brand: None,
        trusted_ugc: false,
        is_search_engine: false,
        is_local: false,
    }
}

fn is_host_boundary_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_' || ch == '-'
}

pub fn extract_real_displayed_host(raw_text: &str) -> String {
    let text = raw_text.trim();
    if text.is_empty() {
        return String::new();
    }
    for cap in DISPLAY_HOST_RE.captures_iter(text) {
        let Some(full) = cap.get(0) else {
            continue;
        };
        let before_ok = text[..full.start()]
            .chars()
            .next_back()
            .map(|c| !is_host_boundary_char(c))
            .unwrap_or(true);
        let after_ok = text[full.end()..]
            .chars()
            .next()
            .map(|c| !is_host_boundary_char(c))
            .unwrap_or(true);
        if !before_ok || !after_ok {
            continue;
        }
        let has_scheme_or_www = cap.get(1).is_some();
        let raw_host = if has_scheme_or_www {
            cap.get(2).map(|m| m.as_str()).unwrap_or("")
        } else {
            cap.get(3).map(|m| m.as_str()).unwrap_or("")
        }
        .to_lowercase();
        if raw_host.is_empty() || NON_DOMAIN_EXT_RE.is_match(&raw_host) {
            continue;
        }
        if !has_scheme_or_www {
            let tld = cap.get(4).map(|m| m.as_str()).unwrap_or("").to_lowercase();
            if !VALID_TLDS.contains(tld.as_str()) {
                continue;
            }
        }
        return raw_host.strip_prefix("www.").unwrap_or(&raw_host).to_string();
    }
    String::new()
}

pub fn check_mismatched_anchor(visible_text: &str, href_url: &str) -> Option<String> {
    let shown_host = extract_real_displayed_host(visible_text);
    if shown_host.is_empty() {
        return None;
    }
    let parsed = Url::parse(href_url).ok()?;
    let actual = parsed
        .host_str()?
        .to_lowercase();
    let actual_host = actual.strip_prefix("www.").unwrap_or(&actual);
    if actual_host.is_empty() || is_trusted_host(actual_host).is_some() {
        return None;
    }
    let dot_shown = format!(".{shown_host}");
    if shown_host != actual_host && !actual_host.ends_with(&dot_shown) {
        return Some(format!(
            "Chữ hiển thị là \"{shown_host}\" nhưng thực chất dẫn tới \"{actual_host}\""
        ));
    }
    None
}

pub fn resolve_target_href(raw_href: &str, context_text: &str) -> String {
    let mut current = raw_href.trim().to_string();
    for _ in 0..3 {
        let Ok(u) = Url::parse(&current) else {
            break;
        };
        let mut advanced = false;
        for (k, v) in u.query_pairs() {
            if matches!(k.as_ref(), "q" | "url" | "u" | "redirect" | "target") {
                let decoded = safe_decode_url(v.as_ref()).trim().to_string();
                let low = decoded.to_lowercase();
                if (low.starts_with("http://") || low.starts_with("https://")) && decoded != current
                {
                    current = decoded;
                    advanced = true;
                    break;
                }
            }
        }
        if advanced {
            continue;
        }
        let host = u.host_str().unwrap_or("");
        let path = u.path();
        if (host.ends_with("coccoc.com") && path.contains("/goto"))
            || (host.contains("google.") && (path == "/url" || path.contains("/goto")))
        {
            if let Some(m) = URL_IN_TEXT_RE.find(context_text) {
                if m.as_str() != current {
                    current = m.as_str().to_string();
                    continue;
                }
            }
            static HOST_IN_CTX: Lazy<Regex> = Lazy::new(|| {
                Regex::new(r"(?i)\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.([a-z]{2,10}))\b").unwrap()
            });
            if let Some(cap) = HOST_IN_CTX.captures(context_text) {
                let h = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                let tld = cap.get(2).map(|m| m.as_str()).unwrap_or("").to_lowercase();
                if VALID_TLDS.contains(tld.as_str())
                    && !h.ends_with("coccoc.com")
                    && !h.ends_with("google.com")
                {
                    current = format!("https://{h}");
                    continue;
                }
            }
        }
        break;
    }
    current
}

pub fn analyze_link(text: &str, href: &str, context_text: &str) -> LinkAnalysis {
    let visible_text = text.trim();
    let ctx_text = context_text.trim();
    let is_search_redirect = Url::parse(href)
        .map(|u| {
            let h = u.host_str().unwrap_or("");
            let p = u.path();
            (h.ends_with("coccoc.com") && p.contains("/goto"))
                || (h.contains("google.") && (p == "/url" || p.contains("/goto")))
                || h == "l.facebook.com"
        })
        .unwrap_or(false);

    let target_href = resolve_target_href(href, &format!("{visible_text} {ctx_text}"));
    let mismatch = check_mismatched_anchor(visible_text, &target_href);
    let url_res = analyze_url(&target_href, false);
    let host = url_res.hostname.clone();
    let is_edu_or_gov = host.ends_with(".edu.vn") || host.ends_with(".gov.vn");

    if url_res.trusted_brand.is_some() && !is_edu_or_gov && !target_href.contains("composer/goto") {
        return LinkAnalysis {
            score: 0,
            target_href,
            hostname: host,
            reasons: vec![],
        };
    }

    let mut reasons = Vec::new();
    let mut score = url_res.score;
    if let Some(ref m) = mismatch {
        reasons.push(m.clone());
        score += 45;
    }
    for s in &url_res.signals {
        reasons.push(s.title.clone());
    }

    let decoded_href = safe_decode_url(&target_href);
    let vis_low = visible_text.to_lowercase();
    let is_bare_url_text = vis_low.starts_with("http://")
        || vis_low.starts_with("https://")
        || visible_text.contains('›')
        || (!host.is_empty() && vis_low.contains(&host));
    let cue_scope = if (is_search_redirect || is_edu_or_gov || is_bare_url_text) && !ctx_text.is_empty() {
        format!("{visible_text} {ctx_text} {decoded_href}")
    } else {
        format!("{visible_text} {decoded_href}")
    };
    let combined_raw = cue_scope.to_lowercase();
    let has_diac = VN_DIACRITIC_RE.is_match(&combined_raw);
    let combined_folded = fold_vietnamese(&cue_scope).replace(['-', '_', '/', '+'], " ");

    static GAMBLING_STRICT_1: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(soi keo|vao keo|chot keo|keo bong da|ty le keo|app ca do|web ca do|keo nha cai|keo chau a|trang ca do|trang ca cuoc|trang web ca cuoc|ca do bong da|ca cuoc bong da|ca cuoc the thao|tai xiu|no hu|xoc dia|lo de|danh de|da ga|ban ca|danh bai|game bai|cadobongda|cacuocbongda|cacuocthethao|keonhacai|nhacaiuytin|taixiu|xocdia|nohu|lodeonline|kubet|8xbet|jun88|hi88|shbet|f8bet|789bet|fb88|fun88|sunwin|go88|rikvip|bet365|1xbet|vn88|sbobet|188bet|hitclub|rik88|vsbet|okvip|ae888|sv388|qh88|ku11|mu88|mb66|qq88|uu88|soc88|five88|uk88|ta88|da88|debet|sin88|red88|may88|lucky88|bong88|viva88|mibet|zbet|fabet|lode88|sodo66)").unwrap()
    });
    static GAMBLING_DIAC_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(cá độ|cá cược|nhà cái)").unwrap());
    static GAMBLING_NODIAC_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"\b(ca do|ca cuoc|nha cai)\b").unwrap());
    static ADULT_STRICT_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(phim sex|web sex|clip sex|clip nong|anh nong|truyen sex|truyen nguoi lon|phim nguoi lon|phim cap 3|link full khong che|gai goi|(?:phim|clip|truyen|anh|xem|link|web)\s*18(?:\s*plus|\s*cong|\b)|18\s*plus|vlxx|xvideos|xnxx|pornhub|xhamster|redtube|youporn|spankbang|javhd|javfull|javfree|missav|supjav|jable|avgle|phe18|sextop|heovl|phimheo|gaigu|checkerviet|thiendia|rphang|nhentai|hentaivn|hentai|stripchat|chaturbate|brazzers|web doi truy|an pham doi truy)").unwrap()
    });
    static OFFICIAL_ANCHOR_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(cong dich vu cong|dich vu cong quoc gia|vneid|tong cuc thue|etax mobile|bao hiem xa hoi|vssid|vietcombank|vcb digibank|bidv smartbanking|mb bank)").unwrap()
    });
    static OFFICIAL_ACTION_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(dang nhap|xac minh|cap nhat|tai app|tai apk|nhan ho tro|tra cuu phat nguoi)").unwrap()
    });

    let gambling_strict = GAMBLING_STRICT_1.is_match(&combined_folded)
        || if has_diac {
            GAMBLING_DIAC_RE.is_match(&combined_raw.replace(['-', '_', '/', '+'], " "))
        } else {
            GAMBLING_NODIAC_RE.is_match(&combined_folded)
        };
    let adult_strict = ADULT_STRICT_RE.is_match(&combined_folded);
    let official_anchor_claim = OFFICIAL_ANCHOR_RE.is_match(&combined_folded);
    let official_action_cue = OFFICIAL_ACTION_RE.is_match(&combined_folded);

    let full_ctx_folded =
        fold_vietnamese(&format!("{visible_text} {ctx_text} {decoded_href}")).replace(['-', '_', '/', '+'], " ");
    let is_enforcement_news = LEGAL_OR_NEWS_SAFE_RE.is_match(&full_ctx_folded);
    let is_adult_safe_edu = ADULT_SAFE_EDU_RE.is_match(&full_ctx_folded);
    let has_commercial_promo =
        COMMERCIAL_GAMBLING_PROMO_RE.is_match(&full_ctx_folded) || decoded_href.to_lowercase().contains("/store/");

    if is_enforcement_news
        && !has_commercial_promo
        && mismatch.is_none()
        && url_res
            .signals
            .iter()
            .all(|s| s.id == "gambling_url" || s.id == "adult_url")
    {
        return LinkAnalysis {
            score: 0,
            target_href,
            hostname: host,
            reasons: vec![],
        };
    }

    if is_edu_or_gov && gambling_strict && has_commercial_promo && !is_enforcement_news {
        score += 55;
        reasons.push(format!(
            "Nghi vấn trang {host} bị chèn liên kết ẩn / SEO bẩn cá độ"
        ));
    } else if !is_edu_or_gov
        && gambling_strict
        && url_res.trusted_brand.is_none()
        && !is_enforcement_news
        && !host.is_empty()
    {
        score += 42;
        reasons.push(format!("Liên kết ({host}) quảng bá nội dung cá độ / cờ bạc"));
    }

    if !is_edu_or_gov
        && adult_strict
        && url_res.trusted_brand.is_none()
        && !is_enforcement_news
        && !is_adult_safe_edu
        && !host.is_empty()
    {
        score += 58;
        reasons.push(format!(
            "Liên kết ({host}) chứa nội dung hoặc ấn phẩm đồi trụy (18+)"
        ));
    }

    if !is_edu_or_gov
        && official_anchor_claim
        && official_action_cue
        && url_res.trusted_brand.is_none()
        && !is_enforcement_news
        && !host.is_empty()
    {
        score += 48;
        reasons.push(format!(
            "Liên kết mạo danh trang chính thức nhưng trỏ về tên miền lạ ({host})"
        ));
    }

    if cue_scope.to_lowercase().contains("apps on google play")
        && !host.is_empty()
        && host != "play.google.com"
        && !host.ends_with(".google.com")
    {
        score += 40;
        reasons.push(format!(
            "Tiêu đề mạo danh Google Play nhưng trỏ về {host}"
        ));
    }

    let mut dedup_reasons = Vec::new();
    let mut seen = HashSet::new();
    for r in reasons {
        if seen.insert(r.clone()) {
            dedup_reasons.push(r);
        }
    }

    LinkAnalysis {
        score: score.min(100),
        target_href,
        hostname: host,
        reasons: dedup_reasons,
    }
}

fn accented_required(pat: &str) -> Option<&'static [&'static str]> {
    match pat {
        "ca do" => Some(&["cá độ"]),
        "ca cuoc" => Some(&["cá cược"]),
        "danh bac" => Some(&["đánh bạc"]),
        "nha cai" => Some(&["nhà cái"]),
        "danh bai" => Some(&["đánh bài"]),
        "danh de" => Some(&["đánh đề"]),
        "lo de" => Some(&["lô đề"]),
        "da ga" => Some(&["đá gà"]),
        "ban ca" => Some(&["bắn cá"]),
        "du ma" => Some(&["đụ má", "đù má"]),
        "dit me" => Some(&["địt mẹ", "đít mẹ"]),
        "vai lon" => Some(&["vãi lồn"]),
        "ngu lon" => Some(&["ngu lồn"]),
        "dau buoi" => Some(&["đầu buồi"]),
        "anh nong" => Some(&["ảnh nóng"]),
        "clip nong" => Some(&["clip nóng"]),
        "lam tinh" => Some(&["làm tình"]),
        "bu lon" => Some(&["bú lồn"]),
        "bu cac" => Some(&["bú cặc"]),
        "lo clip" => Some(&["lộ clip"]),
        "gai goi" => Some(&["gái gọi"]),
        "soc lo" => Some(&["sóc lọ"]),
        "chich nhau" => Some(&["chịch nhau"]),
        "tai xiu" => Some(&["tài xỉu"]),
        "no hu" => Some(&["nổ hũ"]),
        "xoc dia" => Some(&["xóc đĩa"]),
        "keo ngu" => Some(&["kẹo ngủ"]),
        "keo thom" => Some(&["kèo thơm"]),
        "soi keo" => Some(&["soi kèo"]),
        "vao keo" => Some(&["vào kèo"]),
        "me may" => Some(&["mẹ mày"]),
        _ => None,
    }
}

static DU_MA_FALSE_PREFIX_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?:^|\s)(?:vi|thi)\s+du ma(?:\s|$|[?!.,:;])").unwrap());

fn is_likely_proper_name(raw: &str) -> bool {
    let words: Vec<&str> = raw.split_whitespace().collect();
    if !(2..=4).contains(&words.len()) {
        return false;
    }
    words.iter().all(|w| {
        let mut chars = w.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !first.is_uppercase() {
            return false;
        }
        chars.clone().count() >= 1 && chars.all(|c| c.is_lowercase())
    })
}

struct TextAnalysis {
    score: u32,
    rules_score: u32,
    ai_score: u32,
    embedded_url_score: u32,
    matched_groups: Vec<String>,
    signals: Vec<Signal>,
    ai_semantic: Option<SemanticPrediction>,
    xai_tokens: Vec<TokenAttribution>,
    is_benign_context: bool,
}

fn contains_word_phrase(haystack: &str, pat: &str) -> bool {
    let regex_str = format!(r"(?:^|\s){}(?:\s|$|[?!.,:;])", regex::escape(pat));
    Regex::new(&regex_str)
        .map(|r| r.is_match(haystack))
        .unwrap_or(false)
}

fn match_unaccented_guarded(haystack: &str, pat: &str) -> bool {
    if !contains_word_phrase(haystack, pat) {
        return false;
    }
    if pat == "du ma" {
        let cleaned = DU_MA_FALSE_PREFIX_RE.replace_all(haystack, " ");
        return contains_word_phrase(&cleaned, pat);
    }
    true
}

fn matches_behavior_pattern(
    pat: &str,
    folded: &str,
    deobf_folded: &str,
    lower_raw: &str,
    deobf_raw: &str,
    has_diacritics: bool,
) -> bool {
    if let Some(variants) = accented_required(pat) {
        if has_diacritics {
            variants
                .iter()
                .any(|v| lower_raw.contains(v) || deobf_raw.contains(v))
        } else {
            match_unaccented_guarded(folded, pat) || match_unaccented_guarded(deobf_folded, pat)
        }
    } else {
        folded.contains(pat) || deobf_folded.contains(pat)
    }
}

fn compute_sem_pts(
    pred: &SemanticPrediction,
    semantic_only: bool,
    word_count: usize,
    folded_len: usize,
    matched_groups_len: usize,
    has_short_semantic_evidence: bool,
    allow_ai_only: bool,
    is_legal_news_context: bool,
) -> u32 {
    if !pred.ready || pred.label == "safe" {
        return 0;
    }
    let rp = pred.risk_prob;
    if is_legal_news_context && (pred.label == "gambling_illegal" || pred.label == "scam") {
        return 0;
    }
    if semantic_only {
        let is_very_short = word_count <= 5 || folded_len < 22;
        if (word_count < 7 || folded_len < 32) && !has_short_semantic_evidence {
            return 0;
        }
        let ok_tokens = pred.token_hits >= 3
            || (has_short_semantic_evidence && pred.token_hits >= 2 && pred.confidence >= 0.65 && rp >= 0.72);
        if !ok_tokens || folded_len < 5 {
            return 0;
        }
        if pred.confidence >= 0.84 && rp >= 0.88 {
            return 62;
        }
        if (!is_very_short && pred.confidence >= 0.74 && rp >= 0.80)
            || (is_very_short && pred.confidence >= 0.82 && rp >= 0.85)
            || (has_short_semantic_evidence && pred.confidence >= 0.65 && rp >= 0.72)
            || (!is_very_short && pred.confidence >= 0.58 && rp >= 0.75 && pred.token_hits >= 12)
        {
            return 42;
        }
        if !is_very_short && pred.confidence >= 0.60 && rp >= 0.74 {
            return 22;
        }
        return 0;
    }
    let min_hits = if matched_groups_len > 0 { 3 } else { 5 };
    if !allow_ai_only || pred.token_hits < min_hits {
        return 0;
    }
    if pred.confidence >= 0.76 && rp >= 0.82 {
        return 48;
    }
    if (pred.confidence >= 0.52 && rp >= 0.58) || rp >= 0.66 {
        return 34;
    }
    if matched_groups_len > 0 && rp >= 0.50 {
        return 24;
    }
    0
}

fn empty_text_analysis(is_benign_context: bool) -> TextAnalysis {
    TextAnalysis {
        score: 0,
        rules_score: 0,
        ai_score: 0,
        embedded_url_score: 0,
        matched_groups: vec![],
        signals: vec![],
        ai_semantic: None,
        xai_tokens: vec![],
        is_benign_context,
    }
}

fn analyze_text(
    raw_text: &str,
    semantic_model: Option<&SemanticModel>,
    disable_semantic: bool,
    semantic_only: bool,
    is_web_page: bool,
    has_url_risk: bool,
) -> TextAnalysis {
    let lower_raw = strip_zero_width(raw_text).to_lowercase();
    let deobf_raw = deobfuscate_chat_text(raw_text);
    let has_diacritics = VN_DIACRITIC_RE.is_match(&lower_raw);
    let folded = fold_vietnamese(raw_text);
    let deobf_folded = if deobf_raw != lower_raw.trim() {
        fold_vietnamese(&deobf_raw)
    } else {
        folded.clone()
    };

    if (folded.is_empty() && deobf_folded.is_empty())
        || CHAT_UI_CHROME_RE.is_match(&folded)
        || CHAT_SYSTEM_EVENT_RE.is_match(&folded)
    {
        return empty_text_analysis(false);
    }

    let sem_clean_raw = if semantic_only {
        TRAILING_CHAT_TS_RAW_RE
            .replace(&strip_zero_width(raw_text), "")
            .trim()
            .to_string()
    } else {
        strip_zero_width(raw_text)
    };
    let folded_clean = if semantic_only {
        TRAILING_CHAT_TS_FOLDED_RE.replace(&folded, "").trim().to_string()
    } else {
        folded.clone()
    };
    let deobf_clean = if semantic_only {
        TRAILING_CHAT_TS_FOLDED_RE.replace(&deobf_folded, "").trim().to_string()
    } else {
        deobf_folded.clone()
    };
    if semantic_only && folded_clean.is_empty() && deobf_clean.is_empty() {
        return empty_text_analysis(false);
    }

    let mut raw_groups: Vec<String> = Vec::new();
    let mut matched_groups: Vec<String> = Vec::new();
    let mut isolation_hits: Vec<&'static str> = Vec::new();
    let mut signals: Vec<Signal> = Vec::new();
    let mut score: u32 = 0;

    for group in BEHAVIOR_GROUPS.iter() {
        let mut hits = Vec::new();
        for &pat in group.patterns {
            if matches_behavior_pattern(
                pat,
                &folded_clean,
                &deobf_clean,
                &lower_raw,
                &deobf_raw,
                has_diacritics,
            ) {
                hits.push(pat);
            }
        }
        if !hits.is_empty() {
            raw_groups.push(group.id.to_string());
            if semantic_only && !SEMANTIC_ONLY_EXPLICIT_GROUPS.contains(group.id) {
                continue;
            }
            matched_groups.push(group.id.to_string());
            if group.id == "isolation" {
                isolation_hits = hits.clone();
            }
            score += group.weight;
            signals.push(Signal {
                id: format!("text_{}", group.id),
                severity: if HIGH_SEVERITY_GROUPS.contains(group.id) {
                    "high"
                } else {
                    "medium"
                }
                .to_string(),
                title: format!(
                    "{} ({})",
                    group.label,
                    hits.iter().take(2).copied().collect::<Vec<_>>().join(", ")
                ),
            });
        }
    }

    for rule in CHAT_SHORTHAND_RULES.iter() {
        if raw_groups.iter().any(|g| g == rule.group_id) {
            continue;
        }
        if rule.regex.is_match(&deobf_clean)
            || rule.regex.is_match(&deobf_raw)
            || rule.regex.is_match(&folded_clean)
        {
            raw_groups.push(rule.group_id.to_string());
            if semantic_only && !SEMANTIC_ONLY_EXPLICIT_GROUPS.contains(rule.group_id) {
                continue;
            }
            if matched_groups.iter().any(|g| g == rule.group_id) {
                continue;
            }
            matched_groups.push(rule.group_id.to_string());
            if rule.group_id == "isolation" {
                isolation_hits = vec![rule.tag];
            }
            score += rule.weight;
            signals.push(Signal {
                id: format!("text_{}_shorthand", rule.group_id),
                severity: rule.severity.to_string(),
                title: format!("{} ({})", rule.label, rule.tag),
            });
        }
    }

    let mild_isolation_only = matched_groups.len() == 1
        && matched_groups[0] == "isolation"
        && isolation_hits
            .iter()
            .all(|h| MILD_ISOLATION_ONLY.contains(h));

    if matched_groups.len() >= 2 {
        let bonus = if matched_groups.iter().any(|g| g == "isolation") {
            28
        } else {
            18
        };
        score += bonus;
        signals.push(Signal {
            id: "composite_manipulation".to_string(),
            severity: "high".to_string(),
            title: format!(
                "Phát hiện đồng thời {} nhóm dấu hiệu bất thường",
                matched_groups.len()
            ),
        });
    } else if mild_isolation_only
        || (matched_groups.len() == 1
            && !HIGH_SEVERITY_GROUPS.contains(matched_groups[0].as_str())
            && score < 35)
    {
        score = score.min(22);
    }

    if GROOMING_SECRECY_RE.is_match(&deobf_folded) {
        if !matched_groups.iter().any(|g| g == "isolation") {
            matched_groups.push("isolation".to_string());
        }
        score += 56;
        signals.push(Signal {
            id: "grooming_secrecy".to_string(),
            severity: "high".to_string(),
            title: "Dấu hiệu dụ dỗ gửi ảnh riêng tư / yêu cầu giữ bí mật (nguy cơ xâm hại hoặc bắt cóc online)".to_string(),
        });
    }

    for (id, weight, title, re) in [
        (
            "fake_shipper_transfer",
            52u32,
            "Dấu hiệu giả mạo shipper / giao hàng yêu cầu chuyển khoản trước hoặc gửi OTP",
            &*FAKE_SHIPPER_TRANSFER_RE,
        ),
        (
            "fake_vneid_apk",
            58u32,
            "Dấu hiệu giả mạo VNeID / cơ quan nhà nước dụ cài tệp APK hoặc app lạ",
            &*FAKE_VNEID_APK_RE,
        ),
        (
            "fake_apk_text",
            58u32,
            "Dấu hiệu dụ tải/cài tệp cài đặt (.apk / .exe) ngoài cửa hàng ứng dụng chính thức",
            &*FAKE_APK_TEXT_RE,
        ),
        (
            "fake_police_scam",
            62u32,
            "Dấu hiệu mạo danh công an / viện kiểm sát đe dọa rửa tiền hoặc ép chứng minh tài chính",
            &*FAKE_POLICE_SCAM_RE,
        ),
        (
            "fake_prize_transfer",
            52u32,
            "Dấu hiệu lừa chuyển tiền / đóng phí để nhận thưởng hoặc nhận quà",
            &*FAKE_PRIZE_TRANSFER_RE,
        ),
    ] {
        if re.is_match(&deobf_folded) {
            if !matched_groups.iter().any(|g| g == "impersonation") {
                matched_groups.push("impersonation".to_string());
            }
            if !matched_groups.iter().any(|g| g == "credential_or_money") {
                matched_groups.push("credential_or_money".to_string());
            }
            score += weight;
            signals.push(Signal {
                id: id.to_string(),
                severity: "high".to_string(),
                title: title.to_string(),
            });
        }
    }

    if FAKE_DEPOSIT_BONUS_RE.is_match(&deobf_folded) {
        if !matched_groups.iter().any(|g| g == "gambling_illegal") {
            matched_groups.push("gambling_illegal".to_string());
        }
        if !raw_groups.iter().any(|g| g == "gambling_illegal") {
            raw_groups.push("gambling_illegal".to_string());
        }
        score += 48;
        signals.push(Signal {
            id: "fake_deposit_bonus".to_string(),
            severity: "high".to_string(),
            title: "Dấu hiệu dụ dỗ nạp tiền nhận thưởng / nhân đôi (cá độ hoặc lừa đảo)".to_string(),
        });
    }

    if deobf_raw != lower_raw.trim() && OBFUSCATED_GAMBLING_RE.is_match(&deobf_clean) {
        if !matched_groups.iter().any(|g| g == "gambling_illegal") {
            matched_groups.push("gambling_illegal".to_string());
        }
        if !raw_groups.iter().any(|g| g == "gambling_illegal") {
            raw_groups.push("gambling_illegal".to_string());
        }
        score += 52;
        signals.push(Signal {
            id: "obfuscated_gambling".to_string(),
            severity: "high".to_string(),
            title: "Phát hiện từ khóa cá độ / tài xỉu cố tình chèn ký tự ẩn để né bộ lọc".to_string(),
        });
    }

    for hit in detect_vietnamese_spoonerism(raw_text) {
        if !matched_groups.iter().any(|g| g == hit.group_id) {
            matched_groups.push(hit.group_id.to_string());
            score += hit.weight;
        }
        signals.push(Signal {
            id: "vn_spoonerism".to_string(),
            severity: "high".to_string(),
            title: format!(
                "Phát hiện nói lái / đảo vần né bộ lọc (\"{}\" → \"{}\")",
                hit.raw_pair, hit.decoded_vi
            ),
        });
    }

    let has_commercial_promo = COMMERCIAL_GAMBLING_PROMO_RE.is_match(&folded);
    let has_direct_scam_cta = DIRECT_SCAM_CTA_RE.is_match(&folded);
    let is_legal_news_context =
        LEGAL_OR_NEWS_SAFE_RE.is_match(&folded) && !has_commercial_promo && !has_direct_scam_cta;
    let is_benign_security_warning =
        BENIGN_SECURITY_WARNING_RE.is_match(&folded) && !has_commercial_promo;
    let is_benign_family_school = BENIGN_FAMILY_SCHOOL_RE.is_match(&folded)
        && !has_commercial_promo
        && !matched_groups.iter().any(|g| {
            matches!(
                g.as_str(),
                "isolation" | "gambling_illegal" | "adult_nsfw" | "harassment_threat"
            )
        })
        && !signals
            .iter()
            .any(|s| s.id == "fake_vneid_apk" || s.id == "fake_apk_text")
        && !SENSITIVE_FAMILY_GUARD_RE.is_match(&folded);

    let single = if matched_groups.len() == 1 {
        Some(matched_groups[0].as_str())
    } else {
        None
    };

    let is_enforcement_news = !matched_groups.is_empty()
        && matched_groups.iter().all(|g| {
            matches!(
                g.as_str(),
                "gambling_illegal" | "illegal_contraband" | "illegal_black_credit" | "impersonation"
            )
        })
        && is_legal_news_context;
    let is_adult_education = single == Some("adult_nsfw")
        && (ADULT_SAFE_EDU_RE.is_match(&folded) || is_legal_news_context);
    let is_safe_awareness = matches!(
        single,
        Some("harassment_threat" | "misinfo_fake_news" | "isolation")
    ) && (ADULT_SAFE_EDU_RE.is_match(&folded)
        || is_legal_news_context
        || is_benign_security_warning);
    let is_benign_advisories = is_benign_security_warning
        && matched_groups.iter().all(|g| {
            matches!(
                g.as_str(),
                "credential_or_money" | "impersonation" | "isolation" | "gambling_illegal"
            )
        });

    if is_enforcement_news
        || is_adult_education
        || is_safe_awareness
        || is_benign_advisories
        || is_benign_family_school
    {
        return empty_text_analysis(true);
    }

    let rules_score = score;
    let mut ai_score = 0u32;

    let has_short_semantic_evidence = !matched_groups.is_empty()
        || !raw_groups.is_empty()
        || SHORT_PROFANITY_FOLDED_RE.is_match(&folded_clean)
        || (has_diacritics && SHORT_PROFANITY_ACCENTED_RE.is_match(&lower_raw));

    let sem_word_count = if folded_clean.is_empty() {
        0
    } else {
        folded_clean.split(' ').count()
    };
    let word_count = if folded.is_empty() {
        0
    } else {
        folded.split(' ').count()
    };
    let allow_ai_only = !matched_groups.is_empty() || (word_count >= 10 && folded.len() >= 45);

    let mut ai_semantic = None;
    let mut sem_input = sem_clean_raw;
    if semantic_only && raw_groups.iter().any(|g| g == "gambling_illegal") {
        let step1 = deobfuscate_chat_text(&sem_input);
        let step2 = GAMBLING_SEM_KEO_RE.replace_all(&step1, "kèo");
        let step3 = GAMBLING_SEM_TX_RE.replace_all(&step2, "tài xỉu");
        let step4 = GAMBLING_SEM_CD_RE.replace_all(&step3, "cá độ");
        let expanded = step4.into_owned();
        if !expanded.is_empty() && expanded != sem_input {
            sem_input = expanded;
        }
    }
    let trimmed_sem = sem_input.trim();
    let is_bare_url_text = URL_IN_TEXT_RE
        .find(trimmed_sem)
        .map(|m| m.as_str().len() == trimmed_sem.len())
        .unwrap_or(false);
    let skip_proper_name_sem = semantic_only
        && matched_groups.is_empty()
        && is_likely_proper_name(trimmed_sem)
        && !BEHAVIOR_GROUPS.iter().any(|g| {
            g.patterns.iter().any(|&pat| {
                matches_behavior_pattern(
                    pat,
                    &folded_clean,
                    &deobf_clean,
                    &lower_raw,
                    &deobf_raw,
                    has_diacritics,
                )
            })
        });
    let min_sem_chars = if semantic_only { 5 } else { 12 };

    if !disable_semantic && !is_benign_security_warning && !is_bare_url_text && !skip_proper_name_sem {
        if let Some(sem) = semantic_model {
            if folded_clean.len() >= min_sem_chars {
                let mut pred = sem.predict(&sem_input);
                let sem_lower = sem_input.to_lowercase();
                if sem_lower != sem_input {
                    let lower_pred = sem.predict(&sem_lower);
                    let orig_pts = compute_sem_pts(
                        &pred,
                        semantic_only,
                        sem_word_count,
                        folded_clean.len(),
                        matched_groups.len(),
                        has_short_semantic_evidence,
                        allow_ai_only,
                        is_legal_news_context,
                    );
                    let lower_pts = compute_sem_pts(
                        &lower_pred,
                        semantic_only,
                        sem_word_count,
                        folded_clean.len(),
                        matched_groups.len(),
                        has_short_semantic_evidence,
                        allow_ai_only,
                        is_legal_news_context,
                    );
                    if lower_pts > orig_pts
                        || (lower_pts == orig_pts
                            && lower_pred.label != "safe"
                            && lower_pred.confidence > pred.confidence)
                    {
                        pred = lower_pred;
                    }
                }

                let suppress_legal = is_legal_news_context
                    && (pred.label == "gambling_illegal" || pred.label == "scam");
                let has_high_sev_group = matched_groups.iter().any(|g| {
                    matches!(
                        g.as_str(),
                        "isolation"
                            | "gambling_illegal"
                            | "adult_nsfw"
                            | "harassment_threat"
                            | "misinfo_fake_news"
                            | "illegal_contraband"
                            | "illegal_black_credit"
                    )
                });
                let clamp_clean_web_ai =
                    is_web_page && !has_url_risk && !has_high_sev_group && matched_groups.len() <= 1;
                let mut sem_pts = compute_sem_pts(
                    &pred,
                    semantic_only,
                    sem_word_count,
                    folded_clean.len(),
                    matched_groups.len(),
                    has_short_semantic_evidence,
                    allow_ai_only,
                    is_legal_news_context,
                );
                if clamp_clean_web_ai && sem_pts > 0 {
                    sem_pts = sem_pts.min(7);
                }
                if !suppress_legal && sem_pts > 0 {
                    ai_score = sem_pts;
                    score += sem_pts;
                    if !semantic_only || sem_pts >= 30 {
                        let label_vi = if pred.label == "gambling_illegal" {
                            "Cá độ / Vi phạm pháp luật"
                        } else {
                            "Lừa đảo / Thao túng tâm lý"
                        };
                        let shown_pct = (pred.confidence * 100.0).round() as u32;
                        signals.push(Signal {
                            id: "ai_semantic".to_string(),
                            severity: if sem_pts >= 42 { "high" } else { "medium" }.to_string(),
                            title: format!(
                                "AI ngữ nghĩa (Tầng 1B · LCS2 BGE-M3) dự đoán {shown_pct}% thuộc nhóm {label_vi}"
                            ),
                        });
                    }
                }
                ai_semantic = Some(pred);
            }
        }
    }

    let mut embedded_url_max = 0u32;
    for m in URL_IN_TEXT_RE.find_iter(raw_text).take(5) {
        let res = analyze_url(m.as_str(), false);
        if res.score > embedded_url_max {
            embedded_url_max = res.score;
        }
        signals.extend(res.signals);
    }
    score += embedded_url_max;
    let xai_tokens = ai_semantic
        .as_ref()
        .map(|s| s.top_tokens.clone())
        .unwrap_or_default();

    TextAnalysis {
        score,
        rules_score,
        ai_score,
        embedded_url_score: embedded_url_max,
        matched_groups,
        signals,
        ai_semantic,
        xai_tokens,
        is_benign_context: false,
    }
}

struct OfficialClaimRule {
    name: &'static str,
    official: &'static str,
    pattern: Regex,
}

static OFFICIAL_PAGE_CLAIM_RULES: Lazy<Vec<OfficialClaimRule>> = Lazy::new(|| {
    vec![
        OfficialClaimRule {
            name: "Cổng Dịch vụ công Quốc gia",
            official: "dichvucong.gov.vn",
            pattern: Regex::new(r"(cong dich vu cong quoc gia|dich vu cong truc tuyen)").unwrap(),
        },
        OfficialClaimRule {
            name: "VNeID (Bộ Công an)",
            official: "vneid.gov.vn",
            pattern: Regex::new(r"(ung dung vneid|dinh danh dien tu vneid|cap nhat vneid)").unwrap(),
        },
        OfficialClaimRule {
            name: "Tổng cục Thuế (eTax)",
            official: "gdt.gov.vn",
            pattern: Regex::new(r"(tong cuc thue|etax mobile|hoan thue thu nhap ca nhan)").unwrap(),
        },
        OfficialClaimRule {
            name: "BHXH Việt Nam (VssID)",
            official: "baohiemxahoi.gov.vn",
            pattern: Regex::new(r"(bao hiem xa hoi viet nam|ung dung vssid)").unwrap(),
        },
        OfficialClaimRule {
            name: "Vietcombank Digibank",
            official: "vietcombank.com.vn",
            pattern: Regex::new(r"(vcb digibank|ngan hang vietcombank)").unwrap(),
        },
        OfficialClaimRule {
            name: "BIDV SmartBanking",
            official: "bidv.com.vn",
            pattern: Regex::new(r"(bidv smartbanking|ngan hang bidv)").unwrap(),
        },
        OfficialClaimRule {
            name: "MB Bank",
            official: "mbbank.com.vn",
            pattern: Regex::new(r"(ngan hang quan doi mb|app mbbank)").unwrap(),
        },
    ]
});

fn extract_kill_chain_stages(
    text_res: &TextAnalysis,
    url_res: &UrlAnalysis,
    raw_text: &str,
) -> Vec<String> {
    let mut stages = Vec::new();
    let has_grp = |g: &str| text_res.matched_groups.iter().any(|x| x == g);
    let has_sig = |id: &str| {
        url_res.signals.iter().any(|s| s.id == id) || text_res.signals.iter().any(|s| s.id == id)
    };
    if has_grp("impersonation")
        || has_sig("fake_police_scam")
        || has_sig("fake_shipper_transfer")
        || has_sig("official_site_impersonation")
    {
        stages.push("LURE_IMPERSONATION".to_string());
    }
    if has_grp("isolation") || has_sig("grooming_secrecy") {
        stages.push("ISOLATION_SECRECY".to_string());
    }
    if has_grp("urgency") {
        stages.push("URGENCY_FEAR".to_string());
    }
    if has_grp("credential_or_money")
        || has_sig("fake_vneid_apk")
        || has_sig("fake_apk_text")
        || has_sig("fake_official_apk")
        || has_sig("untrusted_installer_url")
        || has_sig("fake_prize_transfer")
    {
        stages.push("MONEY_OTP_APK".to_string());
    }
    if has_grp("gambling_illegal") || has_sig("gambling_url") || has_sig("fake_deposit_bonus") {
        stages.push("GAMBLING_FUNNEL".to_string());
    }
    let has_embedded_url = URL_IN_TEXT_RE.is_match(raw_text);
    if (url_res.score > 0
        || text_res.embedded_url_score > 0
        || (has_embedded_url && !text_res.matched_groups.is_empty()))
        && !(url_res.trusted_brand.is_some() && !url_res.trusted_ugc)
    {
        stages.push("EXTERNAL_LINK".to_string());
    }
    stages
}

pub fn evaluate(opts: &EvaluateOptions, semantic_model: Option<&SemanticModel>) -> EvaluationResult {
    evaluate_with_kill_chain(opts, semantic_model, None)
}

pub fn evaluate_with_kill_chain(
    opts: &EvaluateOptions,
    semantic_model: Option<&SemanticModel>,
    kill_chain_tracker: Option<&mut KillChainTracker>,
) -> EvaluationResult {
    let t0 = Instant::now();
    let url_res = if !opts.url.is_empty() {
        analyze_url(&opts.url, opts.has_sensitive_form)
    } else {
        UrlAnalysis {
            score: 0,
            signals: vec![],
            hostname: String::new(),
            trusted_brand: None,
            trusted_ugc: false,
            is_search_engine: false,
            is_local: false,
        }
    };

    if url_res.trusted_brand.is_some() && !url_res.trusted_ugc {
        let elapsed = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        return EvaluationResult {
            score: 0,
            level: "safe".to_string(),
            level_label: "An toàn (Trang chính thống)".to_string(),
            trusted_brand: url_res.trusted_brand,
            trusted_ugc: false,
            is_search_engine: url_res.is_search_engine,
            hostname: url_res.hostname,
            signals: vec![],
            matched_groups: vec![],
            ai_semantic: None,
            xai_tokens: vec![],
            kill_chain: None,
            layer_breakdown: LayerBreakdown::default(),
            latency_ms: elapsed,
        };
    }

    let is_web_page = !opts.url.is_empty() && !url_res.trusted_ugc && !opts.semantic_only;
    let text_res = analyze_text(
        &opts.text,
        semantic_model,
        opts.disable_semantic,
        opts.semantic_only,
        is_web_page,
        url_res.score > 0,
    );
    let mut total_score = url_res.score + text_res.score;
    let mut signals = url_res.signals.clone();
    signals.extend(text_res.signals.clone());
    let folded_page_eval = fold_vietnamese(&opts.text);

    if folded_page_eval.len() >= 40
        && text_res.score == 0
        && !url_res.signals.is_empty()
        && url_res
            .signals
            .iter()
            .all(|s| s.id == "gambling_url" || s.id == "adult_url")
        && LEGAL_OR_NEWS_SAFE_RE.is_match(&folded_page_eval)
        && !COMMERCIAL_GAMBLING_PROMO_RE.is_match(&folded_page_eval)
    {
        total_score = 0;
        signals.clear();
    }

    if !url_res.hostname.is_empty()
        && !url_res.is_local
        && url_res.trusted_brand.is_none()
        && !url_res.hostname.ends_with(".gov.vn")
        && !url_res.hostname.ends_with(".edu.vn")
    {
        static ACTION_OR_FORM_RE: Lazy<Regex> = Lazy::new(|| {
            Regex::new(r"(dang nhap|xac minh|cap nhat|tai ung dung|tai apk|nhap otp|nhap mat khau|nhap cccd|tra cuu phat nguoi)").unwrap()
        });
        let has_action_or_form =
            opts.has_sensitive_form || ACTION_OR_FORM_RE.is_match(&folded_page_eval);
        if has_action_or_form && !LEGAL_OR_NEWS_SAFE_RE.is_match(&folded_page_eval) {
            for claim in OFFICIAL_PAGE_CLAIM_RULES.iter() {
                if claim.pattern.is_match(&folded_page_eval) {
                    total_score += 52;
                    signals.push(Signal {
                        id: "official_site_impersonation".to_string(),
                        severity: "high".to_string(),
                        title: format!(
                            "Nghi vấn giả mạo giao diện chính thức của {} (tên miền chuẩn: {})",
                            claim.name, claim.official
                        ),
                    });
                    break;
                }
            }
        }
    }

    let mut kill_chain = None;
    let mut kill_chain_score = 0u32;
    if let (Some(tid), Some(tracker)) = (opts.thread_id.as_deref(), kill_chain_tracker) {
        if !tid.is_empty() && !text_res.is_benign_context {
            let stages = extract_kill_chain_stages(&text_res, &url_res, &opts.text);
            if !stages.is_empty() {
                let now_ms = opts.now_ms.unwrap_or_else(|| {
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0)
                });
                let kc = tracker.record_and_compute(tid, stages, now_ms);
                if kc.active && kc.escalation_bonus > 0 {
                    kill_chain_score = kc.escalation_bonus;
                    total_score += kill_chain_score;
                    signals.push(Signal {
                        id: "kill_chain_escalation".to_string(),
                        severity: "high".to_string(),
                        title: kc.summary.clone(),
                    });
                }
                kill_chain = Some(kc);
            }
        }
    }

    total_score = total_score.min(100);

    let (level, level_label) = if total_score >= 55 {
        let has_sig = |ids: &[&str]| signals.iter().any(|s| ids.contains(&s.id.as_str()));
        let sem_gambling = text_res
            .ai_semantic
            .as_ref()
            .map(|s| s.ready && s.label == "gambling_illegal" && s.confidence >= 0.75)
            .unwrap_or(false);
        let has_grp = |g: &str| text_res.matched_groups.iter().any(|x| x == g);

        let label = if has_grp("harassment_threat") {
            "Nguy hiểm cao — Đe dọa / Xúc phạm / Bắt nạt mạng"
        } else if has_grp("adult_nsfw") || has_sig(&["adult_url", "adult_tld"]) {
            "Nguy hiểm cao — Ấn phẩm / Web đồi trụy (18+)"
        } else if has_grp("illegal_contraband") || has_sig(&["illegal_contraband_url"]) {
            "Nguy hiểm cao — Hàng cấm / Hành vi vi phạm pháp luật"
        } else if has_grp("illegal_black_credit") || has_sig(&["illegal_black_credit_url"]) {
            "Nguy hiểm cao — Tín dụng đen / Vay nặng lãi"
        } else if has_grp("misinfo_fake_news") {
            "Nguy hiểm cao — Tin giả / Bài viết thất thiệt"
        } else if has_sig(&[
            "dangerous_scheme",
            "fake_official_gov",
            "fake_official_apk",
            "untrusted_installer_url",
            "fake_vneid_apk",
            "fake_apk_text",
            "official_site_impersonation",
            "lookalike_domain",
            "userinfo_spoof",
            "punycode",
        ]) {
            "Nguy hiểm cao — Giả mạo trang chính thức"
        } else if has_grp("gambling_illegal") || has_sig(&["gambling_url"]) || sem_gambling {
            "Nguy hiểm cao — Cá độ / Vi phạm pháp luật"
        } else if has_grp("isolation") || has_sig(&["kill_chain_escalation"]) {
            "Nguy hiểm cao — Cô lập / Thao túng tâm lý"
        } else {
            "Nguy hiểm cao — Nghi lừa đảo"
        };
        ("high".to_string(), label.to_string())
    } else if total_score >= 30 {
        (
            "medium".to_string(),
            "Cần cảnh giác — Có dấu hiệu bất thường".to_string(),
        )
    } else {
        ("safe".to_string(), "An toàn".to_string())
    };

    let elapsed = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    EvaluationResult {
        score: total_score,
        level,
        level_label,
        trusted_brand: None,
        trusted_ugc: url_res.trusted_ugc,
        is_search_engine: url_res.is_search_engine,
        hostname: url_res.hostname,
        signals,
        matched_groups: text_res.matched_groups,
        ai_semantic: text_res.ai_semantic,
        xai_tokens: text_res.xai_tokens,
        kill_chain,
        layer_breakdown: LayerBreakdown {
            rules_score: text_res.rules_score,
            url_score: url_res.score + text_res.embedded_url_score,
            ai_score: text_res.ai_score,
            kill_chain_score,
        },
        latency_ms: elapsed,
    }
}

pub fn check_navigation_url(url_str: &str) -> NavigationGateResult {
    let effective_url = resolve_target_href(url_str, "");
    let url_res = analyze_url(&effective_url, false);
    if url_res.is_local
        || url_res.is_search_engine
        || (url_res.trusted_brand.is_some() && !url_res.trusted_ugc)
    {
        return NavigationGateResult {
            block: false,
            score: 0,
            level: "safe".to_string(),
            level_label: "An toàn (Trang chính thống)".to_string(),
            hostname: url_res.hostname,
            reasons: vec![],
            signals: vec![],
        };
    }

    let link_res = analyze_link(&effective_url, &effective_url, "");
    if url_res.trusted_brand.is_some() && link_res.score < 55 {
        return NavigationGateResult {
            block: false,
            score: 0,
            level: "safe".to_string(),
            level_label: "An toàn".to_string(),
            hostname: url_res.hostname,
            reasons: vec![],
            signals: vec![],
        };
    }

    let merged_score = url_res.score.max(link_res.score).min(100);
    let mut seen = HashSet::new();
    let mut reasons = Vec::new();
    for s in &url_res.signals {
        if seen.insert(s.title.clone()) {
            reasons.push(s.title.clone());
        }
    }
    for r in &link_res.reasons {
        if seen.insert(r.clone()) {
            reasons.push(r.clone());
        }
    }

    let (level, level_label) = if merged_score >= 55 {
        let has_id = |id: &str| url_res.signals.iter().any(|s| s.id == id);
        let label = if has_id("adult_url") || has_id("adult_tld") {
            "Nguy hiểm cao — Ấn phẩm / Web đồi trụy (18+)"
        } else if has_id("illegal_contraband_url") {
            "Nguy hiểm cao — Hàng cấm / Hành vi vi phạm pháp luật"
        } else if has_id("illegal_black_credit_url") {
            "Nguy hiểm cao — Tín dụng đen / Vay nặng lãi"
        } else if has_id("fake_official_gov")
            || has_id("fake_official_apk")
            || has_id("lookalike_domain")
            || has_id("userinfo_spoof")
        {
            "Nguy hiểm cao — Giả mạo trang chính thức"
        } else if has_id("gambling_url")
            || reasons
                .iter()
                .any(|r| r.to_lowercase().contains("cá độ") || r.to_lowercase().contains("cờ bạc"))
        {
            "Nguy hiểm cao — Cá độ / Vi phạm pháp luật"
        } else {
            "Nguy hiểm cao — Liên kết nghi lừa đảo / Độc hại"
        };
        ("high".to_string(), label.to_string())
    } else if merged_score >= 30 {
        (
            "medium".to_string(),
            "Cần cảnh giác — Liên kết có dấu hiệu bất thường".to_string(),
        )
    } else {
        ("safe".to_string(), "An toàn".to_string())
    };

    let signals = reasons
        .iter()
        .map(|title| Signal {
            id: "nav_gate".to_string(),
            severity: if level == "high" { "high" } else { "medium" }.to_string(),
            title: title.clone(),
        })
        .collect();

    NavigationGateResult {
        block: merged_score >= 55,
        score: merged_score,
        level,
        level_label,
        hostname: url_res.hostname,
        reasons,
        signals,
    }
}

pub fn redact_sensitive(text: &str) -> String {
    static PHONE_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?:\+84|0)\d{8,10}").unwrap());
    static LONG_NUM_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\d{9,16}").unwrap());

    let pass1 = replace_no_digit_boundary(text, &PHONE_RE, "[SDT_DA_CHE]");
    replace_no_digit_boundary(&pass1, &LONG_NUM_RE, "[SO_DA_CHE]")
}

fn replace_no_digit_boundary(input: &str, re: &Regex, placeholder: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last = 0;
    for m in re.find_iter(input) {
        let prev_digit = input[..m.start()]
            .chars()
            .next_back()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false);
        let next_digit = input[m.end()..]
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false);
        if !prev_digit && !next_digit {
            out.push_str(&input[last..m.start()]);
            out.push_str(placeholder);
            last = m.end();
        }
    }
    out.push_str(&input[last..]);
    out
}
