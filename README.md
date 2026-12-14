# Lá Chắn Số — Windows Native (`lachanso-win`)

Ứng dụng bảo vệ máy tính thuần Rust dành cho Windows, chạy song song cùng Extension trình duyệt ([`mambw/lachanso-desktop`](https://github.com/mambw/lachanso-desktop)) để mở rộng bảo vệ sang các ứng dụng chat desktop (Zalo PC, Discord, Messenger, Telegram, WhatsApp...) và Clipboard.

## Kiến trúc
- **`crates/lachanso-core`**: Lõi phát hiện ngoại tuyến 0–100 (Luật hành vi, kiểm tra URL/tên miền, giải mã nói lái & từ lóng tiếng Việt, cùng mô hình ngữ nghĩa BGE-M3 INT8 lượng tử hóa `2,32 MB`).
- **`crates/lachanso-driver`**: Giám sát sự kiện Win32 (`SetWinEventHook` + Windows UI Automation), Clipboard và kênh Native Messaging nối với Extension trình duyệt.
- **`crates/lachanso-app`**: Khay hệ thống Win32, giao diện pop-up WebView2 đồng bộ thương hiệu THPT Trần Kỳ Phong, và tem cảnh báo đa khe bám theo tin nhắn.

## Build & Kiểm tra
```powershell
cargo test --workspace
cargo build --release --workspace
```
Thư mục phát hành cần giữ `lachanso-win.exe` cùng thư mục `assets/` (`semantic_model.bin`, `semantic_vocab.json`) kế bên.

## Giọng đọc Tiếng Việt ngoại tuyến (Tuỳ chọn)
Đặt `piper.exe` (từ `piper_windows_amd64.zip`) trong `tts/piper/` và mô hình giọng `vi_VN-vais1000-medium.onnx` (+ `.onnx.json`) trong `tts/models/` cạnh `lachanso-win.exe`, hoặc đặt thư mục dùng chung tại `E:\DevTools\piper-tts\` (cũng có thể chỉ định qua biến môi trường `LACHANSO_PIPER_DIR`). Extension trình duyệt sẽ tự động chuyển tiếp lời đọc cảnh báo sang giọng Tiếng Việt này khi trình duyệt chưa cài giọng đọc tiếng Việt.
