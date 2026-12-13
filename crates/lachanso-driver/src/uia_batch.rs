use std::collections::HashSet;
use windows::core::VARIANT;
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationCacheRequest, IUIAutomationCondition, TreeScope,
    TreeScope_Subtree, UIA_BoundingRectanglePropertyId, UIA_ControlTypePropertyId,
    UIA_EditControlTypeId, UIA_HyperlinkControlTypeId, UIA_IsOffscreenPropertyId,
    UIA_ListItemControlTypeId, UIA_NamePropertyId, UIA_TextControlTypeId,
    UIA_ValueValuePropertyId,
};

#[derive(Clone, Debug)]
pub struct UiaTextNode {
    pub text: String,
    pub rect: [i32; 4], // left, top, right, bottom
    pub control_type: i32,
}

pub struct UiaBatchScanner {
    automation: IUIAutomation,
    cache_req: IUIAutomationCacheRequest,
    text_cond: IUIAutomationCondition,
    edit_cond: IUIAutomationCondition,
}

impl UiaBatchScanner {
    pub fn init() -> Result<Self, String> {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let automation: IUIAutomation =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| format!("CoCreateInstance CUIAutomation failed: {e}"))?;

            let cache_req = automation
                .CreateCacheRequest()
                .map_err(|e| format!("CreateCacheRequest failed: {e}"))?;
            cache_req
                .AddProperty(UIA_NamePropertyId)
                .map_err(|e| format!("AddProperty Name failed: {e}"))?;
            cache_req
                .AddProperty(UIA_ControlTypePropertyId)
                .map_err(|e| format!("AddProperty ControlType failed: {e}"))?;
            cache_req
                .AddProperty(UIA_ValueValuePropertyId)
                .map_err(|e| format!("AddProperty Value failed: {e}"))?;
            cache_req
                .AddProperty(UIA_BoundingRectanglePropertyId)
                .map_err(|e| format!("AddProperty BoundingRectangle failed: {e}"))?;
            cache_req
                .AddProperty(UIA_IsOffscreenPropertyId)
                .map_err(|e| format!("AddProperty IsOffscreen failed: {e}"))?;
            cache_req
                .SetTreeScope(TreeScope(TreeScope_Subtree.0))
                .map_err(|e| format!("SetTreeScope failed: {e}"))?;

            let c_text = automation
                .CreatePropertyCondition(UIA_ControlTypePropertyId, &VARIANT::from(UIA_TextControlTypeId.0))
                .map_err(|e| format!("CreatePropertyCondition Text: {e}"))?;
            let c_link = automation
                .CreatePropertyCondition(UIA_ControlTypePropertyId, &VARIANT::from(UIA_HyperlinkControlTypeId.0))
                .map_err(|e| format!("CreatePropertyCondition Link: {e}"))?;
            let c_item = automation
                .CreatePropertyCondition(UIA_ControlTypePropertyId, &VARIANT::from(UIA_ListItemControlTypeId.0))
                .map_err(|e| format!("CreatePropertyCondition ListItem: {e}"))?;
            let edit_cond = automation
                .CreatePropertyCondition(UIA_ControlTypePropertyId, &VARIANT::from(UIA_EditControlTypeId.0))
                .map_err(|e| format!("CreatePropertyCondition Edit: {e}"))?;

            let c1 = automation
                .CreateOrCondition(&c_text, &c_link)
                .map_err(|e| format!("Or1: {e}"))?;
            let text_cond = automation
                .CreateOrCondition(&c1, &c_item)
                .map_err(|e| format!("Or2: {e}"))?;

            Ok(Self {
                automation,
                cache_req,
                text_cond,
                edit_cond,
            })
        }
    }

    /// Single-COM-call UIA subtree snapshot for Native Chat windows (`Zalo.exe`, `Discord.exe`,
    /// `Messenger.exe`, `Telegram.exe`, `WhatsApp.exe`, ...), pruning left chat list/server rail,
    /// offscreen items, and benign file attachment cards.
    pub fn scan_chat_nodes(
        &mut self,
        hwnd_val: isize,
        win_rect: [i32; 4],
        left_sidebar_px: i32,
        right_sidebar_px: i32,
    ) -> Vec<UiaTextNode> {
        let mut out = Vec::new();
        let mut seen_texts = HashSet::new();
        let sidebar_cutoff = win_rect[0] + left_sidebar_px;

        unsafe {
            let Ok(root) = self.automation.ElementFromHandle(HWND(hwnd_val as *mut _)) else {
                return out;
            };
            let Ok(arr) = root.FindAllBuildCache(TreeScope_Subtree, &self.text_cond, &self.cache_req)
            else {
                return out;
            };
            let len = arr.Length().unwrap_or(0).min(380);
            for i in 0..len {
                let Ok(el) = arr.GetElement(i) else {
                    continue;
                };
                if el.CachedIsOffscreen().map(|b| b.as_bool()).unwrap_or(false) {
                    continue;
                }
                let Ok(rect) = el.CachedBoundingRectangle() else {
                    continue;
                };
                let left = rect.left as i32;
                let top = rect.top as i32;
                let right = rect.right as i32;
                let bottom = rect.bottom as i32;
                let win_w = win_rect[2] - win_rect[0];
                let w = right - left;
                let h = bottom - top;
                if w < 24 || h < 10 || h > 360 || (win_w > 0 && w > (win_w * 75 / 100)) {
                    continue;
                }
                // Trim left conversation list / navigation rail & right profile sidebar on wide windows
                if left < sidebar_cutoff {
                    continue;
                }
                // Clip off-viewport chat messages (top title/search header and bottom chat input bar)
                if top < win_rect[1] + 48 || bottom > win_rect[3] - 58 {
                    continue;
                }
                if right_sidebar_px > 0 && left >= win_rect[2] - right_sidebar_px {
                    continue;
                }

                let name = el
                    .CachedName()
                    .map(|b| b.to_string())
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let text = if name.len() >= 3 {
                    name
                } else if let Ok(v) = el.GetCachedPropertyValue(UIA_ValueValuePropertyId) {
                    v.to_string().trim().to_string()
                } else {
                    continue;
                };

                if text.len() < 3 || text.len() > 2000 {
                    continue;
                }
                if is_benign_attachment_or_chrome(&text) {
                    continue;
                }
                if !seen_texts.insert(text.clone()) {
                    continue;
                }

                let ctrl = el.CachedControlType().map(|c| c.0).unwrap_or(0);
                out.push(UiaTextNode {
                    text,
                    rect: [left, top, right, bottom],
                    control_type: ctrl,
                });
            }
        }
        out
    }

    /// Fallback address bar reader when browser extension is NOT connected/installed.
    pub fn read_browser_address_bar(&self, hwnd_val: isize) -> Option<String> {
        unsafe {
            let root = self
                .automation
                .ElementFromHandle(HWND(hwnd_val as *mut _))
                .ok()?;
            let arr = root
                .FindAllBuildCache(TreeScope_Subtree, &self.edit_cond, &self.cache_req)
                .ok()?;
            let len = arr.Length().unwrap_or(0).min(12);
            for i in 0..len {
                let Ok(el) = arr.GetElement(i) else {
                    continue;
                };
                if el.CachedIsOffscreen().map(|b| b.as_bool()).unwrap_or(false) {
                    continue;
                }
                let name = el
                    .CachedName()
                    .map(|b| b.to_string())
                    .unwrap_or_default()
                    .to_lowercase();
                let val = el
                    .GetCachedPropertyValue(UIA_ValueValuePropertyId)
                    .map(|v| v.to_string())
                    .unwrap_or_default();
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if name.contains("address")
                    || name.contains("địa chỉ")
                    || name.contains("thanh")
                    || trimmed.starts_with("http://")
                    || trimmed.starts_with("https://")
                    || (trimmed.contains('.') && !trimmed.contains(' '))
                {
                    return Some(trimmed.to_string());
                }
            }
        }
        None
    }
}

impl Drop for UiaBatchScanner {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

pub fn is_benign_attachment_or_chrome(s: &str) -> bool {
    let low = s.trim().to_lowercase();
    if low.ends_with(".apk")
        || low.ends_with(".zip")
        || low.ends_with(".rar")
        || low.ends_with(".pdf")
        || low.ends_with(".docx")
    {
        return true;
    }
    if matches!(
        low.as_str(),
        "đã xem"
            | "đã nhận"
            | "đã gửi"
            | "gọi lại"
            | "báo cáo spam"
            | "server info"
            | "xem hồ sơ đầy đủ"
            | "xem tiểu sử đầy đủ"
            | "tin nhắn trực tiếp"
    ) {
        return true;
    }
    low.contains("automatic warning")
        || low.contains("automatic action carried out")
        || low.contains("for posting links")
}

pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}
