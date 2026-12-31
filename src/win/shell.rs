use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// Opens an http(s) URL in the user's default browser with `ShellExecuteW` (no `cmd.exe`, so
/// no shell metacharacter parsing). Only called when Pane is NOT elevated.
pub fn open_url(url: &str) -> bool {
    if !(url.starts_with("http://127.0.0.1:") || url.starts_with("http://localhost:")) {
        return false;
    }
    let verb: Vec<u16> = OsStr::new("open")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let file: Vec<u16> = OsStr::new(url)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let h = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    // Per the documentation, values greater than 32 mean success.
    (h as isize) > 32
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// `CF_UNICODETEXT`.
const CF_UNICODETEXT: u32 = 13;

/// Puts `text` on the clipboard as private data: the documented clipboard formats
/// `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory` = 0 and
/// `CanUploadToCloudClipboard` = 0 ask Windows to keep it out of clipboard history (Win+V),
/// out of cloud clipboard sync, and away from clipboard monitors. Used for Pane's private
/// per-launch link when it cannot open the browser itself (elevated runs).
pub fn copy_private_text(text: &str) -> bool {
    use windows_sys::Win32::Foundation::{GlobalFree, HANDLE};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
    };

    /// Allocates a movable global block holding `bytes`. The clipboard owns it once
    /// SetClipboardData succeeds; otherwise the caller frees it.
    unsafe fn global_bytes(bytes: &[u8]) -> Option<HANDLE> {
        let h = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1));
        if h.is_null() {
            return None;
        }
        let p = GlobalLock(h) as *mut u8;
        if p.is_null() {
            GlobalFree(h);
            return None;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
        GlobalUnlock(h);
        Some(h)
    }

    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return false;
        }
        let mut ok = EmptyClipboard() != 0;
        if ok {
            let w = wide(text);
            let bytes: Vec<u8> = w.iter().flat_map(|u| u.to_le_bytes()).collect();
            ok = match global_bytes(&bytes) {
                Some(h) => {
                    if SetClipboardData(CF_UNICODETEXT, h).is_null() {
                        GlobalFree(h);
                        false
                    } else {
                        true
                    }
                }
                None => false,
            };
        }
        if ok {
            // Privacy markers. Best effort: an older Windows simply ignores them.
            let zero = 0u32.to_le_bytes();
            for (name, data) in [
                ("ExcludeClipboardContentFromMonitorProcessing", &zero[..]),
                ("CanIncludeInClipboardHistory", &zero[..]),
                ("CanUploadToCloudClipboard", &zero[..]),
            ] {
                let fmt = RegisterClipboardFormatW(wide(name).as_ptr());
                if fmt != 0 {
                    if let Some(h) = global_bytes(data) {
                        if SetClipboardData(fmt, h).is_null() {
                            GlobalFree(h);
                        }
                    }
                }
            }
        }
        CloseClipboard();
        ok
    }
}
