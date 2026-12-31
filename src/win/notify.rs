//! Windows notifications for new high-priority flags.
//!
//! Uses a notification-area (tray) icon and its balloon, which Windows 10 and 11 show as a
//! normal notification and keep in the notification centre. This needs no WinRT, no app
//! registration and no extra crates. `NIIF_RESPECT_QUIET_TIME` lets Focus Assist / Do Not
//! Disturb hold notifications back as the person has chosen.
//!
//! A hidden message-only window on its own thread owns the icon. Other threads hand it text
//! through a small queue and a posted message, so callers never block on the shell.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;

use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP,
    NIIF_RESPECT_QUIET_TIME, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION,
    NOTIFYICONDATAW, NOTIFYICON_VERSION_4,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, LoadIconW,
    PostMessageW, PostQuitMessage, RegisterClassW, TranslateMessage, HWND_MESSAGE, IDI_APPLICATION,
    MSG, WM_APP, WM_CLOSE, WM_DESTROY, WNDCLASSW,
};

const ICON_ID: u32 = 1;
/// Posted by `Notifier::show` when the queue has something.
const WM_PANE_SHOW: u32 = WM_APP + 1;
/// The icon's callback message (clicks on the icon or its notification).
const WM_PANE_ICON: u32 = WM_APP + 2;
/// NIN_BALLOONUSERCLICK (WM_USER + 5): the person clicked the notification.
const NIN_BALLOONUSERCLICK: u32 = 0x0400 + 5;
/// NIN_SELECT (WM_USER + 0): the person clicked the icon itself.
const NIN_SELECT: u32 = 0x0400;

static QUEUE: Mutex<VecDeque<(String, String)>> = Mutex::new(VecDeque::new());
/// What a click opens (only set when it is safe to open: never for an elevated Pane).
static CLICK_URL: OnceLock<String> = OnceLock::new();
/// The window owning the icon, for the Ctrl+C handler (0 = none).
static HWND_ICON: AtomicIsize = AtomicIsize::new(0);

/// Handle to the notification thread. Dropping it removes the icon.
pub struct Notifier {
    hwnd: isize,
    thread: Option<thread::JoinHandle<()>>,
}

impl Notifier {
    /// Starts the hidden window and adds Pane's icon to the notification area.
    /// `click_url` is opened in the default browser when the person clicks a notification;
    /// pass `None` when that would be unsafe (an elevated Pane would start an elevated browser).
    pub fn start(click_url: Option<String>) -> Option<Self> {
        if let Some(u) = click_url {
            let _ = CLICK_URL.set(u);
        }
        let (tx, rx) = std::sync::mpsc::channel::<isize>();
        let thread = thread::Builder::new()
            .name("pane-notify".into())
            .spawn(move || unsafe { run_window(tx) })
            .ok()?;
        let hwnd = rx.recv().ok().filter(|&h| h != 0)?;
        Some(Self {
            hwnd,
            thread: Some(thread),
        })
    }

    /// Queues a notification. Title is cut to 63 characters and body to 255 (Windows limits).
    pub fn show(&self, title: &str, body: &str) {
        if let Ok(mut q) = QUEUE.lock() {
            if q.len() < 8 {
                q.push_back((title.to_string(), body.to_string()));
            }
        }
        unsafe {
            PostMessageW(self.hwnd as HWND, WM_PANE_SHOW, 0, 0);
        }
    }
}

impl Drop for Notifier {
    fn drop(&mut self) {
        unsafe {
            PostMessageW(self.hwnd as HWND, WM_CLOSE, 0, 0);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Copies `s` into a fixed UTF-16 buffer, truncating and always NUL-terminating.
fn fill(buf: &mut [u16], s: &str) {
    let mut n = 0;
    for u in s.encode_utf16() {
        if n + 1 >= buf.len() {
            break;
        }
        buf[n] = u;
        n += 1;
    }
    buf[n] = 0;
    // A cut in the middle of a surrogate pair would leave a lone high surrogate: drop it.
    if n > 0 && (0xD800..0xDC00).contains(&buf[n - 1]) {
        buf[n - 1] = 0;
    }
}

fn base_data(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = ICON_ID;
    nid
}

unsafe fn run_window(tx: std::sync::mpsc::Sender<isize>) {
    let class: Vec<u16> = "PaneNotifyWindow\0".encode_utf16().collect();
    let hinst = GetModuleHandleW(std::ptr::null());
    let wc = WNDCLASSW {
        lpfnWndProc: Some(wndproc),
        hInstance: hinst,
        lpszClassName: class.as_ptr(),
        ..std::mem::zeroed()
    };
    RegisterClassW(&wc); // fails harmlessly if already registered
    let hwnd = CreateWindowExW(
        0,
        class.as_ptr(),
        class.as_ptr(),
        0,
        0,
        0,
        0,
        0,
        HWND_MESSAGE,
        std::ptr::null_mut(),
        hinst,
        std::ptr::null(),
    );
    if hwnd.is_null() {
        let _ = tx.send(0);
        return;
    }

    let mut nid = base_data(hwnd);
    nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE | NIF_SHOWTIP;
    nid.uCallbackMessage = WM_PANE_ICON;
    nid.hIcon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
    fill(&mut nid.szTip, "Pane is watching this PC's connections");
    if Shell_NotifyIconW(NIM_ADD, &nid) == 0 {
        DestroyWindow(hwnd);
        let _ = tx.send(0);
        return;
    }
    nid.Anonymous.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &nid);

    HWND_ICON.store(hwnd as isize, Ordering::SeqCst);
    // Ctrl+C or closing the console ends the process without running destructors; remove
    // the icon first so no "ghost" icon stays in the notification area.
    SetConsoleCtrlHandler(Some(on_console_exit), 1);
    let _ = tx.send(hwnd as isize);

    let mut msg: MSG = std::mem::zeroed();
    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

unsafe extern "system" fn on_console_exit(_ctrl: u32) -> BOOL {
    remove_icon();
    0 // let Windows carry on with its default handling (ending the process)
}

fn remove_icon() {
    let h = HWND_ICON.swap(0, Ordering::SeqCst);
    if h != 0 {
        let nid = base_data(h as HWND);
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_PANE_SHOW => {
            let next = QUEUE.lock().ok().and_then(|mut q| q.pop_front());
            if let Some((title, body)) = next {
                let mut nid = base_data(hwnd);
                nid.uFlags = NIF_INFO;
                nid.dwInfoFlags = NIIF_WARNING | NIIF_RESPECT_QUIET_TIME;
                fill(&mut nid.szInfoTitle, &title);
                fill(&mut nid.szInfo, &body);
                Shell_NotifyIconW(NIM_MODIFY, &nid);
            }
            0
        }
        WM_PANE_ICON => {
            // With NOTIFYICON_VERSION_4 the event is in the low word of lParam.
            let event = (lp as u32) & 0xFFFF;
            if event == NIN_BALLOONUSERCLICK || event == NIN_SELECT {
                if let Some(url) = CLICK_URL.get() {
                    crate::win::shell::open_url(url);
                }
            }
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            remove_icon();
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

/// Turns newly raised high flags into one notification's (title, body).
/// One flag: its own title and app. Several: a count and the app names.
pub fn compose(new_flags: &[(String, String, String)]) -> Option<(String, String)> {
    // (app_name, title, detail)
    match new_flags {
        [] => None,
        [(app, title, detail)] => Some((
            format!("Pane: {}", title),
            if detail.starts_with(app.as_str()) {
                // Most flag texts already start with the program name.
                format!(
                    "{} Open Pane to see what it means and what you can do.",
                    detail
                )
            } else {
                format!(
                    "{}: {} Open Pane to see what it means and what you can do.",
                    app, detail
                )
            },
        )),
        many => {
            let mut apps: Vec<&str> = Vec::new();
            for (a, _, _) in many {
                if !apps.contains(&a.as_str()) {
                    apps.push(a);
                }
            }
            let shown = apps.iter().take(3).copied().collect::<Vec<_>>().join(", ");
            let more = if apps.len() > 3 {
                format!(" and {} more", apps.len() - 3)
            } else {
                String::new()
            };
            Some((
                format!("Pane: {} things to check", many.len()),
                format!(
                    "{}{}. Open Pane to see what each one means and what you can do.",
                    shown, more
                ),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_truncates_and_terminates() {
        let mut b = [1u16; 8];
        fill(&mut b, "abcdefghijk");
        assert_eq!(&b[..8], &[97, 98, 99, 100, 101, 102, 103, 0]);
        let mut b = [1u16; 4];
        fill(&mut b, "ab😀"); // the emoji's pair does not fit: no lone surrogate left
        assert_eq!(b[2], 0);
    }

    #[test]
    fn compose_one_and_many() {
        assert!(compose(&[]).is_none());
        let one = compose(&[(
            "x.exe".into(),
            "No digital signature".into(),
            "It sent data.".into(),
        )])
        .unwrap();
        assert_eq!(one.0, "Pane: No digital signature");
        assert!(one.1.starts_with("x.exe: It sent data."));
        let named = compose(&[(
            "x.exe".into(),
            "t".into(),
            "x.exe is connecting out.".into(),
        )])
        .unwrap();
        assert!(
            named.1.starts_with("x.exe is connecting out. Open Pane"),
            "{}",
            named.1
        );
        let many: Vec<_> = ["a", "b", "a", "c", "d", "e"]
            .iter()
            .map(|a| (a.to_string(), "t".to_string(), "d".to_string()))
            .collect();
        let m = compose(&many).unwrap();
        assert_eq!(m.0, "Pane: 6 things to check");
        assert!(m.1.starts_with("a, b, c and 2 more."), "{}", m.1);
    }
}
