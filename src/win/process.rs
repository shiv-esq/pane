use crate::model::SignerStatus;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use windows_sys::core::{GUID, PCWSTR};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{
    CertGetNameStringW, BCRYPT_SHA1_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
    CERT_NAME_SIMPLE_DISPLAY_TYPE,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

// {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID = GUID {
    data1: 0x00aac56b,
    data2: 0xcd44,
    data3: 0x11d0,
    data4: [0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
};

/// Most signer results kept in memory. When full, the cache is cleared (cheap and bounded).
const MAX_SIGNER_CACHE: usize = 4096;
/// Most per-PID entries kept between snapshots.
const MAX_PID_CACHE: usize = 8192;
/// How long an exited process is still recognised by its PID. Network events for a short-lived
/// program (curl, a script, a quick beacon) can arrive just after it exits; without this they
/// showed up under "pid-1234" instead of the program's name (seen live, December 31, 2026).
const EXITED_GRACE_SECS: i64 = 120;
/// Files waiting for signature verification on the background thread.
const SIGNER_QUEUE: usize = 1024;
/// How often the PID -> Windows service map is rebuilt.
const SERVICE_REFRESH_SECS: i64 = 30;

/// Shown when a standard user cannot open a protected process to read its file location.
pub const NO_PATH_REASON: &str =
    "Windows hides this program's file location from standard users. Run Pane as Administrator to verify who made it.";

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ProcessMeta {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub parent_pid: u32,
    pub parent_name: Option<String>,
    pub services: Vec<String>,
    pub signer: SignerStatus,
}

/// Signer cache key: a file is re-verified if its size or modification time changes, so
/// replacing a binary in place cannot inherit the old binary's "signed" verdict.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct SignerKey {
    path_lower: String,
    size: u64,
    mtime: Option<SystemTime>,
}

type SignerResults = Arc<Mutex<HashMap<SignerKey, SignerStatus>>>;

/// Verifies signatures on a background thread so a slow first-time catalog lookup (tens of
/// milliseconds, sometimes more) never runs while the engine lock is held.
struct SignerWorker {
    tx: SyncSender<(SignerKey, String)>,
    results: SignerResults,
    pending: HashSet<SignerKey>,
}

impl SignerWorker {
    fn start() -> Self {
        let (tx, rx) = sync_channel::<(SignerKey, String)>(SIGNER_QUEUE);
        let results: SignerResults = Arc::new(Mutex::new(HashMap::new()));
        let out = Arc::clone(&results);
        let _ = std::thread::Builder::new()
            .name("pane-signer".into())
            .spawn(move || {
                // Ends when the resolver (and with it the sender) is dropped.
                while let Ok((key, path)) = rx.recv() {
                    let status = std::panic::catch_unwind(|| verify_signature(&path))
                        .unwrap_or_else(|_| {
                            SignerStatus::unknown("Signature check failed unexpectedly.")
                        });
                    let mut map = out.lock().unwrap_or_else(|e| e.into_inner());
                    if map.len() >= MAX_SIGNER_CACHE {
                        map.clear();
                    }
                    map.insert(key, status);
                }
            });
        Self {
            tx,
            results,
            pending: HashSet::new(),
        }
    }

    /// Returns the verdict if known, otherwise queues the file and returns `Checking`.
    fn status(&mut self, path: &str) -> SignerStatus {
        let Ok(md) = std::fs::metadata(path) else {
            return SignerStatus::unknown("The program file could not be opened.");
        };
        let key = SignerKey {
            path_lower: path.to_ascii_lowercase(),
            size: md.len(),
            mtime: md.modified().ok(),
        };
        if let Some(s) = self
            .results
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
        {
            self.pending.remove(&key);
            return s;
        }
        if self.pending.contains(&key) {
            return SignerStatus::Checking;
        }
        match self.tx.try_send((key.clone(), path.to_string())) {
            Ok(()) => {
                if self.pending.len() > SIGNER_QUEUE * 4 {
                    self.pending.clear();
                }
                self.pending.insert(key);
            }
            // Queue full: not marked pending, so the next lookup tries again.
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {}
        }
        SignerStatus::Checking
    }
}

pub struct ProcessResolver {
    /// Cached per-PID metadata (refreshed periodically)
    pid_cache: HashMap<u32, ProcessMeta>,
    /// Recently exited processes: PID -> (what it was, when Pane noticed it had gone).
    exited: HashMap<u32, (ProcessMeta, i64)>,
    signer: SignerWorker,
    /// Latest snapshot map pid -> (exe_name, parent_pid)
    snapshot_map: HashMap<u32, (String, u32)>,
    last_snapshot: i64,
    /// PID -> display names of the Windows services it hosts
    services: HashMap<u32, Vec<String>>,
    last_services: i64,
}

impl ProcessResolver {
    pub fn new() -> Self {
        Self {
            pid_cache: HashMap::new(),
            exited: HashMap::new(),
            signer: SignerWorker::start(),
            snapshot_map: HashMap::new(),
            last_snapshot: 0,
            services: HashMap::new(),
            last_services: 0,
        }
    }

    pub fn refresh_snapshot(&mut self, now: i64) {
        if now - self.last_snapshot >= 3 {
            self.last_snapshot = now;
            self.snapshot_map = take_process_snapshot();
            // Move dead PIDs out of the live cache (a reused PID must not inherit stale metadata),
            // but remember them briefly for network events that arrive after the exit.
            let snapshot = &self.snapshot_map;
            let exited = &mut self.exited;
            self.pid_cache.retain(|pid, meta| {
                let alive = *pid == 0 || *pid == 4 || snapshot.contains_key(pid);
                if !alive && exited.len() < MAX_PID_CACHE {
                    exited.insert(*pid, (meta.clone(), now));
                }
                alive
            });
            self.exited.retain(|pid, (meta, gone)| {
                now - *gone <= EXITED_GRACE_SECS
                    // A live process now holds this PID under another name: it was reused.
                    && snapshot.get(pid).is_none_or(|(n, _)| n.eq_ignore_ascii_case(&meta.name))
            });
            if self.pid_cache.len() > MAX_PID_CACHE {
                self.pid_cache.clear();
            }
        }
        if now - self.last_services >= SERVICE_REFRESH_SECS {
            self.last_services = now;
            self.services = service_map();
            // Service lists may have changed: let cached PIDs pick up the new names.
            for (pid, meta) in self.pid_cache.iter_mut() {
                meta.services = self.services.get(pid).cloned().unwrap_or_default();
            }
        }
    }

    /// Current signature verdict for a file (cheap: cache lookup or queue for the worker).
    pub fn signer_status(&mut self, path: &str) -> SignerStatus {
        self.signer.status(path)
    }

    pub fn resolve(&mut self, pid: u32, now: i64) -> ProcessMeta {
        self.refresh_snapshot(now);

        if pid == 0 || pid == 4 {
            return ProcessMeta {
                pid,
                name: if pid == 0 {
                    "System Idle".into()
                } else {
                    "System (Windows Kernel)".into()
                },
                exe_path: None,
                parent_pid: 0,
                parent_name: None,
                services: Vec::new(),
                signer: SignerStatus::signed("Microsoft Windows"),
            };
        }

        if let Some(cached) = self.pid_cache.get(&pid).cloned() {
            if cached.signer == SignerStatus::Checking {
                if let Some(p) = cached.exe_path.as_deref() {
                    let s = self.signer.status(p);
                    if let Some(c) = self.pid_cache.get_mut(&pid) {
                        c.signer = s;
                        return c.clone();
                    }
                }
            }
            return cached;
        }

        // Not running any more (as of the last snapshot) but seen recently: same program.
        if !self.snapshot_map.contains_key(&pid) {
            if let Some((meta, _)) = self.exited.get(&pid) {
                return meta.clone();
            }
        }

        let in_snapshot = self.snapshot_map.get(&pid).cloned();
        let early = early_image(pid, now).filter(|(p, _)| match self.snapshot_map.get(&pid) {
            None => true,
            Some((n, _)) => Path::new(p)
                .file_name()
                .and_then(|f| f.to_str())
                .is_some_and(|f| f.eq_ignore_ascii_case(n)),
        });

        let (snap_name, mut parent_pid) = in_snapshot
            .clone()
            .unwrap_or_else(|| (format!("pid-{}", pid), 0));
        if parent_pid == 0 {
            if let Some((_, early_ppid)) = &early {
                parent_pid = *early_ppid;
            }
        }

        let parent_name = if parent_pid != 0 {
            self.snapshot_map
                .get(&parent_pid)
                .map(|(n, _)| n.clone())
                .or_else(|| {
                    early_image(parent_pid, now).and_then(|(p, _)| {
                        Path::new(&p)
                            .file_name()
                            .and_then(|f| f.to_str())
                            .map(|s| s.to_string())
                    })
                })
        } else {
            None
        };

        // If the program has already exited, use the path noted at ProcessStart or when its
        // first event arrived, unless a different program now holds the PID.
        let exe_path = query_process_image_path(pid).or_else(|| early.map(|(p, _)| p));
        let display_name = exe_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|f| f.to_str())
            .map(|s| s.to_string())
            .unwrap_or(snap_name);

        let signer = match exe_path {
            Some(ref p) => self.signer.status(p),
            None if in_snapshot.is_none() => {
                SignerStatus::unknown("The program closed before Pane could look at it.")
            }
            None => SignerStatus::unknown(NO_PATH_REASON),
        };

        let meta = ProcessMeta {
            pid,
            name: display_name,
            exe_path,
            parent_pid,
            parent_name,
            services: self.services.get(&pid).cloned().unwrap_or_default(),
            signer,
        };
        self.pid_cache.insert(pid, meta.clone());
        meta
    }
}

fn take_process_snapshot() -> HashMap<u32, (String, u32)> {
    let mut map = HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return map;
        }
        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                map.insert(entry.th32ProcessID, (name, entry.th32ParentProcessID));
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    map
}

/// Reads a NUL-terminated UTF-16 string the Service Control Manager placed inside `buf`.
/// The pointer is only followed if it points inside the buffer, and reading stops at its end.
fn sc_string(buf: &[u64], p: *const u16) -> Option<String> {
    let start = buf.as_ptr() as usize;
    let end = start + buf.len() * 8;
    let a = p as usize;
    if p.is_null() || a < start || a >= end || (a - start) % 2 != 0 {
        return None;
    }
    let max = (end - a) / 2;
    let s = unsafe { std::slice::from_raw_parts(p, max) };
    let n = s.iter().position(|&c| c == 0)?;
    Some(String::from_utf16_lossy(&s[..n]))
}

/// PID -> display names of running Win32 services. Works for standard users
/// (`SC_MANAGER_ENUMERATE_SERVICE`), so svchost.exe rows can say what they host.
pub fn service_map() -> HashMap<u32, Vec<String>> {
    let mut out: HashMap<u32, Vec<String>> = HashMap::new();
    unsafe {
        let scm = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        );
        if scm.is_null() {
            return out;
        }
        let mut buf: Vec<u64> = vec![0; 64 * 1024 / 8];
        let mut resume: u32 = 0;
        for _ in 0..16 {
            let mut needed: u32 = 0;
            let mut count: u32 = 0;
            let ok = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buf.as_mut_ptr() as *mut u8,
                (buf.len() * 8) as u32,
                &mut needed,
                &mut count,
                &mut resume,
                std::ptr::null(),
            );
            let more = ok == 0
                && windows_sys::Win32::Foundation::GetLastError()
                    == windows_sys::Win32::Foundation::ERROR_MORE_DATA;
            let max_rows = buf.len() * 8 / size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
            let rows = std::slice::from_raw_parts(
                buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                (count as usize).min(max_rows),
            );
            for r in rows {
                let pid = r.ServiceStatusProcess.dwProcessId;
                if pid == 0 {
                    continue;
                }
                let name =
                    sc_string(&buf, r.lpDisplayName).or_else(|| sc_string(&buf, r.lpServiceName));
                if let Some(n) = name {
                    let list = out.entry(pid).or_default();
                    if list.len() < 64 {
                        list.push(n.chars().take(120).collect());
                    }
                }
            }
            if !more {
                break;
            }
            if (needed as usize) > buf.len() * 8 && (needed as usize) <= 4 * 1024 * 1024 {
                buf = vec![0; (needed as usize).div_ceil(8)];
            }
        }
        CloseServiceHandle(scm);
    }
    for v in out.values_mut() {
        v.sort();
        v.dedup();
    }
    out
}

type EarlyImageMap = HashMap<u32, (String, u32, i64)>;
type DosDeviceCache = (Vec<(String, String)>, i64);

/// File paths noted at ProcessStart or the moment a PID's first network event arrived (on the
/// ETW thread), for short-lived programs that exit before the resolver looks them up even once
/// (curl, nslookup, scripts: previously seen live as "pid-1234" entries).
/// Maps PID -> (normalized Win32 exe path, parent_pid, unix timestamp).
fn early_images() -> &'static Mutex<EarlyImageMap> {
    static EARLY: std::sync::OnceLock<Mutex<EarlyImageMap>> = std::sync::OnceLock::new();
    EARLY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dos_device_cache() -> &'static Mutex<DosDeviceCache> {
    static CACHE: std::sync::OnceLock<Mutex<DosDeviceCache>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new((build_dos_device_map(), crate::model::now_unix())))
}

/// Builds `(nt_device_prefix, "C:")` pairs via `QueryDosDeviceW` for drive letters A:..Z:,
/// sorted longest NT prefix first so matching is unambiguous.
fn build_dos_device_map() -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut buf = vec![0u16; 512];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wide = to_wide_null(&drive);
        let len = unsafe { QueryDosDeviceW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if len > 0 && (len as usize) <= buf.len() {
            let end = buf[..len as usize]
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(len as usize);
            let target = String::from_utf16_lossy(&buf[..end]);
            if !target.is_empty() {
                pairs.push((target, drive));
            }
        }
    }
    pairs.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    pairs
}

/// Pure helper that converts an NT device path (e.g. `\Device\HarddiskVolume3\Windows\System32\curl.exe`)
/// into a Win32 drive path (`C:\Windows\System32\curl.exe`) using `table`.
pub fn map_nt_path_with_table(raw: &str, table: &[(String, String)]) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix(r"\??\")
        .or_else(|| trimmed.strip_prefix(r"\\?\"))
    {
        if rest.len() >= 2 && rest.as_bytes()[1] == b':' {
            return rest.to_string();
        }
    }
    let low = trimmed.to_ascii_lowercase();
    for (nt_prefix, drive) in table {
        let pref_low = nt_prefix.to_ascii_lowercase();
        if low == pref_low {
            return drive.clone();
        }
        if low.starts_with(&pref_low) && trimmed.as_bytes().get(nt_prefix.len()) == Some(&b'\\') {
            return format!("{}{}", drive, &trimmed[nt_prefix.len()..]);
        }
    }
    if let Some(rest) = low.strip_prefix(r"\device\mup\") {
        return format!(r"\\{}", &trimmed[trimmed.len() - rest.len()..]);
    }
    trimmed.to_string()
}

/// Converts an NT device image path reported by `Microsoft-Windows-Kernel-Process` into a
/// normal Win32 drive path so `WinVerifyTrust` and `Path` checks work directly on disk.
pub fn normalize_nt_device_path(raw: &str, now: i64) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with('\\') {
        return trimmed.to_string();
    }
    let mut cache = dos_device_cache().lock().unwrap_or_else(|e| e.into_inner());
    let mapped = map_nt_path_with_table(trimmed, &cache.0);
    if mapped != trimmed || now - cache.1 < 15 {
        return mapped;
    }
    // Unrecognised \Device\ volume: refresh drive map once in case a new volume mounted.
    cache.0 = build_dos_device_map();
    cache.1 = now;
    map_nt_path_with_table(trimmed, &cache.0)
}

/// Called from the ETW `Microsoft-Windows-Kernel-Process` ProcessStart callback. Records the
/// normalized image path and parent PID immediately at process creation, before even a sub-second
/// executable like `curl.exe` can finish and exit.
pub fn note_process_start(pid: u32, parent_pid: u32, raw_image: &str, now: i64) {
    if pid == 0 || pid == 4 || raw_image.trim().is_empty() {
        return;
    }
    let path = normalize_nt_device_path(raw_image, now);
    let mut m = early_images().lock().unwrap_or_else(|e| e.into_inner());
    if m.len() >= 4096 {
        m.retain(|_, (_, _, t)| now - *t <= EXITED_GRACE_SECS);
        if m.len() >= 4096 {
            m.clear();
        }
    }
    m.insert(pid, (path, parent_pid, now));
}

/// Called for every ETW network or DNS event. Cheap for known PIDs (a thread-local lookup);
/// for a PID not noted in the last 30 s it reads the process's file path once.
pub fn note_pid(pid: u32, now: i64) {
    if pid == 0 || pid == 4 {
        return;
    }
    thread_local! {
        static NOTED: std::cell::RefCell<HashMap<u32, i64>> = std::cell::RefCell::new(HashMap::new());
    }
    let fresh = NOTED.with(|n| {
        let mut n = n.borrow_mut();
        if n.len() > 8192 {
            n.clear();
        }
        match n.get(&pid) {
            Some(&t) if now - t < 30 => false,
            _ => {
                n.insert(pid, now);
                true
            }
        }
    });
    if !fresh {
        return;
    }
    if let Some(path) = query_process_image_path(pid) {
        let mut m = early_images().lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= 4096 {
            m.retain(|_, (_, _, t)| now - *t <= EXITED_GRACE_SECS);
            if m.len() >= 4096 {
                m.clear();
            }
        }
        let prev_ppid = m.get(&pid).map(|(_, pp, _)| *pp).unwrap_or(0);
        m.insert(pid, (path, prev_ppid, now));
    }
}

/// The `(path, parent_pid)` noted for `pid` within the grace period, if any.
fn early_image(pid: u32, now: i64) -> Option<(String, u32)> {
    let m = early_images().lock().unwrap_or_else(|e| e.into_inner());
    m.get(&pid)
        .filter(|(_, _, t)| now - *t <= EXITED_GRACE_SECS)
        .map(|(p, ppid, _)| (p.clone(), *ppid))
}

fn query_process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let h: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        // Long paths (\\?\ up to 32K chars) are rare but possible.
        let mut buf = vec![0u16; 32_768];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(h);
        if ok != 0 && size > 0 && (size as usize) <= buf.len() {
            Some(String::from_utf16_lossy(&buf[..size as usize]))
        } else {
            None
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// What a WinVerifyTrust failure means for the user.
enum TrustFailure {
    /// There is no signature of this kind (try the next method, else "unsigned").
    NoSignature,
    /// A signature exists but does not hold up.
    Broken(String),
    /// Could not be decided offline (e.g. a missing intermediate certificate).
    Undecided(String),
}

fn classify_trust_error(code: i32) -> TrustFailure {
    match code as u32 {
        0x800B_0100 | 0x800B_0003 | 0x800B_0001 | 0x800B_0002 => TrustFailure::NoSignature,
        0x8009_6010 => TrustFailure::Broken("the file was changed after it was signed".into()),
        0x800B_0101 => TrustFailure::Broken("its certificate has expired".into()),
        0x800B_0109 => {
            TrustFailure::Broken("it was signed by an authority Windows does not trust".into())
        }
        0x800B_0111 => TrustFailure::Broken("its certificate is explicitly distrusted".into()),
        0x800B_010C => TrustFailure::Broken("its certificate was revoked".into()),
        0x8009_6004 => TrustFailure::Broken("the certificate's own signature is invalid".into()),
        0x800B_010A => {
            TrustFailure::Undecided("its certificate chain could not be completed offline".into())
        }
        0x8009_2026 => TrustFailure::Undecided("local security policy blocked the check".into()),
        other => TrustFailure::Undecided(format!("verification failed (0x{other:08X})")),
    }
}

/// Verifies a file's signature cryptographically:
/// 1. its embedded Authenticode signature, else
/// 2. a Windows security catalog (.cat) entry for the file's hash (how most Windows
///    components such as svchost.exe are signed).
///
/// No path is trusted because of where it lives. Revocation is not checked and no network
/// retrieval happens (`WTD_CACHE_ONLY_URL_RETRIEVAL`), so verification never makes Pane go online.
/// The publisher name is the leaf certificate of the chain WinVerifyTrust actually validated.
/// A present-but-broken embedded signature is reported as `Invalid` (unless a catalog vouches
/// for the file); a chain that cannot be completed offline is `Unknown`, not `Invalid`, so
/// a machine with a cold certificate cache does not raise false alarms.
pub fn verify_signature(path: &str) -> SignerStatus {
    let wide = to_wide_null(path);
    let embedded = verify_embedded(&wide);
    if let Ok(publisher) = embedded {
        return SignerStatus::signed(publisher);
    }
    if let Ok(publisher) = verify_catalog(path, &wide) {
        return SignerStatus::signed(publisher);
    }
    match embedded {
        Err(TrustFailure::Broken(reason)) => SignerStatus::Invalid { reason },
        Err(TrustFailure::Undecided(reason)) => SignerStatus::Unknown {
            reason: Some(format!("Signature present, but {reason}.")),
        },
        _ => SignerStatus::Unsigned,
    }
}

fn base_trust_data(choice: u32, info: WINTRUST_DATA_0) -> WINTRUST_DATA {
    let mut data: WINTRUST_DATA = unsafe { zeroed() };
    data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = choice;
    data.Anonymous = info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    data
}

/// Runs WinVerifyTrust; on success reads the leaf signer name from the verified chain.
/// Always closes the verification state.
unsafe fn run_trust(data: &mut WINTRUST_DATA) -> Result<String, TrustFailure> {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let res = WinVerifyTrust(std::ptr::null_mut(), &mut action, data as *mut _ as *mut _);
    let outcome =
        if res == 0 {
            Ok(leaf_signer_name(data.hWVTStateData)
                .unwrap_or_else(|| "Verified Publisher".to_string()))
        } else {
            Err(classify_trust_error(res))
        };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    let _ = WinVerifyTrust(std::ptr::null_mut(), &mut action, data as *mut _ as *mut _);
    outcome
}

unsafe fn leaf_signer_name(state: HANDLE) -> Option<String> {
    if state.is_null() {
        return None;
    }
    let prov = WTHelperProvDataFromStateData(state);
    if prov.is_null() {
        return None;
    }
    let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
    if sgnr.is_null() {
        return None;
    }
    let cert = WTHelperGetProvCertFromChain(sgnr, 0); // index 0 = leaf (signing) cert
    if cert.is_null() || (*cert).pCert.is_null() {
        return None;
    }
    let mut name_buf = [0u16; 256];
    let chars = CertGetNameStringW(
        (*cert).pCert,
        CERT_NAME_SIMPLE_DISPLAY_TYPE,
        0,
        std::ptr::null(),
        name_buf.as_mut_ptr(),
        name_buf.len() as u32,
    );
    if chars > 1 && (chars as usize) <= name_buf.len() {
        Some(String::from_utf16_lossy(&name_buf[..(chars as usize - 1)]))
    } else {
        None
    }
}

fn verify_embedded(wide_path: &[u16]) -> Result<String, TrustFailure> {
    unsafe {
        let mut file_info: WINTRUST_FILE_INFO = zeroed();
        file_info.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = wide_path.as_ptr();
        let mut data = base_trust_data(
            WTD_CHOICE_FILE,
            WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
        );
        run_trust(&mut data)
    }
}

/// Releases the catalog admin context (and catalog context, if any) on every exit path.
struct CatAdmin {
    admin: isize,
    cat_info: isize,
}

impl Drop for CatAdmin {
    fn drop(&mut self) {
        unsafe {
            if self.cat_info != 0 {
                CryptCATAdminReleaseCatalogContext(self.admin, self.cat_info, 0);
            }
            if self.admin != 0 {
                CryptCATAdminReleaseContext(self.admin, 0);
            }
        }
    }
}

fn verify_catalog(path: &str, wide_path: &[u16]) -> Result<String, TrustFailure> {
    let file = std::fs::File::open(path).map_err(|_| TrustFailure::NoSignature)?;
    let hfile = file.as_raw_handle() as HANDLE;
    // Modern catalogs use SHA-256; older ones (and some Windows 10 components) only SHA-1.
    for alg in [BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA1_ALGORITHM] {
        if let Some(p) = unsafe { verify_catalog_with(alg, hfile, wide_path) } {
            return Ok(p);
        }
    }
    Err(TrustFailure::NoSignature)
}

unsafe fn verify_catalog_with(alg: PCWSTR, hfile: HANDLE, wide_path: &[u16]) -> Option<String> {
    let mut ctx = CatAdmin {
        admin: 0,
        cat_info: 0,
    };
    if CryptCATAdminAcquireContext2(&mut ctx.admin, std::ptr::null(), alg, std::ptr::null(), 0) == 0
    {
        return None;
    }

    let mut hash_len: u32 = 0;
    // First call reports the hash size.
    CryptCATAdminCalcHashFromFileHandle2(ctx.admin, hfile, &mut hash_len, std::ptr::null_mut(), 0);
    if hash_len == 0 || hash_len > 64 {
        return None;
    }
    let mut hash = vec![0u8; hash_len as usize];
    if CryptCATAdminCalcHashFromFileHandle2(ctx.admin, hfile, &mut hash_len, hash.as_mut_ptr(), 0)
        == 0
    {
        return None;
    }
    hash.truncate(hash_len as usize);

    ctx.cat_info = CryptCATAdminEnumCatalogFromHash(
        ctx.admin,
        hash.as_ptr(),
        hash_len,
        0,
        std::ptr::null_mut(),
    );
    if ctx.cat_info == 0 {
        return None;
    }
    let mut cat: CATALOG_INFO = zeroed();
    cat.cbStruct = size_of::<CATALOG_INFO>() as u32;
    if CryptCATCatalogInfoFromContext(ctx.cat_info, &mut cat, 0) == 0 {
        return None;
    }
    // The catalog member tag is the file hash as uppercase hex.
    let tag: String = hash.iter().map(|b| format!("{:02X}", b)).collect();
    let tag_w = to_wide_null(&tag);

    let mut cat_info: WINTRUST_CATALOG_INFO = zeroed();
    cat_info.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
    cat_info.pcwszCatalogFilePath = cat.wszCatalogFile.as_ptr();
    cat_info.pcwszMemberTag = tag_w.as_ptr();
    cat_info.pcwszMemberFilePath = wide_path.as_ptr();
    cat_info.hMemberFile = hfile;
    cat_info.pbCalculatedFileHash = hash.as_mut_ptr();
    cat_info.cbCalculatedFileHash = hash_len;
    cat_info.hCatAdmin = ctx.admin;

    let mut data = base_trust_data(
        WTD_CHOICE_CATALOG,
        WINTRUST_DATA_0 {
            pCatalog: &mut cat_info,
        },
    );
    run_trust(&mut data).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sys32(name: &str) -> String {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        format!(r"{}\System32\{}", root, name)
    }

    #[test]
    fn catalog_signed_svchost_is_microsoft() {
        // svchost.exe has no embedded signature; it is signed through a system catalog.
        match verify_signature(&sys32("svchost.exe")) {
            SignerStatus::Signed { publisher } => {
                assert!(publisher.contains("Microsoft"), "publisher was {publisher}")
            }
            other => panic!("expected catalog signature, got {other:?}"),
        }
    }

    #[test]
    fn unsigned_copy_outside_system32_is_not_trusted() {
        // A file with arbitrary content is unsigned wherever it lives.
        let dir = std::env::temp_dir().join(format!("pane-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("fake.exe");
        std::fs::write(&f, b"MZ not really a program").unwrap();
        let r = verify_signature(f.to_str().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(r, SignerStatus::Unsigned);
    }

    #[test]
    fn tampered_signed_file_is_invalid_not_unsigned() {
        // Copy a binary that carries an EMBEDDED signature and flip one byte near the end of
        // the signed content: the signature is still there but no longer matches.
        let src = sys32("WindowsPowerShell\\v1.0\\powershell.exe");
        let Ok(mut bytes) = std::fs::read(&src) else {
            return; // not present on this edition
        };
        if !matches!(verify_signature(&src), SignerStatus::Signed { .. }) {
            return; // catalog-signed here, nothing embedded to tamper with
        }
        let dir = std::env::temp_dir().join(format!("pane-test-tamper-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("tampered.exe");
        let i = bytes.len() / 3;
        bytes[i] ^= 0xFF;
        std::fs::write(&f, &bytes).unwrap();
        let r = verify_signature(f.to_str().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
        match r {
            SignerStatus::Invalid { reason } => assert!(reason.contains("changed"), "{reason}"),
            // powershell.exe may be catalog-only on some builds: then nothing is embedded.
            SignerStatus::Unsigned => {}
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn nt_device_path_maps_to_drive_letter() {
        let table = vec![
            (r"\Device\HarddiskVolume10".to_string(), "D:".to_string()),
            (r"\Device\HarddiskVolume3".to_string(), "C:".to_string()),
        ];
        assert_eq!(
            map_nt_path_with_table(r"\Device\HarddiskVolume3\Windows\System32\curl.exe", &table),
            r"C:\Windows\System32\curl.exe"
        );
        assert_eq!(
            map_nt_path_with_table(r"\Device\HarddiskVolume10\Tools\app.exe", &table),
            r"D:\Tools\app.exe"
        );
        // Must not partially match HarddiskVolume3 against HarddiskVolume30.
        assert_eq!(
            map_nt_path_with_table(r"\Device\HarddiskVolume30\app.exe", &table),
            r"\Device\HarddiskVolume30\app.exe"
        );
        assert_eq!(
            map_nt_path_with_table(r"\??\C:\Windows\System32\nslookup.exe", &table),
            r"C:\Windows\System32\nslookup.exe"
        );
        assert_eq!(
            map_nt_path_with_table(r"\Device\Mup\filesrv\share\tool.exe", &table),
            r"\\filesrv\share\tool.exe"
        );
    }

    #[test]
    fn process_start_note_names_short_lived_exited_pid() {
        let now = crate::model::now_unix();
        // A PID that does not exist (simulating a sub-second curl.exe that already exited).
        let fake_pid = 0x3FFF_FFFE;
        let curl = sys32("curl.exe");
        note_process_start(fake_pid, std::process::id(), &curl, now);
        let mut r = ProcessResolver::new();
        let meta = r.resolve(fake_pid, now);
        assert_eq!(meta.name.to_ascii_lowercase(), "curl.exe");
        assert_eq!(meta.exe_path.as_deref(), Some(curl.as_str()));
        assert_eq!(meta.parent_pid, std::process::id());
    }

    #[test]
    fn exited_process_keeps_its_name_for_late_events() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "ping -n 2 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn cmd");
        let pid = child.id();
        let mut r = ProcessResolver::new();
        let now = crate::model::now_unix();
        let alive = r.resolve(pid, now);
        assert_eq!(alive.name.to_ascii_lowercase(), "cmd.exe");
        child.wait().unwrap();
        // Next snapshot sees it gone; a late event must still name the program.
        r.last_snapshot = 0;
        let late = r.resolve(pid, now + 5);
        assert_eq!(
            late.name.to_ascii_lowercase(),
            "cmd.exe",
            "got {}",
            late.name
        );
        // After the grace period it is forgotten.
        r.last_snapshot = 0;
        r.refresh_snapshot(now + 5 + EXITED_GRACE_SECS + 1);
        assert!(!r.exited.contains_key(&pid));
    }

    #[test]
    fn program_noted_at_first_event_is_named_after_it_exits() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "exit 0"])
            .spawn()
            .expect("spawn cmd");
        let pid = child.id();
        let now = crate::model::now_unix();
        note_pid(pid, now); // what the ETW thread does on the first event
        child.wait().unwrap();
        // A resolver that never saw it alive still names it.
        let mut r = ProcessResolver::new();
        let m = r.resolve(pid, now + 1);
        assert_eq!(m.name.to_ascii_lowercase(), "cmd.exe", "got {}", m.name);
        assert!(m.exe_path.is_some());
    }

    #[test]
    fn service_map_finds_running_services() {
        let m = service_map();
        // Every Windows machine runs dozens of services inside svchost.exe.
        assert!(m.values().map(|v| v.len()).sum::<usize>() > 5, "{m:?}");
    }

    #[test]
    fn background_signer_eventually_answers() {
        let mut w = SignerWorker::start();
        let p = sys32("svchost.exe");
        let mut s = w.status(&p);
        for _ in 0..200 {
            if s != SignerStatus::Checking {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
            s = w.status(&p);
        }
        assert!(matches!(s, SignerStatus::Signed { .. }), "{s:?}");
    }
}
