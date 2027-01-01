use crate::model::{canonical_ip, RawConnectionSample, RawDnsEvent};
use std::ffi::OsStr;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::Mutex;
use std::thread;
use windows_sys::core::GUID;
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION,
    WNODE_FLAG_TRACED_GUID,
};

const SESSION_NAME: &str = "PaneNetworkTrace";

/// Bounded queue between the ETW callback and the collector. When it is full, events are
/// dropped (and counted) instead of growing memory without limit on a busy machine.
pub const ETW_QUEUE_CAPACITY: usize = 65_536;

/// Keyword for Microsoft-Windows-Kernel-Network TCP/IP + UDP/IP events (KERNEL_NETWORK_KEYWORD_IPV4
/// 0x10 | IPV6 0x20). Using all bits (u64::MAX) also enables noisy keywords Pane never parses.
const KERNEL_NETWORK_KEYWORDS: u64 = 0x10 | 0x20;

/// Keyword for Microsoft-Windows-Kernel-Process process start/stop events only
/// (WINEVENT_KEYWORD_PROCESS = 0x10), avoiding thread and image-load noise.
const KERNEL_PROCESS_KEYWORDS: u64 = 0x10;

/// The value OpenTraceW returns on failure on 64-bit Windows.
const INVALID_PROCESSTRACE_HANDLE_VALUE: u64 = u64::MAX;

// Microsoft-Windows-Kernel-Network {7dd42a49-5329-4832-8dfd-43d979153a88}
const KERNEL_NETWORK_GUID: GUID = GUID {
    data1: 0x7dd42a49,
    data2: 0x5329,
    data3: 0x4832,
    data4: [0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88],
};

// Microsoft-Windows-DNS-Client {1c95126e-7eea-49a9-a3fe-a378b03ddb4d}
const DNS_CLIENT_GUID: GUID = GUID {
    data1: 0x1c95126e,
    data2: 0x7eea,
    data3: 0x49a9,
    data4: [0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d],
};

// Microsoft-Windows-Kernel-Process {22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}
const KERNEL_PROCESS_GUID: GUID = GUID {
    data1: 0x22fb2cd6,
    data2: 0x0e7b,
    data3: 0x422b,
    data4: [0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16],
};

pub enum EtwEvent {
    Net(RawConnectionSample),
    Dns(RawDnsEvent),
}

static GLOBAL_TX: Mutex<Option<SyncSender<EtwEvent>>> = Mutex::new(None);
/// Events dropped because the queue was full (exposed for diagnostics).
pub static ETW_DROPPED: AtomicU64 = AtomicU64::new(0);

pub struct EtwHandle {
    trace_handle: PROCESSTRACE_HANDLE,
    pub net_enabled: bool,
    pub dns_enabled: bool,
    worker: Option<thread::JoinHandle<()>>,
    owner: OwnerMutex,
}

/// Name of the machine-wide mutex that marks which Pane process owns the kernel trace.
const OWNER_MUTEX: &str = "Global\\PaneNetworkTraceOwner";

/// Holds the owner mutex for as long as this process owns the `PaneNetworkTrace` session.
/// Windows destroys the mutex when its last handle closes, including when the owning
/// process crashes, so a stale session is recognised as stale (no owner) and cleaned up.
/// The handle is stored as an integer so the type is Send + Sync (a mutex handle may be
/// closed from any thread).
struct OwnerMutex(isize);

impl OwnerMutex {
    /// `Ok` if this process is now the only owner, `Err` if another Pane already is.
    fn acquire() -> Result<Self, String> {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::CreateMutexW;
        let name: Vec<u16> = OsStr::new(OWNER_MUTEX)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let h = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            if h.is_null() {
                return Err("Pane could not create its trace-ownership lock.".to_string());
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(h);
                return Err("Another Pane window or agent connection already owns the live kernel trace, so this one runs in Standard Mode. Close the other one to switch.".to_string());
            }
            Ok(Self(h as isize))
        }
    }
}

impl Drop for OwnerMutex {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(
                self.0 as windows_sys::Win32::Foundation::HANDLE,
            );
        }
    }
}

fn session_name_wide() -> Vec<u16> {
    OsStr::new(SESSION_NAME)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// EVENT_TRACE_PROPERTIES followed by room for the logger name, in an 8-byte-aligned buffer
/// (the struct contains 64-bit fields, so a `Vec<u8>` backing store would be misaligned).
fn properties_buffer(name_units: usize) -> (Vec<u64>, u32) {
    let total = size_of::<EVENT_TRACE_PROPERTIES>() + name_units * 2 + 64;
    let words = total.div_ceil(size_of::<u64>());
    (vec![0u64; words], (words * size_of::<u64>()) as u32)
}

fn clear_global_tx() {
    let mut slot = GLOBAL_TX.lock().unwrap_or_else(|e| e.into_inner());
    *slot = None;
}

impl EtwHandle {
    /// Starts the kernel trace, or explains why not. Never stops a session that another
    /// running Pane owns.
    pub fn try_start(tx: SyncSender<EtwEvent>) -> Result<Self, String> {
        let owner = OwnerMutex::acquire()?;
        Self::start_owned(tx, owner)
            .ok_or_else(|| "Windows refused to start the live kernel trace.".to_string())
    }

    fn start_owned(tx: SyncSender<EtwEvent>, owner: OwnerMutex) -> Option<Self> {
        // We hold the owner mutex, so any existing session of this name belongs to a Pane
        // that has exited (real-time sessions outlive crashed processes): stop it.
        stop_existing_session();

        let wide_name = session_name_wide();
        let (mut prop_buf, total_size) = properties_buffer(wide_name.len());

        unsafe {
            let props = prop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            (*props).Wnode.BufferSize = total_size;
            (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*props).Wnode.ClientContext = 1; // QPC clock
            (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*props).LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
            (*props).BufferSize = 64; // 64 KB buffers (low memory)
            (*props).MinimumBuffers = 4;
            (*props).MaximumBuffers = 16;
            (*props).FlushTimer = 1; // 1 second real-time flush

            let mut session_handle = CONTROLTRACE_HANDLE { Value: 0 };
            let rc = StartTraceW(&mut session_handle, wide_name.as_ptr(), props);
            if rc != 0 {
                return None;
            }

            let net_rc = EnableTraceEx2(
                session_handle,
                &KERNEL_NETWORK_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                KERNEL_NETWORK_KEYWORDS,
                0,
                0,
                std::ptr::null(),
            );
            let dns_rc = EnableTraceEx2(
                session_handle,
                &DNS_CLIENT_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                u64::MAX,
                0,
                0,
                std::ptr::null(),
            );
            // Best-effort: captures ProcessStart image paths so sub-second programs (curl,
            // nslookup, scripts) keep their real name even if they exit before network events flush.
            let _proc_rc = EnableTraceEx2(
                session_handle,
                &KERNEL_PROCESS_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                KERNEL_PROCESS_KEYWORDS,
                0,
                0,
                std::ptr::null(),
            );

            let net_enabled = net_rc == 0;
            let dns_enabled = dns_rc == 0;
            if !net_enabled && !dns_enabled {
                stop_existing_session();
                return None;
            }

            let mut name_mut = wide_name.clone();
            let mut logfile: EVENT_TRACE_LOGFILEW = zeroed();
            logfile.LoggerName = name_mut.as_mut_ptr();
            logfile.Anonymous1 = EVENT_TRACE_LOGFILEW_0 {
                ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
            };
            logfile.Anonymous2 = EVENT_TRACE_LOGFILEW_1 {
                EventRecordCallback: Some(etw_callback),
            };

            let trace_handle = OpenTraceW(&mut logfile);
            if trace_handle.Value == INVALID_PROCESSTRACE_HANDLE_VALUE {
                clear_global_tx();
                stop_existing_session();
                return None;
            }

            // Only publish the sender once the trace is open; no callback can run before
            // ProcessTrace starts on the worker thread below.
            {
                let mut slot = GLOBAL_TX.lock().unwrap_or_else(|e| e.into_inner());
                *slot = Some(tx);
            }

            let th_val = trace_handle.Value;
            let worker = thread::Builder::new()
                .name("pane-etw".into())
                .spawn(move || {
                    let h = PROCESSTRACE_HANDLE { Value: th_val };
                    // Blocks until CloseTrace is called (or the session stops).
                    let _ = ProcessTrace(&h, 1, std::ptr::null(), std::ptr::null());
                });
            let worker = match worker {
                Ok(w) => w,
                Err(_) => {
                    let _ = CloseTrace(trace_handle);
                    clear_global_tx();
                    stop_existing_session();
                    return None;
                }
            };

            Some(Self {
                trace_handle,
                net_enabled,
                dns_enabled,
                worker: Some(worker),
                owner,
            })
        }
    }
}

impl Drop for EtwHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseTrace(self.trace_handle);
        }
        // Stopping the session also unblocks ProcessTrace if CloseTrace did not.
        stop_existing_session();
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
        clear_global_tx();
        // `owner` is released after this body, i.e. only once the session is gone.
        let _ = &self.owner;
    }
}

pub fn stop_existing_session() {
    let wide_name = session_name_wide();
    let (mut prop_buf, total_size) = properties_buffer(wide_name.len());
    unsafe {
        let props = prop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        (*props).Wnode.BufferSize = total_size;
        (*props).LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            wide_name.as_ptr(),
            props,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

unsafe extern "system" fn etw_callback(record: *mut EVENT_RECORD) {
    // A panic must never unwind across the FFI boundary into ProcessTrace (that aborts the
    // process at best and is undefined behaviour at worst).
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: ETW passes a valid EVENT_RECORD for the duration of the callback.
        unsafe { handle_record(record) }
    });
}

unsafe fn handle_record(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let rec = &*record;
    let prov = &rec.EventHeader.ProviderId;
    let event_id = rec.EventHeader.EventDescriptor.Id;
    let user_len = rec.UserDataLength as usize;
    if rec.UserData.is_null() || user_len == 0 {
        return;
    }
    let data = std::slice::from_raw_parts(rec.UserData as *const u8, user_len);
    let now = crate::model::now_unix();

    if guid_eq(prov, &KERNEL_PROCESS_GUID) {
        if let Some((pid, parent_pid, image_name)) =
            parse_kernel_process_start(event_id, rec.EventHeader.EventDescriptor.Version, data)
        {
            crate::win::process::note_process_start(pid, parent_pid, &image_name, now);
        }
        return;
    }

    let maybe_ev = if guid_eq(prov, &KERNEL_NETWORK_GUID) {
        parse_kernel_network(event_id, data, now).map(EtwEvent::Net)
    } else if guid_eq(prov, &DNS_CLIENT_GUID) {
        parse_dns_client(
            event_id,
            rec.EventHeader.EventDescriptor.Version,
            rec.EventHeader.ProcessId,
            data,
            now,
        )
        .map(EtwEvent::Dns)
    } else {
        None
    };

    // Note each new program's file path now, while it is certainly still running.
    match &maybe_ev {
        Some(EtwEvent::Net(s)) => crate::win::process::note_pid(s.pid, now),
        Some(EtwEvent::Dns(d)) => {
            if let Some(pid) = d.pid {
                crate::win::process::note_pid(pid, now)
            }
        }
        None => {}
    }
    if let Some(ev) = maybe_ev {
        let guard = GLOBAL_TX.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref tx) = *guard {
            match tx.try_send(ev) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    ETW_DROPPED.fetch_add(1, Ordering::Relaxed);
                }
                Err(TrySendError::Disconnected(_)) => {}
            }
        }
    }
}

/// Parses Microsoft-Windows-Kernel-Network payloads (manifest v0, verified against the provider
/// templates on Windows 11: `Get-WinEvent -ListProvider Microsoft-Windows-Kernel-Network`).
///
/// Every parsed event starts with the same fields:
///   IPv4 (10 TCP send, 11 TCP recv, 12 TCP connect, 42 UDP send, 43 UDP recv):
///     0: PID u32, 4: size u32, 8: daddr [4], 12: saddr [4], 16: dport u16 BE, 18: sport u16 BE
///   IPv6 (26, 27, 28, 58, 59):
///     0: PID u32, 4: size u32, 8: daddr [16], 24: saddr [16], 40: dport u16 BE, 42: sport u16 BE
///
/// Which end is remote depends on the PROTOCOL, not only the direction (checked live, elevated,
/// Windows 11 10.0.26300, December 31, 2026, by comparing both readings against real traffic):
/// - TCP (10, 11, 12, 26, 27, 28): `daddr:dport` is the remote end for sends AND receives.
///   Reading TCP receives as saddr = remote put every received byte on this PC's own address.
/// - UDP (42, 43, 58, 59): sends go to `daddr:dport`, but receives come FROM `saddr:sport`
///   (the manifest's "received from %saddr" wording). Reading UDP receives as daddr = remote put
///   DNS answers from the router on this PC's own address.
fn parse_kernel_network(event_id: u16, data: &[u8], now: i64) -> Option<RawConnectionSample> {
    #[derive(Clone, Copy, PartialEq)]
    enum Dir {
        Send,
        Recv,
        Connect,
    }
    let (v6, udp, dir) = match event_id {
        10 => (false, false, Dir::Send),
        11 => (false, false, Dir::Recv),
        12 => (false, false, Dir::Connect),
        42 => (false, true, Dir::Send),
        43 => (false, true, Dir::Recv),
        26 => (true, false, Dir::Send),
        27 => (true, false, Dir::Recv),
        28 => (true, false, Dir::Connect),
        58 => (true, true, Dir::Send),
        59 => (true, true, Dir::Recv),
        _ => return None,
    };
    let addr_len = if v6 { 16 } else { 4 };
    let ports_off = 8 + 2 * addr_len;
    if data.len() < ports_off + 4 {
        return None;
    }
    let pid = u32::from_le_bytes(data[0..4].try_into().ok()?);
    let size = u32::from_le_bytes(data[4..8].try_into().ok()?) as u64;
    let daddr = &data[8..8 + addr_len];
    let dport = u16::from_be_bytes([data[ports_off], data[ports_off + 1]]);
    let sport = u16::from_be_bytes([data[ports_off + 2], data[ports_off + 3]]);

    let saddr = &data[8 + addr_len..8 + 2 * addr_len];
    let (remote_raw, remote_port, local_port) = if udp && dir == Dir::Recv {
        (saddr, sport, dport)
    } else {
        (daddr, dport, sport)
    };
    let remote = if v6 {
        let mut b = [0u8; 16];
        b.copy_from_slice(remote_raw);
        let ip = Ipv6Addr::from(b);
        if ip.is_unspecified() {
            return None;
        }
        canonical_ip(&ip.to_string())
    } else {
        let ip = Ipv4Addr::new(remote_raw[0], remote_raw[1], remote_raw[2], remote_raw[3]);
        if ip.is_unspecified() {
            return None;
        }
        ip.to_string()
    };
    if remote_port == 0 {
        return None;
    }
    let (sent, recv, is_new) = match dir {
        Dir::Send => (size, 0, false),
        Dir::Recv => (0, size, false),
        Dir::Connect => (0, 0, true),
    };
    Some(RawConnectionSample {
        pid,
        protocol: if udp { "UDP" } else { "TCP" }.to_string(),
        local_port,
        remote_ip: remote,
        remote_port,
        state: "ACTIVE".to_string(),
        sent_delta: sent,
        recv_delta: recv,
        timestamp: now,
        is_new_connection: is_new,
    })
}

/// Parses Microsoft-Windows-DNS-Client 3006 (query called) and 3008 (query completed), v0
/// templates (verified with `Get-WinEvent -ListProvider Microsoft-Windows-DNS-Client`):
///   3006: QueryName (UTF-16 z), QueryType u32, QueryOptions u64, ServerList (UTF-16 z), ...
///   3008: QueryName (UTF-16 z), QueryType u32, QueryOptions u64, QueryStatus u32,
///         QueryResults (UTF-16 z, e.g. "type: 5 alias.cdn.net;1.2.3.4;::ffff:5.6.7.8;")
///   3020: QueryName (UTF-16 z), QueryType u32, NetworkIndex u32, InterfaceIndex u32,
///         Status u32, QueryResults (UTF-16 z), and from version 1 on ClientPID u32.
///
/// 3020 is logged by the DNS Client service, so its header PID is the service host, not
/// the app: the app is `ClientPID`. A v0 3020 (no ClientPID) is used for names and
/// addresses only, never for attribution.
fn parse_dns_client(
    event_id: u16,
    version: u8,
    header_pid: u32,
    data: &[u8],
    now: i64,
) -> Option<RawDnsEvent> {
    if event_id != 3006 && event_id != 3008 && event_id != 3020 {
        return None;
    }
    let mut pid = if event_id == 3020 { 0 } else { header_pid };
    let (domain, next_off) = read_utf16_z(data, 0)?;
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty()
        || !clean.contains('.')
        || clean.ends_with(".arpa")
        || clean.ends_with(".local")
    {
        return None;
    }
    let mut resolved_ips = Vec::new();
    // 3008: QueryType u32 + QueryOptions u64 + QueryStatus u32 = 16 bytes before QueryResults.
    // 3020: QueryType + NetworkIndex + InterfaceIndex + Status (4 x u32) = also 16 bytes.
    // In both, the status is the u32 that ends at +16.
    let results_off = next_off + 16;
    if (event_id == 3008 || event_id == 3020) && data.len() > results_off {
        let status = u32::from_le_bytes(data[next_off + 12..next_off + 16].try_into().ok()?);
        let results = read_utf16_z(data, results_off);
        if event_id == 3020 && version >= 1 {
            if let Some((_, after)) = results {
                if let Some(b) = data.get(after..after + 4) {
                    pid = u32::from_le_bytes(b.try_into().ok()?);
                }
            }
        }
        if status == 0 {
            if let Some((res_str, _)) = results.clone() {
                for token in res_str.split(';') {
                    let t = token.trim();
                    if t.starts_with("type:") {
                        continue; // non-address record, e.g. "type: 5 <cname>"
                    }
                    if t.parse::<std::net::IpAddr>().is_ok() {
                        resolved_ips.push(canonical_ip(t));
                    }
                }
            }
        }
    }
    Some(RawDnsEvent {
        pid: if pid > 0 { Some(pid) } else { None },
        domain: clean,
        resolved_ips,
        timestamp: now,
    })
}

/// Parses Microsoft-Windows-Kernel-Process ProcessStart (Event ID 1), verified against the
/// Windows 11 provider manifest (`Get-WinEvent -ListProvider Microsoft-Windows-Kernel-Process`):
///   Ver 0:     ProcessID u32 (0), CreateTime u64 (4), ParentProcessID u32 (12),
///              SessionID u32 (16), ImageName UTF-16z (20)
///   Ver 1 / 2: ProcessID u32 (0), CreateTime u64 (4), ParentProcessID u32 (12),
///              SessionID u32 (16), Flags u32 (20), ImageName UTF-16z (24)
///   Ver 3 / 4: ProcessID u32 (0), ProcessSequenceNumber u64 (4), CreateTime u64 (12),
///              ParentProcessID u32 (20), ParentProcessSequenceNumber u64 (24),
///              SessionID u32 (32), Flags u32 (36), ProcessTokenElevationType u32 (40),
///              ProcessTokenIsElevated u32 (44), MandatoryLabel SID (48, len = 8 + 4*SubAuthCount),
///              ImageName UTF-16z (48 + sid_len)
fn parse_kernel_process_start(
    event_id: u16,
    version: u8,
    data: &[u8],
) -> Option<(u32, u32, String)> {
    if event_id != 1 || data.len() < 22 {
        return None;
    }
    let pid = u32::from_le_bytes(data[0..4].try_into().ok()?);
    if pid == 0 || pid == 4 {
        return None;
    }
    let (parent_pid, img_off) = match version {
        0 => (u32::from_le_bytes(data[12..16].try_into().ok()?), 20usize),
        1 | 2 => {
            if data.len() < 26 {
                return None;
            }
            (u32::from_le_bytes(data[12..16].try_into().ok()?), 24usize)
        }
        _ => {
            // Ver 3 and 4 (Windows 10 1903+ / Windows 11).
            if data.len() < 56 {
                return None;
            }
            let ppid = u32::from_le_bytes(data[20..24].try_into().ok()?);
            let rev = data[48];
            let sub_auth_count = data[49] as usize;
            if rev != 1 || sub_auth_count > 15 {
                return None;
            }
            let sid_len = 8 + 4 * sub_auth_count;
            (ppid, 48 + sid_len)
        }
    };
    let (image_name, _) = read_utf16_z(data, img_off)?;
    if image_name.trim().is_empty() {
        return None;
    }
    Some((pid, parent_pid, image_name))
}

fn read_utf16_z(data: &[u8], offset: usize) -> Option<(String, usize)> {
    if offset >= data.len() {
        return None;
    }
    let mut u16s = Vec::new();
    let mut pos = offset;
    // DNS names are at most 255 characters; QueryResults can be longer, so allow 4096.
    while pos + 1 < data.len() && u16s.len() < 4096 {
        let ch = u16::from_le_bytes([data[pos], data[pos + 1]]);
        pos += 2;
        if ch == 0 {
            return Some((String::from_utf16_lossy(&u16s), pos));
        }
        u16s.push(ch);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_payload(daddr: [u8; 4], saddr: [u8; 4], dport: u16, sport: u16, size: u32) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&1234u32.to_le_bytes());
        d.extend_from_slice(&size.to_le_bytes());
        d.extend_from_slice(&daddr);
        d.extend_from_slice(&saddr);
        d.extend_from_slice(&dport.to_be_bytes());
        d.extend_from_slice(&sport.to_be_bytes());
        d.extend_from_slice(&[0u8; 8]);
        d
    }

    #[test]
    fn tcp_send_uses_daddr_as_remote() {
        let d = v4_payload([93, 184, 216, 34], [192, 168, 1, 5], 443, 50123, 100);
        let s = parse_kernel_network(10, &d, 0).unwrap();
        assert_eq!(s.remote_ip, "93.184.216.34");
        assert_eq!(s.remote_port, 443);
        assert_eq!(s.local_port, 50123);
        assert_eq!(s.sent_delta, 100);
    }

    #[test]
    fn tcp_recv_also_uses_daddr_as_remote() {
        // As observed live: a receive from 104.20.23.154:443 to local 192.168.81.128:58119 carries
        // daddr = the remote end and saddr = this PC, like a send.
        let d = v4_payload([93, 184, 216, 34], [192, 168, 1, 5], 443, 50123, 1460);
        let s = parse_kernel_network(11, &d, 0).unwrap();
        assert_eq!(s.remote_ip, "93.184.216.34");
        assert_eq!(s.remote_port, 443);
        assert_eq!(s.local_port, 50123);
        assert_eq!(s.recv_delta, 1460);
        assert_eq!(s.protocol, "TCP");
    }

    #[test]
    fn udp_recv_is_udp() {
        // UDP receives follow packet direction: from saddr (1.1.1.1:443) to daddr (this PC).
        let d = v4_payload([192, 168, 1, 5], [1, 1, 1, 1], 55000, 443, 1200);
        let s = parse_kernel_network(43, &d, 0).unwrap();
        assert_eq!(s.remote_port, 443);
        assert_eq!(s.local_port, 55000);
        assert_eq!(s.protocol, "UDP");
        assert_eq!(s.remote_ip, "1.1.1.1");
    }

    #[test]
    fn short_payload_is_rejected() {
        assert!(parse_kernel_network(26, &[0u8; 30], 0).is_none());
    }

    fn utf16z(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(|u| u.to_le_bytes())
            .collect()
    }

    #[test]
    fn dns_3008_extracts_ips_and_skips_cname() {
        let mut d = utf16z("www.example.com");
        d.extend_from_slice(&1u32.to_le_bytes()); // QueryType A
        d.extend_from_slice(&0u64.to_le_bytes()); // QueryOptions
        d.extend_from_slice(&0u32.to_le_bytes()); // QueryStatus OK
        d.extend(utf16z(
            "type: 5 edge.example.net;93.184.216.34;::ffff:10.1.2.3;",
        ));
        let ev = parse_dns_client(3008, 0, 42, &d, 0).unwrap();
        assert_eq!(ev.domain, "www.example.com");
        assert_eq!(ev.resolved_ips, vec!["93.184.216.34", "10.1.2.3"]);
        assert_eq!(ev.pid, Some(42));
    }

    fn dns_3020(version: u8, client_pid: u32, status: u32) -> Vec<u8> {
        let mut d = utf16z("api.example.org");
        d.extend_from_slice(&28u32.to_le_bytes()); // QueryType AAAA
        d.extend_from_slice(&1u32.to_le_bytes()); // NetworkIndex
        d.extend_from_slice(&7u32.to_le_bytes()); // InterfaceIndex
        d.extend_from_slice(&status.to_le_bytes());
        d.extend(utf16z("2606:4700::1;"));
        if version >= 1 {
            d.extend_from_slice(&client_pid.to_le_bytes());
        }
        d
    }

    #[test]
    fn dns_3020_v1_attributes_to_client_pid_not_service_host() {
        let ev = parse_dns_client(3020, 1, 999, &dns_3020(1, 4321, 0), 0).unwrap();
        assert_eq!(ev.pid, Some(4321));
        assert_eq!(ev.resolved_ips, vec!["2606:4700::1"]);
    }

    #[test]
    fn dns_3020_v0_is_never_attributed() {
        let ev = parse_dns_client(3020, 0, 999, &dns_3020(0, 0, 0), 0).unwrap();
        assert_eq!(ev.pid, None);
        assert_eq!(ev.resolved_ips.len(), 1);
    }

    #[test]
    fn dns_failed_status_yields_no_addresses() {
        let ev = parse_dns_client(3020, 1, 999, &dns_3020(1, 5, 9003), 0).unwrap();
        assert!(ev.resolved_ips.is_empty());
        assert_eq!(ev.pid, Some(5));
    }

    /// Tiny xorshift generator: deterministic "fuzz" input without extra crates.
    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[test]
    fn process_start_v0_v2_v4_parse_image_name() {
        // Ver 0: PID(4) + CreateTime(8) + ParentPID(4) + SessionID(4) + ImageName
        let mut v0 = Vec::new();
        v0.extend_from_slice(&4242u32.to_le_bytes());
        v0.extend_from_slice(&0u64.to_le_bytes());
        v0.extend_from_slice(&100u32.to_le_bytes());
        v0.extend_from_slice(&1u32.to_le_bytes());
        v0.extend(utf16z(r"\Device\HarddiskVolume3\Windows\System32\curl.exe"));
        assert_eq!(
            parse_kernel_process_start(1, 0, &v0),
            Some((
                4242,
                100,
                r"\Device\HarddiskVolume3\Windows\System32\curl.exe".to_string()
            ))
        );

        // Ver 2: adds Flags(4) before ImageName
        let mut v2 = Vec::new();
        v2.extend_from_slice(&5151u32.to_le_bytes());
        v2.extend_from_slice(&0u64.to_le_bytes());
        v2.extend_from_slice(&200u32.to_le_bytes());
        v2.extend_from_slice(&1u32.to_le_bytes());
        v2.extend_from_slice(&0u32.to_le_bytes()); // Flags
        v2.extend(utf16z(
            r"\Device\HarddiskVolume3\Windows\System32\nslookup.exe",
        ));
        assert_eq!(
            parse_kernel_process_start(1, 2, &v2),
            Some((
                5151,
                200,
                r"\Device\HarddiskVolume3\Windows\System32\nslookup.exe".to_string()
            ))
        );

        // Ver 4 (Windows 11): 48-byte fixed header + 12-byte MandatoryLabel SID (S-1-16-8192) + ImageName
        let mut v4 = Vec::new();
        v4.extend_from_slice(&9001u32.to_le_bytes()); // ProcessID (0..4)
        v4.extend_from_slice(&77u64.to_le_bytes()); // ProcessSequenceNumber (4..12)
        v4.extend_from_slice(&0u64.to_le_bytes()); // CreateTime (12..20)
        v4.extend_from_slice(&888u32.to_le_bytes()); // ParentProcessID (20..24)
        v4.extend_from_slice(&66u64.to_le_bytes()); // ParentProcessSequenceNumber (24..32)
        v4.extend_from_slice(&1u32.to_le_bytes()); // SessionID (32..36)
        v4.extend_from_slice(&0u32.to_le_bytes()); // Flags (36..40)
        v4.extend_from_slice(&2u32.to_le_bytes()); // ProcessTokenElevationType (40..44)
        v4.extend_from_slice(&1u32.to_le_bytes()); // ProcessTokenIsElevated (44..48)
                                                   // MandatoryLabel SID: Revision=1, SubAuthorityCount=1, Authority=16, SubAuth[0]=8192
        v4.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 16]);
        v4.extend_from_slice(&8192u32.to_le_bytes());
        v4.extend(utf16z(r"\Device\HarddiskVolume3\Windows\System32\curl.exe"));
        v4.extend_from_slice(&0u32.to_le_bytes()); // trailing ImageChecksum
        assert_eq!(
            parse_kernel_process_start(1, 4, &v4),
            Some((
                9001,
                888,
                r"\Device\HarddiskVolume3\Windows\System32\curl.exe".to_string()
            ))
        );

        // Corrupt SID revision must be rejected cleanly.
        let mut bad_sid = v4.clone();
        bad_sid[48] = 99;
        assert_eq!(parse_kernel_process_start(1, 4, &bad_sid), None);
    }

    #[test]
    fn parsers_survive_random_payloads() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for round in 0..20_000 {
            let len = (xorshift(&mut seed) % 200) as usize;
            let buf: Vec<u8> = (0..len).map(|_| xorshift(&mut seed) as u8).collect();
            let id = [10u16, 11, 12, 26, 27, 28, 42, 43, 58, 59, 3006, 3008, 3020][round % 13];
            let _ = parse_kernel_network(id, &buf, 0);
            let _ = parse_dns_client(id, (round % 3) as u8, 1, &buf, 0);
            let _ = parse_kernel_process_start(1, (round % 5) as u8, &buf);
        }
    }
}
