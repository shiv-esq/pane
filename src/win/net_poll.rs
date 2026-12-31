use crate::model::RawConnectionSample;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{offset_of, size_of, zeroed};
use std::net::{Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetPerTcp6ConnectionEStats, GetPerTcpConnectionEStats,
    SetPerTcp6ConnectionEStats, SetPerTcpConnectionEStats, TCP_ESTATS_DATA_ROD_v0,
    TCP_ESTATS_DATA_RW_v0, TcpConnectionEstatsData, MIB_TCP6ROW, MIB_TCP6ROW_OWNER_PID,
    MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0};

/// The row shapes the EStats functions take, one per address family.
#[derive(Clone, Copy)]
enum EstatsRow<'a> {
    V4(&'a MIB_TCPROW_LH),
    V6(&'a MIB_TCP6ROW),
}

/// MIB_TCP_STATE_LISTEN
const TCP_STATE_LISTEN: u32 = 2;
/// Upper bound for a TCP table buffer (64 MiB). A real table is a few hundred KiB at most;
/// anything larger means the size the API reported is not trustworthy.
const MAX_TABLE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct FlowKey {
    pid: u32,
    proto: &'static str,
    local_port: u16,
    remote_ip: String,
    remote_port: u16,
}

/// Polls the Windows TCP tables (`GetExtendedTcpTable`) and, when elevated and ETW byte
/// streams are NOT active, the per-connection kernel byte counters (`GetPerTcpConnectionEStats`).
/// Works in both Standard (non-Admin) and Elevated modes.
///
/// UDP is not polled here: the UDP tables only list local bindings (no remote address), so
/// they cannot produce outbound-connection samples. UDP traffic comes from ETW when elevated.
pub struct IpHelperPoller {
    seen_flows: HashSet<FlowKey>,
    estats_enabled: HashSet<FlowKey>,
    last_bytes: HashMap<FlowKey, (u64, u64)>,
    allow_estats: bool,
    /// When ETW kernel-network events are active, ETW already reports connect events, so the
    /// poller only marks flows "new" on its first pass (pre-existing connections).
    report_new_after_first_poll: bool,
    first_poll_done: bool,
}

impl IpHelperPoller {
    /// `use_estats`: read per-connection byte counters (needs elevation; must be false when
    /// ETW byte streams are active, otherwise every byte is counted twice).
    /// `etw_net_active`: ETW reports TCP connects, so do not report new flows after the first poll.
    pub fn new(use_estats: bool, etw_net_active: bool) -> Self {
        Self {
            seen_flows: HashSet::new(),
            estats_enabled: HashSet::new(),
            last_bytes: HashMap::new(),
            allow_estats: use_estats,
            report_new_after_first_poll: !etw_net_active,
            first_poll_done: false,
        }
    }

    pub fn poll(&mut self, now: i64) -> Vec<RawConnectionSample> {
        let mut out = Vec::new();
        let mut active_now = HashSet::new();

        self.poll_tcp4(now, &mut out, &mut active_now);
        self.poll_tcp6(now, &mut out, &mut active_now);

        if self.first_poll_done && !self.report_new_after_first_poll {
            for s in &mut out {
                s.is_new_connection = false;
            }
        }
        self.first_poll_done = true;

        // Clean closed flows from delta tracking
        self.seen_flows.retain(|k| active_now.contains(k));
        self.estats_enabled.retain(|k| active_now.contains(k));
        self.last_bytes.retain(|k, _| active_now.contains(k));

        out
    }

    fn poll_tcp4(
        &mut self,
        now: i64,
        out: &mut Vec<RawConnectionSample>,
        active_now: &mut HashSet<FlowKey>,
    ) {
        let Some((buf, len)) = fetch_tcp_table(AF_INET as u32) else {
            return;
        };
        let rows: &[MIB_TCPROW_OWNER_PID] = match unsafe {
            table_rows::<MIB_TCPROW_OWNER_PID>(&buf, len, offset_of!(MIB_TCPTABLE_OWNER_PID, table))
        } {
            Some(r) => r,
            None => return,
        };

        for row in rows {
            // Skip LISTEN and unspecified remote 0.0.0.0
            if row.dwState == TCP_STATE_LISTEN || row.dwRemoteAddr == 0 {
                continue;
            }
            // dwRemoteAddr is in network byte order; its in-memory bytes are the octets.
            let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()).to_string();
            let local_port = port_from_dword(row.dwLocalPort);
            let remote_port = port_from_dword(row.dwRemotePort);
            if remote_port == 0 {
                continue;
            }

            let key = FlowKey {
                pid: row.dwOwningPid,
                proto: "TCP",
                local_port,
                remote_ip: remote_ip.clone(),
                remote_port,
            };
            active_now.insert(key.clone());
            let is_new = self.seen_flows.insert(key.clone());

            let (sent_delta, recv_delta) = if self.allow_estats {
                let mib_row = MIB_TCPROW_LH {
                    Anonymous: MIB_TCPROW_LH_0 {
                        dwState: row.dwState,
                    },
                    dwLocalAddr: row.dwLocalAddr,
                    dwLocalPort: row.dwLocalPort,
                    dwRemoteAddr: row.dwRemoteAddr,
                    dwRemotePort: row.dwRemotePort,
                };
                self.estats_delta(EstatsRow::V4(&mib_row), key)
            } else {
                (0, 0)
            };

            out.push(RawConnectionSample {
                pid: row.dwOwningPid,
                protocol: "TCP".to_string(),
                local_port,
                remote_ip,
                remote_port,
                state: tcp_state_name(row.dwState).to_string(),
                sent_delta,
                recv_delta,
                timestamp: now,
                is_new_connection: is_new,
            });
        }
    }

    /// Enables (once) and reads the kernel TCP EStats data counters for one flow
    /// (`GetPerTcpConnectionEStats` for IPv4, `GetPerTcp6ConnectionEStats` for IPv6).
    fn estats_delta(&mut self, row: EstatsRow<'_>, key: FlowKey) -> (u64, u64) {
        unsafe {
            if !self.estats_enabled.contains(&key) {
                let mut rw: TCP_ESTATS_DATA_RW_v0 = zeroed();
                rw.EnableCollection = 1;
                let rw_ptr = &rw as *const _ as *const u8;
                let rw_len = size_of::<TCP_ESTATS_DATA_RW_v0>() as u32;
                let r = match row {
                    EstatsRow::V4(r4) => {
                        SetPerTcpConnectionEStats(r4, TcpConnectionEstatsData, rw_ptr, 0, rw_len, 0)
                    }
                    EstatsRow::V6(r6) => SetPerTcp6ConnectionEStats(
                        r6,
                        TcpConnectionEstatsData,
                        rw_ptr,
                        0,
                        rw_len,
                        0,
                    ),
                };
                if r != NO_ERROR {
                    return (0, 0);
                }
                self.estats_enabled.insert(key.clone());
            }
            let mut rod: TCP_ESTATS_DATA_ROD_v0 = zeroed();
            let rod_ptr = &mut rod as *mut _ as *mut u8;
            let rod_len = size_of::<TCP_ESTATS_DATA_ROD_v0>() as u32;
            let null = std::ptr::null_mut();
            let r = match row {
                EstatsRow::V4(r4) => GetPerTcpConnectionEStats(
                    r4,
                    TcpConnectionEstatsData,
                    null,
                    0,
                    0,
                    null,
                    0,
                    0,
                    rod_ptr,
                    0,
                    rod_len,
                ),
                EstatsRow::V6(r6) => GetPerTcp6ConnectionEStats(
                    r6,
                    TcpConnectionEstatsData,
                    null,
                    0,
                    0,
                    null,
                    0,
                    0,
                    rod_ptr,
                    0,
                    rod_len,
                ),
            };
            if r != NO_ERROR {
                return (0, 0);
            }
            let cur_out = rod.DataBytesOut;
            let cur_in = rod.DataBytesIn;
            let delta = match self.last_bytes.get(&key) {
                Some(&(prev_out, prev_in)) => (
                    cur_out.saturating_sub(prev_out),
                    cur_in.saturating_sub(prev_in),
                ),
                None => (cur_out, cur_in),
            };
            self.last_bytes.insert(key, (cur_out, cur_in));
            delta
        }
    }

    fn poll_tcp6(
        &mut self,
        now: i64,
        out: &mut Vec<RawConnectionSample>,
        active_now: &mut HashSet<FlowKey>,
    ) {
        let Some((buf, len)) = fetch_tcp_table(AF_INET6 as u32) else {
            return;
        };
        let rows: &[MIB_TCP6ROW_OWNER_PID] = match unsafe {
            table_rows::<MIB_TCP6ROW_OWNER_PID>(
                &buf,
                len,
                offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
            )
        } {
            Some(r) => r,
            None => return,
        };

        for row in rows {
            if row.dwState == TCP_STATE_LISTEN {
                continue;
            }
            let ip = Ipv6Addr::from(row.ucRemoteAddr);
            if ip.is_unspecified() {
                continue;
            }
            let local_port = port_from_dword(row.dwLocalPort);
            let remote_port = port_from_dword(row.dwRemotePort);
            if remote_port == 0 {
                continue;
            }
            let remote_ip = crate::model::canonical_ip(&ip.to_string());
            let key = FlowKey {
                pid: row.dwOwningPid,
                proto: "TCP",
                local_port,
                remote_ip: remote_ip.clone(),
                remote_port,
            };
            active_now.insert(key.clone());
            let is_new = self.seen_flows.insert(key.clone());

            let (sent_delta, recv_delta) = if self.allow_estats {
                let mib_row = MIB_TCP6ROW {
                    State: row.dwState as _,
                    LocalAddr: IN6_ADDR {
                        u: IN6_ADDR_0 {
                            Byte: row.ucLocalAddr,
                        },
                    },
                    dwLocalScopeId: row.dwLocalScopeId,
                    dwLocalPort: row.dwLocalPort,
                    RemoteAddr: IN6_ADDR {
                        u: IN6_ADDR_0 {
                            Byte: row.ucRemoteAddr,
                        },
                    },
                    dwRemoteScopeId: row.dwRemoteScopeId,
                    dwRemotePort: row.dwRemotePort,
                };
                self.estats_delta(EstatsRow::V6(&mib_row), key)
            } else {
                (0, 0)
            };

            out.push(RawConnectionSample {
                pid: row.dwOwningPid,
                protocol: "TCP".to_string(),
                local_port,
                remote_ip,
                remote_port,
                state: tcp_state_name(row.dwState).to_string(),
                sent_delta,
                recv_delta,
                timestamp: now,
                is_new_connection: is_new,
            });
        }
    }
}

/// Ports are stored in the low 16 bits of a DWORD, in network byte order.
fn port_from_dword(v: u32) -> u16 {
    u16::from_be(v as u16)
}

/// Calls `GetExtendedTcpTable` into an 8-byte-aligned buffer, retrying while the table grows
/// between the size query and the copy (`ERROR_INSUFFICIENT_BUFFER`).
/// Returns the buffer and the number of valid bytes.
fn fetch_tcp_table(family: u32) -> Option<(Vec<u64>, usize)> {
    let mut size: u32 = 0;
    unsafe {
        let rc = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            family,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != NO_ERROR {
            return None;
        }
    }
    for _ in 0..4 {
        if size == 0 {
            return None;
        }
        // Headroom for connections opened between calls.
        let want = (size as usize).saturating_add(4096);
        if want > MAX_TABLE_BYTES {
            return None;
        }
        let words = want.div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; words];
        let mut buf_size = (words * size_of::<u64>()) as u32;
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut buf_size,
                0,
                family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        match rc {
            NO_ERROR => {
                let valid = (buf_size as usize).min(words * size_of::<u64>());
                return Some((buf, valid));
            }
            ERROR_INSUFFICIENT_BUFFER => {
                size = buf_size;
                continue;
            }
            _ => return None,
        }
    }
    None
}

/// Interprets `buf` as a `{ DWORD dwNumEntries; ROW table[ANY_SIZE]; }` table and returns the
/// rows, after checking that `dwNumEntries` rows actually fit inside the `len` valid bytes.
///
/// # Safety
/// `R` must be a plain-old-data Win32 row type with alignment <= 8, and `rows_offset` must be
/// the byte offset of the `table` field in the table struct.
unsafe fn table_rows<R>(buf: &[u64], len: usize, rows_offset: usize) -> Option<&[R]> {
    let byte_cap = std::mem::size_of_val(buf);
    let len = len.min(byte_cap);
    if len < size_of::<u32>() {
        return None;
    }
    let base = buf.as_ptr() as *const u8;
    let count = std::ptr::read(base as *const u32) as usize;
    let needed = count
        .checked_mul(size_of::<R>())?
        .checked_add(rows_offset)?;
    if needed > len {
        return None;
    }
    if count == 0 {
        return Some(&[]);
    }
    let first = base.add(rows_offset) as *const R;
    debug_assert_eq!(first as usize % std::mem::align_of::<R>(), 0);
    Some(std::slice::from_raw_parts(first, count))
}

fn tcp_state_name(s: u32) -> &'static str {
    match s {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "ACTIVE",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_rows_rejects_overlong_count() {
        // Header claims 1000 rows but only 64 bytes are valid.
        let mut buf = vec![0u64; 8];
        unsafe { std::ptr::write(buf.as_mut_ptr() as *mut u32, 1000) };
        let r = unsafe {
            table_rows::<MIB_TCPROW_OWNER_PID>(&buf, 64, offset_of!(MIB_TCPTABLE_OWNER_PID, table))
        };
        assert!(r.is_none());
    }

    #[test]
    fn table_rows_accepts_exact_fit() {
        let off = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
        let need = off + 2 * size_of::<MIB_TCPROW_OWNER_PID>();
        let mut buf = vec![0u64; need.div_ceil(8)];
        unsafe { std::ptr::write(buf.as_mut_ptr() as *mut u32, 2) };
        let r = unsafe { table_rows::<MIB_TCPROW_OWNER_PID>(&buf, need, off) };
        assert_eq!(r.map(|r| r.len()), Some(2));
    }

    #[test]
    fn ports_are_network_order() {
        // 443 in network order stored in the low word of a DWORD
        assert_eq!(port_from_dword(u16::to_be(443) as u32), 443);
    }
}
