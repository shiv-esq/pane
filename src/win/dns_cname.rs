use crate::intel::evaluate_cname_chain;
use crate::model::{canonical_ip, CnameUnmask, RawDnsEvent};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::sync::OnceLock;
use windows_sys::Win32::NetworkManagement::Dns::{
    DnsFree, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_BYPASS_CACHE, DNS_QUERY_NO_WIRE_QUERY,
    DNS_RECORDW, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_CNAME,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

/// How a lookup may reach the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupMode {
    /// Answer only from the Windows DNS cache (`DNS_QUERY_NO_WIRE_QUERY`, 0x10). Never sends a
    /// packet. Used by all passive/background work and by MCP unless `--allow-live-dns` is set.
    CacheOnly,
    /// Bypass the cache and query the configured DNS servers. Only for an explicit user request.
    Live,
}

/// Undocumented DNS_CACHE_ENTRY returned by dnsapi!DnsGetCacheDataTable.
#[repr(C)]
struct DnsCacheEntry {
    next: *mut DnsCacheEntry,
    name: *mut u16,
    record_type: u16,
    data_length: u16,
    flags: u32,
}

type FnDnsGetCacheDataTable = unsafe extern "system" fn(*mut *mut DnsCacheEntry) -> i32;
type FnDnsApiFree = unsafe extern "system" fn(*mut std::ffi::c_void);

struct DnsApiFns {
    get_table: FnDnsGetCacheDataTable,
    api_free: FnDnsApiFree,
}

/// dnsapi.dll is a system DLL that is never unloaded once loaded, so the resolved function
/// pointers stay valid for the life of the process.
fn dnsapi_fns() -> Option<&'static DnsApiFns> {
    static FNS: OnceLock<Option<DnsApiFns>> = OnceLock::new();
    FNS.get_or_init(|| unsafe {
        let hmod = LoadLibraryA(c"dnsapi.dll".as_ptr() as *const u8);
        if hmod.is_null() {
            return None;
        }
        let get_table = GetProcAddress(hmod, c"DnsGetCacheDataTable".as_ptr() as *const u8)?;
        let api_free = GetProcAddress(hmod, c"DnsApiFree".as_ptr() as *const u8)?;
        Some(DnsApiFns {
            get_table: std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                FnDnsGetCacheDataTable,
            >(get_table),
            api_free: std::mem::transmute::<unsafe extern "system" fn() -> isize, FnDnsApiFree>(
                api_free,
            ),
        })
    })
    .as_ref()
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Reads a NUL-terminated UTF-16 string of at most 1024 units.
/// The bound is checked BEFORE each read, so a missing terminator never reads past 1024 units.
unsafe fn ptr_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 1024 && *p.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
}

/// Normalises and strictly validates a DNS host name (RFC 1035/1123 with underscores allowed
/// in labels, as real-world names like `_dmarc` use them). Returns the lowercase name without
/// a trailing dot.
pub fn normalize_hostname(input: &str) -> Result<String, String> {
    let s = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() {
        return Err("Domain is empty.".to_string());
    }
    if s.len() > 253 {
        return Err("Domain is longer than 253 characters.".to_string());
    }
    if !s.is_ascii() {
        return Err(
            "Domain must be ASCII (use the xn-- punycode form for international names)."
                .to_string(),
        );
    }
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("Domain has an empty or over-long (>63) label.".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("Domain labels cannot start or end with '-'.".to_string());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("Domain contains characters that are not allowed.".to_string());
        }
    }
    Ok(s)
}

fn is_interesting_domain(d: &str) -> bool {
    !d.is_empty() && d.contains('.') && !d.ends_with(".arpa") && !d.ends_with(".local")
}

/// Reads the live Windows DNS Resolver Cache (`DnsGetCacheDataTable`): works WITHOUT
/// Administrator privileges and sends nothing on the network. Returns unique cached names.
pub fn read_windows_dns_cache_domains() -> Vec<String> {
    let mut domains = HashSet::new();
    let Some(fns) = dnsapi_fns() else {
        return Vec::new();
    };
    unsafe {
        let mut head: *mut DnsCacheEntry = std::ptr::null_mut();
        if (fns.get_table)(&mut head) == 0 || head.is_null() {
            return Vec::new();
        }
        let mut cur = head;
        let mut guard = 0usize;
        while !cur.is_null() {
            let next = (*cur).next;
            if guard < 10_000 {
                let rec_type = (*cur).record_type;
                if (rec_type == DNS_TYPE_A
                    || rec_type == DNS_TYPE_AAAA
                    || rec_type == DNS_TYPE_CNAME)
                    && !(*cur).name.is_null()
                {
                    if let Ok(d) = normalize_hostname(&ptr_to_string((*cur).name)) {
                        if is_interesting_domain(&d) {
                            domains.insert(d);
                        }
                    }
                }
            }
            guard += 1;
            // Free every entry, even past the processing cap, so nothing leaks.
            if !(*cur).name.is_null() {
                (fns.api_free)((*cur).name as *mut _);
            }
            (fns.api_free)(cur as *mut _);
            cur = next;
        }
    }
    let mut out: Vec<String> = domains.into_iter().collect();
    out.sort();
    out
}

/// Inspect a domain with native `DnsQuery_W` to walk its CNAME chain and A/AAAA IPs, then
/// evaluate offline for CNAME cloaking and trackers.
pub fn unmask_domain(domain: &str, mode: LookupMode) -> Result<CnameUnmask, String> {
    let clean = normalize_hostname(domain)?;
    let now = crate::model::now_unix();
    let mut chain = Vec::new();
    let mut ips = Vec::new();
    let mut seen_hops = HashSet::new();
    seen_hops.insert(clean.clone());

    let flags = match mode {
        LookupMode::Live => DNS_QUERY_BYPASS_CACHE,
        LookupMode::CacheOnly => DNS_QUERY_NO_WIRE_QUERY,
    };

    // Windows returns intermediate CNAME records in the same answer as A/AAAA.
    query_records_into(
        &clean,
        DNS_TYPE_A,
        flags,
        &mut chain,
        &mut ips,
        &mut seen_hops,
    );
    query_records_into(
        &clean,
        DNS_TYPE_AAAA,
        flags,
        &mut chain,
        &mut ips,
        &mut seen_hops,
    );
    if chain.is_empty() {
        query_records_into(
            &clean,
            DNS_TYPE_CNAME,
            flags,
            &mut chain,
            &mut ips,
            &mut seen_hops,
        );
    }

    let mut uniq_ips = Vec::new();
    let mut seen_ips = HashSet::new();
    for ip in ips {
        if seen_ips.insert(ip.clone()) {
            uniq_ips.push(ip);
        }
    }

    Ok(evaluate_cname_chain(&clean, chain, uniq_ips, now))
}

fn query_records_into(
    domain: &str,
    qtype: u16,
    flags: u32,
    chain: &mut Vec<String>,
    ips: &mut Vec<String>,
    seen_hops: &mut HashSet<String>,
) {
    let wide = to_wide(domain);
    unsafe {
        let mut results: *mut DNS_RECORDW = std::ptr::null_mut();
        let status = DnsQuery_W(
            wide.as_ptr(),
            qtype,
            flags,
            std::ptr::null_mut(),
            &mut results as *mut *mut DNS_RECORDW as *mut *mut _,
            std::ptr::null_mut(),
        );
        if status != 0 || results.is_null() {
            return;
        }
        let mut cur = results;
        let mut guard = 0usize;
        while !cur.is_null() && guard < 64 {
            guard += 1;
            let rec = &*cur;
            match rec.wType {
                DNS_TYPE_CNAME => {
                    if let Ok(target) = normalize_hostname(&ptr_to_string(rec.Data.CNAME.pNameHost))
                    {
                        if seen_hops.insert(target.clone()) {
                            chain.push(target);
                        }
                    }
                }
                DNS_TYPE_A => {
                    // IP4_ADDRESS is stored in network byte order.
                    let ip = Ipv4Addr::from(rec.Data.A.IpAddress.to_ne_bytes());
                    ips.push(ip.to_string());
                }
                DNS_TYPE_AAAA => {
                    let dwords = rec.Data.AAAA.Ip6Address.IP6Dword;
                    let mut bytes = [0u8; 16];
                    for (i, dw) in dwords.iter().enumerate() {
                        bytes[i * 4..i * 4 + 4].copy_from_slice(&dw.to_ne_bytes());
                    }
                    ips.push(canonical_ip(&Ipv6Addr::from(bytes).to_string()));
                }
                _ => {}
            }
            cur = rec.pNext;
        }
        DnsFree(results as *mut _, DnsFreeRecordList);
    }
}

/// Most domains remembered by the cache poller.
const MAX_KNOWN_DOMAINS: usize = 20_000;

/// Reads the Windows DNS cache and resolves newly observed names STRICTLY from that cache
/// (`DNS_QUERY_NO_WIRE_QUERY`) to map IP -> domain + CNAME. It never sends DNS packets.
pub struct DnsCachePoller {
    known_domains: HashMap<String, i64>,
}

impl DnsCachePoller {
    pub fn new() -> Self {
        Self {
            known_domains: HashMap::new(),
        }
    }

    /// Scans the OS DNS cache and returns newly seen domains with their IPs & CNAME chains.
    pub fn poll(&mut self, now: i64) -> Vec<(RawDnsEvent, CnameUnmask)> {
        let domains = read_windows_dns_cache_domains();
        let mut results = Vec::new();
        let mut checked_this_tick = 0usize;

        if self.known_domains.len() > MAX_KNOWN_DOMAINS {
            self.known_domains.retain(|_, &mut last| now - last <= 3600);
            if self.known_domains.len() > MAX_KNOWN_DOMAINS {
                self.known_domains.clear();
            }
        }

        for dom in domains {
            let need_check = match self.known_domains.get(&dom) {
                None => true,
                Some(&last) => now - last > 300,
            };
            if !need_check {
                continue;
            }
            // Cap per-tick resolution so startup stays instant & <1% CPU
            if checked_this_tick >= 40 {
                break;
            }
            checked_this_tick += 1;
            self.known_domains.insert(dom.clone(), now);

            let Ok(unmask) = unmask_domain(&dom, LookupMode::CacheOnly) else {
                continue;
            };
            let ev = RawDnsEvent {
                pid: None,
                domain: dom,
                resolved_ips: unmask.resolved_ips.clone(),
                timestamp: now,
            };
            results.push((ev, unmask));
        }

        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_validation() {
        assert_eq!(
            normalize_hostname(" WWW.Example.COM. ").unwrap(),
            "www.example.com"
        );
        assert!(normalize_hostname("_dmarc.example.com").is_ok());
        assert!(normalize_hostname("").is_err());
        assert!(normalize_hostname("a\0b.com").is_err());
        assert!(normalize_hostname("bad\nname.com").is_err());
        assert!(normalize_hostname("-bad.com").is_err());
        assert!(normalize_hostname("a..b").is_err());
        assert!(normalize_hostname(&format!("{}.com", "a".repeat(64))).is_err());
        assert!(normalize_hostname(&"a.".repeat(130)).is_err());
        assert!(normalize_hostname("bücher.de").is_err());
        assert!(normalize_hostname("xn--bcher-kva.de").is_ok());
    }

    #[test]
    fn no_wire_constant_is_not_wire_only() {
        // The handover proposed 0x100, which is DNS_QUERY_WIRE_ONLY (the opposite).
        assert_eq!(DNS_QUERY_NO_WIRE_QUERY, 0x10);
    }

    #[test]
    fn ptr_to_string_stops_at_nul_and_cap() {
        let s: Vec<u16> = "abc\0def".encode_utf16().collect();
        assert_eq!(unsafe { ptr_to_string(s.as_ptr()) }, "abc");
        let long: Vec<u16> = std::iter::repeat_n(b'x' as u16, 1024)
            .chain(std::iter::once(0))
            .collect();
        assert_eq!(unsafe { ptr_to_string(long.as_ptr()) }.len(), 1024);
    }
}
