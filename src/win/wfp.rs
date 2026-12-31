use crate::model::BlockRule;
use std::ffi::OsStr;
use std::mem::zeroed;
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
    FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_UINT32, FWP_UINT8, FWP_V6_ADDR_AND_MASK,
    FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

/// Pane's own WFP sublayer {6f1d3c2a-8b4e-4f0a-9c51-2d7e8a9b0c13}. It is added inside the
/// dynamic session, so Windows deletes it (and every filter in it) when the session closes.
const PANE_SUBLAYER_KEY: GUID = GUID::from_u128(0x6f1d3c2a_8b4e_4f0a_9c51_2d7e8a9b0c13);
/// FWP_E_ALREADY_EXISTS
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
/// Filter weight inside Pane's sublayer. For FWP_UINT8 weights the valid range is 0..=15.
const FILTER_WEIGHT: u8 = 15;
/// Longest timed block accepted (7 days). "Until allowed" blocks pass `None` instead.
pub const MAX_BLOCK_SECS: i64 = 7 * 24 * 3600;

/// Core Windows processes that must never be blocked when they live in the Windows directory
/// (blocking them can break name resolution, sign-in, updates or the whole network stack).
/// A file with one of these names OUTSIDE the Windows directory is a masquerade and may be blocked.
const PROTECTED_OS_PROCESSES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "services.exe",
    "csrss.exe",
    "wininit.exe",
    "smss.exe",
    "winlogon.exe",
    "system",
];

/// Fail-open Windows Filtering Platform (WFP) manager.
/// Opens a session with `FWPM_SESSION_FLAG_DYNAMIC`: if Pane exits or crashes,
/// Windows deletes every filter so the user's network never stays broken.
pub struct WfpBlocker {
    engine: HANDLE,
    rules: Vec<BlockRule>,
}

// SAFETY: the engine handle is only used behind the engine Mutex, one call at a time.
unsafe impl Send for WfpBlocker {}

impl WfpBlocker {
    pub fn try_open() -> Option<Self> {
        unsafe {
            let mut session: FWPM_SESSION0 = zeroed();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            let mut name = to_wide("Pane Fail-Open Dynamic Blocker");
            session.displayData.name = name.as_mut_ptr();

            let mut engine: HANDLE = std::ptr::null_mut();
            let rc = FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_DEFAULT as u32,
                std::ptr::null(),
                &session,
                &mut engine,
            );
            if rc != 0 || engine.is_null() {
                return None;
            }

            let mut sl_name = to_wide("Pane timed blocks");
            let mut sublayer: FWPM_SUBLAYER0 = zeroed();
            sublayer.subLayerKey = PANE_SUBLAYER_KEY;
            sublayer.displayData.name = sl_name.as_mut_ptr();
            sublayer.weight = 0x8000;
            let rc = FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut());
            if rc != 0 && rc != FWP_E_ALREADY_EXISTS {
                let _ = FwpmEngineClose0(engine);
                return None;
            }

            Some(Self {
                engine,
                rules: Vec::new(),
            })
        }
    }

    pub fn rules(&self) -> Vec<BlockRule> {
        self.rules.clone()
    }

    pub fn is_app_blocked(&self, exe_path: &str) -> bool {
        let low = exe_path.to_ascii_lowercase();
        self.rules.iter().any(|r| {
            r.active && r.target_type == "app" && r.target_value.to_ascii_lowercase() == low
        })
    }

    /// Block an executable path for `duration_secs` (`None` = until allowed / exit).
    /// Both the IPv4 and IPv6 filters are added in one WFP transaction: either both are
    /// installed or neither is.
    pub fn block_app(
        &mut self,
        exe_path: &str,
        label: String,
        duration_secs: Option<i64>,
    ) -> Result<BlockRule, String> {
        let now = crate::model::now_unix();
        let expires_at = expiry(now, duration_secs)?;
        check_app_blockable(exe_path)?;

        let wide_path = to_wide(exe_path);
        let mut filter_ids = Vec::new();

        unsafe {
            let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            let rc = FwpmGetAppIdFromFileName0(wide_path.as_ptr(), &mut app_id);
            if rc != 0 || app_id.is_null() {
                return Err(format!("FwpmGetAppIdFromFileName0 failed (0x{:x})", rc));
            }

            let rc = FwpmTransactionBegin0(self.engine, 0);
            if rc != 0 {
                FwpmFreeMemory0(&mut app_id as *mut _ as *mut *mut std::ffi::c_void);
                return Err(format!("FwpmTransactionBegin0 failed (0x{:x})", rc));
            }

            let mut failure: Option<u32> = None;
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ] {
                let mut cond: FWPM_FILTER_CONDITION0 = zeroed();
                cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                cond.matchType = FWP_MATCH_EQUAL;
                cond.conditionValue = FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                };

                let mut fname = to_wide(&format!("Pane Block App: {}", label));
                let mut filter = base_filter(layer, &mut fname);
                filter.numFilterConditions = 1;
                filter.filterCondition = &mut cond;

                let mut fid: u64 = 0;
                let add_rc = FwpmFilterAdd0(self.engine, &filter, std::ptr::null_mut(), &mut fid);
                if add_rc != 0 {
                    failure = Some(add_rc);
                    break;
                }
                filter_ids.push(fid);
            }

            FwpmFreeMemory0(&mut app_id as *mut _ as *mut *mut std::ffi::c_void);

            if let Some(rc) = failure {
                let _ = FwpmTransactionAbort0(self.engine);
                return Err(format!(
                    "Could not install WFP filters for app (0x{:x})",
                    rc
                ));
            }
            let rc = FwpmTransactionCommit0(self.engine);
            if rc != 0 {
                let _ = FwpmTransactionAbort0(self.engine);
                return Err(format!("FwpmTransactionCommit0 failed (0x{:x})", rc));
            }
        }

        let rule = BlockRule {
            id: format!("blk-{}-{}", now, filter_ids[0]),
            target_type: "app".to_string(),
            target_value: exe_path.to_string(),
            label,
            created_at: now,
            expires_at,
            wfp_filter_ids: filter_ids,
            active: true,
        };
        self.rules.push(rule.clone());
        Ok(rule)
    }

    /// Block a remote IPv4 or IPv6 address for `duration_secs` (`None` = until allowed / exit).
    pub fn block_ip(
        &mut self,
        ip_str: &str,
        label: String,
        duration_secs: Option<i64>,
    ) -> Result<BlockRule, String> {
        let now = crate::model::now_unix();
        let expires_at = expiry(now, duration_secs)?;
        let ip = parse_blockable_ip(ip_str)?;
        let mut filter_ids = Vec::new();

        unsafe {
            let mut fname = to_wide(&format!("Pane Block IP: {}", label));
            let mut cond: FWPM_FILTER_CONDITION0 = zeroed();
            cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            cond.matchType = FWP_MATCH_EQUAL;

            let mut v6_mask: FWP_V6_ADDR_AND_MASK = zeroed();
            let layer = match ip {
                IpAddr::V4(v4) => {
                    cond.conditionValue = FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint32: u32::from(v4), // host byte order, as WFP expects
                        },
                    };
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4
                }
                IpAddr::V6(v6) => {
                    v6_mask.addr = v6.octets();
                    v6_mask.prefixLength = 128;
                    cond.conditionValue = FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &mut v6_mask,
                        },
                    };
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6
                }
            };

            let mut filter = base_filter(layer, &mut fname);
            filter.numFilterConditions = 1;
            filter.filterCondition = &mut cond;

            let mut fid: u64 = 0;
            let rc = FwpmFilterAdd0(self.engine, &filter, std::ptr::null_mut(), &mut fid);
            if rc != 0 {
                return Err(format!("FwpmFilterAdd0 failed (0x{:x})", rc));
            }
            filter_ids.push(fid);
        }

        let rule = BlockRule {
            id: format!("blk-{}-{}", now, filter_ids[0]),
            target_type: "ip".to_string(),
            target_value: ip.to_string(),
            label,
            created_at: now,
            expires_at,
            wfp_filter_ids: filter_ids,
            active: true,
        };
        self.rules.push(rule.clone());
        Ok(rule)
    }

    pub fn unblock(&mut self, rule_id: &str) -> bool {
        let engine = self.engine;
        let mut removed = false;
        self.rules.retain(|r| {
            if r.id == rule_id {
                delete_filters(engine, &r.wfp_filter_ids);
                removed = true;
                false
            } else {
                true
            }
        });
        removed
    }

    pub fn expire_rules(&mut self, now: i64) {
        let engine = self.engine;
        self.rules.retain(|r| match r.expires_at {
            Some(exp) if now >= exp => {
                delete_filters(engine, &r.wfp_filter_ids);
                false
            }
            _ => true,
        });
    }
}

impl Drop for WfpBlocker {
    fn drop(&mut self) {
        unsafe {
            if !self.engine.is_null() {
                // Closing a dynamic session deletes its sublayer and all of its filters.
                let _ = FwpmEngineClose0(self.engine);
            }
        }
    }
}

fn delete_filters(engine: HANDLE, ids: &[u64]) {
    for &fid in ids {
        unsafe {
            let _ = FwpmFilterDeleteById0(engine, fid);
        }
    }
}

/// A block filter in Pane's sublayer with a valid FWP_UINT8 weight.
fn base_filter(layer: GUID, name: &mut [u16]) -> FWPM_FILTER0 {
    let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
    filter.displayData.name = name.as_mut_ptr();
    filter.layerKey = layer;
    filter.subLayerKey = PANE_SUBLAYER_KEY;
    filter.action.r#type = FWP_ACTION_BLOCK;
    filter.weight = FWP_VALUE0 {
        r#type: FWP_UINT8,
        Anonymous: FWP_VALUE0_0 {
            uint8: FILTER_WEIGHT,
        },
    };
    filter
}

/// Validates a requested block duration and computes the expiry without overflow.
pub fn expiry(now: i64, duration_secs: Option<i64>) -> Result<Option<i64>, String> {
    match duration_secs {
        None => Ok(None),
        Some(d) if d <= 0 => Err("Block duration must be positive.".to_string()),
        Some(d) if d > MAX_BLOCK_SECS => {
            Err("Block duration is too long (maximum 7 days).".to_string())
        }
        Some(d) => now
            .checked_add(d)
            .map(Some)
            .ok_or_else(|| "Block duration is out of range.".to_string()),
    }
}

/// Refuses addresses whose blocking would cut off this PC itself or is meaningless.
/// IPv4-mapped IPv6 addresses are converted to IPv4 so the right WFP layer is used.
pub fn parse_blockable_ip(ip_str: &str) -> Result<IpAddr, String> {
    let ip = IpAddr::from_str(ip_str.trim()).map_err(|_| format!("Invalid IP: {}", ip_str))?;
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    let refused = match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
    };
    if refused {
        return Err(format!(
            "Refusing to block {}: loopback, unspecified, multicast and broadcast addresses are protected.",
            ip
        ));
    }
    Ok(ip)
}

/// Refuses to block Pane itself, core Windows processes, or anything that is not an existing
/// absolute file path.
fn check_app_blockable(exe_path: &str) -> Result<(), String> {
    let p = Path::new(exe_path);
    if !p.is_absolute() {
        return Err("App path must be absolute.".to_string());
    }
    let canon = std::fs::canonicalize(p).map_err(|_| "App file not found.".to_string())?;
    if !canon.is_file() {
        return Err("App path is not a file.".to_string());
    }
    if let Ok(me) = std::env::current_exe().and_then(std::fs::canonicalize) {
        if same_path(&me, &canon) {
            return Err("Refusing to block Pane itself.".to_string());
        }
    }
    let name = canon
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if PROTECTED_OS_PROCESSES.contains(&name.as_str()) && in_windows_dir(&canon) {
        return Err(format!(
            "Refusing to block {}: it is a core Windows process.",
            name
        ));
    }
    Ok(())
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().to_ascii_lowercase() == b.to_string_lossy().to_ascii_lowercase()
}

fn in_windows_dir(canon: &Path) -> bool {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let root = std::fs::canonicalize(&root).unwrap_or(root);
    let root_s = root.to_string_lossy().to_ascii_lowercase();
    let c = canon.to_string_lossy().to_ascii_lowercase();
    c.starts_with(&(root_s.trim_end_matches('\\').to_string() + "\\"))
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_rejects_bad_durations() {
        assert!(expiry(100, Some(0)).is_err());
        assert!(expiry(100, Some(-5)).is_err());
        assert!(expiry(100, Some(MAX_BLOCK_SECS + 1)).is_err());
        assert!(expiry(i64::MAX - 10, Some(900)).is_err());
        assert_eq!(expiry(100, Some(900)).unwrap(), Some(1000));
        assert_eq!(expiry(100, None).unwrap(), None);
    }

    #[test]
    fn protected_ips_are_refused() {
        for ip in [
            "127.0.0.1",
            "127.8.9.10",
            "::1",
            "0.0.0.0",
            "::",
            "224.0.0.251",
            "ff02::1",
            "255.255.255.255",
            "::ffff:127.0.0.1",
        ] {
            assert!(parse_blockable_ip(ip).is_err(), "{ip} should be refused");
        }
        assert_eq!(
            parse_blockable_ip("::ffff:1.2.3.4").unwrap().to_string(),
            "1.2.3.4"
        );
        assert!(parse_blockable_ip("93.184.216.34").is_ok());
        assert!(parse_blockable_ip("not-an-ip").is_err());
    }

    #[test]
    fn core_os_and_self_are_refused() {
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let svchost = format!(r"{}\System32\svchost.exe", sys);
        assert!(check_app_blockable(&svchost).is_err());
        let me = std::env::current_exe().unwrap();
        assert!(check_app_blockable(me.to_str().unwrap()).is_err());
        assert!(check_app_blockable("relative\\app.exe").is_err());
    }
}
