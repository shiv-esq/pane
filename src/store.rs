use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_OPEN_REPARSE_POINT,
};

/// Largest `state.json` Pane will read (16 MiB; see MAX_DAILY_KEYS).
const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024;
/// Largest `connections.jsonl` Pane will read back when trimming (64 MiB).
const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
/// Largest optional `ip-ranges.csv` Pane will read (32 MiB).
pub const MAX_CSV_BYTES: u64 = 32 * 1024 * 1024;
/// Most dismissed-anomaly ids kept.
const MAX_DISMISSED: usize = 10_000;
/// Most daily per-app keys kept, per map (90 days x about 550 apps a day). Two maps of this
/// size stay well under MAX_STATE_BYTES; the old 200,000 could outgrow the read cap, and an
/// unreadable state file would silently reset dismissed flags and settings.
const MAX_DAILY_KEYS: usize = 50_000;
/// Most apps with a stored history record.
const MAX_APP_RECORDS: usize = 5_000;
/// Most companies remembered per app.
const MAX_ORGS_PER_APP: usize = 300;
/// History periods the UI offers.
pub const HISTORY_PERIODS: [u32; 3] = [7, 30, 90];

/// What Pane remembers about one app across days (for the history view).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppRecord {
    pub name: String,
    pub first_seen: i64,
    /// Company name -> when this app first contacted it.
    #[serde(default)]
    pub orgs: HashMap<String, i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionLogEntry {
    pub ts: i64,
    pub app: String,
    pub exe: Option<String>,
    pub remote_ip: String,
    pub remote_port: u16,
    pub domain: Option<String>,
    pub cname_cloaked: bool,
    pub org: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PersistentState {
    pub dismissed_anomalies: HashSet<String>,
    /// Daily per-app totals keyed by "YYYY-MM-DD|app_key" (kept `retention_days`)
    pub daily_totals: HashMap<String, (u64, u64)>,
    /// User choices about what is kept on disk (older state files have none: defaults apply).
    #[serde(default)]
    pub settings: HistorySettings,
    /// New connections per "YYYY-MM-DD|app_key" (local days).
    #[serde(default)]
    pub daily_connections: HashMap<String, u32>,
    /// Per-app first-seen date and companies contacted.
    #[serde(default)]
    pub app_records: HashMap<String, AppRecord>,
}

/// Retention periods the UI offers. Anything else is refused.
pub const RETENTION_CHOICES: [u32; 4] = [1, 7, 30, 90];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistorySettings {
    /// Write each new connection to `connections.jsonl`. Off = nothing per-connection is
    /// stored (daily per-app byte totals are still kept so the UI can show history).
    pub logging_enabled: bool,
    /// Days of history kept (connection log lines and daily totals).
    pub retention_days: u32,
    /// Show a Windows notification when a new high-priority flag appears.
    #[serde(default = "default_true")]
    pub notify_high_flags: bool,
}

impl Default for HistorySettings {
    fn default() -> Self {
        Self {
            logging_enabled: true,
            retention_days: 90,
            notify_high_flags: true,
        }
    }
}

fn default_true() -> bool {
    true
}

pub struct LocalStore {
    dir: Option<PathBuf>,
    pub state: PersistentState,
    logged_lines: usize,
}

impl LocalStore {
    /// Opens (creating if needed) the data directory. If the directory is unsafe (a junction
    /// or symlink, or it cannot be secured), Pane keeps running with persistence disabled
    /// rather than writing through it.
    pub fn open() -> Self {
        let dir = data_dir();
        let dir = match prepare_data_dir(&dir) {
            Ok(()) => Some(dir),
            Err(e) => {
                eprintln!("Pane: local storage disabled ({}): {}", dir.display(), e);
                None
            }
        };
        let state = dir
            .as_ref()
            .and_then(|d| read_capped(&d.join("state.json"), MAX_STATE_BYTES).ok())
            .and_then(|s| serde_json::from_str::<PersistentState>(&s).ok())
            .unwrap_or_default();

        Self {
            dir,
            state,
            logged_lines: 0,
        }
    }

    pub fn data_path_display(&self) -> String {
        match &self.dir {
            Some(d) => d.display().to_string(),
            None => "(disabled: data directory is not safe to use)".to_string(),
        }
    }

    pub fn dismiss_anomaly(&mut self, id: String) {
        if id.len() > 512 {
            return;
        }
        if self.state.dismissed_anomalies.len() >= MAX_DISMISSED {
            return;
        }
        self.state.dismissed_anomalies.insert(id);
        self.save_state();
    }

    pub fn record_daily_bytes(&mut self, date: &str, app_key: &str, sent: u64, recv: u64) {
        if sent == 0 && recv == 0 {
            return;
        }
        let key = format!("{}|{}", date, app_key);
        if !self.state.daily_totals.contains_key(&key)
            && self.state.daily_totals.len() >= MAX_DAILY_KEYS
        {
            return;
        }
        let entry = self.state.daily_totals.entry(key).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(sent);
        entry.1 = entry.1.saturating_add(recv);
    }

    /// Records one new connection for the history view: the day's count, the app's first-seen
    /// date, and the company (`org`) if this app never contacted it before.
    pub fn record_connection(
        &mut self,
        date: &str,
        app_key: &str,
        name: &str,
        ts: i64,
        org: Option<&str>,
    ) {
        let key = format!("{}|{}", date, app_key);
        if self.state.daily_connections.contains_key(&key)
            || self.state.daily_connections.len() < MAX_DAILY_KEYS
        {
            let c = self.state.daily_connections.entry(key).or_insert(0);
            *c = c.saturating_add(1);
        }
        if !self.state.app_records.contains_key(app_key)
            && self.state.app_records.len() >= MAX_APP_RECORDS
        {
            return;
        }
        let rec = self
            .state
            .app_records
            .entry(app_key.to_string())
            .or_insert_with(|| AppRecord {
                name: name.chars().take(260).collect(),
                first_seen: ts,
                orgs: HashMap::new(),
            });
        rec.first_seen = rec.first_seen.min(ts);
        if let Some(o) = org {
            let o: String = o.chars().take(128).collect();
            if !rec.orgs.contains_key(&o) && rec.orgs.len() < MAX_ORGS_PER_APP {
                rec.orgs.insert(o, ts);
            }
        }
    }

    /// Retention for the history records: drops old daily counts and companies, and forgets
    /// apps with nothing left inside the retention period.
    fn prune_records(&mut self, cutoff_date: &str, cutoff_ts: i64) {
        self.state.daily_connections.retain(|k, _| {
            k.split('|')
                .next()
                .map(|d| d >= cutoff_date)
                .unwrap_or(false)
        });
        let mut active: HashSet<&str> = HashSet::new();
        for k in self
            .state
            .daily_connections
            .keys()
            .chain(self.state.daily_totals.keys())
        {
            if let Some((_, app)) = k.split_once('|') {
                active.insert(app);
            }
        }
        let active: HashSet<String> = active.into_iter().map(str::to_string).collect();
        self.state.app_records.retain(|app, rec| {
            rec.orgs.retain(|_, &mut t| t >= cutoff_ts);
            active.contains(app) || rec.first_seen >= cutoff_ts
        });
    }

    /// The history view for one app over the last `period` local days (7, 30 or 90).
    /// `fallback_name` is used when Pane has no stored record yet (an app seen only today).
    pub fn app_history(
        &self,
        app_key: &str,
        fallback_name: Option<&str>,
        period: u32,
        now: i64,
    ) -> Result<crate::model::AppHistory, String> {
        use crate::model::{AppHistory, HistoryDay, NewCompany};
        if !HISTORY_PERIODS.contains(&period) {
            return Err(format!("days must be one of {:?}.", HISTORY_PERIODS));
        }
        let rec = self.state.app_records.get(app_key);
        let name = match (rec, fallback_name) {
            (Some(r), _) => r.name.clone(),
            (None, Some(n)) => n.to_string(),
            (None, None) => return Err("Pane has no history for this app.".to_string()),
        };
        let offset = crate::model::local_offset_secs();
        let days: Vec<HistoryDay> = (0..period as i64)
            .rev()
            .map(|i| {
                let date = crate::model::ymd_at(now - i * 86_400, offset);
                let key = format!("{}|{}", date, app_key);
                let (sent, recv) = self.state.daily_totals.get(&key).copied().unwrap_or((0, 0));
                let connections = self.state.daily_connections.get(&key).copied().unwrap_or(0);
                HistoryDay {
                    date,
                    sent,
                    recv,
                    connections,
                }
            })
            .collect();
        let window_start = now - (period as i64 - 1) * 86_400;
        let mut new_companies: Vec<NewCompany> = rec
            .map(|r| {
                r.orgs
                    .iter()
                    // Everything is "new" on an app's first day: only later arrivals count.
                    .filter(|(_, &t)| t >= window_start && t >= r.first_seen + 86_400)
                    .map(|(o, &t)| NewCompany {
                        org: o.clone(),
                        first_seen: t,
                    })
                    .collect()
            })
            .unwrap_or_default();
        new_companies.sort_by(|a, b| b.first_seen.cmp(&a.first_seen).then(a.org.cmp(&b.org)));
        new_companies.truncate(20);
        let first_seen = rec.map(|r| r.first_seen);
        let bytes_recorded = days.iter().any(|d| d.sent > 0 || d.recv > 0);
        let summary = summarize_history(&days, &new_companies, first_seen, now, period);
        Ok(AppHistory {
            app_key: app_key.to_string(),
            name,
            days,
            first_seen,
            new_companies,
            bytes_recorded,
            retention_days: self.state.settings.retention_days,
            summary,
        })
    }

    pub fn prune_old_daily(&mut self, cutoff_date: &str) {
        self.state.daily_totals.retain(|k, _| {
            k.split('|')
                .next()
                .map(|d| d >= cutoff_date)
                .unwrap_or(false)
        });
    }

    /// Writes `state.json` atomically (temp file + rename), so a crash never leaves a
    /// truncated file and a planted hard link is replaced rather than written through.
    pub fn save_state(&self) {
        let Some(dir) = &self.dir else { return };
        if let Ok(json) = serde_json::to_string_pretty(&self.state) {
            let _ = write_atomic(dir, "state.json", json.as_bytes());
        }
    }

    /// Changes what is kept. Applies the new retention immediately.
    pub fn set_history(
        &mut self,
        logging_enabled: bool,
        retention_days: u32,
    ) -> Result<(), String> {
        if !RETENTION_CHOICES.contains(&retention_days) {
            return Err(format!(
                "retention_days must be one of {:?}.",
                RETENTION_CHOICES
            ));
        }
        self.state.settings.logging_enabled = logging_enabled;
        self.state.settings.retention_days = retention_days;
        self.apply_retention(crate::model::now_unix());
        self.save_state();
        Ok(())
    }

    pub fn set_notifications(&mut self, enabled: bool) {
        self.state.settings.notify_high_flags = enabled;
        self.save_state();
    }

    /// Deletes the connection log and all daily totals. Dismissed flags and settings stay.
    pub fn clear_history(&mut self) {
        self.state.daily_totals.clear();
        self.state.daily_connections.clear();
        self.state.app_records.clear();
        self.logged_lines = 0;
        if let Some(dir) = &self.dir {
            // remove_file on a link removes the link itself, never its target.
            let _ = fs::remove_file(dir.join("connections.jsonl"));
        }
        self.save_state();
    }

    /// Drops daily totals and connection log lines older than the retention period.
    pub fn apply_retention(&mut self, now: i64) {
        let days = self.state.settings.retention_days.max(1) as i64;
        let cutoff = crate::model::local_ymd(-days);
        self.prune_old_daily(&cutoff);
        self.prune_records(&cutoff, now - days * 86_400);
        if let Some(dir) = &self.dir {
            trim_connection_log(
                dir,
                crate::model::MAX_STORED_CONNECTIONS,
                now - days * 86_400,
            );
        }
    }

    pub fn history_info(&self) -> crate::model::HistoryInfo {
        crate::model::HistoryInfo {
            persistence_enabled: self.dir.is_some(),
            data_dir: self.data_path_display(),
            logging_enabled: self.state.settings.logging_enabled,
            retention_days: self.state.settings.retention_days,
            notify_high_flags: self.state.settings.notify_high_flags,
            notifications_available: false,
            max_connections: crate::model::MAX_STORED_CONNECTIONS,
        }
    }

    pub fn append_connection(&mut self, entry: &ConnectionLogEntry) {
        if !self.state.settings.logging_enabled {
            return;
        }
        let Some(dir) = self.dir.clone() else { return };
        let path = dir.join("connections.jsonl");
        let opened = OpenOptions::new()
            .create(true)
            .append(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path);
        if let Ok(mut f) = opened {
            if !is_plain_single_link_file(&f) {
                return;
            }
            if let Ok(line) = serde_json::to_string(entry) {
                let _ = writeln!(f, "{}", line);
                self.logged_lines += 1;
            }
        }
        // Periodically trim to MAX_STORED_CONNECTIONS (25,000)
        if self.logged_lines >= 500 {
            self.logged_lines = 0;
            let min_ts = crate::model::now_unix()
                - self.state.settings.retention_days.max(1) as i64 * 86_400;
            trim_connection_log(&dir, crate::model::MAX_STORED_CONNECTIONS, min_ts);
        }
    }
}

/// Keeps the newest `max_lines` lines whose `ts` is at least `min_ts`, replacing the file
/// atomically. Lines without a readable `ts` are dropped.
fn trim_connection_log(dir: &Path, max_lines: usize, min_ts: i64) {
    let path = dir.join("connections.jsonl");
    let Ok(content) = read_capped(&path, MAX_LOG_BYTES) else {
        return;
    };
    let all: Vec<&str> = content.lines().collect();
    let fresh: Vec<&str> = all
        .iter()
        .copied()
        .filter(|l| {
            serde_json::from_str::<serde_json::Value>(l)
                .ok()
                .and_then(|v| v.get("ts").and_then(|t| t.as_i64()))
                .map(|ts| ts >= min_ts)
                .unwrap_or(false)
        })
        .collect();
    if fresh.len() == all.len() && all.len() <= max_lines {
        return;
    }
    let kept = &fresh[fresh.len().saturating_sub(max_lines)..];
    let body = if kept.is_empty() {
        String::new()
    } else {
        kept.join("\n") + "\n"
    };
    let _ = write_atomic(dir, "connections.jsonl", body.as_bytes());
}

/// `%ProgramData%\Pane` when elevated (so an admin process never writes into a folder a
/// standard user controls), otherwise `%LOCALAPPDATA%\Pane`.
pub fn data_dir() -> PathBuf {
    if crate::win::elevation::is_elevated() {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        return base.join("Pane");
    }
    match std::env::var_os("LOCALAPPDATA") {
        Some(local) => PathBuf::from(local).join("Pane"),
        // Never fall back to a path relative to the current directory.
        None => std::env::temp_dir().join("Pane"),
    }
}

fn is_reparse_point(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(md) => md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0,
        Err(_) => false,
    }
}

fn prepare_data_dir(dir: &Path) -> Result<(), String> {
    if is_reparse_point(dir) {
        return Err("data directory is a junction or symbolic link".into());
    }
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    // Re-check after creation to close the window where it could have been swapped.
    if is_reparse_point(dir) {
        return Err("data directory is a junction or symbolic link".into());
    }
    if crate::win::elevation::is_elevated() {
        secure_admin_dir(dir)?;
    }
    Ok(())
}

/// Gives the elevated data directory a protected DACL (SYSTEM and Administrators only) owned
/// by Administrators, so a standard user who pre-created `%ProgramData%\Pane` loses control of it.
fn secure_admin_dir(dir: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ACL, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID,
    };

    let sddl: Vec<u16> = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let path_w: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err("could not build security descriptor".into());
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut owner: PSID = std::ptr::null_mut();
        let ok = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) != 0
            && GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) != 0
            && present != 0;
        let rc = if ok {
            SetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION
                    | OWNER_SECURITY_INFORMATION,
                owner,
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        } else {
            u32::MAX
        };
        LocalFree(sd as _);
        if rc != 0 {
            return Err(format!("could not secure data directory (error {})", rc));
        }
    }
    Ok(())
}

/// True if the open handle is a regular file that is not a reparse point and has exactly one
/// hard link (so writes cannot land in some other file linked into the data directory).
fn is_plain_single_link_file(f: &File) -> bool {
    unsafe {
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) == 0 {
            return false;
        }
        info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 && info.nNumberOfLinks == 1
    }
}

/// Reads a UTF-8 file of at most `cap` bytes, refusing reparse points and hard-linked files.
pub fn read_capped(path: &Path, cap: u64) -> Result<String, String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| e.to_string())?;
    if !is_plain_single_link_file(&f) {
        return Err("refusing to read a link or reparse point".into());
    }
    let len = f.metadata().map(|m| m.len()).unwrap_or(u64::MAX);
    if len > cap {
        return Err(format!("file is larger than {} bytes", cap));
    }
    let mut s = String::new();
    f.take(cap)
        .read_to_string(&mut s)
        .map_err(|e| e.to_string())?;
    Ok(s)
}

/// Writes `name` in `dir` via a temp file in the same directory and an atomic rename.
fn write_atomic(dir: &Path, name: &str, data: &[u8]) -> std::io::Result<()> {
    let tmp = dir.join(format!(".{}.{}.tmp", name, std::process::id()));
    let _ = fs::remove_file(&tmp);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    let target = dir.join(name);
    if is_reparse_point(&target) {
        // Remove the link itself (never its target) before replacing it.
        let _ = fs::remove_file(&target);
    }
    fs::rename(&tmp, &target).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

/// One or two plain-English sentences about an app's history period, for people and agents.
/// Compares the last 7 days with the app's usual week when there are at least 14 days to go on.
pub fn summarize_history(
    days: &[crate::model::HistoryDay],
    new_companies: &[crate::model::NewCompany],
    first_seen: Option<i64>,
    now: i64,
    period: u32,
) -> String {
    let bytes = days.iter().any(|d| d.sent > 0 || d.recv > 0);
    let metric = |d: &crate::model::HistoryDay| {
        if bytes {
            d.sent.saturating_add(d.recv)
        } else {
            d.connections as u64
        }
    };
    let active = days.iter().filter(|d| metric(d) > 0).count();
    if active == 0 {
        return format!("No connections recorded in the last {} days.", period);
    }
    // Days Pane has known this app, within the period.
    let tracked = first_seen
        .map(|f| (((now - f).max(0) / 86_400) + 1) as usize)
        .unwrap_or(days.len())
        .min(days.len());

    let mut out = if tracked >= 14 && days.len() >= 14 {
        let n = days.len();
        let last7: u64 = days[n - 7..].iter().map(metric).sum();
        let earlier = &days[n - tracked..n - 7];
        let earlier_sum: u64 = earlier.iter().map(metric).sum();
        let usual_week = earlier_sum as f64 * 7.0 / earlier.len() as f64;
        let what = if bytes {
            "data than usual"
        } else {
            "connections than usual"
        };
        if usual_week < 1.0 {
            if last7 > 0 {
                "Much busier than usual this week; it was almost silent before.".to_string()
            } else {
                "Quiet this week.".to_string()
            }
        } else {
            let r = last7 as f64 / usual_week;
            if r >= 2.0 {
                format!(
                    "{} about {} times more {} this week.",
                    if bytes { "Used" } else { "Made" },
                    r.round() as u64,
                    what
                )
            } else if r <= 0.5 {
                "Much quieter than usual this week.".to_string()
            } else {
                "About as active as usual this week.".to_string()
            }
        }
    } else {
        format!("Active on {} of the last {} days.", active, days.len())
    };

    if tracked < days.len() {
        out.push_str(&format!(
            " Pane has {} day{} of history for it so far.",
            tracked,
            if tracked == 1 { "" } else { "s" }
        ));
    }
    if let Some(newest) = new_companies.first() {
        let n = new_companies.len();
        out.push_str(&format!(
            " Started talking to {} new {} in this period; the newest was {}, on {}.",
            n,
            if n == 1 { "company" } else { "companies" },
            newest.org,
            crate::model::long_date(newest.first_seen)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem_store() -> LocalStore {
        LocalStore {
            dir: None,
            state: PersistentState::default(),
            logged_lines: 0,
        }
    }

    fn day(date: &str, sent: u64, conns: u32) -> crate::model::HistoryDay {
        crate::model::HistoryDay {
            date: date.into(),
            sent,
            recv: 0,
            connections: conns,
        }
    }

    #[test]
    fn records_connections_first_seen_and_companies() {
        let mut s = mem_store();
        let now = crate::model::now_unix();
        let today = crate::model::ymd_at(now, crate::model::local_offset_secs());
        let long_ago = now - 10 * 86_400;
        s.record_connection(&today, "c:\\x.exe", "x.exe", long_ago, Some("Microsoft"));
        s.record_connection(&today, "c:\\x.exe", "x.exe", now, Some("Microsoft"));
        s.record_connection(&today, "c:\\x.exe", "x.exe", now, Some("Example Analytics"));
        s.record_daily_bytes(&today, "c:\\x.exe", 500, 100);
        let h = s.app_history("c:\\x.exe", None, 7, now).unwrap();
        assert_eq!(h.days.len(), 7);
        assert_eq!(h.days[6].date, today);
        assert_eq!(h.days[6].connections, 3);
        assert_eq!(h.days[6].sent, 500);
        assert!(h.bytes_recorded);
        assert_eq!(h.first_seen, Some(long_ago));
        // Microsoft was seen on the first day (not "new"); Example Analytics arrived later.
        assert_eq!(h.new_companies.len(), 1);
        assert_eq!(h.new_companies[0].org, "Example Analytics");
        assert!(h.summary.contains("1 new company"), "{}", h.summary);
        assert!(s.app_history("c:\\x.exe", None, 5, now).is_err());
        assert!(s.app_history("c:\\nobody.exe", None, 7, now).is_err());
        assert_eq!(
            s.app_history("c:\\new.exe", Some("new.exe"), 7, now)
                .unwrap()
                .name,
            "new.exe"
        );
    }

    #[test]
    fn retention_and_clear_forget_history() {
        let mut s = mem_store();
        let now = crate::model::now_unix();
        let off = crate::model::local_offset_secs();
        let old = now - 40 * 86_400;
        s.record_connection(
            &crate::model::ymd_at(old, off),
            "old",
            "old.exe",
            old,
            Some("A"),
        );
        s.record_connection(
            &crate::model::ymd_at(now, off),
            "cur",
            "cur.exe",
            old,
            Some("B"),
        );
        s.record_connection(
            &crate::model::ymd_at(now, off),
            "cur",
            "cur.exe",
            now,
            Some("C"),
        );
        s.state.settings.retention_days = 30;
        s.apply_retention(now);
        assert!(!s.state.app_records.contains_key("old"));
        let cur = &s.state.app_records["cur"];
        assert!(cur.orgs.contains_key("C") && !cur.orgs.contains_key("B"));
        assert_eq!(s.state.daily_connections.len(), 1);
        s.clear_history();
        assert!(s.state.app_records.is_empty() && s.state.daily_connections.is_empty());
    }

    #[test]
    fn summary_wording() {
        let now = 1_800_000_000;
        let first = Some(now - 40 * 86_400);
        // 30 days: 23 quiet-ish days at 10 connections, then a week at 60.
        let mut d: Vec<_> = (0..23).map(|i| day(&format!("a{i}"), 0, 10)).collect();
        d.extend((0..7).map(|i| day(&format!("b{i}"), 0, 60)));
        let s = summarize_history(&d, &[], first, now, 30);
        assert_eq!(
            s,
            "Made about 6 times more connections than usual this week."
        );
        let even: Vec<_> = (0..30).map(|i| day(&format!("c{i}"), 0, 10)).collect();
        assert_eq!(
            summarize_history(&even, &[], first, now, 30),
            "About as active as usual this week."
        );
        let mut quiet: Vec<_> = (0..23).map(|i| day(&format!("q{i}"), 1000, 1)).collect();
        quiet.extend((0..7).map(|i| day(&format!("r{i}"), 100, 1)));
        assert_eq!(
            summarize_history(&quiet, &[], first, now, 30),
            "Much quieter than usual this week."
        );
        let none: Vec<_> = (0..7).map(|i| day(&format!("n{i}"), 0, 0)).collect();
        assert_eq!(
            summarize_history(&none, &[], first, now, 7),
            "No connections recorded in the last 7 days."
        );
        // Only 3 days known: no comparison, and it says so.
        let mut young: Vec<_> = (0..27).map(|i| day(&format!("y{i}"), 0, 0)).collect();
        young.extend((0..3).map(|i| day(&format!("z{i}"), 0, 5)));
        let s = summarize_history(&young, &[], Some(now - 2 * 86_400), now, 30);
        assert_eq!(
            s,
            "Active on 3 of the last 30 days. Pane has 3 days of history for it so far."
        );
    }

    #[test]
    fn long_dates_read_naturally() {
        assert_eq!(
            crate::model::long_date_ymd("2026-12-23"),
            "December 23, 2026"
        );
        assert_eq!(crate::model::long_date_ymd("bad"), "bad");
        assert_eq!(crate::model::ymd_at(0, 0), "1970-01-01");
        assert_eq!(crate::model::ymd_at(-1, 0), "1969-12-31");
        assert_eq!(crate::model::ymd_at(86_399, 19_800), "1970-01-02"); // IST rolls over first
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pane-store-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn atomic_write_and_capped_read() {
        let d = tmpdir("rw");
        write_atomic(&d, "state.json", b"{\"a\":1}").unwrap();
        assert_eq!(
            read_capped(&d.join("state.json"), 100).unwrap(),
            "{\"a\":1}"
        );
        assert!(read_capped(&d.join("state.json"), 3).is_err());
        write_atomic(&d, "state.json", b"{}").unwrap();
        assert_eq!(read_capped(&d.join("state.json"), 100).unwrap(), "{}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn hard_linked_file_is_refused() {
        let d = tmpdir("hl");
        let a = d.join("a.txt");
        fs::write(&a, "secret").unwrap();
        fs::hard_link(&a, d.join("state.json")).unwrap();
        assert!(read_capped(&d.join("state.json"), 100).is_err());
        // Atomic write replaces the link instead of writing through it.
        write_atomic(&d, "state.json", b"new").unwrap();
        assert_eq!(fs::read_to_string(&a).unwrap(), "secret");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn trim_keeps_newest_lines() {
        let d = tmpdir("trim");
        let body: String = (0..10).map(|i| format!("{{\"ts\":{i}}}\n")).collect();
        fs::write(d.join("connections.jsonl"), body).unwrap();
        trim_connection_log(&d, 3, 0);
        assert_eq!(
            fs::read_to_string(d.join("connections.jsonl")).unwrap(),
            "{\"ts\":7}\n{\"ts\":8}\n{\"ts\":9}\n"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn trim_drops_lines_older_than_retention() {
        let d = tmpdir("age");
        let body: String = (0..10)
            .map(|i| format!("{{\"ts\":{}}}\n", i * 100))
            .collect();
        fs::write(d.join("connections.jsonl"), body + "garbage\n").unwrap();
        trim_connection_log(&d, 100, 750);
        assert_eq!(
            fs::read_to_string(d.join("connections.jsonl")).unwrap(),
            "{\"ts\":800}\n{\"ts\":900}\n"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn old_state_files_get_default_settings() {
        let s: PersistentState =
            serde_json::from_str(r#"{"dismissed_anomalies":[],"daily_totals":{}}"#).unwrap();
        assert!(s.settings.logging_enabled);
        assert_eq!(s.settings.retention_days, 90);
        assert!(s.settings.notify_high_flags);
        // Round-2 files have settings but no notification field: notifications default on.
        let s: PersistentState = serde_json::from_str(
            r#"{"dismissed_anomalies":[],"daily_totals":{},"settings":{"logging_enabled":false,"retention_days":7}}"#,
        )
        .unwrap();
        assert!(s.settings.notify_high_flags);
        assert!(!s.settings.logging_enabled);
    }
}
