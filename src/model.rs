use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Canonical text form of an IP address: IPv4-mapped IPv6 (`::ffff:1.2.3.4`) becomes `1.2.3.4`,
/// so DNS answers, ETW events and the TCP tables all key the same address the same way.
/// Unparseable input is returned unchanged.
pub fn canonical_ip(s: &str) -> String {
    match s.trim().parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
        Ok(ip) => ip.to_string(),
        Err(_) => s.to_string(),
    }
}

/// True for 127.0.0.0/8, ::1 and IPv4-mapped loopback.
pub fn is_loopback_ip(s: &str) -> bool {
    match canonical_ip(s).parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

/// Seconds to add to UTC to get this PC's local time right now (daylight saving included).
/// Falls back to 0 (UTC) if Windows cannot say.
pub fn local_offset_secs() -> i64 {
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    let mut tz: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    let id = unsafe { GetTimeZoneInformation(&mut tz) };
    let extra = match id {
        1 => tz.StandardBias, // TIME_ZONE_ID_STANDARD
        2 => tz.DaylightBias, // TIME_ZONE_ID_DAYLIGHT
        0 => 0,               // TIME_ZONE_ID_UNKNOWN: no daylight saving
        _ => return 0,        // TIME_ZONE_ID_INVALID
    };
    -((tz.Bias + extra) as i64) * 60
}

/// `YYYY-MM-DD` for a Unix time shifted by `offset_secs` (pass `local_offset_secs()` for local).
pub fn ymd_at(ts: i64, offset_secs: i64) -> String {
    civil_from_days((ts + offset_secs).div_euclid(86_400))
}

/// Local `YYYY-MM-DD`, `days_offset` days from today. History is kept in local days so a
/// "day" matches the person's own calendar.
pub fn local_ymd(days_offset: i64) -> String {
    ymd_at(now_unix() + days_offset * 86_400, local_offset_secs())
}

/// Pure-std Howard Hinnant civil-from-days `YYYY-MM-DD` formatter (zero external crates).
fn civil_from_days(days: i64) -> String {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}", yr, m, d)
}

pub const TIMELINE_BUCKETS: usize = 60; // 60 x 5s = 5 minutes per app line
pub const BUCKET_SECONDS: i64 = 5;
pub const MAX_STORED_CONNECTIONS: usize = 25_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CollectorMode {
    ElevatedEtw,
    StandardNoAdmin,
}

/// Who made a program, as proven by its digital signature.
/// JSON: `{"status":"signed","publisher":"…"}`, `{"status":"unsigned"}`,
/// `{"status":"invalid","reason":"…"}`, `{"status":"checking"}`, `{"status":"unknown","reason":"…"}`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignerStatus {
    /// A valid signature (embedded or via a Windows catalog) chains to a trusted root.
    Signed { publisher: String },
    /// The file carries no signature at all.
    Unsigned,
    /// A signature is present but broken, expired, distrusted or from an untrusted root.
    Invalid { reason: String },
    /// Verification is queued on the background signer thread.
    Checking,
    /// The file could not be examined (for example a protected process seen without admin).
    Unknown {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

impl SignerStatus {
    pub fn signed(publisher: impl Into<String>) -> Self {
        SignerStatus::Signed {
            publisher: publisher.into(),
        }
    }
    pub fn unknown(reason: &str) -> Self {
        SignerStatus::Unknown {
            reason: Some(reason.to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelinePoint {
    pub ts: i64,
    pub sent_bytes: u64,
    pub recv_bytes: u64,
    pub connections: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CnameUnmask {
    pub queried_domain: String,
    pub chain: Vec<String>,
    pub resolved_ips: Vec<String>,
    pub resolved_hosts: Vec<String>,
    pub is_cloaked: bool,
    pub tracker_name: Option<String>,
    pub tracker_category: Option<String>,
    pub plain_english: Option<String>,
    pub what_it_means: String,
    pub why_disguised: Option<String>,
    pub what_you_can_do: String,
    pub checked_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointView {
    pub remote_ip: String,
    pub remote_port: u16,
    pub protocol: String,
    pub domain: Option<String>,
    pub cname_target: Option<String>,
    pub is_cname_cloaked: bool,
    pub org: String,
    pub category: String,
    pub sent_bytes: u64,
    pub recv_bytes: u64,
    pub connection_count: u64,
    pub first_seen: i64,
    pub last_seen: i64,
    pub state: String,
    pub tracker_note: Option<String>,
    pub plain_meaning: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    DisguisedViaCname,
    NotSigned,
    FixedScheduleBeacon,
    SentFarMoreThanGot,
    DirectIpWithoutDns,
    BrokenSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Anomaly {
    pub id: String,
    pub app_key: String,
    pub app_name: String,
    pub kind: AnomalyKind,
    pub title: String,
    pub detail: String,
    pub why: String,
    pub shares: String,
    pub action_advice: String,
    pub severity: String, // "high" | "medium" | "info"
    pub target: Option<String>,
    pub real_destination: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub dismissed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockRule {
    pub id: String,
    pub target_type: String, // "app" | "ip"
    pub target_value: String,
    pub label: String,
    pub created_at: i64,
    pub expires_at: Option<i64>, // None = until allowed
    pub wfp_filter_ids: Vec<u64>,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSummary {
    pub app_key: String,
    pub name: String,
    pub exe_path: Option<String>,
    pub pids: Vec<u32>,
    pub parent_name: Option<String>,
    /// Windows services hosted by this process (e.g. for svchost.exe), display names.
    pub services: Vec<String>,
    pub signer: SignerStatus,
    pub total_sent: u64,
    pub total_recv: u64,
    pub first_seen: i64,
    pub active_connections: usize,
    pub total_connections: u64,
    pub last_seen: i64,
    pub timeline: Vec<TimelinePoint>,
    pub endpoints: Vec<EndpointView>,
    pub anomaly_count: usize,
    pub anomalies: Vec<Anomaly>,
    pub blocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaneSnapshot {
    pub version: String,
    pub mode: CollectorMode,
    pub mode_note: String,
    pub wfp_available: bool,
    pub etw_net_active: bool,
    pub etw_dns_active: bool,
    /// True when byte counts are real (kernel ETW or TCP EStats). In Standard Mode they are
    /// not measured and every byte figure is 0: show "not measured", never "0 B".
    pub bytes_measured: bool,
    /// Kernel events dropped because Pane could not keep up (its bounded queue was full).
    pub etw_events_dropped: u64,
    /// Why the kernel trace is not running although Pane is elevated (e.g. another Pane owns it).
    pub etw_note: Option<String>,
    pub history: HistoryInfo,
    pub generated_at: i64,
    pub uptime_secs: u64,
    pub apps_online: usize,
    pub apps_to_look_at: usize,
    pub total_sent: u64,
    pub total_recv: u64,
    pub dns_queries_seen: u64,
    pub cname_cloaks_found: usize,
    pub apps: Vec<AppSummary>,
    pub anomalies: Vec<Anomaly>,
    pub blocks: Vec<BlockRule>,
    pub recent_cnames: Vec<CnameUnmask>,
}

/// What Pane keeps on disk and for how long (shown in the UI, settable there).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryInfo {
    pub persistence_enabled: bool,
    pub data_dir: String,
    pub logging_enabled: bool,
    pub retention_days: u32,
    pub max_connections: usize,
    /// Windows notification for new high-priority flags (a setting).
    pub notify_high_flags: bool,
    /// Whether this Pane process can show notifications (the UI can; MCP and CLI cannot).
    pub notifications_available: bool,
}

/// Raw connection sample emitted by ETW or IP-Helper pollers.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct RawConnectionSample {
    pub pid: u32,
    pub protocol: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: String,
    pub sent_delta: u64,
    pub recv_delta: u64,
    pub timestamp: i64,
    pub is_new_connection: bool,
}

/// Raw DNS observation emitted by DNS-Client ETW or DNS Cache reader.
#[derive(Debug, Clone)]
pub struct RawDnsEvent {
    pub pid: Option<u32>,
    pub domain: String,
    pub resolved_ips: Vec<String>,
    pub timestamp: i64,
}

/// Internal per-app mutable state held in memory.
#[derive(Debug, Clone)]
pub struct AppState {
    pub app_key: String,
    pub name: String,
    pub exe_path: Option<String>,
    pub pids: HashSet<u32>,
    pub parent_name: Option<String>,
    pub services: Vec<String>,
    pub signer: SignerStatus,
    pub total_sent: u64,
    pub total_recv: u64,
    pub total_connections: u64,
    pub first_seen: i64,
    pub last_seen: i64,
    pub timeline: VecDeque<TimelinePoint>,
    pub endpoints: HashMap<String, EndpointView>,
    /// Per-endpoint timestamps of new connections for periodic beacon analysis.
    pub beacon_times: HashMap<String, VecDeque<i64>>,
    /// Domains queried by this PID/app (when ETW DNS provides PID).
    pub queried_domains: HashSet<String>,
}

impl AppState {
    pub fn new(
        app_key: String,
        name: String,
        exe_path: Option<String>,
        parent_name: Option<String>,
        signer: SignerStatus,
        now: i64,
    ) -> Self {
        Self {
            app_key,
            name,
            exe_path,
            pids: HashSet::new(),
            parent_name,
            services: Vec::new(),
            signer,
            total_sent: 0,
            total_recv: 0,
            total_connections: 0,
            first_seen: now,
            last_seen: now,
            timeline: VecDeque::with_capacity(TIMELINE_BUCKETS + 2),
            endpoints: HashMap::new(),
            beacon_times: HashMap::new(),
            queried_domains: HashSet::new(),
        }
    }

    pub fn record_bucket(&mut self, ts: i64, sent: u64, recv: u64, new_conn: bool) {
        let bucket_ts = (ts / BUCKET_SECONDS) * BUCKET_SECONDS;
        if let Some(last) = self.timeline.back_mut() {
            if last.ts == bucket_ts {
                last.sent_bytes = last.sent_bytes.saturating_add(sent);
                last.recv_bytes = last.recv_bytes.saturating_add(recv);
                if new_conn {
                    last.connections = last.connections.saturating_add(1);
                }
                return;
            }
        }
        self.timeline.push_back(TimelinePoint {
            ts: bucket_ts,
            sent_bytes: sent,
            recv_bytes: recv,
            connections: if new_conn { 1 } else { 0 },
        });
        while self.timeline.len() > TIMELINE_BUCKETS {
            self.timeline.pop_front();
        }
    }

    pub fn padded_timeline(&self, now: i64) -> Vec<TimelinePoint> {
        let end_bucket = (now / BUCKET_SECONDS) * BUCKET_SECONDS;
        let start_bucket = end_bucket - ((TIMELINE_BUCKETS as i64 - 1) * BUCKET_SECONDS);
        let mut by_ts: HashMap<i64, &TimelinePoint> = HashMap::new();
        for pt in &self.timeline {
            by_ts.insert(pt.ts, pt);
        }
        let mut out = Vec::with_capacity(TIMELINE_BUCKETS);
        for i in 0..TIMELINE_BUCKETS {
            let t = start_bucket + (i as i64 * BUCKET_SECONDS);
            if let Some(pt) = by_ts.get(&t) {
                out.push((*pt).clone());
            } else {
                out.push(TimelinePoint {
                    ts: t,
                    sent_bytes: 0,
                    recv_bytes: 0,
                    connections: 0,
                });
            }
        }
        out
    }
}

/// One local day of an app's stored history.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HistoryDay {
    pub date: String,
    pub sent: u64,
    pub recv: u64,
    pub connections: u32,
}

/// A company an app started talking to during the period shown.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NewCompany {
    pub org: String,
    pub first_seen: i64,
}

/// What the per-app history view shows: the last `days` local days, oldest first.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppHistory {
    pub app_key: String,
    pub name: String,
    pub days: Vec<HistoryDay>,
    /// When Pane first recorded this app (kept while it has any history inside the retention).
    pub first_seen: Option<i64>,
    /// Companies first contacted during the period, newest first (excluding the app's first day,
    /// when everything is new).
    pub new_companies: Vec<NewCompany>,
    /// True when any day in the period has data amounts (they are only measured as Administrator).
    pub bytes_recorded: bool,
    pub retention_days: u32,
    /// One or two plain-English sentences describing the period.
    pub summary: String,
}

/// "December 23, 2026" for a Unix time, in local time.
pub fn long_date(ts: i64) -> String {
    let ymd = ymd_at(ts, local_offset_secs());
    long_date_ymd(&ymd)
}

/// "December 23, 2026" from "2026-12-23" (returned unchanged if it does not parse).
pub fn long_date_ymd(ymd: &str) -> String {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let p: Vec<&str> = ymd.split('-').collect();
    match (
        p.first(),
        p.get(1).and_then(|m| m.parse::<usize>().ok()),
        p.get(2).and_then(|d| d.parse::<u32>().ok()),
    ) {
        (Some(y), Some(m), Some(d)) if (1..=12).contains(&m) => {
            format!("{} {}, {}", MONTHS[m - 1], d, y)
        }
        _ => ymd.to_string(),
    }
}
