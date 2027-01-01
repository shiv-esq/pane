use crate::anomalies::evaluate_anomalies;
use crate::intel::ip_orgs::OfflineIpDb;
use crate::intel::trackers::match_tracker;
use crate::model::{
    canonical_ip, is_loopback_ip, AppState, AppSummary, BlockRule, CnameUnmask, CollectorMode,
    EndpointView, PaneSnapshot, RawConnectionSample, RawDnsEvent, SignerStatus,
};
use crate::store::{ConnectionLogEntry, LocalStore};
use crate::win::dns_cname::{unmask_domain, DnsCachePoller, LookupMode};
use crate::win::elevation::is_elevated;
use crate::win::etw::{EtwEvent, EtwHandle, ETW_DROPPED, ETW_QUEUE_CAPACITY};
use crate::win::net_poll::IpHelperPoller;
use crate::win::notify::{compose, Notifier};
use crate::win::process::ProcessResolver;
use crate::win::wfp::{BlockError, WfpBlocker};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// Memory bounds for long-running sessions.
const MAX_APPS: usize = 2_000;
const MAX_ENDPOINTS_PER_APP: usize = 512;
const MAX_QUERIED_DOMAINS_PER_APP: usize = 2_000;
const MAX_IP_TO_DOMAIN: usize = 50_000;
const MAX_CNAME_CACHE: usize = 20_000;
/// Most ETW events drained per 250 ms tick.
const MAX_ETW_PER_TICK: usize = 50_000;

/// Which privileged collectors a command needs.
#[derive(Debug, Clone, Copy)]
pub struct EngineOptions {
    /// Start the real-time ETW session when elevated. Only ONE process can own the
    /// `PaneNetworkTrace` session; starting it stops any other Pane's session.
    pub etw: bool,
    /// Open the fail-open WFP blocker when elevated.
    pub wfp: bool,
}

impl EngineOptions {
    /// The interactive UI: everything available.
    pub const UI: Self = Self {
        etw: true,
        wfp: true,
    };
    /// The MCP server is read-only: it never needs firewall access.
    pub const MCP: Self = Self {
        etw: true,
        wfp: false,
    };
    /// One-shot CLI snapshots: no kernel session (so they do not steal a running UI's
    /// ETW session) and no firewall access.
    pub const SNAPSHOT: Self = Self {
        etw: false,
        wfp: false,
    };
}

struct EngineInner {
    started_at: Instant,
    started_unix: i64,
    mode: CollectorMode,
    etw_net_active: bool,
    etw_dns_active: bool,
    bytes_measured: bool,
    etw_note: Option<String>,
    apps: HashMap<String, AppState>,
    /// Map resolved IP -> (latest observed domain, when it was observed)
    ip_to_domain: HashMap<String, (String, i64)>,
    /// Cache of domain -> CnameUnmask
    cname_cache: HashMap<String, CnameUnmask>,
    recent_cnames: VecDeque<CnameUnmask>,
    dns_queries_seen: u64,
    resolver: ProcessResolver,
    store: LocalStore,
    wfp: Option<WfpBlocker>,
    /// Windows notifications (the interactive UI only).
    notifier: Option<Notifier>,
    notify: NotifyState,
}

/// No notifications for flags already present this soon after start: the person is opening
/// the UI and will see them there.
const NOTIFY_QUIET_START_SECS: i64 = 20;
/// At most one notification per minute; flags raised in between are grouped into the next.
const NOTIFY_MIN_GAP: Duration = Duration::from_secs(60);

/// Which high flags were already notified (or seen), and what waits to be sent.
#[derive(Default)]
struct NotifyState {
    seen: HashSet<String>,
    pending: Vec<(String, String, String)>,
    last_sent: Option<Instant>,
}

impl NotifyState {
    /// Records the current high flags and queues the ones never seen before. Flags seen
    /// during the quiet start, or while notifications are off, are recorded but not queued,
    /// so switching notifications on later does not replay old flags.
    fn observe(&mut self, flags: &[crate::model::Anomaly], quiet: bool, enabled: bool) {
        for a in flags.iter().filter(|a| a.severity == "high") {
            if self.seen.insert(a.id.clone()) && !quiet && enabled {
                self.pending
                    .push((a.app_name.clone(), a.title.clone(), a.detail.clone()));
            }
        }
        if self.seen.len() > 20_000 {
            let live: HashSet<&str> = flags.iter().map(|a| a.id.as_str()).collect();
            self.seen.retain(|id| live.contains(id.as_str()));
        }
        if !enabled {
            self.pending.clear();
        }
    }

    /// The notification to send now, if any (respecting the one-per-minute gap).
    fn due(&mut self, now: Instant) -> Option<(String, String)> {
        if self.pending.is_empty() {
            return None;
        }
        if let Some(t) = self.last_sent {
            if now.duration_since(t) < NOTIFY_MIN_GAP {
                return None;
            }
        }
        let msg = compose(&self.pending);
        self.pending.clear();
        self.last_sent = Some(now);
        msg
    }
}

pub struct PaneEngine {
    inner: Arc<Mutex<EngineInner>>,
    stop: Arc<AtomicBool>,
    collector: Mutex<Option<thread::JoinHandle<()>>>,
    _etw: Option<EtwHandle>,
}

/// Locks the engine state, recovering from a poisoned mutex (a panic in one request must not
/// take every later request down with it).
fn lock_inner(m: &Mutex<EngineInner>) -> MutexGuard<'_, EngineInner> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Key used to merge many per-packet ETW samples into one sample per flow per tick.
#[derive(Hash, PartialEq, Eq)]
struct SampleKey {
    pid: u32,
    protocol: String,
    local_port: u16,
    remote_ip: String,
    remote_port: u16,
}

fn coalesce_samples(samples: Vec<RawConnectionSample>) -> Vec<RawConnectionSample> {
    let mut merged: HashMap<SampleKey, RawConnectionSample> = HashMap::new();
    for s in samples {
        let key = SampleKey {
            pid: s.pid,
            protocol: s.protocol.clone(),
            local_port: s.local_port,
            remote_ip: s.remote_ip.clone(),
            remote_port: s.remote_port,
        };
        match merged.get_mut(&key) {
            Some(m) => {
                m.sent_delta = m.sent_delta.saturating_add(s.sent_delta);
                m.recv_delta = m.recv_delta.saturating_add(s.recv_delta);
                m.is_new_connection |= s.is_new_connection;
                m.timestamp = m.timestamp.max(s.timestamp);
            }
            None => {
                merged.insert(key, s);
            }
        }
    }
    merged.into_values().collect()
}

impl PaneEngine {
    pub fn start(opts: EngineOptions) -> Self {
        let elevated = is_elevated();
        let (etw_tx, etw_rx) = mpsc::sync_channel::<EtwEvent>(ETW_QUEUE_CAPACITY);

        let (etw_handle, etw_note) = if elevated && opts.etw {
            match EtwHandle::try_start(etw_tx) {
                Ok(h) => (Some(h), None),
                Err(why) => (None, Some(why)),
            }
        } else {
            (None, None)
        };
        let etw_net_active = etw_handle.as_ref().map(|h| h.net_enabled).unwrap_or(false);
        let etw_dns_active = etw_handle.as_ref().map(|h| h.dns_enabled).unwrap_or(false);

        let wfp = if elevated && opts.wfp {
            WfpBlocker::try_open()
        } else {
            None
        };

        let mode = if elevated && (etw_net_active || etw_dns_active) {
            CollectorMode::ElevatedEtw
        } else {
            CollectorMode::StandardNoAdmin
        };

        let mut store = LocalStore::open();
        store.apply_retention(crate::model::now_unix());

        let inner = Arc::new(Mutex::new(EngineInner {
            started_at: Instant::now(),
            started_unix: crate::model::now_unix(),
            mode,
            etw_net_active,
            etw_dns_active,
            // ETW counts bytes; without it, elevated runs read TCP EStats counters.
            bytes_measured: elevated,
            etw_note,
            apps: HashMap::new(),
            ip_to_domain: HashMap::new(),
            cname_cache: HashMap::new(),
            recent_cnames: VecDeque::with_capacity(200),
            dns_queries_seen: 0,
            resolver: ProcessResolver::new(),
            store,
            wfp,
            notifier: None,
            notify: NotifyState::default(),
        }));

        let stop = Arc::new(AtomicBool::new(false));

        // Background collector thread: drains ETW events + runs IP-Helper & DNS-Cache pollers
        let inner_bg = Arc::clone(&inner);
        let stop_bg = Arc::clone(&stop);
        let collector = thread::Builder::new()
            .name("pane-collector".into())
            .spawn(move || {
                // EStats byte counters only when ETW is NOT already counting bytes.
                let mut ip_poller =
                    IpHelperPoller::new(elevated && !etw_net_active, etw_net_active);
                let mut dns_poller = DnsCachePoller::new();
                // Domains recently resolved for ETW DNS events (avoid re-querying each event).
                let mut etw_dns_seen: HashMap<String, i64> = HashMap::new();
                let mut last_ip_poll = Instant::now() - Duration::from_secs(10);
                let mut last_dns_poll = Instant::now() - Duration::from_secs(10);
                let mut last_save = Instant::now();
                let mut last_retention = Instant::now();
                let mut last_notify_check = Instant::now();

                while !stop_bg.load(Ordering::Relaxed) {
                    let now = crate::model::now_unix();

                    // 1. Drain real-time ETW events, merging per-packet samples per flow.
                    let mut net_samples = Vec::new();
                    let mut dns_events = Vec::new();
                    while net_samples.len() + dns_events.len() < MAX_ETW_PER_TICK {
                        match etw_rx.try_recv() {
                            Ok(EtwEvent::Net(s)) => net_samples.push(s),
                            Ok(EtwEvent::Dns(d)) => dns_events.push(d),
                            Err(_) => break,
                        }
                    }
                    let net_samples = coalesce_samples(net_samples);

                    // Resolve ETW DNS names from the OS cache only, OUTSIDE the engine lock.
                    if etw_dns_seen.len() > 20_000 {
                        etw_dns_seen.retain(|_, &mut t| now - t <= 300);
                    }
                    let dns_resolved: Vec<(RawDnsEvent, Option<CnameUnmask>)> = dns_events
                        .into_iter()
                        .map(|d| {
                            let fresh = etw_dns_seen
                                .get(&d.domain)
                                .map(|&t| now - t > 60)
                                .unwrap_or(true);
                            let unmask = if fresh {
                                etw_dns_seen.insert(d.domain.clone(), now);
                                unmask_domain(&d.domain, LookupMode::CacheOnly).ok()
                            } else {
                                None
                            };
                            (d, unmask)
                        })
                        .collect();

                    // 2. Poll Windows DNS cache every 3 seconds (cache only, no wire queries)
                    let dns_poll_batch = if last_dns_poll.elapsed() >= Duration::from_secs(3) {
                        last_dns_poll = Instant::now();
                        dns_poller.poll(now)
                    } else {
                        Vec::new()
                    };

                    // 3. Poll active TCP table every 1.5 seconds (catches pre-existing & non-admin flows)
                    let net_poll_batch = if last_ip_poll.elapsed() >= Duration::from_millis(1500) {
                        last_ip_poll = Instant::now();
                        ip_poller.poll(now)
                    } else {
                        Vec::new()
                    };

                    let mut guard = lock_inner(&inner_bg);
                    for (ev, unmask) in dns_poll_batch {
                        guard.ingest_dns(ev, Some(unmask));
                    }
                    for (ev, unmask) in dns_resolved {
                        guard.ingest_dns(ev, unmask);
                    }
                    for sample in net_samples {
                        guard.ingest_sample(sample);
                    }
                    for sample in net_poll_batch {
                        guard.ingest_sample(sample);
                    }
                    // Timed blocks must expire on time even when nothing else happens.
                    if let Some(ref mut wfp) = guard.wfp {
                        wfp.expire_rules(now);
                    }
                    guard.enforce_bounds(now);
                    guard.refresh_signers();
                    if last_notify_check.elapsed() >= Duration::from_secs(5) {
                        last_notify_check = Instant::now();
                        guard.check_notifications(now);
                    }
                    if last_retention.elapsed() >= Duration::from_secs(3600) {
                        last_retention = Instant::now();
                        guard.store.apply_retention(now);
                    }
                    if last_save.elapsed() >= Duration::from_secs(30) {
                        last_save = Instant::now();
                        guard.store.save_state();
                    }
                    drop(guard);

                    thread::sleep(Duration::from_millis(250));
                }
            })
            .expect("failed to spawn pane collector thread");

        Self {
            inner,
            stop,
            collector: Mutex::new(Some(collector)),
            _etw: etw_handle,
        }
    }

    pub fn snapshot(&self) -> PaneSnapshot {
        let now = crate::model::now_unix();
        let guard = lock_inner(&self.inner);

        let anomalies = evaluate_anomalies(
            &guard.apps,
            &guard.store.state.dismissed_anomalies,
            guard.etw_dns_active,
            guard.started_unix,
            now,
        );
        let mut by_app_anom: HashMap<String, Vec<crate::model::Anomaly>> = HashMap::new();
        for a in &anomalies {
            by_app_anom
                .entry(a.app_key.clone())
                .or_default()
                .push(a.clone());
        }

        let mut apps: Vec<AppSummary> = guard
            .apps
            .values()
            .map(|st| {
                let app_anoms = by_app_anom.remove(&st.app_key).unwrap_or_default();
                let mut endpoints: Vec<EndpointView> = st.endpoints.values().cloned().collect();
                endpoints.sort_by(|a, b| {
                    b.is_cname_cloaked
                        .cmp(&a.is_cname_cloaked)
                        .then_with(|| {
                            b.sent_bytes
                                .saturating_add(b.recv_bytes)
                                .cmp(&a.sent_bytes.saturating_add(a.recv_bytes))
                        })
                        .then_with(|| b.last_seen.cmp(&a.last_seen))
                });
                let active_connections =
                    endpoints.iter().filter(|e| now - e.last_seen <= 15).count();
                let mut pids: Vec<u32> = st.pids.iter().copied().collect();
                pids.sort();
                let blocked = st
                    .exe_path
                    .as_deref()
                    .and_then(|p| guard.wfp.as_ref().map(|w| w.is_app_blocked(p)))
                    .unwrap_or(false);

                AppSummary {
                    app_key: st.app_key.clone(),
                    name: st.name.clone(),
                    exe_path: st.exe_path.clone(),
                    pids,
                    parent_name: st.parent_name.clone(),
                    services: st.services.clone(),
                    signer: st.signer.clone(),
                    total_sent: st.total_sent,
                    total_recv: st.total_recv,
                    first_seen: st.first_seen,
                    active_connections,
                    total_connections: st.total_connections,
                    last_seen: st.last_seen,
                    timeline: st.padded_timeline(now),
                    endpoints,
                    anomaly_count: app_anoms.len(),
                    anomalies: app_anoms,
                    blocked,
                }
            })
            .collect();

        // Sort: apps with anomalies first, then highest traffic, then most recent
        apps.sort_by(|a, b| {
            b.anomaly_count
                .cmp(&a.anomaly_count)
                .then_with(|| {
                    b.total_sent
                        .saturating_add(b.total_recv)
                        .cmp(&a.total_sent.saturating_add(a.total_recv))
                })
                .then_with(|| b.active_connections.cmp(&a.active_connections))
                .then_with(|| b.last_seen.cmp(&a.last_seen))
        });

        let apps_to_look_at = apps.iter().filter(|a| a.anomaly_count > 0).count();
        let total_sent: u64 = apps
            .iter()
            .fold(0u64, |acc, a| acc.saturating_add(a.total_sent));
        let total_recv: u64 = apps
            .iter()
            .fold(0u64, |acc, a| acc.saturating_add(a.total_recv));
        let recent_cnames: Vec<CnameUnmask> = guard.recent_cnames.iter().cloned().collect();
        let cname_cloaks_found = guard.cname_cache.values().filter(|c| c.is_cloaked).count();
        let blocks = guard.wfp.as_ref().map(|w| w.rules()).unwrap_or_default();

        let mode_note = match (&guard.mode, &guard.etw_note) {
            (CollectorMode::ElevatedEtw, _) => {
                "Full detail: live kernel traffic, live web-address lookups and timed blocking are on.".to_string()
            }
            (CollectorMode::StandardNoAdmin, Some(why)) => why.clone(),
            (CollectorMode::StandardNoAdmin, None) if guard.bytes_measured => {
                "Running as Administrator without the live kernel trace: data amounts come from Windows' per-connection counters.".to_string()
            }
            (CollectorMode::StandardNoAdmin, None) => {
                "Standard Mode: Pane sees which apps connect where, who made them, and hidden trackers. Data amounts and blocking need Administrator.".to_string()
            }
        };

        PaneSnapshot {
            version: env!("CARGO_PKG_VERSION").to_string(),
            mode: guard.mode.clone(),
            mode_note,
            wfp_available: guard.wfp.is_some(),
            etw_net_active: guard.etw_net_active,
            etw_dns_active: guard.etw_dns_active,
            bytes_measured: guard.bytes_measured,
            etw_events_dropped: ETW_DROPPED.load(Ordering::Relaxed),
            etw_note: guard.etw_note.clone(),
            history: {
                let mut h = guard.store.history_info();
                h.notifications_available = guard.notifier.is_some();
                h
            },
            generated_at: now,
            uptime_secs: guard.started_at.elapsed().as_secs(),
            apps_online: apps.len(),
            apps_to_look_at,
            total_sent,
            total_recv,
            dns_queries_seen: guard.dns_queries_seen,
            cname_cloaks_found,
            apps,
            anomalies,
            blocks,
            recent_cnames,
        }
    }

    /// Unmask a domain on request. The DNS lookup runs WITHOUT holding the engine lock.
    /// `record`: also feed the result into the live tables (the UI does; MCP never does, so an
    /// agent cannot plant IP -> domain attributions).
    pub fn check_domain(
        &self,
        domain: &str,
        mode: LookupMode,
        record: bool,
    ) -> Result<CnameUnmask, String> {
        let res = unmask_domain(domain, mode)?;
        if record {
            let now = crate::model::now_unix();
            let mut guard = lock_inner(&self.inner);
            for ip in &res.resolved_ips {
                guard
                    .ip_to_domain
                    .insert(canonical_ip(ip), (res.queried_domain.clone(), now));
            }
            guard
                .cname_cache
                .insert(res.queried_domain.clone(), res.clone());
            guard.push_recent_cname(res.clone());
        }
        Ok(res)
    }

    /// Read-only cache lookup used by MCP when live DNS is not allowed: answers from Pane's
    /// own table first, then from the Windows DNS cache (no packets sent).
    pub fn check_domain_cached(&self, domain: &str) -> Result<CnameUnmask, String> {
        let clean = crate::win::dns_cname::normalize_hostname(domain)?;
        if let Some(hit) = lock_inner(&self.inner).cname_cache.get(&clean).cloned() {
            return Ok(hit);
        }
        self.check_domain(&clean, LookupMode::CacheOnly, false)
    }

    pub fn dismiss_anomaly(&self, id: String) {
        lock_inner(&self.inner).store.dismiss_anomaly(id);
    }

    /// Changes what history is kept on disk (UI only; MCP is read-only).
    pub fn set_history(&self, logging_enabled: bool, retention_days: u32) -> Result<(), String> {
        lock_inner(&self.inner)
            .store
            .set_history(logging_enabled, retention_days)
    }

    /// Stored history for one app over the last `days` local days (7, 30 or 90).
    pub fn app_history(
        &self,
        app_key: &str,
        days: u32,
    ) -> Result<crate::model::AppHistory, String> {
        let guard = lock_inner(&self.inner);
        let fallback = guard.apps.get(app_key).map(|a| a.name.clone());
        guard
            .store
            .app_history(app_key, fallback.as_deref(), days, crate::model::now_unix())
    }

    /// Histories of up to 5 apps whose name contains `query` (case-insensitive), including
    /// apps that are not online right now but have stored history.
    pub fn find_app_history(&self, query: &str, days: u32) -> Vec<crate::model::AppHistory> {
        let q = query.to_ascii_lowercase();
        let guard = lock_inner(&self.inner);
        let mut keys: Vec<(String, String)> = guard
            .apps
            .values()
            .map(|a| (a.app_key.clone(), a.name.clone()))
            .chain(
                guard
                    .store
                    .state
                    .app_records
                    .iter()
                    .map(|(k, r)| (k.clone(), r.name.clone())),
            )
            .filter(|(_, n)| n.to_ascii_lowercase().contains(&q))
            .collect();
        keys.sort();
        keys.dedup_by(|a, b| a.0 == b.0);
        let now = crate::model::now_unix();
        keys.into_iter()
            .take(5)
            .filter_map(|(k, n)| guard.store.app_history(&k, Some(&n), days, now).ok())
            .collect()
    }

    /// Gives the engine a notifier (the interactive UI only).
    pub fn attach_notifier(&self, n: Notifier) {
        lock_inner(&self.inner).notifier = Some(n);
    }

    /// Turns Windows notifications for new high-priority flags on or off (UI only).
    pub fn set_notifications(&self, enabled: bool) {
        lock_inner(&self.inner).store.set_notifications(enabled);
    }

    /// Shows a sample notification so the person can check Windows lets it through.
    pub fn test_notification(&self) -> Result<(), String> {
        let guard = lock_inner(&self.inner);
        match &guard.notifier {
            Some(n) => {
                n.show(
                    "Pane: test notification",
                    "This is how Pane tells you about something to check. If Do Not Disturb is on, Windows may hold it back until you turn it off.",
                );
                Ok(())
            }
            None => Err("Notifications are not available in this Pane window.".to_string()),
        }
    }

    /// Deletes the stored connection log and daily totals (UI only).
    pub fn clear_history(&self) {
        lock_inner(&self.inner).store.clear_history();
    }

    /// Blocks an app. Only executables Pane has actually observed making connections can be
    /// blocked, so a forged request cannot point WFP at an arbitrary file.
    pub fn block_app(
        &self,
        exe_path: &str,
        label: String,
        duration_secs: Option<i64>,
    ) -> Result<BlockRule, String> {
        let mut guard = lock_inner(&self.inner);
        let low = exe_path.to_ascii_lowercase();
        let observed = guard
            .apps
            .values()
            .find(|a| a.exe_path.as_deref().map(|p| p.to_ascii_lowercase()) == Some(low.clone()))
            .and_then(|a| a.exe_path.clone());
        let Some(exe) = observed else {
            return Err("Only apps Pane has seen connecting can be blocked.".to_string());
        };
        let wfp = guard
            .wfp
            .as_mut()
            .ok_or_else(|| "Timed blocking requires running Pane as Administrator.".to_string())?;
        wfp.block_app(&exe, clamp_label(label), duration_secs)
    }

    /// Blocks a remote IP. Only addresses Pane has observed as a connection endpoint qualify.
    /// If `confirm_infra` is false and the IP matches an active gateway or DNS server, returns
    /// `BlockError::NeedsInfraConfirm` so the caller can confirm before cutting internet access.
    pub fn block_ip(
        &self,
        ip: &str,
        label: String,
        duration_secs: Option<i64>,
        confirm_infra: bool,
    ) -> Result<BlockRule, BlockError> {
        let mut guard = lock_inner(&self.inner);
        let want = canonical_ip(ip);
        let observed = guard
            .apps
            .values()
            .any(|a| a.endpoints.values().any(|e| e.remote_ip == want));
        if !observed {
            return Err(BlockError::Refused(
                "Only addresses Pane has seen this PC connect to can be blocked.".to_string(),
            ));
        }
        let wfp = guard.wfp.as_mut().ok_or_else(|| {
            BlockError::Refused(
                "Timed blocking requires running Pane as Administrator.".to_string(),
            )
        })?;
        wfp.block_ip(&want, clamp_label(label), duration_secs, confirm_infra)
    }

    pub fn unblock(&self, rule_id: &str) -> Result<bool, String> {
        let mut guard = lock_inner(&self.inner);
        let wfp = guard
            .wfp
            .as_mut()
            .ok_or_else(|| "WFP blocker is not active.".to_string())?;
        Ok(wfp.unblock(rule_id))
    }

    pub fn data_dir_display(&self) -> String {
        lock_inner(&self.inner).store.data_path_display()
    }

    pub fn mode(&self) -> CollectorMode {
        lock_inner(&self.inner).mode.clone()
    }
}

/// Adds newly seen service names (bounded, sorted, no duplicates).
fn merge_services(into: &mut Vec<String>, from: &[String]) {
    let mut changed = false;
    for s in from {
        if into.len() >= 64 {
            break;
        }
        if !into.contains(s) {
            into.push(s.clone());
            changed = true;
        }
    }
    if changed {
        into.sort();
    }
}

fn clamp_label(label: String) -> String {
    label
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect()
}

impl Drop for PaneEngine {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let handle = self
            .collector
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = handle {
            let _ = h.join();
        }
        lock_inner(&self.inner).store.save_state();
    }
}

impl EngineInner {
    /// Raises a Windows notification for high flags that are new since the last check.
    fn check_notifications(&mut self, now: i64) {
        if self.notifier.is_none() {
            return;
        }
        let flags = evaluate_anomalies(
            &self.apps,
            &self.store.state.dismissed_anomalies,
            self.etw_dns_active,
            self.started_unix,
            now,
        );
        let quiet = now - self.started_unix < NOTIFY_QUIET_START_SECS;
        let enabled = self.store.state.settings.notify_high_flags;
        self.notify.observe(&flags, quiet, enabled);
        if let Some((title, body)) = self.notify.due(Instant::now()) {
            if let Some(n) = &self.notifier {
                n.show(&title, &body);
            }
        }
    }

    /// Picks up verdicts the background signer has finished since the app was first seen.
    fn refresh_signers(&mut self) {
        let waiting: Vec<(String, String)> = self
            .apps
            .values()
            .filter(|a| a.signer == SignerStatus::Checking)
            .filter_map(|a| a.exe_path.clone().map(|p| (a.app_key.clone(), p)))
            .collect();
        for (key, path) in waiting {
            let s = self.resolver.signer_status(&path);
            if let Some(app) = self.apps.get_mut(&key) {
                app.signer = s;
            }
        }
    }

    fn push_recent_cname(&mut self, item: CnameUnmask) {
        self.recent_cnames
            .retain(|c| c.queried_domain != item.queried_domain);
        self.recent_cnames.push_front(item);
        while self.recent_cnames.len() > 150 {
            self.recent_cnames.pop_back();
        }
    }

    /// Keeps every in-memory map within its bound.
    fn enforce_bounds(&mut self, now: i64) {
        if self.ip_to_domain.len() > MAX_IP_TO_DOMAIN {
            self.ip_to_domain.retain(|_, (_, t)| now - *t <= 1800);
            if self.ip_to_domain.len() > MAX_IP_TO_DOMAIN {
                self.ip_to_domain.clear();
            }
        }
        if self.cname_cache.len() > MAX_CNAME_CACHE {
            self.cname_cache.retain(|_, c| now - c.checked_at <= 1800);
            if self.cname_cache.len() > MAX_CNAME_CACHE {
                self.cname_cache.clear();
            }
        }
        while self.apps.len() > MAX_APPS {
            let oldest = self
                .apps
                .iter()
                .min_by_key(|(_, a)| a.last_seen)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.apps.remove(&k);
                }
                None => break,
            }
        }
        for app in self.apps.values_mut() {
            while app.endpoints.len() > MAX_ENDPOINTS_PER_APP {
                let oldest = app
                    .endpoints
                    .iter()
                    .min_by_key(|(_, e)| e.last_seen)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => {
                        app.endpoints.remove(&k);
                        app.beacon_times.remove(&k);
                    }
                    None => break,
                }
            }
            if app.queried_domains.len() > MAX_QUERIED_DOMAINS_PER_APP {
                app.queried_domains.clear();
            }
            if app.pids.len() > 1024 {
                app.pids.clear();
            }
        }
    }

    fn ingest_dns(&mut self, ev: RawDnsEvent, unmask: Option<CnameUnmask>) {
        self.dns_queries_seen = self.dns_queries_seen.saturating_add(1);
        for ip in &ev.resolved_ips {
            self.ip_to_domain
                .insert(canonical_ip(ip), (ev.domain.clone(), ev.timestamp));
        }
        if let Some(u) = unmask {
            for ip in &u.resolved_ips {
                self.ip_to_domain
                    .insert(canonical_ip(ip), (u.queried_domain.clone(), ev.timestamp));
            }
            if u.is_cloaked || !u.chain.is_empty() || u.tracker_name.is_some() {
                self.push_recent_cname(u.clone());
            }
            self.cname_cache.insert(u.queried_domain.clone(), u);
        }
        if let Some(pid) = ev.pid {
            let meta = self.resolver.resolve(pid, ev.timestamp);
            let app_key = meta
                .exe_path
                .as_ref()
                .map(|p| p.to_ascii_lowercase())
                .unwrap_or_else(|| meta.name.to_ascii_lowercase());
            let app = self.apps.entry(app_key.clone()).or_insert_with(|| {
                AppState::new(
                    app_key,
                    meta.name,
                    meta.exe_path,
                    meta.parent_name,
                    meta.signer,
                    ev.timestamp,
                )
            });
            app.pids.insert(pid);
            app.queried_domains.insert(ev.domain);
        }
    }

    fn ingest_sample(&mut self, mut s: RawConnectionSample) {
        s.remote_ip = canonical_ip(&s.remote_ip);
        // Ignore loopback noise (including Pane's own local UI server)
        if is_loopback_ip(&s.remote_ip) {
            return;
        }
        let meta = self.resolver.resolve(s.pid, s.timestamp);
        let app_key = meta
            .exe_path
            .as_ref()
            .map(|p| p.to_ascii_lowercase())
            .unwrap_or_else(|| meta.name.to_ascii_lowercase());

        let domain = self.ip_to_domain.get(&s.remote_ip).map(|(d, _)| d.clone());
        let cname_info = domain
            .as_ref()
            .and_then(|d| self.cname_cache.get(d))
            .cloned();

        let cname_target = cname_info.as_ref().and_then(|c| c.chain.last().cloned());
        let is_cloaked = cname_info.as_ref().map(|c| c.is_cloaked).unwrap_or(false);

        let ip_db = OfflineIpDb::shared();
        let attr = match cname_info
            .as_ref()
            .and_then(|c| c.tracker_name.clone().map(|v| (v, c)))
        {
            Some((vendor, c)) => crate::intel::ip_orgs::OrgAttribution {
                org: vendor,
                category: c
                    .tracker_category
                    .clone()
                    .unwrap_or_else(|| "Tracker".to_string()),
            },
            None => ip_db.lookup(&s.remote_ip, domain.as_deref()),
        };

        let tracker_note = cname_info
            .as_ref()
            .and_then(|c| c.plain_english.clone())
            .or_else(|| {
                domain
                    .as_deref()
                    .and_then(match_tracker)
                    .map(|sig| sig.description.to_string())
            });
        let plain_meaning = crate::intel::explain_endpoint(
            &attr.org,
            &attr.category,
            s.remote_port,
            &s.protocol,
            domain.as_deref(),
            cname_target.as_deref(),
            is_cloaked,
        );

        let today = crate::model::local_ymd(0);
        self.store
            .record_daily_bytes(&today, &app_key, s.sent_delta, s.recv_delta);

        let app = self.apps.entry(app_key.clone()).or_insert_with(|| {
            AppState::new(
                app_key.clone(),
                meta.name.clone(),
                meta.exe_path.clone(),
                meta.parent_name.clone(),
                meta.signer.clone(),
                s.timestamp,
            )
        });
        app.pids.insert(s.pid);
        merge_services(&mut app.services, &meta.services);
        app.last_seen = app.last_seen.max(s.timestamp);
        app.total_sent = app.total_sent.saturating_add(s.sent_delta);
        app.total_recv = app.total_recv.saturating_add(s.recv_delta);
        if s.is_new_connection {
            app.total_connections = app.total_connections.saturating_add(1);
        }
        app.record_bucket(s.timestamp, s.sent_delta, s.recv_delta, s.is_new_connection);

        let ep_key = format!("{}:{}:{}", s.protocol, s.remote_ip, s.remote_port);
        let ep = app
            .endpoints
            .entry(ep_key.clone())
            .or_insert_with(|| EndpointView {
                remote_ip: s.remote_ip.clone(),
                remote_port: s.remote_port,
                protocol: s.protocol.clone(),
                domain: domain.clone(),
                cname_target: cname_target.clone(),
                is_cname_cloaked: is_cloaked,
                org: attr.org.clone(),
                category: attr.category.clone(),
                sent_bytes: 0,
                recv_bytes: 0,
                connection_count: 0,
                first_seen: s.timestamp,
                last_seen: s.timestamp,
                state: s.state.clone(),
                tracker_note: tracker_note.clone(),
                plain_meaning: plain_meaning.clone(),
            });

        ep.last_seen = ep.last_seen.max(s.timestamp);
        ep.state = s.state.clone();
        ep.sent_bytes = ep.sent_bytes.saturating_add(s.sent_delta);
        ep.recv_bytes = ep.recv_bytes.saturating_add(s.recv_delta);
        if s.is_new_connection {
            ep.connection_count = ep.connection_count.saturating_add(1);
        }
        if ep.domain.is_none() && domain.is_some() {
            ep.domain = domain.clone();
            ep.plain_meaning = plain_meaning.clone();
        }
        if is_cloaked {
            ep.is_cname_cloaked = true;
            ep.cname_target = cname_target;
            ep.org = attr.org.clone();
            ep.category = attr.category.clone();
            ep.tracker_note = tracker_note;
            ep.plain_meaning = plain_meaning;
        }

        if s.is_new_connection {
            // For the history view: count it, and remember the company (named owners only).
            let org = (OfflineIpDb::is_public_ip(&s.remote_ip) && attr.org != "External Network")
                .then_some(attr.org.as_str());
            let name = app.name.clone();
            self.store
                .record_connection(&today, &app_key, &name, s.timestamp, org);
        }
        if s.is_new_connection {
            let times = app
                .beacon_times
                .entry(ep_key)
                .or_insert_with(|| VecDeque::with_capacity(32));
            if times.back().copied() != Some(s.timestamp) {
                times.push_back(s.timestamp);
                while times.len() > 30 {
                    times.pop_front();
                }
            }

            let log_entry = ConnectionLogEntry {
                ts: s.timestamp,
                app: meta.name,
                exe: meta.exe_path,
                remote_ip: s.remote_ip,
                remote_port: s.remote_port,
                domain,
                cname_cloaked: is_cloaked,
                org: attr.org,
            };
            self.store.append_connection(&log_entry);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flag(id: &str, sev: &str) -> crate::model::Anomaly {
        crate::model::Anomaly {
            id: id.into(),
            app_key: "k".into(),
            app_name: format!("{id}.exe"),
            kind: crate::model::AnomalyKind::NotSigned,
            title: "No digital signature".into(),
            detail: "d".into(),
            why: String::new(),
            shares: String::new(),
            action_advice: String::new(),
            severity: sev.into(),
            target: None,
            real_destination: None,
            first_seen: 0,
            last_seen: 0,
            dismissed: false,
        }
    }

    #[test]
    fn notifies_each_new_high_flag_once_grouped_and_rate_limited() {
        let mut n = NotifyState::default();
        let t0 = Instant::now();
        // Present during the quiet start: remembered, never notified.
        n.observe(&[flag("a", "high")], true, true);
        assert!(n.due(t0).is_none());
        // Medium flags never notify.
        n.observe(&[flag("a", "high"), flag("m", "medium")], false, true);
        assert!(n.due(t0).is_none());
        // A new high flag notifies once.
        n.observe(&[flag("a", "high"), flag("b", "high")], false, true);
        assert_eq!(n.due(t0).unwrap().0, "Pane: No digital signature");
        n.observe(&[flag("a", "high"), flag("b", "high")], false, true);
        assert!(n.due(t0 + Duration::from_secs(120)).is_none());
        // Two more within the minute wait, then go out together.
        n.observe(&[flag("c", "high"), flag("d", "high")], false, true);
        assert!(n.due(t0 + Duration::from_secs(30)).is_none());
        assert_eq!(
            n.due(t0 + Duration::from_secs(61)).unwrap().0,
            "Pane: 2 things to check"
        );
        // While off: recorded, not queued, and not replayed when switched back on.
        n.observe(&[flag("e", "high")], false, false);
        n.observe(&[flag("e", "high")], false, true);
        assert!(n.due(t0 + Duration::from_secs(300)).is_none());
    }

    fn sample(bytes_out: u64, bytes_in: u64, new: bool, ts: i64) -> RawConnectionSample {
        RawConnectionSample {
            pid: 10,
            protocol: "TCP".into(),
            local_port: 50000,
            remote_ip: "93.184.216.34".into(),
            remote_port: 443,
            state: "ACTIVE".into(),
            sent_delta: bytes_out,
            recv_delta: bytes_in,
            timestamp: ts,
            is_new_connection: new,
        }
    }

    #[test]
    fn coalesce_merges_per_flow() {
        let out = coalesce_samples(vec![
            sample(100, 0, true, 1),
            sample(50, 0, false, 2),
            sample(0, 1460, false, 3),
        ]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].sent_delta, 150);
        assert_eq!(out[0].recv_delta, 1460);
        assert!(out[0].is_new_connection);
        assert_eq!(out[0].timestamp, 3);
    }

    #[test]
    fn labels_are_clamped() {
        let l = clamp_label(format!("a\u{0}b\n{}", "x".repeat(500)));
        assert!(!l.contains('\0') && !l.contains('\n'));
        assert_eq!(l.chars().count(), 120);
    }
}
