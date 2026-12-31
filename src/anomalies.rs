use crate::intel::ip_orgs::OfflineIpDb;
use crate::model::{Anomaly, AnomalyKind, AppState, SignerStatus};
use std::collections::{HashMap, HashSet};

/// Evaluate plain-English anomalies across all observed apps.
/// Anything the user has marked "Looks fine" (`dismissed_ids`) stays suppressed.
pub fn evaluate_anomalies(
    apps: &HashMap<String, AppState>,
    dismissed_ids: &HashSet<String>,
    etw_dns_active: bool,
    started_unix: i64,
    now: i64,
) -> Vec<Anomaly> {
    let mut out = Vec::new();

    for app in apps.values() {
        let has_public_traffic = app
            .endpoints
            .values()
            .any(|ep| OfflineIpDb::is_public_ip(&ep.remote_ip));

        // 1. Unverified program making external network connections
        if has_public_traffic && matches!(app.signer, SignerStatus::Unsigned) {
            let id = format!("unsigned:{}", app.app_key);
            if !dismissed_ids.contains(&id) {
                let first_dest = app
                    .endpoints
                    .values()
                    .find(|e| OfflineIpDb::is_public_ip(&e.remote_ip))
                    .map(|e| {
                        format!(
                            "{} ({})",
                            e.domain.as_deref().unwrap_or(&e.remote_ip),
                            e.org
                        )
                    });
                out.push(Anomaly {
                    id,
                    app_key: app.app_key.clone(),
                    app_name: app.name.clone(),
                    kind: AnomalyKind::NotSigned,
                    title: "Unverified program (no digital signature)".to_string(),
                    detail: format!(
                        "{} is connecting to external servers without a verified publisher signature.",
                        app.name
                    ),
                    why: format!("No company digitally signed {}, so Windows cannot verify who made it.", app.name),
                    shares: if app.total_sent > 0 || app.total_recv > 0 {
                        format!(
                            "Sent {} and received {} across {} destination(s).",
                            human_bytes(app.total_sent),
                            human_bytes(app.total_recv),
                            app.endpoints.len()
                        )
                    } else {
                        format!(
                            "Connected to {} destination(s) so far.",
                            app.endpoints.len()
                        )
                    },
                    action_advice: "If you do not recognise this program, or did not install it, block it and ask your AI agent to examine it and/or uninstall it.".to_string(),
                    severity: "high".to_string(),
                    target: app.exe_path.clone(),
                    real_destination: first_dest,
                    first_seen: app.first_seen,
                    last_seen: now,
                    dismissed: false,
                });
            }
        }

        // 1b. A signature is present but does not hold up (tampered, expired, distrusted).
        if let SignerStatus::Invalid { reason } = &app.signer {
            let id = format!("bad-signature:{}", app.app_key);
            if !dismissed_ids.contains(&id) {
                out.push(Anomaly {
                    id,
                    app_key: app.app_key.clone(),
                    app_name: app.name.clone(),
                    kind: AnomalyKind::BrokenSignature,
                    title: "Digital signature does not check out".to_string(),
                    detail: format!(
                        "{} carries a digital signature, but Windows could not confirm it ({}).",
                        app.name, reason
                    ),
                    why: "A broken signature can mean the file was changed after it was signed, its certificate expired without a timestamp, or it was signed by someone Windows does not trust. Genuine software rarely looks like this.".to_string(),
                    shares: format!("Connected to {} destination(s) so far.", app.endpoints.len()),
                    action_advice: "Treat it like an unknown program: if you did not install it on purpose, block it and ask your AI agent to examine the file.".to_string(),
                    severity: "high".to_string(),
                    target: app.exe_path.clone(),
                    real_destination: None,
                    first_seen: app.first_seen,
                    last_seen: now,
                    dismissed: false,
                });
            }
        }

        // 2. Upload-heavy anomaly ("Sending far more data than it receives")
        if has_public_traffic
            && app.total_sent >= 128 * 1024
            && app.total_sent > app.total_recv.saturating_mul(5).max(1)
        {
            let id = format!("upload-spike:{}", app.app_key);
            if !dismissed_ids.contains(&id) {
                out.push(Anomaly {
                    id,
                    app_key: app.app_key.clone(),
                    app_name: app.name.clone(),
                    kind: AnomalyKind::SentFarMoreThanGot,
                    title: "Sending far more data than it receives".to_string(),
                    detail: format!(
                        "{} uploaded {} while downloading only {}.",
                        app.name,
                        human_bytes(app.total_sent),
                        human_bytes(app.total_recv)
                    ),
                    why: "Most everyday apps download more than they upload unless you are actively backing up files or sharing video.".to_string(),
                    shares: format!(
                        "{} sent out versus only {} received back.",
                        human_bytes(app.total_sent),
                        human_bytes(app.total_recv)
                    ),
                    action_advice: "If you are not backing up or uploading files in this app — or did not install it — block it for 15 minutes and ask your AI agent to examine it and/or uninstall it.".to_string(),
                    severity: "medium".to_string(),
                    target: None,
                    real_destination: None,
                    first_seen: app.first_seen,
                    last_seen: now,
                    dismissed: false,
                });
            }
        }

        // 3. Per-endpoint checks: Hidden third-party tracker (CNAME cloaking) & Direct IP without DNS
        let mut direct_ip_count = 0usize;
        let mut sample_direct_ip: Option<String> = None;

        for ep in app.endpoints.values() {
            if ep.is_cname_cloaked {
                let target_dom = ep.domain.clone().unwrap_or_else(|| ep.remote_ip.clone());
                let id = format!("cname:{}:{}", app.app_key, target_dom);
                if !dismissed_ids.contains(&id) {
                    let via = ep.cname_target.as_deref().unwrap_or("a third-party server");
                    let is_fraud = ep.category.to_ascii_lowercase().contains("fraud")
                        || ep.category.to_ascii_lowercase().contains("fingerprint");
                    out.push(Anomaly {
                        id,
                        app_key: app.app_key.clone(),
                        app_name: app.name.clone(),
                        kind: AnomalyKind::DisguisedViaCname,
                        title: format!("Hidden third-party tracker ({})", ep.org),
                        detail: format!(
                            "{} is quietly sending details about your PC to {} while using an address that looks like its own ({}).",
                            app.name, ep.org, target_dom
                        ),
                        why: format!(
                            "It uses a company-looking web address ({}) so normal privacy blockers miss it, then quietly forwards traffic to {} ({}).",
                            target_dom, ep.org, via
                        ),
                        shares: if is_fraud {
                            "Details that identify your computer (hardware, screen, timezone, browser setup) and sometimes which pages or chats you open.".to_string()
                        } else {
                            ep.plain_meaning.clone()
                        },
                        action_advice: if is_fraud {
                            "Blocking fraud trackers can sometimes trigger extra login checks — keep an eye on it, isolate this app, or ask your AI agent to examine what it is sending.".to_string()
                        } else {
                            "Safe to block if you prefer not to be tracked, or ask your AI agent to examine it.".to_string()
                        },
                        severity: "high".to_string(),
                        target: Some(target_dom),
                        real_destination: Some(format!("{} (via {})", ep.org, via)),
                        first_seen: ep.first_seen,
                        last_seen: ep.last_seen,
                        dismissed: false,
                    });
                }
            }

            // Only flag "Direct IP without DNS" when live DNS ETW is active and the connection
            // started after Pane booted, excluding DNS/DoH resolvers and PID 0 TIME_WAIT orphans.
            let is_dns_resolver = ep.category == "DNS" || ep.category == "VPN";
            if etw_dns_active
                && app.name != "System Idle"
                && !is_dns_resolver
                && ep.first_seen > started_unix + 5
                && ep.domain.is_none()
                && OfflineIpDb::is_public_ip(&ep.remote_ip)
                && ep.remote_port != 53
                && ep.remote_port != 853
                && ep.protocol == "TCP"
            {
                direct_ip_count += 1;
                if sample_direct_ip.is_none() {
                    sample_direct_ip =
                        Some(format!("{}:{} ({})", ep.remote_ip, ep.remote_port, ep.org));
                }
            }
        }

        if direct_ip_count > 0 {
            let sample = sample_direct_ip.unwrap_or_default();
            let id = format!("direct-ip:{}", app.app_key);
            if !dismissed_ids.contains(&id) {
                out.push(Anomaly {
                    id,
                    app_key: app.app_key.clone(),
                    app_name: app.name.clone(),
                    kind: AnomalyKind::DirectIpWithoutDns,
                    title: "Connecting directly by number (skipping normal lookup)".to_string(),
                    detail: format!(
                        "{} opened {} connection(s) directly to raw internet numbers without looking up a website name (e.g. {}).",
                        app.name, direct_ip_count, sample
                    ),
                    why: "Browsers with built-in private DNS do this normally, and so do background apps trying to bypass system DNS filters.".to_string(),
                    shares: format!("{} direct connection(s), including {}.", direct_ip_count, sample),
                    action_advice: "Normal for browsers using private DNS. If you do not recognise this program, or did not install it, ask your AI agent to examine it and/or uninstall it.".to_string(),
                    severity: "info".to_string(),
                    target: Some(sample),
                    real_destination: None,
                    first_seen: app.first_seen,
                    last_seen: now,
                    dismissed: false,
                });
            }
        }

        // 4. Periodic beaconing ("Checks in on a strict repeating timer")
        for (ep_key, times) in &app.beacon_times {
            if let Some((mean_secs, cv)) = detect_fixed_schedule(times.iter().copied()) {
                let id = format!("beacon:{}:{}", app.app_key, ep_key);
                if !dismissed_ids.contains(&id) {
                    let display_target = app
                        .endpoints
                        .get(ep_key)
                        .and_then(|e| e.domain.clone())
                        .unwrap_or_else(|| ep_key.clone());
                    let org_label = app.endpoints.get(ep_key).map(|e| e.org.clone());
                    out.push(Anomaly {
                        id,
                        app_key: app.app_key.clone(),
                        app_name: app.name.clone(),
                        kind: AnomalyKind::FixedScheduleBeacon,
                        title: "Checks in on a strict repeating timer".to_string(),
                        detail: format!(
                            "{} contacts {} roughly every {:.0} seconds on a steady schedule.",
                            app.name, display_target, mean_secs
                        ),
                        why: format!(
                            "It reconnects like clockwork every {:.0}s (variance {:.0}%). Sync and auto-update tools do this, and so do hidden background programs waiting for instructions.",
                            mean_secs,
                            cv * 100.0
                        ),
                        shares: format!(
                            "Repeated check-ins to {} ({} sent / {} received).",
                            display_target,
                            human_bytes(app.total_sent),
                            human_bytes(app.total_recv)
                        ),
                        action_advice: "If you do not recognise this program, or did not install it, block it and ask your AI agent to examine it and/or uninstall it.".to_string(),
                        severity: "medium".to_string(),
                        target: Some(display_target),
                        real_destination: org_label,
                        first_seen: *times.front().unwrap_or(&now),
                        last_seen: *times.back().unwrap_or(&now),
                        dismissed: false,
                    });
                }
            }
        }
    }

    // Sort highest severity first, then newest
    out.sort_by(|a, b| {
        sev_rank(&a.severity)
            .cmp(&sev_rank(&b.severity))
            .then_with(|| b.last_seen.cmp(&a.last_seen))
    });
    out
}

fn sev_rank(s: &str) -> u8 {
    match s {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    }
}

/// Detect regular periodic beaconing from connection timestamps.
/// Returns `Some((mean_interval_secs, coeff_of_variation))` when >= 5 timestamps
/// produce >= 4 intervals in [5s, 600s] with CV <= 0.18.
pub fn detect_fixed_schedule<I: IntoIterator<Item = i64>>(timestamps: I) -> Option<(f64, f64)> {
    let ts: Vec<i64> = timestamps.into_iter().collect();
    if ts.len() < 5 {
        return None;
    }
    let mut intervals = Vec::new();
    for win in ts.windows(2) {
        let dt = win[1] - win[0];
        if (5..=600).contains(&dt) {
            intervals.push(dt as f64);
        }
    }
    if intervals.len() < 4 {
        return None;
    }
    let n = intervals.len() as f64;
    let mean = intervals.iter().sum::<f64>() / n;
    if mean < 5.0 {
        return None;
    }
    let var = intervals.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
    let std_dev = var.sqrt();
    let cv = std_dev / mean;
    if cv <= 0.18 {
        Some((mean, cv))
    } else {
        None
    }
}

pub fn human_bytes(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let bf = b as f64;
    if bf >= GB {
        format!("{:.2} GB", bf / GB)
    } else if bf >= MB {
        format!("{:.1} MB", bf / MB)
    } else if bf >= KB {
        format!("{:.1} KB", bf / KB)
    } else {
        format!("{} B", b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_regular_beacon_intervals() {
        let hits = vec![1000, 1030, 1061, 1090, 1120, 1151];
        let res = detect_fixed_schedule(hits).expect("should detect ~30s beacon");
        assert!((res.0 - 30.2).abs() < 1.0);
        assert!(res.1 < 0.05);
    }

    #[test]
    fn ignores_irregular_human_browsing() {
        let hits = vec![1000, 1007, 1055, 1063, 1210, 1218];
        assert!(detect_fixed_schedule(hits).is_none());
    }
}
