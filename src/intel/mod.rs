pub mod ip_orgs;
pub mod trackers;

use crate::model::CnameUnmask;
use ip_orgs::OfflineIpDb;
use trackers::{is_infrastructure_cname, match_tracker, registrable_domain};

/// Plain-English explanation for EVERY outbound connection (100% offline — zero cloud calls).
/// Explains both what the connection is and what it does in clear, non-technical language.
pub fn explain_endpoint(
    org: &str,
    category: &str,
    remote_port: u16,
    protocol: &str,
    domain: Option<&str>,
    cname_target: Option<&str>,
    is_cname_cloaked: bool,
) -> String {
    if is_cname_cloaked {
        let (means, _) = category_guidance(category, true);
        let via = cname_target.unwrap_or("a third-party server");
        return format!(
            "Hidden behind a company-looking address (actually goes to {}). {}",
            via, means
        );
    }

    if let Some(d) = domain {
        if let Some(sig) = match_tracker(d) {
            let (means, _) = category_guidance(sig.category, false);
            return means;
        }
    }

    let transport = match (protocol, remote_port) {
        ("TCP", 443) => "Encrypted web connection",
        ("UDP", 443) => "Fast encrypted web connection",
        ("TCP", 80) => "Unencrypted web connection (visible on your Wi-Fi or ISP)",
        (_, 53) => "Unencrypted address lookup",
        (_, 853) => "Encrypted address lookup",
        ("TCP", 22) => "Encrypted remote terminal (SSH)",
        ("TCP", 993 | 465 | 587) => "Encrypted email connection",
        ("TCP", 3389) => "Windows Remote Desktop connection",
        _ => "Network connection",
    };

    let cat = category.to_ascii_lowercase();
    let org_low = org.to_ascii_lowercase();

    if cat == "local" {
        return "Internal connection staying inside this PC — nothing leaves your computer."
            .to_string();
    }
    if cat == "lan" {
        return format!(
            "{} to another device on your home or office Wi-Fi.",
            transport
        );
    }
    if cat.contains("dns") {
        return format!(
            "{} — translates website names into server addresses so apps know where to connect.",
            transport
        );
    }
    if cat.contains("vpn") {
        return format!(
            "{} — keeps your private VPN / mesh network tunnel connected.",
            transport
        );
    }
    if cat.contains("ai service") || org_low.contains("anthropic") {
        return format!(
            "{} — sends prompts and syncs sessions with {}'s AI servers.",
            transport, org
        );
    }
    if org_low.contains("github") {
        return format!(
            "{} — used for code repositories, software downloads, or app updates.",
            transport
        );
    }
    if org_low.contains("cloudflare")
        || org_low.contains("fastly")
        || org_low.contains("akamai")
        || cat.contains("cdn")
    {
        return format!(
            "{} — passes through a global delivery network that speeds up websites, APIs, and downloads.",
            transport
        );
    }
    if org_low.contains("microsoft") || org_low.contains("azure") {
        return format!(
            "{} — used for Windows services, security updates, or an app hosted on Microsoft's cloud.",
            transport
        );
    }
    if org_low.contains("google") {
        return format!(
            "{} — used for Google services, browser sync, or an app hosted on Google's cloud.",
            transport
        );
    }
    if org_low.contains("amazon") || org_low.contains("aws") {
        return format!(
            "{} — talks to a website or app backend hosted on Amazon's cloud servers.",
            transport
        );
    }
    if org_low.contains("oracle") || org_low.contains("digitalocean") || org_low.contains("hetzner")
    {
        return format!(
            "{} — talks to a website, API, or self-hosted server running on {}'s cloud.",
            transport, org
        );
    }
    if org_low.contains("apple") {
        return format!(
            "{} — used for Apple services such as iCloud, updates, or media.",
            transport
        );
    }
    if org_low.contains("meta") {
        return format!(
            "{} — talks to Meta servers (used by Facebook, Instagram, WhatsApp, or Meta tracking).",
            transport
        );
    }

    if let Some(d) = domain {
        format!(
            "{} to {} — loads data or syncs directly with this site.",
            transport, d
        )
    } else {
        format!(
            "{} to an unlisted external server (port {}). If you do not recognise the app using it, ask your AI agent to examine it.",
            transport, remote_port
        )
    }
}

/// Plain-English explanation of what a tracker category actually means for an everyday user
/// and what happens if they choose to block it.
fn category_guidance(category: &str, is_cloaked: bool) -> (String, String) {
    let cat = category.to_ascii_lowercase();
    if cat.contains("fraud") || cat.contains("fingerprint") {
        (
            "Quietly collects details that identify your computer (hardware, screen size, timezone, browser setup) and sometimes which pages or chats you open.".to_string(),
            "Blocking fraud trackers can sometimes trigger extra login checks — keep an eye on it, isolate this app, or ask your AI agent to examine what it is sending.".to_string(),
        )
    } else if cat.contains("session replay") {
        (
            "Records your clicks, scrolling, and on-screen interactions inside the app so the vendor can replay your session.".to_string(),
            "Generally safe to block if you do not want your on-screen actions recorded, or ask your AI agent to examine it.".to_string(),
        )
    } else if cat.contains("ad tracker") || cat.contains("marketing") || cat.contains("attribution")
    {
        (
            "Tracks your activity across sessions to profile interests or measure advertising campaigns.".to_string(),
            "Safe to block — apps almost never need advertising trackers to work properly.".to_string(),
        )
    } else if cat.contains("feature flag") || cat.contains("experiment") {
        (
            "Checks which product experiments or features are turned on for your device and reports back when you see them.".to_string(),
            "Usually normal app plumbing, though it may run before you sign in.".to_string(),
        )
    } else if cat.contains("crash") || cat.contains("rum") || cat.contains("telemetry") {
        (
            "Sends app error logs, performance stats, or basic computer specs (CPU, memory, app version) back to the developer.".to_string(),
            "Usually safe to turn off in the app's privacy or diagnostics settings.".to_string(),
        )
    } else if cat.contains("analytics") {
        (
            "Logs which screens you open and how you use the app to a third-party analytics company.".to_string(),
            "Generally safe to block without breaking the app.".to_string(),
        )
    } else if is_cloaked {
        (
            "Uses a company-looking web address so normal privacy blockers miss it, then quietly forwards traffic to a different company's servers.".to_string(),
            "Worth inspecting — if you do not recognise it, ask your AI agent to examine which app is calling it.".to_string(),
        )
    } else {
        (
            "Standard internet server or content network used to load app data or pages."
                .to_string(),
            "No action needed unless you do not recognise the program making the connection."
                .to_string(),
        )
    }
}

/// Evaluate a resolved DNS CNAME chain offline and decide whether it represents
/// CNAME cloaking (e.g., a third-party tracker/fraud vendor disguised under a first-party subdomain).
pub fn evaluate_cname_chain(
    queried_domain: &str,
    chain: Vec<String>,
    resolved_ips: Vec<String>,
    now: i64,
) -> CnameUnmask {
    let q_root = registrable_domain(queried_domain);
    let mut is_cloaked = false;
    let mut tracker_name: Option<String> = None;
    let mut tracker_category: Option<String> = None;
    let mut plain_english: Option<String> = None;
    let mut cloaked_hop: Option<String> = None;

    // Attribute every resolved IP offline (e.g. "34.54.194.141 (Google Cloud)")
    let ip_db = OfflineIpDb::shared();
    let resolved_hosts: Vec<String> = resolved_ips
        .iter()
        .map(|ip| {
            let attr = ip_db.lookup(ip, None);
            format!("{} ({})", ip, attr.org)
        })
        .collect();

    // Check direct tracker match on the queried domain itself first
    if let Some(sig) = match_tracker(queried_domain) {
        tracker_name = Some(sig.vendor.to_string());
        tracker_category = Some(sig.category.to_string());
        plain_english = Some(sig.description.to_string());
    }

    // Walk every CNAME hop
    for hop in &chain {
        let hop_root = registrable_domain(hop);
        let cross_domain = !hop_root.is_empty() && !q_root.is_empty() && hop_root != q_root;

        if let Some(sig) = match_tracker(hop) {
            tracker_name = Some(sig.vendor.to_string());
            tracker_category = Some(sig.category.to_string());
            if cross_domain {
                is_cloaked = true;
                cloaked_hop = Some(hop.clone());
                plain_english = Some(format!(
                    "{} is disguised under {} via DNS CNAME ({}) — {}",
                    sig.vendor, queried_domain, hop, sig.description
                ));
            } else {
                plain_english = Some(sig.description.to_string());
            }
            break;
        }

        // Heuristic: cross-domain CNAME to a non-CDN third party with tracker-like subdomain
        if cross_domain && !is_infrastructure_cname(hop) {
            let q_low = queried_domain.to_ascii_lowercase();
            let looks_like_tracking_alias = q_low.starts_with("s-cdn.")
                || q_low.starts_with("metrics.")
                || q_low.starts_with("telemetry.")
                || q_low.starts_with("analytics.")
                || q_low.starts_with("track.")
                || q_low.starts_with("beacon.")
                || q_low.starts_with("events.")
                || q_low.starts_with("fp.")
                || q_low.starts_with("smetrics.");
            if looks_like_tracking_alias {
                is_cloaked = true;
                cloaked_hop = Some(hop.clone());
                plain_english = Some(format!(
                    "{} aliases to a third-party domain ({}) outside {} (possible CNAME cloaking).",
                    queried_domain, hop, q_root
                ));
            }
        }
    }

    let (what_it_means, what_you_can_do) = if let Some(ref cat) = tracker_category {
        category_guidance(cat, is_cloaked)
    } else if is_cloaked {
        category_guidance("", true)
    } else if let Some(last_hop) = chain.last() {
        if is_infrastructure_cname(last_hop) {
            (
                format!(
                    "Normal CDN / cloud routing: {} uses {} to deliver traffic faster and handle load balancing — this is standard infrastructure, not a disguised tracker.",
                    queried_domain, last_hop
                ),
                "No action needed. Blocking a shared CDN alias will usually break the app or website.".to_string(),
            )
        } else {
            category_guidance("", false)
        }
    } else {
        category_guidance("", false)
    };

    let why_disguised = if is_cloaked {
        let vendor = tracker_name
            .as_deref()
            .or(cloaked_hop.as_deref())
            .unwrap_or("a third-party host");
        Some(format!(
            "By hiding {} behind a first-party subdomain ({}), the connection looks first-party to browsers and standard ad/tracker blockers — letting it bypass third-party cookie restrictions and hide where data actually goes.",
            vendor, queried_domain
        ))
    } else {
        None
    };

    CnameUnmask {
        queried_domain: queried_domain.to_string(),
        chain,
        resolved_ips,
        resolved_hosts,
        is_cloaked,
        tracker_name,
        tracker_category,
        plain_english,
        what_it_means,
        why_disguised,
        what_you_can_do,
        checked_at: now,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_sift_cname_cloaking() {
        let res = evaluate_cname_chain(
            "s-cdn.anthropic.com",
            vec!["b-0.hexagon-cdn.com".into()],
            vec!["34.54.194.141".into()],
            1000,
        );
        assert!(res.is_cloaked);
        assert_eq!(res.tracker_name.as_deref(), Some("Sift Science"));
        assert!(res.why_disguised.is_some());
        assert!(res.resolved_hosts[0].contains("Google Cloud"));
    }

    #[test]
    fn ignores_normal_cloudflare_cdn_cname() {
        let res = evaluate_cname_chain(
            "docs.example.com",
            vec!["docs.example.com.cdn.cloudflare.net".into()],
            vec!["104.16.1.1".into()],
            1000,
        );
        assert!(!res.is_cloaked);
        assert!(res.what_it_means.contains("Normal CDN"));
    }
}
