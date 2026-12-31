/// Curated 100% offline database of third-party trackers, fraud fingerprinters,
/// telemetry endpoints, and common CNAME-cloaking targets.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct TrackerSignature {
    pub suffix: &'static str,
    pub vendor: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub high_risk_if_cloaked: bool,
}

pub const TRACKER_SIGNATURES: &[TrackerSignature] = &[
    // Fraud & device fingerprinting (often CNAME-cloaked!)
    TrackerSignature {
        suffix: "hexagon-cdn.com",
        vendor: "Sift Science",
        category: "Fraud Fingerprinting",
        description: "Third-party fraud and device-fingerprinting beacon (commonly CNAME-cloaked under first-party subdomains).",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "siftscience.com",
        vendor: "Sift Science",
        category: "Fraud Fingerprinting",
        description: "Third-party fraud detection and device fingerprinting network.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "sift.com",
        vendor: "Sift Science",
        category: "Fraud Fingerprinting",
        description: "Third-party fraud and behavioral telemetry endpoint.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "fpjs.io",
        vendor: "FingerprintJS",
        category: "Device Fingerprinting",
        description: "Browser/device fingerprinting service frequently routed through custom subdomains.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "fpnpmcdn.net",
        vendor: "FingerprintJS",
        category: "Device Fingerprinting",
        description: "FingerprintJS agent script CDN.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "arkoselabs.com",
        vendor: "Arkose Labs",
        category: "Anti-Bot / Fingerprinting",
        description: "Bot-detection and device telemetry platform.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "datadome.co",
        vendor: "DataDome",
        category: "Anti-Bot / Fingerprinting",
        description: "Device and behavioral bot-mitigation telemetry.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "perimeterx.net",
        vendor: "HUMAN / PerimeterX",
        category: "Anti-Bot / Fingerprinting",
        description: "Behavioral and device fingerprinting script.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "iovation.com",
        vendor: "TransUnion / iovation",
        category: "Fraud Fingerprinting",
        description: "Device reputation and hardware fingerprinting tracker.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "threatmetrix.com",
        vendor: "LexisNexis ThreatMetrix",
        category: "Fraud Fingerprinting",
        description: "Deep device fingerprinting and session profiling service.",
        high_risk_if_cloaked: true,
    },
    // CNAME-cloaked ad / marketing trackers (AdGuard / NextDNS top CNAME offenders)
    TrackerSignature {
        suffix: "dnsdelegation.io",
        vendor: "Criteo",
        category: "Ad Tracker",
        description: "Criteo CNAME-cloaked ad tracking infrastructure.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "storetail.io",
        vendor: "Criteo / Storetail",
        category: "Ad Tracker",
        description: "CNAME-cloaked retail ad tracker.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "eulerian.net",
        vendor: "Eulerian",
        category: "Analytics / Ad Tracker",
        description: "CNAME-cloaked marketing attribution tracker.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "2o7.net",
        vendor: "Adobe Analytics",
        category: "Analytics",
        description: "Adobe Analytics first-party CNAME collection endpoint.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "omtrdc.net",
        vendor: "Adobe Experience Cloud",
        category: "Analytics",
        description: "Adobe Experience Cloud tracking endpoint (commonly CNAME-cloaked).",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "sc.omtrdc.net",
        vendor: "Adobe Analytics",
        category: "Analytics",
        description: "Adobe Analytics data collection host.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "pardot.com",
        vendor: "Salesforce Pardot",
        category: "Marketing Tracker",
        description: "Marketing tracking beacon frequently aliased under company domains.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "mktoresp.com",
        vendor: "Adobe Marketo",
        category: "Marketing Tracker",
        description: "Marketo tracking endpoint.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "actonsoftware.com",
        vendor: "Act-On",
        category: "Marketing Tracker",
        description: "Marketing automation beacon.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "at-o.net",
        vendor: "Piano / AT Internet",
        category: "Analytics",
        description: "CNAME-cloaked analytics collector.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "kameleoon.eu",
        vendor: "Kameleoon",
        category: "Experimentation / Tracker",
        description: "A/B testing and behavioral profiling endpoint.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "wt-eu02.net",
        vendor: "Mapp / Webtrekk",
        category: "Analytics",
        description: "CNAME-cloaked web analytics collector.",
        high_risk_if_cloaked: true,
    },
    // App telemetry, feature flags & crash analytics
    TrackerSignature {
        suffix: "statsigapi.net",
        vendor: "Statsig",
        category: "Feature Flags / Telemetry",
        description: "Feature-flag exposure and product telemetry logging.",
        high_risk_if_cloaked: false,
    },
    TrackerSignature {
        suffix: "featuregates.org",
        vendor: "Statsig",
        category: "Feature Flags / Telemetry",
        description: "Statsig feature gate evaluation and exposure telemetry.",
        high_risk_if_cloaked: false,
    },
    TrackerSignature {
        suffix: "sentry.io",
        vendor: "Sentry",
        category: "Crash & Telemetry",
        description: "Error tracking, performance tracing, and diagnostic telemetry.",
        high_risk_if_cloaked: false,
    },
    TrackerSignature {
        suffix: "segment.io",
        vendor: "Twilio Segment",
        category: "Behavioral Analytics",
        description: "User event tracking and analytics router.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "segment.com",
        vendor: "Twilio Segment",
        category: "Behavioral Analytics",
        description: "User event analytics pipeline.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "mixpanel.com",
        vendor: "Mixpanel",
        category: "Behavioral Analytics",
        description: "Product usage and behavioral analytics collector.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "amplitude.com",
        vendor: "Amplitude",
        category: "Behavioral Analytics",
        description: "User interaction and product analytics tracker.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "posthog.com",
        vendor: "PostHog",
        category: "Product Analytics",
        description: "Product analytics, session replay, and feature-flag telemetry.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "datadoghq.com",
        vendor: "Datadog",
        category: "Telemetry / RUM",
        description: "Real-user monitoring, logs, and diagnostic telemetry.",
        high_risk_if_cloaked: false,
    },
    TrackerSignature {
        suffix: "browser-intake-datadoghq.com",
        vendor: "Datadog RUM",
        category: "Telemetry / RUM",
        description: "Browser/Electron real-user session telemetry.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "launchdarkly.com",
        vendor: "LaunchDarkly",
        category: "Feature Flags",
        description: "Remote feature flag and rollout telemetry.",
        high_risk_if_cloaked: false,
    },
    TrackerSignature {
        suffix: "fullstory.com",
        vendor: "FullStory",
        category: "Session Replay",
        description: "Records user clicks, scrolls, and UI session replays.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "hotjar.com",
        vendor: "Hotjar",
        category: "Session Replay",
        description: "Heatmaps and user session recording tracker.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "intercom.io",
        vendor: "Intercom",
        category: "Support / Tracking",
        description: "In-app messaging and user activity tracking.",
        high_risk_if_cloaked: false,
    },
    TrackerSignature {
        suffix: "hs-analytics.net",
        vendor: "HubSpot",
        category: "Marketing Tracker",
        description: "HubSpot visitor tracking script.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "doubleclick.net",
        vendor: "Google Ads / DoubleClick",
        category: "Ad Tracker",
        description: "Advertising and cross-site conversion tracking.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "google-analytics.com",
        vendor: "Google Analytics",
        category: "Analytics",
        description: "Usage and visitor analytics beacon.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "googletagmanager.com",
        vendor: "Google Tag Manager",
        category: "Tag / Tracker Loader",
        description: "Loads third-party analytics and ad scripts.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "connect.facebook.net",
        vendor: "Meta Pixel",
        category: "Ad Tracker",
        description: "Meta behavioral ad tracking pixel.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "events.data.microsoft.com",
        vendor: "Microsoft Telemetry",
        category: "OS Telemetry",
        description: "Windows and Microsoft app diagnostic telemetry.",
        high_risk_if_cloaked: false,
    },
    TrackerSignature {
        suffix: "vortex.data.microsoft.com",
        vendor: "Microsoft Telemetry",
        category: "OS Telemetry",
        description: "Windows diagnostic event ingestion.",
        high_risk_if_cloaked: false,
    },
    TrackerSignature {
        suffix: "telemetry.microsoft.com",
        vendor: "Microsoft Telemetry",
        category: "OS Telemetry",
        description: "Microsoft product telemetry endpoint.",
        high_risk_if_cloaked: false,
    },
    TrackerSignature {
        suffix: "cloudflareinsights.com",
        vendor: "Cloudflare Web Analytics",
        category: "Analytics",
        description: "Lightweight page performance and visit beacon.",
        high_risk_if_cloaked: false,
    },
    TrackerSignature {
        suffix: "bugsnag.com",
        vendor: "Bugsnag",
        category: "Crash & Telemetry",
        description: "Crash reporting and diagnostic metadata.",
        high_risk_if_cloaked: false,
    },
    TrackerSignature {
        suffix: "appsflyer.com",
        vendor: "AppsFlyer",
        category: "Attribution Tracker",
        description: "Cross-app attribution and device analytics.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "branch.io",
        vendor: "Branch",
        category: "Attribution Tracker",
        description: "Deep-link attribution and device matching.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "braze.com",
        vendor: "Braze",
        category: "Marketing Telemetry",
        description: "Customer engagement and event tracking SDK.",
        high_risk_if_cloaked: true,
    },
    TrackerSignature {
        suffix: "byteoversea.com",
        vendor: "ByteDance / TikTok",
        category: "Telemetry",
        description: "ByteDance app telemetry and logging.",
        high_risk_if_cloaked: true,
    },
];

/// Legitimate shared infrastructure/CDNs that should NOT trigger "Disguised via CNAME"
/// solely because a domain CNAMEs to them.
pub const INFRASTRUCTURE_CNAME_SUFFIXES: &[&str] = &[
    "cloudflare.net",
    "cloudflare.com",
    "cloudflare.dns",
    "cdn.cloudflare.net",
    "cloudfront.net",
    "amazonaws.com",
    "awsglobalaccelerator.com",
    "akamaiedge.net",
    "akamaitechnologies.com",
    "edgekey.net",
    "edgesuite.net",
    "akadns.net",
    "fastly.net",
    "fastlylb.net",
    "azureedge.net",
    "azurefd.net",
    "trafficmanager.net",
    "cloudapp.net",
    "msedge.net",
    "windows.net",
    "googleusercontent.com",
    "ghs.googlehosted.com",
    "l.google.com",
    "1e100.net",
    "vercel-dns.com",
    "netlify.app",
    "github.io",
    "herokudns.com",
    "fly.dev",
    "pages.dev",
    "workers.dev",
    "r2.dev",
];

pub fn match_tracker(domain: &str) -> Option<&'static TrackerSignature> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    for sig in TRACKER_SIGNATURES {
        if d == sig.suffix || d.ends_with(&format!(".{}", sig.suffix)) {
            return Some(sig);
        }
    }
    None
}

pub fn is_infrastructure_cname(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    for suf in INFRASTRUCTURE_CNAME_SUFFIXES {
        if d == *suf || d.ends_with(&format!(".{}", suf)) {
            return true;
        }
    }
    false
}

/// Extract approximate registrable root domain (eTLD+1) offline for common public suffixes.
pub fn registrable_domain(host: &str) -> String {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let parts: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 2 {
        return clean;
    }
    let last2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    let multi_tlds = [
        "co.uk", "org.uk", "gov.uk", "co.in", "org.in", "gov.in", "net.in", "com.au", "net.au",
        "co.jp", "ne.jp", "com.br", "com.sg", "com.cn", "co.kr", "co.nz", "co.za", "com.mx",
        "com.tr", "com.hk",
    ];
    if multi_tlds.contains(&last2.as_str()) && parts.len() >= 3 {
        format!(
            "{}.{}.{}",
            parts[parts.len() - 3],
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        )
    } else {
        last2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_sift_hexagon_cdn() {
        let hit = match_tracker("b-0.hexagon-cdn.com").expect("should match Sift");
        assert_eq!(hit.vendor, "Sift Science");
        assert!(hit.high_risk_if_cloaked);
    }

    #[test]
    fn extracts_registrable_domains() {
        assert_eq!(registrable_domain("s-cdn.anthropic.com"), "anthropic.com");
        assert_eq!(registrable_domain("b-0.hexagon-cdn.com"), "hexagon-cdn.com");
        assert_eq!(registrable_domain("api.gov.in"), "api.gov.in");
    }
}
