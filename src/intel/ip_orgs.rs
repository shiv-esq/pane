use ipnet::IpNet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone)]
pub struct OrgAttribution {
    pub org: String,
    pub category: String,
}

/// Longest-prefix-match index over CIDR ranges.
///
/// One hash map per prefix length that actually occurs, longest first. A lookup masks the
/// address to each length and probes that map, so it costs at most (number of distinct
/// prefix lengths) hash lookups (in practice a handful) instead of a scan over every
/// range. That matters for a user-supplied `ip-ranges.csv` with hundreds of thousands of rows.
#[derive(Default)]
struct PrefixIndex {
    /// (prefix length, network bits -> index into `labels`), sorted by length, longest first.
    v4: Vec<(u8, HashMap<u32, usize>)>,
    v6: Vec<(u8, HashMap<u128, usize>)>,
    labels: Vec<(String, String)>,
}

fn mask_v4(bits: u32, len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        bits & (u32::MAX << (32 - len as u32))
    }
}

fn mask_v6(bits: u128, len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        bits & (u128::MAX << (128 - len as u32))
    }
}

impl PrefixIndex {
    /// Adds a range. If the same network was already added, the first one wins.
    fn insert(&mut self, net: IpNet, org: String, category: String) {
        let idx = self.labels.len();
        let added = match net {
            IpNet::V4(n) => {
                let len = n.prefix_len();
                let key = mask_v4(u32::from(n.addr()), len);
                let map = match self.v4.iter().position(|(l, _)| *l == len) {
                    Some(i) => &mut self.v4[i].1,
                    None => {
                        self.v4.push((len, HashMap::new()));
                        self.v4.sort_by_key(|e| std::cmp::Reverse(e.0));
                        let i = self.v4.iter().position(|(l, _)| *l == len).unwrap_or(0);
                        &mut self.v4[i].1
                    }
                };
                match map.entry(key) {
                    std::collections::hash_map::Entry::Vacant(v) => {
                        v.insert(idx);
                        true
                    }
                    std::collections::hash_map::Entry::Occupied(_) => false,
                }
            }
            IpNet::V6(n) => {
                let len = n.prefix_len();
                let key = mask_v6(u128::from(n.addr()), len);
                let map = match self.v6.iter().position(|(l, _)| *l == len) {
                    Some(i) => &mut self.v6[i].1,
                    None => {
                        self.v6.push((len, HashMap::new()));
                        self.v6.sort_by_key(|e| std::cmp::Reverse(e.0));
                        let i = self.v6.iter().position(|(l, _)| *l == len).unwrap_or(0);
                        &mut self.v6[i].1
                    }
                };
                match map.entry(key) {
                    std::collections::hash_map::Entry::Vacant(v) => {
                        v.insert(idx);
                        true
                    }
                    std::collections::hash_map::Entry::Occupied(_) => false,
                }
            }
        };
        if added {
            self.labels.push((org, category));
        }
    }

    fn get(&self, ip: IpAddr) -> Option<&(String, String)> {
        match ip {
            IpAddr::V4(a) => {
                let bits = u32::from(a);
                self.v4
                    .iter()
                    .find_map(|(len, m)| m.get(&mask_v4(bits, *len)))
                    .and_then(|&i| self.labels.get(i))
            }
            IpAddr::V6(a) => {
                let bits = u128::from(a);
                self.v6
                    .iter()
                    .find_map(|(len, m)| m.get(&mask_v6(bits, *len)))
                    .and_then(|&i| self.labels.get(i))
            }
        }
    }

    fn len(&self) -> usize {
        self.labels.len()
    }
}

/// Embedded offline IP-to-Org database (zero online lookups).
/// Users can also drop an optional offline CSV (`ip-ranges.csv`: `cidr,org,category`)
/// into Pane's data directory (`%LOCALAPPDATA%\Pane\`, or `%ProgramData%\Pane\` when run as
/// Administrator) to extend coverage offline. Custom ranges win over built-in ones.
pub struct OfflineIpDb {
    entries: PrefixIndex,
    custom: PrefixIndex,
}

impl OfflineIpDb {
    pub fn new() -> Self {
        let raw: &[(&str, &str, &str)] = &[
            // Loopback / LAN / Link-Local
            ("127.0.0.0/8", "This PC (Loopback)", "Local"),
            ("::1/128", "This PC (Loopback)", "Local"),
            ("10.0.0.0/8", "Local Network (Private)", "LAN"),
            ("172.16.0.0/12", "Local Network (Private)", "LAN"),
            ("192.168.0.0/16", "Local Network (Private)", "LAN"),
            ("169.254.0.0/16", "Link-Local", "LAN"),
            ("fe80::/10", "Link-Local IPv6", "LAN"),
            ("fc00::/7", "Local Network IPv6", "LAN"),
            ("224.0.0.0/4", "Multicast (LAN Discovery)", "LAN"),
            ("ff00::/8", "Multicast IPv6", "LAN"),
            // Cloudflare
            ("1.1.1.0/24", "Cloudflare DNS", "CDN / DNS"),
            ("1.0.0.0/24", "Cloudflare DNS", "CDN / DNS"),
            ("104.16.0.0/12", "Cloudflare", "CDN / Proxy"),
            ("172.64.0.0/13", "Cloudflare", "CDN / Proxy"),
            ("162.158.0.0/15", "Cloudflare", "CDN / Proxy"),
            ("188.114.96.0/20", "Cloudflare", "CDN / Proxy"),
            ("198.41.128.0/17", "Cloudflare", "CDN / Proxy"),
            ("2606:4700::/32", "Cloudflare", "CDN / Proxy"),
            // Google / Google Cloud / YouTube
            ("8.8.8.0/24", "Google Public DNS", "DNS"),
            ("8.8.4.0/24", "Google Public DNS", "DNS"),
            ("94.140.14.0/24", "AdGuard DNS", "DNS"),
            ("94.140.15.0/24", "AdGuard DNS", "DNS"),
            ("2a10:50c0::/32", "AdGuard DNS", "DNS"),
            ("9.9.9.0/24", "Quad9 DNS", "DNS"),
            ("45.90.28.0/24", "NextDNS", "DNS"),
            ("45.90.30.0/24", "NextDNS", "DNS"),
            ("34.0.0.0/9", "Google Cloud", "Cloud"),
            ("35.184.0.0/13", "Google Cloud", "Cloud"),
            ("35.192.0.0/12", "Google Cloud", "Cloud"),
            ("35.208.0.0/12", "Google Cloud", "Cloud"),
            ("35.224.0.0/12", "Google Cloud", "Cloud"),
            ("35.240.0.0/13", "Google Cloud", "Cloud"),
            ("142.250.0.0/15", "Google", "Cloud / Services"),
            ("172.217.0.0/16", "Google", "Cloud / Services"),
            ("172.253.0.0/16", "Google", "Cloud / Services"),
            ("216.58.192.0/19", "Google", "Cloud / Services"),
            ("216.239.32.0/19", "Google", "Cloud / Services"),
            ("2001:4860::/32", "Google", "Cloud / Services"),
            ("2607:f8b0::/32", "Google", "Cloud / Services"),
            ("2404:6800::/32", "Google", "Cloud / Services"),
            ("2606:b740::/32", "Tailscale / Control", "VPN"),
            // Anthropic (direct & GCP/Cloudflare)
            ("160.79.104.0/21", "Anthropic", "AI Service"),
            ("2607:6bc0::/48", "Anthropic", "AI Service"),
            // Microsoft / Azure / GitHub
            ("13.64.0.0/11", "Microsoft Azure", "Cloud"),
            ("13.96.0.0/13", "Microsoft Azure", "Cloud"),
            ("13.104.0.0/14", "Microsoft", "Cloud / OS"),
            ("20.0.0.0/11", "Microsoft Azure", "Cloud"),
            ("20.32.0.0/11", "Microsoft Azure", "Cloud"),
            ("20.64.0.0/10", "Microsoft Azure", "Cloud"),
            ("20.128.0.0/10", "Microsoft Azure", "Cloud"),
            ("20.192.0.0/10", "Microsoft Azure", "Cloud"),
            ("40.64.0.0/10", "Microsoft Azure", "Cloud"),
            ("52.96.0.0/12", "Microsoft 365 / Azure", "Cloud / OS"),
            ("52.112.0.0/14", "Microsoft Teams / Azure", "Cloud / OS"),
            ("52.160.0.0/11", "Microsoft Azure", "Cloud"),
            ("140.82.112.0/20", "GitHub", "Developer"),
            ("185.199.108.0/22", "GitHub Pages / CDN", "Developer"),
            ("204.79.197.0/24", "Microsoft Edge / Bing", "OS / Search"),
            ("2603:1000::/24", "Microsoft Azure", "Cloud"),
            ("2620:1ec::/36", "Microsoft", "Cloud / OS"),
            // Amazon AWS
            ("3.0.0.0/9", "Amazon AWS", "Cloud"),
            ("15.197.0.0/16", "Amazon AWS", "Cloud"),
            ("18.32.0.0/11", "Amazon CloudFront", "CDN"),
            ("18.64.0.0/10", "Amazon AWS", "Cloud"),
            ("18.128.0.0/9", "Amazon AWS", "Cloud"),
            ("34.192.0.0/10", "Amazon AWS", "Cloud"),
            ("52.0.0.0/11", "Amazon AWS", "Cloud"),
            ("52.32.0.0/11", "Amazon AWS", "Cloud"),
            ("52.64.0.0/12", "Amazon AWS", "Cloud"),
            ("54.64.0.0/11", "Amazon AWS", "Cloud"),
            ("54.144.0.0/12", "Amazon AWS", "Cloud"),
            ("54.160.0.0/11", "Amazon AWS", "Cloud"),
            ("54.192.0.0/10", "Amazon CloudFront / AWS", "CDN"),
            ("99.84.0.0/16", "Amazon CloudFront", "CDN"),
            ("2600:9000::/28", "Amazon CloudFront", "CDN"),
            // Fastly & Akamai
            ("151.101.0.0/16", "Fastly", "CDN"),
            ("199.232.0.0/16", "Fastly", "CDN"),
            ("2a04:4e42::/32", "Fastly", "CDN"),
            ("23.0.0.0/12", "Akamai", "CDN"),
            ("23.32.0.0/11", "Akamai", "CDN"),
            ("23.64.0.0/14", "Akamai", "CDN"),
            ("23.192.0.0/11", "Akamai", "CDN"),
            ("104.64.0.0/10", "Akamai", "CDN"),
            ("2600:1400::/24", "Akamai", "CDN"),
            ("2a02:26f0::/32", "Akamai", "CDN"),
            // Apple / Meta / Oracle / DigitalOcean / Hetzner
            ("17.0.0.0/8", "Apple", "Platform"),
            ("2620:149::/32", "Apple", "Platform"),
            ("31.13.24.0/21", "Meta", "Social / Ads"),
            ("31.13.64.0/18", "Meta", "Social / Ads"),
            ("157.240.0.0/16", "Meta", "Social / Ads"),
            ("2a03:2880::/32", "Meta", "Social / Ads"),
            ("129.146.0.0/16", "Oracle Cloud", "Cloud"),
            ("132.145.0.0/16", "Oracle Cloud", "Cloud"),
            ("140.238.0.0/16", "Oracle Cloud", "Cloud"),
            ("144.24.0.0/16", "Oracle Cloud", "Cloud"),
            ("152.67.0.0/16", "Oracle Cloud", "Cloud"),
            ("104.131.0.0/16", "DigitalOcean", "Cloud"),
            ("138.68.0.0/16", "DigitalOcean", "Cloud"),
            ("159.89.0.0/16", "DigitalOcean", "Cloud"),
            ("164.90.0.0/16", "DigitalOcean", "Cloud"),
            ("65.21.0.0/16", "Hetzner", "Hosting"),
            ("95.216.0.0/16", "Hetzner", "Hosting"),
            ("135.181.0.0/16", "Hetzner", "Hosting"),
            ("2a01:4f8::/32", "Hetzner", "Hosting"),
            ("2a01:4f9::/32", "Hetzner", "Hosting"),
            ("2400:cb00::/32", "Cloudflare", "CDN / Proxy"),
            ("2803:f800::/32", "Cloudflare", "CDN / Proxy"),
            ("2600:1f10::/28", "Amazon AWS", "Cloud"),
            ("2600:1f18::/28", "Amazon AWS", "Cloud"),
            // Tailscale / CGNAT
            ("100.64.0.0/10", "Carrier / Tailscale VPN", "VPN / CGNAT"),
        ];

        let mut entries = PrefixIndex::default();
        for (cidr, org, cat) in raw {
            if let Ok(net) = IpNet::from_str(cidr) {
                entries.insert(net.trunc(), org.to_string(), cat.to_string());
            }
        }

        let mut db = Self {
            entries,
            custom: PrefixIndex::default(),
        };
        db.load_optional_csv();
        db
    }

    /// One process-wide copy. Building the database (and reading the optional CSV from disk)
    /// used to happen on every CNAME evaluation; now it happens once.
    pub fn shared() -> &'static OfflineIpDb {
        static DB: std::sync::OnceLock<OfflineIpDb> = std::sync::OnceLock::new();
        DB.get_or_init(OfflineIpDb::new)
    }

    /// Loads `ip-ranges.csv` from Pane's data directory (the same directory the store uses:
    /// `%ProgramData%\Pane` when elevated, `%LOCALAPPDATA%\Pane` otherwise). The read is
    /// size-capped and refuses links/reparse points.
    fn load_optional_csv(&mut self) {
        const MAX_CUSTOM_RANGES: usize = 1_000_000;
        let path = crate::store::data_dir().join("ip-ranges.csv");
        let Ok(text) = crate::store::read_capped(&path, crate::store::MAX_CSV_BYTES) else {
            return;
        };
        for line in text.lines() {
            if self.custom.len() >= MAX_CUSTOM_RANGES {
                break;
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.splitn(3, ',');
            if let (Some(cidr), Some(org)) = (parts.next(), parts.next()) {
                let cat = parts.next().unwrap_or("External").trim();
                if let Ok(net) = IpNet::from_str(cidr.trim()) {
                    let org: String = org.trim().chars().take(128).collect();
                    let cat: String = cat.chars().take(64).collect();
                    self.custom.insert(net.trunc(), org, cat);
                }
            }
        }
    }

    pub fn lookup(&self, ip_str: &str, domain: Option<&str>) -> OrgAttribution {
        // First check if domain maps to a known tracker or major service
        if let Some(d) = domain {
            if let Some(sig) = super::trackers::match_tracker(d) {
                return OrgAttribution {
                    org: sig.vendor.to_string(),
                    category: sig.category.to_string(),
                };
            }
        }

        if let Ok(ip) = IpAddr::from_str(ip_str) {
            if let Some((org, cat)) = self.custom.get(ip).or_else(|| self.entries.get(ip)) {
                return OrgAttribution {
                    org: org.clone(),
                    category: cat.clone(),
                };
            }
        }

        if let Some(d) = domain {
            let root = super::trackers::registrable_domain(d);
            if !root.is_empty() {
                return OrgAttribution {
                    org: root,
                    category: "External".to_string(),
                };
            }
        }

        OrgAttribution {
            org: "External Network".to_string(),
            category: "External".to_string(),
        }
    }

    pub fn is_public_ip(ip_str: &str) -> bool {
        match IpAddr::from_str(ip_str) {
            Ok(IpAddr::V4(v4)) => {
                !(v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_unspecified()
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64))
            }
            Ok(IpAddr::V6(v6)) => {
                !(v6.is_loopback()
                    || v6.is_multicast()
                    || v6.is_unspecified()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80)
            }
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idx(ranges: &[(&str, &str)]) -> PrefixIndex {
        let mut p = PrefixIndex::default();
        for (c, o) in ranges {
            p.insert(
                IpNet::from_str(c).unwrap().trunc(),
                o.to_string(),
                "x".into(),
            );
        }
        p
    }

    fn org(p: &PrefixIndex, ip: &str) -> Option<String> {
        p.get(ip.parse().unwrap()).map(|(o, _)| o.clone())
    }

    #[test]
    fn longest_prefix_wins_regardless_of_insert_order() {
        let p = idx(&[
            ("10.0.0.0/8", "wide"),
            ("10.1.2.0/24", "narrow"),
            ("0.0.0.0/0", "any"),
        ]);
        assert_eq!(org(&p, "10.1.2.3").as_deref(), Some("narrow"));
        assert_eq!(org(&p, "10.9.9.9").as_deref(), Some("wide"));
        assert_eq!(org(&p, "8.8.8.8").as_deref(), Some("any"));
    }

    #[test]
    fn v6_and_unaligned_input_are_handled() {
        // "2606:4700::1/32" is not aligned; trunc() makes it 2606:4700::/32.
        let p = idx(&[
            ("2606:4700::1/32", "cf"),
            ("2606:4700:10::/48", "cf-narrow"),
        ]);
        assert_eq!(org(&p, "2606:4700:10::5").as_deref(), Some("cf-narrow"));
        assert_eq!(org(&p, "2606:4700:ffff::5").as_deref(), Some("cf"));
        assert_eq!(org(&p, "2001:db8::1"), None);
    }

    #[test]
    fn first_duplicate_wins() {
        let p = idx(&[("1.2.3.0/24", "first"), ("1.2.3.0/24", "second")]);
        assert_eq!(org(&p, "1.2.3.4").as_deref(), Some("first"));
        assert_eq!(p.len(), 1);
    }

    #[test]
    fn large_table_lookup_is_fast() {
        let mut p = PrefixIndex::default();
        for i in 0..200_000u32 {
            let net = IpNet::V4(ipnet::Ipv4Net::new((i << 8).into(), 24).unwrap());
            p.insert(net, format!("org{i}"), "c".into());
        }
        let t = std::time::Instant::now();
        for i in 0..100_000u32 {
            assert!(p.get(std::net::IpAddr::V4(((i << 8) | 7).into())).is_some());
        }
        // A linear scan would take minutes here; the index takes milliseconds.
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn builtin_db_still_attributes() {
        let db = OfflineIpDb::new();
        assert_eq!(db.lookup("1.1.1.1", None).org, "Cloudflare DNS");
        assert_eq!(db.lookup("104.16.5.5", None).org, "Cloudflare");
    }
}
