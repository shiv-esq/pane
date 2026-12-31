mod anomalies;
mod engine;
mod http;
mod intel;
mod mcp;
mod model;
mod server;
mod store;
mod win;

use anomalies::human_bytes;
use clap::{Parser, Subcommand};
use engine::{EngineOptions, PaneEngine};
use model::SignerStatus;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "pane",
    version,
    about = "Every connection your Windows PC makes — transparent, local-first outbound network monitor with live CNAME unmasking, plain-English anomaly flags, fail-open WFP blocking, and a read-only MCP server."
)]
struct Cli {
    /// Local port for the embedded UI (always bound to 127.0.0.1 only)
    #[arg(long, default_value_t = 47391)]
    port: u16,

    /// Do not automatically open the browser when launching the UI
    #[arg(long)]
    no_open: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Print live overview of active apps, mode, CNAME cloaks, and anomalies
    Status {
        #[arg(long)]
        json: bool,
    },
    /// List every app currently making outbound connections
    Apps {
        #[arg(long)]
        json: bool,
    },
    /// List plain-English anomalies detected on this machine
    Anomalies {
        #[arg(long)]
        json: bool,
    },
    /// Live CNAME-cloaking and tracker attribution check for any domain (e.g. s-cdn.anthropic.com)
    Check {
        /// Domain name to inspect
        domain: String,
        #[arg(long)]
        json: bool,
    },
    /// Run the read-only Model Context Protocol (MCP) server over stdio for AI agents
    Mcp {
        /// Let `pane_check_domain` send live DNS queries. By default it answers only from
        /// Pane's own tables and the Windows DNS cache, so an agent cannot make this PC
        /// look up arbitrary names.
        #[arg(long)]
        allow_live_dns: bool,
    },
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Check { domain, json }) => {
            let res = match win::dns_cname::unmask_domain(&domain, win::dns_cname::LookupMode::Live)
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(2);
                }
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&res).unwrap());
                return;
            }
            println!("Pane CNAME Unmasker — {}", res.queried_domain);
            println!("────────────────────────────────────────────────────────");
            if res.chain.is_empty() {
                println!("CNAME chain : (none — direct A/AAAA record)");
            } else {
                println!(
                    "CNAME chain : {} -> {}",
                    res.queried_domain,
                    res.chain.join(" -> ")
                );
            }
            if res.resolved_ips.is_empty() {
                println!("Resolved IPs: (none)");
            } else {
                println!("Resolved IPs: {}", res.resolved_ips.join(", "));
            }
            if res.is_cloaked {
                println!("Verdict     : [DISGUISED VIA CNAME]");
            } else if res.tracker_name.is_some() {
                println!("Verdict     : [KNOWN TRACKER / TELEMETRY]");
            } else {
                println!("Verdict     : Clean (no known CNAME cloaking detected)");
            }
            if let Some(ref vendor) = res.tracker_name {
                println!(
                    "Vendor      : {} ({})",
                    vendor,
                    res.tracker_category.as_deref().unwrap_or("Tracker")
                );
            }
            if !res.resolved_hosts.is_empty() {
                println!("Hosted on   : {}", res.resolved_hosts.join(", "));
            }
            println!("What it means: {}", res.what_it_means);
            if let Some(ref why) = res.why_disguised {
                println!("Why disguised: {}", why);
            }
            println!("What to do   : {}", res.what_you_can_do);
        }
        Some(Commands::Status { json }) => {
            let engine = Arc::new(PaneEngine::start(EngineOptions::SNAPSHOT));
            thread::sleep(Duration::from_millis(2000));
            let snap = engine.snapshot();
            if json {
                println!("{}", serde_json::to_string_pretty(&snap).unwrap());
                return;
            }
            println!("Pane v{} — {:?}", snap.version, snap.mode);
            println!("{}", snap.mode_note);
            let sent_str = if snap.bytes_measured {
                human_bytes(snap.total_sent)
            } else {
                "not measured".to_string()
            };
            let recv_str = if snap.bytes_measured {
                human_bytes(snap.total_recv)
            } else {
                "not measured".to_string()
            };
            println!(
                "Apps online: {} | To look at: {} | Sent: {} | Received: {} | CNAME cloaks: {}",
                snap.apps_online, snap.apps_to_look_at, sent_str, recv_str, snap.cname_cloaks_found
            );
            if !snap.anomalies.is_empty() {
                println!("\nFlagged right now:");
                for a in snap.anomalies.iter().take(10) {
                    println!(
                        "  [{}] {} — {}: {}",
                        a.severity.to_uppercase(),
                        a.app_name,
                        a.title,
                        a.detail
                    );
                }
            }
        }
        Some(Commands::Apps { json }) => {
            let engine = Arc::new(PaneEngine::start(EngineOptions::SNAPSHOT));
            thread::sleep(Duration::from_millis(2000));
            let snap = engine.snapshot();
            if json {
                println!("{}", serde_json::to_string_pretty(&snap.apps).unwrap());
                return;
            }
            println!(
                "{:<28} {:<24} {:>10} {:>10} {:>6} {:>6}",
                "APP", "SIGNER", "SENT", "RECV", "DESTS", "FLAGS"
            );
            println!("{}", "─".repeat(90));
            for a in &snap.apps {
                let signer = match &a.signer {
                    SignerStatus::Signed { publisher } => truncate(publisher, 22),
                    SignerStatus::Unsigned => "NOT SIGNED".to_string(),
                    SignerStatus::Invalid { .. } => "BROKEN SIGNATURE".to_string(),
                    SignerStatus::Checking => "Checking…".to_string(),
                    SignerStatus::Unknown { .. } => "Unknown".to_string(),
                };
                let (sent_col, recv_col) = if snap.bytes_measured {
                    (human_bytes(a.total_sent), human_bytes(a.total_recv))
                } else {
                    ("—".to_string(), "—".to_string())
                };
                println!(
                    "{:<28} {:<24} {:>10} {:>10} {:>6} {:>6}",
                    truncate(&a.name, 27),
                    signer,
                    sent_col,
                    recv_col,
                    a.endpoints.len(),
                    a.anomaly_count
                );
            }
        }
        Some(Commands::Anomalies { json }) => {
            let engine = Arc::new(PaneEngine::start(EngineOptions::SNAPSHOT));
            thread::sleep(Duration::from_millis(2200));
            let snap = engine.snapshot();
            if json {
                println!("{}", serde_json::to_string_pretty(&snap.anomalies).unwrap());
                return;
            }
            if snap.anomalies.is_empty() {
                println!(
                    "Nothing odd flagged right now across {} online apps.",
                    snap.apps_online
                );
            } else {
                for a in &snap.anomalies {
                    println!(
                        "[{}] {} — {}\n    {}",
                        a.severity.to_uppercase(),
                        a.app_name,
                        a.title,
                        a.detail
                    );
                }
            }
        }
        Some(Commands::Mcp { allow_live_dns }) => {
            let engine = Arc::new(PaneEngine::start(EngineOptions::MCP));
            mcp::run_mcp_stdio(engine, allow_live_dns);
        }
        None => {
            let token = match server::new_token() {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: could not create a session token: {}", e);
                    std::process::exit(1);
                }
            };
            let engine = Arc::new(PaneEngine::start(EngineOptions::UI));
            let elevated = win::elevation::is_elevated();
            // The token travels only in the URL fragment, which browsers never send to servers.
            let url = format!("http://127.0.0.1:{}/#token={}", cli.port, token);
            // Notifications for new high-priority flags. Clicking one opens the UI, except when
            // elevated: a browser started from here would run elevated too.
            let notifications = match win::notify::Notifier::start((!elevated).then(|| url.clone()))
            {
                Some(n) => {
                    engine.attach_notifier(n);
                    "on for new high-priority flags (change in History & privacy)"
                }
                None => "unavailable (no notification area)",
            };

            println!(
                "Pane v{} — Every connection your Windows PC makes",
                env!("CARGO_PKG_VERSION")
            );
            println!("  Mode      : {:?}", engine.mode());
            println!("  UI        : {}", url);
            println!(
                "              (local only — 127.0.0.1; this private link changes every launch)"
            );
            println!("  Local DB  : {}", engine.data_dir_display());
            println!("  Privacy   : Zero telemetry, zero accounts, zero cloud calls.");
            println!("  Alerts    : Windows notifications {}", notifications);
            println!(
                "  Fail-open : If Pane quits, Windows removes temporary blocks automatically."
            );
            if elevated && !cli.no_open {
                println!("  Browser   : not opened automatically while running as Administrator");
                println!("              (a browser started from here would run elevated too).");
                if win::shell::copy_private_text(&url) {
                    println!("              The link is on your clipboard (kept out of clipboard");
                    println!(
                        "              history and cloud sync): paste it into your normal browser."
                    );
                } else {
                    println!("              Copy the link above into your normal browser.");
                }
            }
            println!("  Press Ctrl+C to stop.\n");

            if !cli.no_open && !elevated {
                let open_url = url.clone();
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(450));
                    win::shell::open_url(&open_url);
                });
            }

            if let Err(e) = server::run_http_server(engine, cli.port, token) {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{}…", cut)
    }
}
