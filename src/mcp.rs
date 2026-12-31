//! Read-only Model Context Protocol server over stdio.
//!
//! "Dual-era": it serves both protocol generations.
//! - **2026-07-28 (stateless).** No handshake. Each request carries
//!   `_meta["io.modelcontextprotocol/protocolVersion"]`. Clients may call `server/discover`.
//!   An unsupported version gets error -32022 with `data.supported` / `data.requested`.
//! - **Legacy (2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05).** `initialize` negotiates a
//!   version (the client's, if supported, otherwise our newest legacy one), then plain requests.
//!
//! Strictly read-only by design: agents can inspect traffic, flags and address chains, but can
//! NEVER block, unblock, dismiss flags, change settings, or alter what Pane has recorded.
//! Domain checks answer from caches only unless `--allow-live-dns` is set.

use crate::engine::PaneEngine;
use crate::server::GUIDE_MD;
use crate::win::dns_cname::LookupMode;
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Longest accepted JSON-RPC line (1 MiB). Longer lines are discarded with a parse error.
const MAX_LINE_BYTES: usize = 1024 * 1024;

/// Stateless protocol revisions (version travels in `_meta` on every request).
pub const MODERN_VERSIONS: &[&str] = &["2026-07-28"];
/// Handshake-era revisions, newest first.
pub const LEGACY_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const ERR_UNSUPPORTED_VERSION: i64 = -32022;

/// Short reading rules sent to every client; the full guide is the `pane_guide` tool.
const INSTRUCTIONS: &str = "Pane is a read-only view of which programs on this Windows PC connect to the internet. \
Before interpreting results for a person: (1) flags are prompts, not proof: never call a program malicious from one flag; \
(2) if bytes_measured is false, byte totals are 0 because they were not measured, not because there was no traffic; \
(3) signer status 'unknown' means 'could not check', not 'unsigned'; \
(4) pane_check_domain results with lookup 'cache_only' only reflect the Windows DNS cache: an empty chain means 'not cached', not 'clean'; \
(5) CDN owners (Cloudflare, Akamai, Fastly, CloudFront) are delivery networks, not the service itself; \
(6) you cannot block or change anything: tell the person what to press in Pane's window. \
Lead with what it means for the person, then the evidence. Call pane_guide for the full interpretation guide.";

enum Line {
    Text(String),
    TooLong,
    Eof,
}

/// Reads one `\n`-terminated line, never buffering more than MAX_LINE_BYTES of it.
fn read_line_capped<R: BufRead>(r: &mut R) -> io::Result<Line> {
    let mut buf = Vec::new();
    let n = r
        .by_ref()
        .take(MAX_LINE_BYTES as u64 + 1)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(Line::Eof);
    }
    if buf.len() > MAX_LINE_BYTES && !buf.ends_with(b"\n") {
        // Drain the rest of the oversized line in bounded chunks.
        loop {
            let mut sink = Vec::new();
            let m = r.by_ref().take(64 * 1024).read_until(b'\n', &mut sink)?;
            if m == 0 || sink.ends_with(b"\n") {
                break;
            }
        }
        return Ok(Line::TooLong);
    }
    Ok(Line::Text(String::from_utf8_lossy(&buf).into_owned()))
}

/// A tool failure the agent should see as a result with `isError: true` (not a protocol error).
pub struct ToolError(pub String);

/// Executes tools. A trait so the protocol layer can be tested without a running engine.
pub trait ToolRunner {
    fn call(&self, name: &str, args: &Value) -> Option<Result<Value, ToolError>>;
}

struct EngineTools {
    engine: Arc<PaneEngine>,
    allow_live_dns: bool,
}

pub fn run_mcp_stdio(engine: Arc<PaneEngine>, allow_live_dns: bool) {
    // Brief warm-up so the first tool call already has live Windows state.
    thread::sleep(Duration::from_millis(800));
    let tools = EngineTools {
        engine,
        allow_live_dns,
    };
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut stdout = io::stdout();
    loop {
        let reply = match read_line_capped(&mut input) {
            Ok(Line::Text(l)) => handle_line(&l, &tools, allow_live_dns),
            Ok(Line::TooLong) => Some(error(
                Value::Null,
                -32700,
                "Request line exceeds 1 MiB",
                None,
            )),
            Ok(Line::Eof) | Err(_) => break,
        };
        if let Some(v) = reply {
            // One message per line, never anything else on stdout (stdio transport rule).
            if let Ok(out) = serde_json::to_string(&v) {
                let _ = writeln!(stdout, "{}", out);
                let _ = stdout.flush();
            }
        }
    }
}

fn error(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut e = json!({ "code": code, "message": message });
    if let Some(d) = data {
        e["data"] = d;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": e })
}

fn ok(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn server_info() -> Value {
    json!({ "name": "pane", "title": "Pane", "version": env!("CARGO_PKG_VERSION") })
}

/// Handles one line of input. Returns the reply, or `None` for notifications and blank lines.
pub fn handle_line(line: &str, tools: &dyn ToolRunner, allow_live_dns: bool) -> Option<Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let req: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => return Some(error(Value::Null, -32700, "Parse error", None)),
    };
    if !req.is_object() {
        return Some(error(Value::Null, -32600, "Invalid Request", None));
    }
    // Notifications (no id) get no reply: notifications/initialized, notifications/cancelled, ...
    let id = req.get("id").cloned()?;
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!({}));

    // Stateless (2026-07-28) requests name their version in _meta.
    let meta_version = params
        .get("_meta")
        .and_then(|m| m.get(META_VERSION))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    if let Some(v) = &meta_version {
        if !MODERN_VERSIONS.contains(&v.as_str()) && !LEGACY_VERSIONS.contains(&v.as_str()) {
            return Some(error(
                id,
                ERR_UNSUPPORTED_VERSION,
                "Unsupported protocol version",
                Some(json!({ "supported": MODERN_VERSIONS, "requested": v })),
            ));
        }
    }
    let modern = meta_version.is_some();

    let reply = match method {
        "server/discover" => ok(
            id,
            json!({
                "resultType": "complete",
                "supportedVersions": MODERN_VERSIONS,
                "capabilities": { "tools": {} },
                "instructions": INSTRUCTIONS,
                "ttlMs": 3_600_000,
                "cacheScope": "public",
                "_meta": { "io.modelcontextprotocol/serverInfo": server_info() }
            }),
        ),
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let chosen = if LEGACY_VERSIONS.contains(&requested) {
                requested
            } else {
                LEGACY_VERSIONS[0]
            };
            ok(
                id,
                json!({
                    "protocolVersion": chosen,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": server_info(),
                    "instructions": INSTRUCTIONS
                }),
            )
        }
        "ping" => ok(id, json!({})),
        "tools/list" => {
            let mut r = json!({ "tools": tool_list(allow_live_dns) });
            if modern {
                r["resultType"] = json!("complete");
                r["ttlMs"] = json!(3_600_000);
                r["cacheScope"] = json!("public");
            }
            ok(id, r)
        }
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            match tools.call(name, &args) {
                None => error(id, -32602, &format!("Unknown tool: {}", name), None),
                Some(outcome) => {
                    let (payload, is_error) = match outcome {
                        Ok(v) => (v, false),
                        Err(ToolError(msg)) => (json!({ "error": msg }), true),
                    };
                    let text =
                        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into());
                    let mut r = json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": is_error
                    });
                    // Structured copy for clients that read it; the text block keeps older
                    // clients working (as the specification recommends).
                    if payload.is_object() {
                        r["structuredContent"] = payload;
                    }
                    if modern {
                        r["resultType"] = json!("complete");
                    }
                    ok(id, r)
                }
            }
        }
        _ => error(id, -32601, &format!("Method not found: {}", method), None),
    };
    Some(reply)
}

fn read_only(open_world: bool) -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": open_world
    })
}

fn no_args() -> Value {
    json!({ "type": "object", "properties": {}, "additionalProperties": false })
}

/// Section ids of the guide (`## Title {#id}` lines), in order.
pub fn guide_topics() -> Vec<String> {
    GUIDE_MD
        .lines()
        .filter(|l| l.starts_with("## "))
        .filter_map(|l| {
            l.rsplit_once("{#")
                .map(|(_, r)| r.trim_end_matches('}').to_string())
        })
        .collect()
}

/// One `## ` section of the guide (with its `### ` subsections), or None.
pub fn guide_section(topic: &str) -> Option<String> {
    let marker = format!("{{#{}}}", topic);
    let mut out = String::new();
    let mut inside = false;
    for line in GUIDE_MD.lines() {
        if line.starts_with("## ") {
            if inside {
                break;
            }
            inside = line.ends_with(&marker);
        }
        if inside {
            out.push_str(line);
            out.push('\n');
        }
    }
    (!out.is_empty()).then_some(out)
}

fn tool_list(allow_live_dns: bool) -> Value {
    let topics = guide_topics();
    json!([
        {
            "name": "pane_guide",
            "title": "How to read Pane",
            "description": "The official guide to interpreting Pane: every label, colour, flag and field, in plain English with the technical detail. Read the 'agents' topic before explaining Pane data to a person. Without a topic, returns the whole guide.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "topic": { "type": "string", "enum": topics, "description": "Optional section id" }
                },
                "additionalProperties": false
            },
            "annotations": read_only(false)
        },
        {
            "name": "pane_summary",
            "title": "Overview",
            "description": "Overview of this PC right now: collector mode (and whether data amounts are measured), apps online, how many need a look, totals, hidden-tracker count, and the top flags.",
            "inputSchema": no_args(),
            "annotations": read_only(false)
        },
        {
            "name": "pane_list_apps",
            "title": "Apps connecting",
            "description": "Every program seen connecting: publisher and signature status, hosted Windows services, parent process, data sent/received (only meaningful if bytes_measured), destination count and flag count.",
            "inputSchema": no_args(),
            "annotations": read_only(false)
        },
        {
            "name": "pane_anomalies",
            "title": "Flags to look at",
            "description": "Every current flag, each with a plain-English explanation, the innocent explanations, what it may share, and what the person can do. Flags are prompts for a human look, not verdicts.",
            "inputSchema": no_args(),
            "annotations": read_only(false)
        },
        {
            "name": "pane_inspect_app",
            "title": "Inspect one app",
            "description": "Full detail for programs whose name contains the given text (e.g. 'chrome', 'svchost'): publisher, services, parent, every destination with its owner and plain meaning, hidden-tracker forwarding, and flags.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Case-insensitive program name or part of it" }
                },
                "required": ["name"],
                "additionalProperties": false
            },
            "annotations": read_only(false)
        },
        {
            "name": "pane_app_history",
            "title": "App history",
            "description": "Stored day-by-day history for programs whose name contains the given text: data sent/received per local day (only recorded when Pane ran as Administrator; check bytes_recorded), new connections per day, when Pane first saw the program, companies it started contacting during the period, and a plain-English summary. Covers only days Pane was running, within the person's retention setting.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Case-insensitive program name or part of it" },
                    "days": { "type": "integer", "enum": [7, 30, 90], "description": "Period in days (default 30)" }
                },
                "required": ["name"],
                "additionalProperties": false
            },
            "annotations": read_only(false)
        },
        {
            "name": "pane_check_domain",
            "title": "Unmask a web address",
            "description": if allow_live_dns {
                "Follows a web address's forwarding (CNAME chain) and checks it against Pane's offline tracker list. This Pane was started with --allow-live-dns, so this may send a live DNS query. The 'lookup' field says which."
            } else {
                "Follows a web address's forwarding (CNAME chain) and checks it against Pane's offline tracker list, using only Pane's tables and the Windows DNS cache (no network). 'lookup': 'cache_only'. An empty chain then means 'not cached', not 'clean'."
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain": { "type": "string", "description": "Domain name, e.g. metrics.example.com" }
                },
                "required": ["domain"],
                "additionalProperties": false
            },
            "annotations": read_only(allow_live_dns)
        }
    ])
}

impl ToolRunner for EngineTools {
    fn call(&self, name: &str, args: &Value) -> Option<Result<Value, ToolError>> {
        let engine = &self.engine;
        let out = match name {
            "pane_guide" => match args.get("topic").and_then(|v| v.as_str()) {
                None => Ok(json!({ "topics": guide_topics(), "guide": GUIDE_MD })),
                Some(t) => match guide_section(t) {
                    Some(s) => Ok(json!({ "topic": t, "guide": s })),
                    None => Err(ToolError(format!(
                        "Unknown topic '{}'. Topics: {}",
                        t.chars().take(64).collect::<String>(),
                        guide_topics().join(", ")
                    ))),
                },
            },
            "pane_summary" => {
                let snap = engine.snapshot();
                Ok(json!({
                    "version": snap.version,
                    "mode": snap.mode,
                    "mode_note": snap.mode_note,
                    "bytes_measured": snap.bytes_measured,
                    "etw_note": snap.etw_note,
                    "etw_events_dropped": snap.etw_events_dropped,
                    "apps_online": snap.apps_online,
                    "apps_to_look_at": snap.apps_to_look_at,
                    "total_sent_bytes": snap.total_sent,
                    "total_recv_bytes": snap.total_recv,
                    "dns_queries_seen": snap.dns_queries_seen,
                    "cname_cloaks_found": snap.cname_cloaks_found,
                    "active_blocks": snap.blocks.len(),
                    "history": snap.history,
                    "top_anomalies": snap.anomalies.into_iter().take(10).collect::<Vec<_>>(),
                    "how_to_read": "Call pane_guide (topic 'agents') before explaining these results."
                }))
            }
            "pane_list_apps" => {
                let snap = engine.snapshot();
                let list: Vec<Value> = snap
                    .apps
                    .into_iter()
                    .map(|a| {
                        json!({
                            "name": a.name,
                            "exe_path": a.exe_path,
                            "parent_name": a.parent_name,
                            "services": a.services,
                            "signer": a.signer,
                            "total_sent": a.total_sent,
                            "total_recv": a.total_recv,
                            "active_connections": a.active_connections,
                            "endpoint_count": a.endpoints.len(),
                            "anomaly_count": a.anomaly_count,
                            "first_seen": a.first_seen,
                            "last_seen": a.last_seen,
                            "blocked": a.blocked
                        })
                    })
                    .collect();
                Ok(json!({ "bytes_measured": snap.bytes_measured, "apps": list }))
            }
            "pane_anomalies" => {
                let snap = engine.snapshot();
                Ok(json!({ "anomalies": snap.anomalies }))
            }
            "pane_inspect_app" => {
                let query: String = args
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .chars()
                    .take(256)
                    .collect::<String>()
                    .to_ascii_lowercase();
                if query.trim().is_empty() {
                    Err(ToolError("The 'name' argument is required.".into()))
                } else {
                    let snap = engine.snapshot();
                    let matches: Vec<_> = snap
                        .apps
                        .into_iter()
                        .filter(|a| a.name.to_ascii_lowercase().contains(&query))
                        .collect();
                    Ok(
                        json!({ "query": query, "bytes_measured": snap.bytes_measured, "matches": matches }),
                    )
                }
            }
            "pane_app_history" => {
                let query: String = args
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .chars()
                    .take(256)
                    .collect();
                let days = args.get("days").and_then(|v| v.as_u64()).unwrap_or(30) as u32;
                if query.trim().is_empty() {
                    Err(ToolError("The 'name' argument is required.".into()))
                } else if !crate::store::HISTORY_PERIODS.contains(&days) {
                    Err(ToolError("'days' must be 7, 30 or 90.".into()))
                } else {
                    let found = engine.find_app_history(&query, days);
                    Ok(json!({ "query": query, "days": days, "matches": found }))
                }
            }
            "pane_check_domain" => {
                let domain = args.get("domain").and_then(|v| v.as_str()).unwrap_or("");
                if domain.trim().is_empty() {
                    Err(ToolError("The 'domain' argument is required.".into()))
                } else {
                    // Never records results into Pane's live tables (read-only for agents).
                    let res = if self.allow_live_dns {
                        engine.check_domain(domain, LookupMode::Live, false)
                    } else {
                        engine.check_domain_cached(domain)
                    };
                    match res {
                        Ok(r) => {
                            let mut v = serde_json::to_value(r).unwrap_or(json!({}));
                            v["lookup"] = json!(if self.allow_live_dns {
                                "live"
                            } else {
                                "cache_only"
                            });
                            Ok(v)
                        }
                        Err(e) => Err(ToolError(e)),
                    }
                }
            }
            _ => return None,
        };
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn oversized_line_is_rejected_and_next_line_still_read() {
        let mut data = vec![b'x'; MAX_LINE_BYTES + 10];
        data.push(b'\n');
        data.extend_from_slice(b"{\"ok\":1}\n");
        let mut r = Cursor::new(data);
        assert!(matches!(read_line_capped(&mut r).unwrap(), Line::TooLong));
        match read_line_capped(&mut r).unwrap() {
            Line::Text(t) => assert_eq!(t.trim(), "{\"ok\":1}"),
            _ => panic!("expected next line"),
        }
        assert!(matches!(read_line_capped(&mut r).unwrap(), Line::Eof));
    }

    struct Echo;
    impl ToolRunner for Echo {
        fn call(&self, name: &str, args: &Value) -> Option<Result<Value, ToolError>> {
            match name {
                "pane_guide" => Some(Ok(json!({ "topics": guide_topics() }))),
                "fail" => Some(Err(ToolError("nope".into()))),
                "echo" => Some(Ok(args.clone())),
                _ => None,
            }
        }
    }

    fn call(line: &str) -> Value {
        handle_line(line, &Echo, false).expect("reply")
    }

    #[test]
    fn legacy_initialize_negotiates() {
        let r = call(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        );
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        assert!(r["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("not proof"));
        let r = call(
            r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
        );
        assert_eq!(r["result"]["protocolVersion"], LEGACY_VERSIONS[0]);
        assert!(handle_line(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            &Echo,
            false
        )
        .is_none());
    }

    #[test]
    fn modern_discover_and_version_errors() {
        let r = call(
            r#"{"jsonrpc":"2.0","id":"d","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#,
        );
        assert_eq!(r["result"]["supportedVersions"][0], "2026-07-28");
        assert_eq!(r["result"]["resultType"], "complete");
        assert_eq!(
            r["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            "pane"
        );
        let r = call(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1900-01-01"}}}"#,
        );
        assert_eq!(r["error"]["code"], -32022);
        assert_eq!(r["error"]["data"]["requested"], "1900-01-01");
        let r = call(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#,
        );
        assert_eq!(r["result"]["resultType"], "complete");
        let tools = r["result"]["tools"].as_array().unwrap();
        assert!(tools
            .iter()
            .all(|t| t["annotations"]["readOnlyHint"] == true));
        assert!(tools.iter().any(|t| t["name"] == "pane_guide"));
    }

    #[test]
    fn tool_results_and_errors() {
        let r = call(
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"echo","arguments":{"a":1}}}"#,
        );
        assert_eq!(r["result"]["isError"], false);
        assert_eq!(r["result"]["structuredContent"]["a"], 1);
        assert!(r["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"a\": 1"));
        let r = call(r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"fail"}}"#);
        assert_eq!(r["result"]["isError"], true);
        let r = call(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pane_block"}}"#,
        );
        assert_eq!(r["error"]["code"], -32602);
        assert_eq!(call("not json")["error"]["code"], -32700);
        assert_eq!(call("[1,2]")["error"]["code"], -32600);
        assert_eq!(
            call(r#"{"jsonrpc":"2.0","id":8,"method":"nope"}"#)["error"]["code"],
            -32601
        );
    }

    #[test]
    fn guide_has_topics_and_sections() {
        let topics = guide_topics();
        for t in [
            "summary",
            "modes",
            "signature",
            "trackers",
            "flags",
            "agents",
            "privacy",
        ] {
            assert!(
                topics.iter().any(|x| x == t),
                "missing topic {t}: {topics:?}"
            );
            assert!(guide_section(t).is_some());
        }
        let flags = guide_section("flags").unwrap();
        assert!(flags.contains("### Checks in on a strict repeating timer"));
        assert!(!flags.contains("## Blocking"));
        assert!(guide_section("nope").is_none());
    }
}
