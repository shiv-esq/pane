use crate::engine::PaneEngine;
use crate::http::{self, Limits, Request, Response};
use crate::win::dns_cname::LookupMode;
use crate::win::wfp::BlockError;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::TcpListener;
use std::sync::Arc;

const INDEX_HTML: &str = include_str!("ui/index.html");
/// The interpretation guide, shared with the MCP server (`pane_guide`).
pub const GUIDE_MD: &str = include_str!("../docs/GUIDE.md");

#[derive(Deserialize)]
struct DismissReq {
    id: String,
}

#[derive(Deserialize)]
struct BlockReq {
    target_type: String, // "app" | "ip"
    target_value: String,
    label: Option<String>,
    duration_secs: Option<i64>, // None = until allowed
    #[serde(default)]
    confirm_infra: bool,
}

#[derive(Deserialize)]
struct UnblockReq {
    id: String,
}

#[derive(Deserialize)]
struct CheckDomainReq {
    domain: String,
}

#[derive(Deserialize)]
struct HistoryReq {
    logging_enabled: bool,
    retention_days: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppHistoryReq {
    app_key: String,
    days: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NotifyReq {
    enabled: bool,
}

/// What the HTTP layer needs from the engine. A trait so the server can be tested end to
/// end without starting real collectors.
pub trait Backend: Send + Sync + 'static {
    fn snapshot(&self) -> Value;
    fn dismiss(&self, id: String);
    fn block(
        &self,
        target_type: &str,
        value: &str,
        label: String,
        secs: Option<i64>,
        confirm_infra: bool,
    ) -> Result<Value, BlockError>;
    fn unblock(&self, id: &str) -> Result<bool, String>;
    fn check_domain(&self, domain: &str) -> Result<Value, String>;
    fn set_history(&self, logging_enabled: bool, retention_days: u32) -> Result<(), String>;
    fn clear_history(&self);
    fn set_notifications(&self, enabled: bool);
    fn test_notification(&self) -> Result<(), String>;
    fn app_history(&self, app_key: &str, days: u32) -> Result<Value, String>;
}

impl Backend for PaneEngine {
    fn snapshot(&self) -> Value {
        serde_json::to_value(PaneEngine::snapshot(self)).unwrap_or(json!({}))
    }
    fn dismiss(&self, id: String) {
        self.dismiss_anomaly(id);
    }
    fn block(
        &self,
        target_type: &str,
        value: &str,
        label: String,
        secs: Option<i64>,
        confirm_infra: bool,
    ) -> Result<Value, BlockError> {
        let rule = match target_type {
            "app" => self
                .block_app(value, label, secs)
                .map_err(BlockError::Refused),
            "ip" => self.block_ip(value, label, secs, confirm_infra),
            _ => Err(BlockError::Refused(
                "target_type must be \"app\" or \"ip\".".to_string(),
            )),
        }?;
        Ok(serde_json::to_value(rule).unwrap_or(json!({})))
    }
    fn unblock(&self, id: &str) -> Result<bool, String> {
        PaneEngine::unblock(self, id)
    }
    fn check_domain(&self, domain: &str) -> Result<Value, String> {
        // An explicit user action in the UI: a live lookup is what they asked for.
        let r = PaneEngine::check_domain(self, domain, LookupMode::Live, true)?;
        Ok(serde_json::to_value(r).unwrap_or(json!({})))
    }
    fn set_history(&self, logging_enabled: bool, retention_days: u32) -> Result<(), String> {
        PaneEngine::set_history(self, logging_enabled, retention_days)
    }
    fn clear_history(&self) {
        PaneEngine::clear_history(self)
    }
    fn set_notifications(&self, enabled: bool) {
        PaneEngine::set_notifications(self, enabled)
    }
    fn test_notification(&self) -> Result<(), String> {
        PaneEngine::test_notification(self)
    }
    fn app_history(&self, app_key: &str, days: u32) -> Result<Value, String> {
        let h = PaneEngine::app_history(self, app_key, days)?;
        Ok(serde_json::to_value(h).unwrap_or(json!({})))
    }
}

/// Fills `buf` from the OS CSPRNG (`BCryptGenRandom`, system-preferred RNG).
pub fn random_bytes(buf: &mut [u8]) -> Result<(), String> {
    use windows_sys::Win32::Security::Cryptography::{
        BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(format!("BCryptGenRandom failed (0x{:08x})", status as u32))
    }
}

fn random_hex(n_bytes: usize) -> Result<String, String> {
    let mut b = vec![0u8; n_bytes];
    random_bytes(&mut b)?;
    Ok(b.iter().map(|x| format!("{:02x}", x)).collect())
}

/// A 256-bit per-launch API token, hex-encoded.
pub fn new_token() -> Result<String, String> {
    random_hex(32)
}

/// Constant-time comparison for the API token.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

struct Ctx<B: Backend> {
    backend: Arc<B>,
    token: String,
    allowed_hosts: [String; 2],
    allowed_origins: [String; 2],
}

/// Binds strictly to `127.0.0.1:<port>` (never the LAN). Port 0 picks a free port (tests).
pub fn bind_local(port: u16) -> Result<TcpListener, String> {
    let addr = format!("127.0.0.1:{}", port);
    TcpListener::bind(&addr).map_err(|e| format!("Failed to bind {}: {}", addr, e))
}

/// Serves the UI and API on `listener` until the process exits. Every `/api/*` call must
/// carry the per-launch token in `X-Pane-Token`.
pub fn serve<B: Backend>(
    listener: TcpListener,
    backend: Arc<B>,
    token: String,
    limits: Limits,
) -> Result<(), String> {
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let ctx = Ctx {
        backend,
        token,
        allowed_hosts: [format!("127.0.0.1:{}", port), format!("localhost:{}", port)],
        allowed_origins: [
            format!("http://127.0.0.1:{}", port),
            format!("http://localhost:{}", port),
        ],
    };
    http::serve(listener, limits, move |req| handle(req, &ctx)).map_err(|e| e.to_string())
}

pub fn run_http_server(engine: Arc<PaneEngine>, port: u16, token: String) -> Result<(), String> {
    serve(bind_local(port)?, engine, token, Limits::default())
}

fn handle<B: Backend>(req: Request, ctx: &Ctx<B>) -> Response {
    // DNS-rebinding defence: only answer requests addressed to our loopback name.
    let host_ok = req
        .header("host")
        .map(|h| ctx.allowed_hosts.contains(&h.to_ascii_lowercase()))
        .unwrap_or(false);
    if !host_ok {
        return text(421, "Misdirected request");
    }

    // The page itself is public (it holds no data); everything under /api needs the token.
    if req.method == "GET" && (req.path == "/" || req.path == "/index.html") {
        return index_response();
    }
    if !req.path.starts_with("/api/") {
        return text(404, "Not Found");
    }

    let token_ok = req
        .header("x-pane-token")
        .map(|t| ct_eq(t.as_bytes(), ctx.token.as_bytes()))
        .unwrap_or(false);
    if !token_ok {
        return json_resp(
            401,
            &json!({ "error": "Missing or invalid Pane token. Open Pane with the link printed in its console." }),
        );
    }

    if req.method == "GET" {
        return match req.path.as_str() {
            "/api/snapshot" => json_resp(200, &ctx.backend.snapshot()),
            "/api/guide" => secure(Response::new(200, "text/markdown; charset=utf-8", GUIDE_MD)),
            _ => text(404, "Not Found"),
        };
    }
    if req.method != "POST" {
        return text(405, "Method Not Allowed");
    }

    // Cross-site request defence for state-changing calls.
    let origin_ok = req
        .header("origin")
        .map(|o| ctx.allowed_origins.contains(&o.to_ascii_lowercase()))
        .unwrap_or(false);
    if !origin_ok {
        return json_resp(403, &json!({ "error": "Cross-origin request refused." }));
    }
    let json_ct = req
        .header("content-type")
        .map(|c| {
            c.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
        .unwrap_or(false);
    if !json_ct {
        return json_resp(
            415,
            &json!({ "error": "Content-Type must be application/json." }),
        );
    }
    let Ok(body) = std::str::from_utf8(&req.body) else {
        return json_resp(400, &json!({ "error": "Body must be UTF-8 JSON." }));
    };

    match req.path.as_str() {
        "/api/dismiss" => match serde_json::from_str::<DismissReq>(body) {
            Ok(d) => {
                ctx.backend.dismiss(d.id);
                json_resp(200, &json!({ "ok": true }))
            }
            Err(e) => bad_json(e),
        },
        "/api/block" => match serde_json::from_str::<BlockReq>(body) {
            Ok(b) => {
                let label = b.label.unwrap_or_else(|| b.target_value.clone());
                match ctx.backend.block(
                    &b.target_type,
                    &b.target_value,
                    label,
                    b.duration_secs,
                    b.confirm_infra,
                ) {
                    Ok(rule) => json_resp(200, &rule),
                    Err(e @ BlockError::NeedsInfraConfirm { role, .. }) => json_resp(
                        409,
                        &json!({
                            "error": e.message(),
                            "confirm_required": true,
                            "infra_role": role,
                        }),
                    ),
                    Err(BlockError::Refused(err)) => json_resp(403, &json!({ "error": err })),
                }
            }
            Err(e) => bad_json(e),
        },
        "/api/unblock" => match serde_json::from_str::<UnblockReq>(body) {
            Ok(u) => match ctx.backend.unblock(&u.id) {
                Ok(removed) => json_resp(200, &json!({ "removed": removed })),
                Err(err) => json_resp(403, &json!({ "error": err })),
            },
            Err(e) => bad_json(e),
        },
        "/api/check-domain" => match serde_json::from_str::<CheckDomainReq>(body) {
            Ok(c) => match ctx.backend.check_domain(&c.domain) {
                Ok(res) => json_resp(200, &res),
                Err(err) => json_resp(400, &json!({ "error": err })),
            },
            Err(e) => bad_json(e),
        },
        "/api/history" => match serde_json::from_str::<HistoryReq>(body) {
            Ok(h) => match ctx.backend.set_history(h.logging_enabled, h.retention_days) {
                Ok(()) => json_resp(200, &json!({ "ok": true })),
                Err(err) => json_resp(400, &json!({ "error": err })),
            },
            Err(e) => bad_json(e),
        },
        "/api/history/clear" => {
            ctx.backend.clear_history();
            json_resp(200, &json!({ "ok": true }))
        }
        "/api/notifications" => match serde_json::from_str::<NotifyReq>(body) {
            Ok(n) => {
                ctx.backend.set_notifications(n.enabled);
                json_resp(200, &json!({ "ok": true }))
            }
            Err(e) => bad_json(e),
        },
        "/api/notifications/test" => match ctx.backend.test_notification() {
            Ok(()) => json_resp(200, &json!({ "ok": true })),
            Err(err) => json_resp(409, &json!({ "error": err })),
        },
        // Read-only, but POST: the history request carries a JSON body like every other call.
        "/api/app-history" => match serde_json::from_str::<AppHistoryReq>(body) {
            Ok(h) if h.app_key.len() <= 1024 => match ctx.backend.app_history(&h.app_key, h.days) {
                Ok(v) => json_resp(200, &v),
                Err(err) => json_resp(404, &json!({ "error": err })),
            },
            Ok(_) => json_resp(400, &json!({ "error": "app_key is too long." })),
            Err(e) => bad_json(e),
        },
        _ => text(404, "Not Found"),
    }
}

fn bad_json(e: serde_json::Error) -> Response {
    json_resp(400, &json!({ "error": format!("Invalid JSON: {}", e) }))
}

fn secure(r: Response) -> Response {
    r.with_header("X-Frame-Options", "DENY")
        .with_header("X-Content-Type-Options", "nosniff")
        .with_header("Referrer-Policy", "no-referrer")
        .with_header("Cross-Origin-Opener-Policy", "same-origin")
        .with_header("Cross-Origin-Resource-Policy", "same-origin")
        .with_header("Cache-Control", "no-store")
}

fn index_response() -> Response {
    // A fresh nonce per page load for the page's single <style> and single <script>. Neither
    // inline event handlers nor style="" attributes are allowed by this policy.
    let nonce = random_hex(16).unwrap_or_else(|_| "unavailable".to_string());
    let html = INDEX_HTML
        .replacen("<style>", &format!("<style nonce=\"{}\">", nonce), 1)
        .replacen("<script>", &format!("<script nonce=\"{}\">", nonce), 1);
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; img-src data:; \
         connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    secure(
        Response::new(200, "text/html; charset=utf-8", html)
            .with_header("Content-Security-Policy", csp),
    )
}

fn text(code: u16, msg: &str) -> Response {
    secure(Response::new(code, "text/plain; charset=utf-8", msg))
}

fn json_resp<T: serde::Serialize>(code: u16, val: &T) -> Response {
    let body = serde_json::to_string(val).unwrap_or_else(|_| "{}".into());
    secure(Response::new(code, "application/json; charset=utf-8", body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::Mutex;
    use std::time::Duration;

    #[test]
    fn token_is_256_bit_hex_and_unique() {
        let a = new_token().unwrap();
        let b = new_token().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }

    #[test]
    fn page_needs_no_unsafe_inline() {
        let lower = INDEX_HTML.to_ascii_lowercase();
        for attr in [
            " onclick=",
            " oninput=",
            " onkeydown=",
            " onload=",
            " onerror=",
            " onchange=",
            " style=\"",
            " style='",
        ] {
            assert!(!lower.contains(attr), "inline attribute {attr} found");
        }
        assert_eq!(INDEX_HTML.matches("<script>").count(), 1);
        assert_eq!(INDEX_HTML.matches("<style>").count(), 1);
    }

    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<String>>,
    }

    impl Backend for Fake {
        fn snapshot(&self) -> Value {
            json!({ "apps": [], "bytes_measured": false })
        }
        fn dismiss(&self, id: String) {
            self.calls.lock().unwrap().push(format!("dismiss:{id}"));
        }
        fn block(
            &self,
            t: &str,
            v: &str,
            _l: String,
            _s: Option<i64>,
            confirm_infra: bool,
        ) -> Result<Value, BlockError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("block:{t}:{v}:{confirm_infra}"));
            if t == "ip" && v == "192.168.1.1" && !confirm_infra {
                return Err(BlockError::NeedsInfraConfirm {
                    ip: v.to_string(),
                    role: "your router (default gateway)",
                });
            }
            if t == "ip" && v == "192.168.1.1" && confirm_infra {
                return Ok(json!({ "id": "blk-gw", "target_type": "ip", "target_value": v }));
            }
            Err(BlockError::Refused("not elevated".into()))
        }
        fn unblock(&self, _id: &str) -> Result<bool, String> {
            Ok(false)
        }
        fn check_domain(&self, d: &str) -> Result<Value, String> {
            Ok(json!({ "queried_domain": d }))
        }
        fn set_history(&self, logging: bool, days: u32) -> Result<(), String> {
            if [1, 7, 30, 90].contains(&days) {
                self.calls
                    .lock()
                    .unwrap()
                    .push(format!("history:{logging}:{days}"));
                Ok(())
            } else {
                Err("bad days".into())
            }
        }
        fn clear_history(&self) {
            self.calls.lock().unwrap().push("clear".into());
        }
        fn set_notifications(&self, enabled: bool) {
            self.calls.lock().unwrap().push(format!("notify:{enabled}"));
        }
        fn test_notification(&self) -> Result<(), String> {
            Err("no notifier in tests".into())
        }
        fn app_history(&self, app_key: &str, days: u32) -> Result<Value, String> {
            if app_key == "known" && days == 30 {
                Ok(json!({ "app_key": app_key, "days": [] }))
            } else {
                Err("no history".into())
            }
        }
    }

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn start() -> (u16, Arc<Fake>) {
        let listener = bind_local(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        let fake = Arc::new(Fake::default());
        let b = Arc::clone(&fake);
        let limits = Limits {
            read_timeout: Duration::from_millis(300),
            deadline: Duration::from_millis(800),
            ..Limits::default()
        };
        std::thread::spawn(move || serve(listener, b, TOKEN.to_string(), limits));
        (port, fake)
    }

    fn send(port: u16, raw: &str) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        let code = out.get(9..12).and_then(|c| c.parse().ok()).unwrap_or(0);
        (code, out)
    }

    fn get(port: u16, path: &str, token: Option<&str>, host: Option<String>) -> (u16, String) {
        let host = host.unwrap_or_else(|| format!("127.0.0.1:{port}"));
        let tok = token
            .map(|t| format!("X-Pane-Token: {t}\r\n"))
            .unwrap_or_default();
        send(
            port,
            &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{tok}\r\n"),
        )
    }

    fn post(port: u16, path: &str, body: &str, origin: Option<String>, ct: &str) -> (u16, String) {
        let origin = origin
            .map(|o| format!("Origin: {o}\r\n"))
            .unwrap_or_default();
        send(
            port,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Pane-Token: {TOKEN}\r\n{origin}Content-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
    }

    #[test]
    fn end_to_end_security_checks() {
        let (port, fake) = start();
        let me = Some(format!("http://127.0.0.1:{port}"));

        // Page: public, with nonce-based CSP and no unsafe-inline.
        let (c, page) = get(port, "/", None, None);
        assert_eq!(c, 200);
        assert!(page.contains("Content-Security-Policy: default-src 'none'; script-src 'nonce-"));
        assert!(!page.contains("unsafe-inline"));
        assert!(page.contains("X-Frame-Options: DENY"));
        assert!(page.contains("<style nonce=\"") && page.contains("<script nonce=\""));

        // Token and Host checks.
        assert_eq!(get(port, "/api/snapshot", None, None).0, 401);
        assert_eq!(get(port, "/api/snapshot", Some("bad"), None).0, 401);
        assert_eq!(get(port, "/api/snapshot", Some(TOKEN), None).0, 200);
        assert_eq!(get(port, "/api/snapshot?x=1", Some(TOKEN), None).0, 200);
        assert_eq!(
            get(
                port,
                "/api/snapshot",
                Some(TOKEN),
                Some("evil.example".into())
            )
            .0,
            421
        );
        let (c, guide) = get(port, "/api/guide", Some(TOKEN), None);
        assert_eq!(c, 200);
        assert!(guide.contains("# How to read Pane"));

        // POST checks: origin, content type, size.
        let ok = r#"{"id":"x"}"#;
        assert_eq!(
            post(port, "/api/dismiss", ok, None, "application/json").0,
            403
        );
        assert_eq!(
            post(
                port,
                "/api/dismiss",
                ok,
                Some("http://evil.example".into()),
                "application/json"
            )
            .0,
            403
        );
        assert_eq!(
            post(port, "/api/dismiss", ok, me.clone(), "text/plain").0,
            415
        );
        assert_eq!(
            post(port, "/api/dismiss", ok, me.clone(), "application/json").0,
            200
        );
        assert_eq!(
            post(port, "/api/dismiss", "{", me.clone(), "application/json").0,
            400
        );
        let big = "x".repeat(70 * 1024);
        assert_eq!(
            post(port, "/api/dismiss", &big, me.clone(), "application/json").0,
            413
        );

        // History endpoints.
        assert_eq!(
            post(
                port,
                "/api/history",
                r#"{"logging_enabled":false,"retention_days":7}"#,
                me.clone(),
                "application/json"
            )
            .0,
            200
        );
        assert_eq!(
            post(
                port,
                "/api/history",
                r#"{"logging_enabled":true,"retention_days":5}"#,
                me.clone(),
                "application/json"
            )
            .0,
            400
        );
        assert_eq!(
            post(
                port,
                "/api/history/clear",
                "{}",
                me.clone(),
                "application/json"
            )
            .0,
            200
        );
        assert_eq!(
            post(
                port,
                "/api/notifications",
                r#"{"enabled":false}"#,
                me.clone(),
                "application/json"
            )
            .0,
            200
        );
        assert_eq!(
            post(
                port,
                "/api/notifications",
                r#"{"enabled":"yes"}"#,
                me.clone(),
                "application/json"
            )
            .0,
            400
        );
        assert_eq!(
            post(
                port,
                "/api/notifications/test",
                "{}",
                me.clone(),
                "application/json"
            )
            .0,
            409
        );
        assert_eq!(
            post(
                port,
                "/api/app-history",
                r#"{"app_key":"known","days":30}"#,
                me.clone(),
                "application/json"
            )
            .0,
            200
        );
        assert_eq!(
            post(
                port,
                "/api/app-history",
                r#"{"app_key":"other","days":30}"#,
                me.clone(),
                "application/json"
            )
            .0,
            404
        );
        assert_eq!(get(port, "/api/check-domain", Some(TOKEN), None).0, 404);

        // Gateway/DNS block returns 409 confirm_required until confirm_infra is true.
        let (c, gw_resp) = post(
            port,
            "/api/block",
            r#"{"target_type":"ip","target_value":"192.168.1.1","duration_secs":900}"#,
            me.clone(),
            "application/json",
        );
        assert_eq!(c, 409);
        assert!(gw_resp.contains("\"confirm_required\":true"));
        assert_eq!(
            post(
                port,
                "/api/block",
                r#"{"target_type":"ip","target_value":"192.168.1.1","duration_secs":900,"confirm_infra":true}"#,
                me.clone(),
                "application/json",
            )
            .0,
            200
        );

        let calls = fake.calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec![
                "dismiss:x",
                "history:false:7",
                "clear",
                "notify:false",
                "block:ip:192.168.1.1:false",
                "block:ip:192.168.1.1:true"
            ]
        );
    }

    #[test]
    fn slow_sender_is_cut_off() {
        let (port, _) = start();
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .unwrap();
        // Never finish the headers. The server must give up on its own.
        let t = std::time::Instant::now();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        assert!(out.starts_with("HTTP/1.1 408"), "{out}");
        assert!(t.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn busy_workers_do_not_block_new_requests_forever() {
        let (port, _) = start();
        // Occupy every worker with a connection that sends nothing.
        let idle: Vec<TcpStream> = (0..4)
            .map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap())
            .collect();
        let t = std::time::Instant::now();
        let (c, _) = get(port, "/api/snapshot", Some(TOKEN), None);
        assert_eq!(c, 200);
        assert!(t.elapsed() < Duration::from_secs(3));
        drop(idle);
    }
}
