//! A deliberately small HTTP/1.1 server core for Pane's loopback UI (std only).
//!
//! It replaces `tiny_http`, which had no read timeouts: a handful of local connections that
//! sent bytes slowly could occupy every worker. Here every request has hard limits:
//!
//! - one request per connection (`Connection: close`), no keep-alive and no pipelining;
//! - request line and headers together at most [`Limits::max_head`] bytes, at most
//!   [`MAX_HEADERS`] headers, no obsolete line folding;
//! - bodies only with `Content-Length` (chunked `Transfer-Encoding` gets 501), at most
//!   [`Limits::max_body`] bytes;
//! - a per-read timeout and an overall deadline per request, so a slow sender is cut off.
//!
//! Only what Pane's page sends is supported. Anything else is refused.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{sync_channel, TrySendError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub const MAX_HEADERS: usize = 64;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_head: usize,
    pub max_body: usize,
    /// Longest wait for any single read.
    pub read_timeout: Duration,
    /// Longest time to receive one whole request.
    pub deadline: Duration,
    pub workers: usize,
    /// Accepted connections waiting for a worker; beyond this new connections are closed.
    pub queue: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_head: 16 * 1024,
            max_body: 64 * 1024,
            read_timeout: Duration::from_secs(3),
            deadline: Duration::from_secs(10),
            workers: 4,
            queue: 32,
        }
    }
}

#[derive(Debug)]
pub struct Request {
    pub method: String,
    /// Path without the query string.
    pub path: String,
    /// Header names lower-cased, values trimmed.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Connection closed before a full request arrived (no reply needed).
    Closed,
    /// Reply with this status code.
    Status(u16),
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: vec![("Content-Type", content_type.to_string())],
            body: body.into(),
        }
    }

    pub fn with_header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        let mut head = format!("HTTP/1.1 {} {}\r\n", self.status, reason(self.status));
        for (k, v) in &self.headers {
            // Header values are produced by Pane itself; strip CR/LF defensively anyway.
            let v: String = v.chars().filter(|c| *c != '\r' && *c != '\n').collect();
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            self.body.len()
        ));
        w.write_all(head.as_bytes())?;
        w.write_all(&self.body)?;
        w.flush()
    }
}

pub fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Status",
    }
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn timed_out(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Reads one request from `r`. The caller must have set a read timeout on the underlying
/// stream; `deadline` bounds the total time across reads.
pub fn read_request<R: Read>(
    r: &mut R,
    limits: &Limits,
    deadline: Instant,
) -> Result<Request, ParseError> {
    let mut buf: Vec<u8> = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];

    // 1. Request line and headers.
    let head_end = loop {
        if let Some(pos) = find_head_end(&buf) {
            break pos;
        }
        if buf.len() > limits.max_head {
            return Err(ParseError::Status(431));
        }
        if Instant::now() >= deadline {
            return Err(ParseError::Status(408));
        }
        match r.read(&mut chunk) {
            Ok(0) => return Err(ParseError::Closed),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if timed_out(&e) => return Err(ParseError::Status(408)),
            Err(_) => return Err(ParseError::Closed),
        }
    };
    if head_end > limits.max_head {
        return Err(ParseError::Status(431));
    }
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| ParseError::Status(400))?;
    let mut lines = head.split("\r\n");

    let request_line = lines.next().ok_or(ParseError::Status(400))?;
    let mut parts = request_line.split(' ');
    let (method, target, version) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(t), Some(v), None) => (m, t, v),
        _ => return Err(ParseError::Status(400)),
    };
    if method.is_empty() || !method.bytes().all(is_token_char) {
        return Err(ParseError::Status(400));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ParseError::Status(505));
    }
    if !target.starts_with('/') || target.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(ParseError::Status(400));
    }
    let path = target.split(['?', '#']).next().unwrap_or("/").to_string();

    let mut headers = Vec::new();
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ParseError::Status(400)); // obsolete line folding
        }
        let (name, value) = line.split_once(':').ok_or(ParseError::Status(400))?;
        if name.is_empty() || !name.bytes().all(is_token_char) {
            return Err(ParseError::Status(400));
        }
        if value.bytes().any(|b| (b < b' ' && b != b'\t') || b == 0x7f) {
            return Err(ParseError::Status(400));
        }
        headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
        if headers.len() > MAX_HEADERS {
            return Err(ParseError::Status(431));
        }
    }

    // 2. Body framing: Content-Length only.
    if headers.iter().any(|(k, _)| k == "transfer-encoding") {
        return Err(ParseError::Status(501));
    }
    let mut content_length: Option<usize> = None;
    for (_, v) in headers.iter().filter(|(k, _)| k == "content-length") {
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) || v.len() > 12 {
            return Err(ParseError::Status(400));
        }
        let n: usize = v.parse().map_err(|_| ParseError::Status(400))?;
        if content_length.is_some_and(|prev| prev != n) {
            return Err(ParseError::Status(400)); // conflicting lengths: request smuggling shape
        }
        content_length = Some(n);
    }
    let body_len = content_length.unwrap_or(0);
    if body_len > limits.max_body {
        return Err(ParseError::Status(413));
    }

    // 3. Body.
    let mut body: Vec<u8> = buf[head_end + 4..].to_vec();
    if body.len() > body_len {
        body.truncate(body_len); // bytes after the body are ignored (no pipelining)
    }
    while body.len() < body_len {
        if Instant::now() >= deadline {
            return Err(ParseError::Status(408));
        }
        let want = (body_len - body.len()).min(chunk.len());
        match r.read(&mut chunk[..want]) {
            Ok(0) => return Err(ParseError::Closed),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if timed_out(&e) => return Err(ParseError::Status(408)),
            Err(_) => return Err(ParseError::Closed),
        }
    }

    Ok(Request {
        method: method.to_string(),
        path,
        headers,
        body,
    })
}

/// Runs the accept loop on `listener` (blocking). Each connection is handled by one of
/// `limits.workers` threads; when all are busy and the queue is full, new connections are
/// closed immediately instead of piling up.
pub fn serve<H>(listener: TcpListener, limits: Limits, handler: H) -> io::Result<()>
where
    H: Fn(Request) -> Response + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    let (tx, rx) = sync_channel::<TcpStream>(limits.queue);
    let rx = Arc::new(std::sync::Mutex::new(rx));
    for i in 0..limits.workers.max(1) {
        let rx = Arc::clone(&rx);
        let handler = Arc::clone(&handler);
        thread::Builder::new()
            .name(format!("pane-http-{i}"))
            .spawn(move || loop {
                let next = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                let Ok(stream) = next else { break };
                // A panic while handling one request must not kill the worker.
                let h = Arc::clone(&handler);
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    handle_connection(stream, &limits, &*h)
                }));
            })?;
    }
    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        // Defence in depth: the listener is bound to 127.0.0.1, but check the peer anyway.
        let loopback = stream
            .peer_addr()
            .map(|a| a.ip().is_loopback())
            .unwrap_or(false);
        if !loopback {
            continue;
        }
        match tx.try_send(stream) {
            Ok(()) => {}
            Err(TrySendError::Full(s)) => {
                let _ = Response::new(503, "text/plain; charset=utf-8", "Busy").write_to(&mut &s);
            }
            Err(TrySendError::Disconnected(_)) => break,
        }
    }
    Ok(())
}

fn handle_connection<H: Fn(Request) -> Response>(stream: TcpStream, limits: &Limits, handler: &H) {
    let _ = stream.set_read_timeout(Some(limits.read_timeout));
    let _ = stream.set_write_timeout(Some(limits.read_timeout));
    let _ = stream.set_nodelay(true);
    let deadline = Instant::now() + limits.deadline;
    let mut reader = &stream;
    let resp = match read_request(&mut reader, limits, deadline) {
        Ok(req) => handler(req),
        Err(ParseError::Closed) => return,
        Err(ParseError::Status(code)) => {
            Response::new(code, "text/plain; charset=utf-8", reason(code))
        }
    };
    let mut writer = &stream;
    let _ = resp.write_to(&mut writer);
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn parse(raw: &[u8]) -> Result<Request, ParseError> {
        let limits = Limits::default();
        read_request(
            &mut Cursor::new(raw.to_vec()),
            &limits,
            Instant::now() + Duration::from_secs(5),
        )
    }

    #[test]
    fn parses_get_and_strips_query() {
        let r = parse(
            b"GET /api/snapshot?x=1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\nX-Pane-Token: abc\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.path, "/api/snapshot");
        assert_eq!(r.header("x-pane-token"), Some("abc"));
        assert_eq!(r.header("HOST"), Some("127.0.0.1:1"));
    }

    #[test]
    fn parses_post_body_by_content_length() {
        let r = parse(b"POST /api/x HTTP/1.1\r\nContent-Length: 5\r\n\r\nhelloEXTRA").unwrap();
        assert_eq!(r.body, b"hello");
    }

    #[test]
    fn refuses_unsafe_framing() {
        assert_eq!(
            parse(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap_err(),
            ParseError::Status(501)
        );
        assert_eq!(
            parse(b"POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd")
                .unwrap_err(),
            ParseError::Status(400)
        );
        assert_eq!(
            parse(b"POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n").unwrap_err(),
            ParseError::Status(400)
        );
        assert_eq!(
            parse(b"GET / HTTP/1.1\r\nX: a\r\n folded\r\n\r\n").unwrap_err(),
            ParseError::Status(400)
        );
        assert_eq!(
            parse(b"GET / HTTP/2.0\r\n\r\n").unwrap_err(),
            ParseError::Status(505)
        );
        assert_eq!(
            parse(b"GET http://x/ HTTP/1.1\r\n\r\n").unwrap_err(),
            ParseError::Status(400)
        );
        assert_eq!(
            parse(b"GET / HTTP/1.1\r\nBad Name: x\r\n\r\n").unwrap_err(),
            ParseError::Status(400)
        );
    }

    #[test]
    fn enforces_size_limits() {
        let big = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            64 * 1024 + 1
        );
        assert_eq!(parse(big.as_bytes()).unwrap_err(), ParseError::Status(413));
        let mut long = b"GET / HTTP/1.1\r\nX: ".to_vec();
        long.extend(std::iter::repeat_n(b'a', 20_000));
        long.extend_from_slice(b"\r\n\r\n");
        assert_eq!(parse(&long).unwrap_err(), ParseError::Status(431));
        let mut many = b"GET / HTTP/1.1\r\n".to_vec();
        for i in 0..70 {
            many.extend(format!("H{i}: v\r\n").bytes());
        }
        many.extend_from_slice(b"\r\n");
        assert_eq!(parse(&many).unwrap_err(), ParseError::Status(431));
    }

    #[test]
    fn truncated_request_is_closed_not_answered() {
        assert_eq!(
            parse(b"GET / HTTP/1.1\r\nHost: x\r\n").unwrap_err(),
            ParseError::Closed
        );
        assert_eq!(
            parse(b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc").unwrap_err(),
            ParseError::Closed
        );
    }

    #[test]
    fn parser_survives_random_bytes() {
        let mut s = 0xDEAD_BEEF_CAFE_F00Du64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let seeds: [&[u8]; 3] = [
            b"GET / HTTP/1.1\r\n",
            b"POST /api/x HTTP/1.1\r\nContent-Length: 4\r\n",
            b"",
        ];
        for round in 0..20_000 {
            let mut buf = seeds[round % 3].to_vec();
            let n = (next() % 300) as usize;
            for _ in 0..n {
                let b = match next() % 8 {
                    0 => b'\r',
                    1 => b'\n',
                    2 => b':',
                    3 => b' ',
                    _ => next() as u8,
                };
                buf.push(b);
            }
            if round % 2 == 0 {
                buf.extend_from_slice(b"\r\n\r\n");
            }
            let _ = parse(&buf);
        }
    }

    #[test]
    fn response_has_length_and_close() {
        let mut out = Vec::new();
        Response::new(200, "text/plain", "hi")
            .with_header("X-Test", "a\r\nInjected: 1")
            .write_to(&mut out)
            .unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(s.contains("Content-Length: 2\r\n"));
        assert!(s.contains("Connection: close\r\n"));
        assert!(
            s.contains("X-Test: aInjected: 1\r\n"),
            "CR/LF must be stripped: {s}"
        );
        assert!(s.ends_with("\r\n\r\nhi"));
    }
}
