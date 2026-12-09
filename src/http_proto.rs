use std::collections::BTreeMap;
use std::io::{self, BufRead, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::error::VcrError;

pub const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_HEADER_COUNT: usize = 128;
pub const MAX_LINE_BYTES: usize = 16 * 1024;
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SSE_EVENT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CONCURRENT_CONNS: usize = 256;

pub struct ActiveConnGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveConnGuard {
    pub fn try_acquire(counter: &Arc<AtomicUsize>) -> Option<Self> {
        let mut cur = counter.load(Ordering::Relaxed);
        loop {
            if cur >= MAX_CONCURRENT_CONNS {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn json_error_body(msg: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "error": msg }))
        .unwrap_or_else(|_| b"{\"error\":\"internal error\"}".to_vec())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamUrl {
    pub host: String,
    pub port: u16,
    pub base_path: String,
    pub is_ipv6: bool,
}

impl UpstreamUrl {
    pub fn parse(raw: &str) -> Result<Self, VcrError> {
        if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(VcrError::InvalidArg(
                "invalid --upstream URL: contains whitespace or control characters".into(),
            ));
        }
        let rest = if let Some(r) = raw.strip_prefix("http://") {
            r
        } else if raw.starts_with("https://") {
            return Err(VcrError::InvalidArg(
                "https:// upstream is not supported in pure-std mode; terminate TLS locally and pass http://...".into(),
            ));
        } else {
            return Err(VcrError::InvalidArg(
                "invalid --upstream URL: expected http://host[:port][/path]".into(),
            ));
        };

        if rest.contains('?') || rest.contains('#') {
            return Err(VcrError::InvalidArg(
                "invalid --upstream URL: query strings (?) and fragments (#) are not allowed"
                    .into(),
            ));
        }

        let (authority, path_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if authority.is_empty() {
            return Err(VcrError::InvalidArg(
                "invalid --upstream URL: missing host".into(),
            ));
        }
        if authority.contains('@') {
            return Err(VcrError::InvalidArg(
                "invalid --upstream URL: embedded userinfo is not allowed".into(),
            ));
        }

        let (host, port, is_ipv6) = if let Some(after_open) = authority.strip_prefix('[') {
            let close = after_open.find(']').ok_or_else(|| {
                VcrError::InvalidArg("invalid --upstream URL: unclosed IPv6 host".into())
            })?;
            let h = &after_open[..close];
            if h.is_empty() {
                return Err(VcrError::InvalidArg(
                    "invalid --upstream URL: empty IPv6 host".into(),
                ));
            }
            let tail = &after_open[close + 1..];
            let p = if tail.is_empty() {
                80
            } else if let Some(p_str) = tail.strip_prefix(':') {
                parse_port(p_str)?
            } else {
                return Err(VcrError::InvalidArg(
                    "invalid --upstream URL: unexpected characters after IPv6 host".into(),
                ));
            };
            (h.to_string(), p, true)
        } else if let Some((h, p_str)) = authority.rsplit_once(':') {
            if h.is_empty() || h.contains(':') {
                return Err(VcrError::InvalidArg(
                    "invalid --upstream URL: invalid host/port".into(),
                ));
            }
            (h.to_string(), parse_port(p_str)?, false)
        } else {
            (authority.to_string(), 80, false)
        };

        let base_path = path_part.trim_end_matches('/').to_string();
        Ok(Self {
            host,
            port,
            base_path,
            is_ipv6,
        })
    }

    pub fn connect_addr(&self) -> String {
        if self.is_ipv6 {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn host_header(&self) -> String {
        let host_disp = if self.is_ipv6 {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 80 {
            host_disp
        } else {
            format!("{host_disp}:{}", self.port)
        }
    }

    pub fn resolve_target(&self, client_target: &str) -> String {
        if self.base_path.is_empty() {
            return client_target.to_string();
        }
        if client_target == "/" {
            return self.base_path.clone();
        }
        if client_target == self.base_path
            || client_target
                .strip_prefix(&self.base_path)
                .is_some_and(|tail| tail.starts_with('/') || tail.starts_with('?'))
        {
            return client_target.to_string();
        }
        format!("{}{}", self.base_path, client_target)
    }
}

fn parse_port(s: &str) -> Result<u16, VcrError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VcrError::InvalidArg(format!(
            "invalid --upstream URL: invalid port '{s}'"
        )));
    }
    let port: u16 = s.parse().map_err(|_| {
        VcrError::InvalidArg(format!("invalid --upstream URL: port out of range '{s}'"))
    })?;
    if port == 0 {
        return Err(VcrError::InvalidArg(
            "invalid --upstream URL: port 0 is not valid for upstream".into(),
        ));
    }
    Ok(port)
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpResponseHead {
    pub version: String,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    None,
    ContentLength(usize),
    Chunked,
    UntilEof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub id: Option<String>,
    pub data: String,
    pub raw: Vec<u8>,
}

pub fn read_limited_line<R: BufRead>(
    reader: &mut R,
    max_len: usize,
) -> Result<Option<Vec<u8>>, VcrError> {
    let mut out = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            return Ok(Some(out));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() + take > max_len {
                return Err(VcrError::Http(format!(
                    "HTTP line exceeds maximum length of {max_len} bytes"
                )));
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(Some(out));
        }
        let n = available.len();
        if out.len() + n > max_len {
            return Err(VcrError::Http(format!(
                "HTTP line exceeds maximum length of {max_len} bytes"
            )));
        }
        out.extend_from_slice(available);
        reader.consume(n);
    }
}

fn strip_crlf(line: &[u8]) -> Result<&[u8], VcrError> {
    let trimmed = if let Some(s) = line.strip_suffix(b"\r\n") {
        s
    } else if let Some(s) = line.strip_suffix(b"\n") {
        s
    } else {
        return Err(VcrError::Http("truncated HTTP line without newline".into()));
    };
    if trimmed.contains(&b'\r') || trimmed.contains(&b'\0') {
        return Err(VcrError::Http(
            "illegal CR or NUL byte inside HTTP line".into(),
        ));
    }
    Ok(trimmed)
}

pub fn is_valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

pub fn validate_header_pair(name: &str, value: &str) -> Result<(), VcrError> {
    if !is_valid_token(name) {
        return Err(VcrError::Http(format!("invalid HTTP header name '{name}'")));
    }
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0' || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(VcrError::Http(format!(
            "illegal control/CRLF character in header '{name}'"
        )));
    }
    Ok(())
}

fn parse_headers<R: BufRead>(
    reader: &mut R,
    initial_bytes: usize,
) -> Result<Vec<(String, String)>, VcrError> {
    let mut headers = Vec::new();
    let mut total_bytes = initial_bytes;
    loop {
        let Some(raw_line) = read_limited_line(reader, MAX_LINE_BYTES)? else {
            return Err(VcrError::Http(
                "unexpected EOF while reading HTTP headers".into(),
            ));
        };
        total_bytes += raw_line.len();
        if total_bytes > MAX_HEADER_BYTES {
            return Err(VcrError::Http(format!(
                "HTTP headers exceed maximum size of {MAX_HEADER_BYTES} bytes"
            )));
        }
        let line = strip_crlf(&raw_line)?;
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return Err(VcrError::Http(format!(
                "HTTP header count exceeds maximum of {MAX_HEADER_COUNT}"
            )));
        }
        let line_str = std::str::from_utf8(line)
            .map_err(|_| VcrError::Http("HTTP header line is not valid UTF-8".into()))?;
        let (name, raw_val) = line_str
            .split_once(':')
            .ok_or_else(|| VcrError::Http("malformed HTTP header line missing ':'".into()))?;
        let val = raw_val.trim_matches(|c| c == ' ' || c == '\t');
        validate_header_pair(name, val)?;
        headers.push((name.to_string(), val.to_string()));
    }
    Ok(headers)
}

pub fn parse_framing(
    headers: &[(String, String)],
    allow_eof_body: bool,
) -> Result<BodyFraming, VcrError> {
    let mut content_lengths: Vec<u64> = Vec::new();
    let mut transfer_encodings: Vec<String> = Vec::new();
    let mut saw_transfer_encoding = false;

    for (name, val) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            for part in val.split(',') {
                let tok = part.trim();
                if tok.is_empty() || !tok.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(VcrError::Http(format!("invalid Content-Length '{val}'")));
                }
                let parsed: u64 = tok
                    .parse()
                    .map_err(|_| VcrError::Http(format!("Content-Length overflow '{val}'")))?;
                content_lengths.push(parsed);
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            saw_transfer_encoding = true;
            for part in val.split(',') {
                let tok = part.trim().to_ascii_lowercase();
                if !tok.is_empty() {
                    transfer_encodings.push(tok);
                }
            }
        }
    }

    if !content_lengths.is_empty() && saw_transfer_encoding {
        return Err(VcrError::Http(
            "ambiguous HTTP framing: both Content-Length and Transfer-Encoding present".into(),
        ));
    }

    if saw_transfer_encoding {
        if transfer_encodings.len() == 1 && transfer_encodings[0] == "chunked" {
            return Ok(BodyFraming::Chunked);
        }
        return Err(VcrError::Http(format!(
            "unsupported or ambiguous Transfer-Encoding: {}",
            if transfer_encodings.is_empty() {
                "<empty>".to_string()
            } else {
                transfer_encodings.join(", ")
            }
        )));
    }

    if let Some(&first) = content_lengths.first() {
        if content_lengths.iter().any(|&v| v != first) {
            return Err(VcrError::Http(
                "conflicting duplicate Content-Length headers".into(),
            ));
        }
        if first > MAX_BODY_BYTES as u64 {
            return Err(VcrError::Http(format!(
                "Content-Length {first} exceeds maximum of {MAX_BODY_BYTES} bytes"
            )));
        }
        return Ok(BodyFraming::ContentLength(first as usize));
    }

    Ok(if allow_eof_body {
        BodyFraming::UntilEof
    } else {
        BodyFraming::None
    })
}

pub fn read_http_request<R: BufRead>(reader: &mut R) -> Result<Option<HttpRequest>, VcrError> {
    let Some(first_raw) = read_limited_line(reader, MAX_LINE_BYTES)? else {
        return Ok(None);
    };
    let first_bytes = first_raw.len();
    let first = strip_crlf(&first_raw)?;
    let first_str = std::str::from_utf8(first)
        .map_err(|_| VcrError::Http("HTTP request line is not valid UTF-8".into()))?;
    let mut parts = first_str.split(' ');
    let method = parts
        .next()
        .ok_or_else(|| VcrError::Http("missing HTTP method".into()))?;
    let target = parts
        .next()
        .ok_or_else(|| VcrError::Http("missing HTTP request target".into()))?;
    let version = parts
        .next()
        .ok_or_else(|| VcrError::Http("missing HTTP version".into()))?;
    if parts.next().is_some() {
        return Err(VcrError::Http(
            "malformed HTTP request line: extra whitespace".into(),
        ));
    }
    if !is_valid_token(method) {
        return Err(VcrError::Http(format!("invalid HTTP method '{method}'")));
    }
    if target.is_empty() || target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(VcrError::Http(format!(
            "invalid HTTP request target '{target}'"
        )));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(VcrError::Http(format!(
            "unsupported HTTP version '{version}'"
        )));
    }

    let headers = parse_headers(reader, first_bytes)?;
    let framing = parse_framing(&headers, false)?;
    let body = read_body_bytes(reader, framing, MAX_BODY_BYTES)?;

    Ok(Some(HttpRequest {
        method: method.to_string(),
        target: target.to_string(),
        version: version.to_string(),
        headers,
        body,
    }))
}

pub fn read_http_response_head<R: BufRead>(reader: &mut R) -> Result<HttpResponseHead, VcrError> {
    let Some(first_raw) = read_limited_line(reader, MAX_LINE_BYTES)? else {
        return Err(VcrError::Http(
            "upstream closed connection before HTTP status line".into(),
        ));
    };
    let first_bytes = first_raw.len();
    let first = strip_crlf(&first_raw)?;
    let first_str = std::str::from_utf8(first)
        .map_err(|_| VcrError::Http("HTTP status line is not valid UTF-8".into()))?;
    let (version, rest) = first_str
        .split_once(' ')
        .ok_or_else(|| VcrError::Http("malformed HTTP status line".into()))?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(VcrError::Http(format!(
            "unsupported upstream HTTP version '{version}'"
        )));
    }
    let (code_str, reason) = match rest.split_once(' ') {
        Some((c, r)) => (c, r),
        None => (rest, ""),
    };
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VcrError::Http(format!(
            "invalid HTTP status code '{code_str}'"
        )));
    }
    let status: u16 = code_str
        .parse()
        .map_err(|_| VcrError::Http(format!("invalid HTTP status code '{code_str}'")))?;
    let headers = parse_headers(reader, first_bytes)?;

    Ok(HttpResponseHead {
        version: version.to_string(),
        status,
        reason: reason.to_string(),
        headers,
    })
}

pub fn response_has_no_body(req_method: &str, status: u16) -> bool {
    req_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
}

pub fn read_body_bytes<R: BufRead>(
    reader: &mut R,
    framing: BodyFraming,
    max_bytes: usize,
) -> Result<Vec<u8>, VcrError> {
    match framing {
        BodyFraming::None => Ok(Vec::new()),
        BodyFraming::ContentLength(len) => {
            if len > max_bytes {
                return Err(VcrError::Http(format!(
                    "HTTP body length {len} exceeds maximum of {max_bytes} bytes"
                )));
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body)?;
            Ok(body)
        }
        BodyFraming::Chunked => {
            let mut chunked = ChunkedReader::new(reader, max_bytes);
            let mut body = Vec::new();
            chunked.read_to_end(&mut body)?;
            Ok(body)
        }
        BodyFraming::UntilEof => {
            let mut body = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                if body.len() + n > max_bytes {
                    return Err(VcrError::Http(format!(
                        "HTTP body exceeds maximum of {max_bytes} bytes"
                    )));
                }
                body.extend_from_slice(&buf[..n]);
            }
            Ok(body)
        }
    }
}

pub struct ChunkedReader<R> {
    inner: R,
    remaining: usize,
    total_read: usize,
    max_bytes: usize,
    finished: bool,
}

impl<R: BufRead> ChunkedReader<R> {
    pub fn new(inner: R, max_bytes: usize) -> Self {
        Self {
            inner,
            remaining: 0,
            total_read: 0,
            max_bytes,
            finished: false,
        }
    }

    fn read_next_chunk_header(&mut self) -> io::Result<usize> {
        let line_raw = read_limited_line(&mut self.inner, MAX_LINE_BYTES)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF in chunk size")
            })?;
        let line = strip_crlf(&line_raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let line_str = std::str::from_utf8(line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 chunk size"))?;
        let size_hex = line_str.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid chunk size '{size_hex}'"),
            ));
        }
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size overflow"))?;
        if size == 0 {
            // Consume optional trailer lines until blank line.
            let mut trailer_bytes = 0usize;
            loop {
                let t_raw = read_limited_line(&mut self.inner, MAX_LINE_BYTES)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF in chunk trailers",
                        )
                    })?;
                trailer_bytes += t_raw.len();
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunk trailers exceed max header size",
                    ));
                }
                let t = strip_crlf(&t_raw)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                if t.is_empty() {
                    break;
                }
            }
            self.finished = true;
            return Ok(0);
        }
        if self.total_read.saturating_add(size) > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("chunked body exceeds maximum of {} bytes", self.max_bytes),
            ));
        }
        Ok(size)
    }

    fn consume_chunk_crlf(&mut self) -> io::Result<()> {
        let mut crlf = [0u8; 2];
        self.inner.read_exact(&mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk payload",
            ));
        }
        Ok(())
    }
}

impl<R: BufRead> Read for ChunkedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.finished || buf.is_empty() {
            return Ok(0);
        }
        while self.remaining == 0 {
            let next = self.read_next_chunk_header()?;
            if next == 0 {
                return Ok(0);
            }
            self.remaining = next;
        }
        let to_read = buf.len().min(self.remaining);
        let n = self.inner.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF inside chunk payload",
            ));
        }
        self.remaining -= n;
        self.total_read += n;
        if self.remaining == 0 {
            self.consume_chunk_crlf()?;
        }
        Ok(n)
    }
}

pub fn read_next_sse_event<R: BufRead>(reader: &mut R) -> Result<Option<SseEvent>, VcrError> {
    let mut event_name: Option<String> = None;
    let mut event_id: Option<String> = None;
    let mut data_lines: Vec<String> = Vec::new();
    let mut raw = Vec::new();
    let mut saw_any = false;

    loop {
        let Some(line_bytes) = read_limited_line(reader, MAX_SSE_EVENT_BYTES)? else {
            if saw_any && !data_lines.is_empty() {
                return Ok(Some(SseEvent {
                    event: event_name,
                    id: event_id,
                    data: data_lines.join("\n"),
                    raw,
                }));
            }
            return Ok(None);
        };
        if raw.len() + line_bytes.len() > MAX_SSE_EVENT_BYTES {
            return Err(VcrError::Http(format!(
                "SSE event exceeds maximum of {MAX_SSE_EVENT_BYTES} bytes"
            )));
        }
        raw.extend_from_slice(&line_bytes);

        let trimmed = line_bytes
            .strip_suffix(b"\r\n")
            .or_else(|| line_bytes.strip_suffix(b"\n"))
            .unwrap_or(&line_bytes);

        if trimmed.is_empty() {
            if !data_lines.is_empty() {
                return Ok(Some(SseEvent {
                    event: event_name,
                    id: event_id,
                    data: data_lines.join("\n"),
                    raw,
                }));
            }
            // Empty keep-alive / comment-only block; reset and wait for next event.
            event_name = None;
            event_id = None;
            raw.clear();
            saw_any = false;
            continue;
        }

        saw_any = true;
        let line_str = String::from_utf8_lossy(trimmed);
        if line_str.starts_with(':') {
            continue;
        }
        let (field, val) = match line_str.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line_str.as_ref(), ""),
        };
        match field {
            "event" => event_name = Some(val.to_string()),
            "id" => event_id = Some(val.to_string()),
            "data" => data_lines.push(val.to_string()),
            _ => {}
        }
    }
}

pub fn format_sse_event(event: Option<&str>, id: Option<&str>, data: &str) -> Vec<u8> {
    let mut out = String::new();
    if let Some(ev) = event {
        let clean = ev.replace(['\r', '\n'], "");
        out.push_str("event: ");
        out.push_str(&clean);
        out.push('\n');
    }
    if let Some(eid) = id {
        let clean = eid.replace(['\r', '\n'], "");
        out.push_str("id: ");
        out.push_str(&clean);
        out.push('\n');
    }
    for line in data.split('\n') {
        out.push_str("data: ");
        out.push_str(line.trim_end_matches('\r'));
        out.push('\n');
    }
    out.push('\n');
    out.into_bytes()
}

pub fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn is_event_stream(headers: &[(String, String)]) -> bool {
    header_value(headers, "content-type")
        .map(|ct| ct.split(';').next().unwrap_or("").trim())
        .is_some_and(|mt| mt.eq_ignore_ascii_case("text/event-stream"))
}

pub fn accepts_event_stream(headers: &[(String, String)]) -> bool {
    header_value(headers, "accept")
        .is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"))
}

pub fn accepts_json(headers: &[(String, String)]) -> bool {
    header_value(headers, "accept").is_none_or(|v| {
        let l = v.to_ascii_lowercase();
        l.contains("application/json") || l.contains("*/*")
    })
}

pub fn should_keep_alive(version: &str, headers: &[(String, String)]) -> bool {
    if let Some(conn) = header_value(headers, "connection") {
        let lower = conn.to_ascii_lowercase();
        if lower.split(',').any(|t| t.trim() == "close") {
            return false;
        }
        if lower.split(',').any(|t| t.trim() == "keep-alive") {
            return true;
        }
    }
    version == "HTTP/1.1"
}

pub fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
    )
}

pub fn headers_to_map(headers: &[(String, String)]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in headers {
        let key = k.to_ascii_lowercase();
        map.entry(key)
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(v);
            })
            .or_insert_with(|| v.clone());
    }
    map
}

pub fn write_http_request<W: Write>(
    writer: &mut W,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(), VcrError> {
    if !is_valid_token(method) || target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(VcrError::Http("invalid outgoing HTTP request line".into()));
    }
    write!(writer, "{method} {target} HTTP/1.1\r\n")?;
    for (k, v) in headers {
        validate_header_pair(k, v)?;
        write!(writer, "{k}: {v}\r\n")?;
    }
    let omit_cl = body.is_empty()
        && (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("DELETE"));
    if omit_cl {
        writer.write_all(b"\r\n")?;
    } else {
        write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    }
    if !body.is_empty() {
        writer.write_all(body)?;
    }
    writer.flush()?;
    Ok(())
}

pub fn write_http_response<W: Write>(
    writer: &mut W,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(), VcrError> {
    let reason = status_reason(status);
    write!(writer, "HTTP/1.1 {status} {reason}\r\n")?;
    for (k, v) in headers {
        validate_header_pair(k, v)?;
        write!(writer, "{k}: {v}\r\n")?;
    }
    let no_body_status = (100..200).contains(&status) || status == 204;
    if no_body_status {
        writer.write_all(b"\r\n")?;
    } else {
        write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
        if !body.is_empty() {
            writer.write_all(body)?;
        }
    }
    writer.flush()?;
    Ok(())
}

pub fn write_http_response_head<W: Write>(
    writer: &mut W,
    status: u16,
    headers: &[(String, String)],
) -> Result<(), VcrError> {
    let reason = status_reason(status);
    write!(writer, "HTTP/1.1 {status} {reason}\r\n")?;
    for (k, v) in headers {
        validate_header_pair(k, v)?;
        write!(writer, "{k}: {v}\r\n")?;
    }
    writer.write_all(b"\r\n")?;
    writer.flush()?;
    Ok(())
}

pub fn write_chunk<W: Write>(writer: &mut W, data: &[u8]) -> Result<(), VcrError> {
    if data.is_empty() {
        return Ok(());
    }
    write!(writer, "{:x}\r\n", data.len())?;
    writer.write_all(data)?;
    writer.write_all(b"\r\n")?;
    writer.flush()?;
    Ok(())
}

pub fn write_final_chunk<W: Write>(writer: &mut W) -> Result<(), VcrError> {
    writer.write_all(b"0\r\n\r\n")?;
    writer.flush()?;
    Ok(())
}

pub fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}
