//! Strict HTTP/1 framing, buffered redaction, and streaming SSE redaction.
use httparse::{Header, Status};
use memchr::memmem;
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use usbvault_core::crypto::Secret;
use zeroize::{Zeroize, Zeroizing};

const HEAD: usize = 32 * 1024;
const STREAM_BUF: usize = 16 * 1024;
const MARK: &[u8] = b"[REDACTED_UPSTREAM_ECHO]";
pub const LIMIT: usize = 16 * 1024 * 1024;
pub const MAX_HEADERS: usize = 128;
const MAX_CHUNKS: usize = 65536;
pub type HttpResult<T> = std::result::Result<T, u16>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireError {
    pub status: u16,
    pub code: &'static str,
}

impl WireError {
    pub const fn new(status: u16, code: &'static str) -> Self {
        Self { status, code }
    }

    pub const fn from_status(status: u16) -> Self {
        match status {
            400 => Self::new(400, "bad_request"),
            401 => Self::new(401, "unauthorized"),
            403 => Self::new(403, "forbidden"),
            404 => Self::new(404, "not_found"),
            405 => Self::new(405, "method_not_allowed"),
            413 => Self::new(413, "body_too_large"),
            429 => Self::new(429, "rate_limited"),
            502 => Self::new(502, "bad_gateway"),
            504 => Self::new(504, "gateway_timeout"),
            _ => Self::new(status, "proxy_error"),
        }
    }

    pub fn to_json_body(self) -> &'static [u8] {
        match (self.status, self.code) {
            (400, _) => {
                br#"{"error":{"type":"proxy_error","code":"bad_request","message":"invalid request"}}"#
            }
            (401, _) => {
                br#"{"error":{"type":"proxy_error","code":"unauthorized","message":"invalid or missing local proxy token"}}"#
            }
            (403, "stream_not_enabled_for_route") => {
                br#"{"error":{"type":"proxy_error","code":"stream_not_enabled_for_route","message":"stream_not_enabled_for_route"}}"#
            }
            (403, _) => {
                br#"{"error":{"type":"proxy_error","code":"forbidden","message":"path not permitted by route"}}"#
            }
            (404, _) => {
                br#"{"error":{"type":"proxy_error","code":"not_found","message":"route not found"}}"#
            }
            (405, _) => {
                br#"{"error":{"type":"proxy_error","code":"method_not_allowed","message":"method not allowed"}}"#
            }
            (413, _) => {
                br#"{"error":{"type":"proxy_error","code":"body_too_large","message":"body_too_large"}}"#
            }
            (429, _) => {
                br#"{"error":{"type":"proxy_error","code":"rate_limited","message":"quota or stream limit exceeded"}}"#
            }
            (502, "unsupported_upstream_encoding") => {
                br#"{"error":{"type":"proxy_error","code":"unsupported_upstream_encoding","message":"unsupported_upstream_encoding"}}"#
            }
            (502, _) => {
                br#"{"error":{"type":"proxy_error","code":"bad_gateway","message":"upstream error or invalid response"}}"#
            }
            (504, _) => {
                br#"{"error":{"type":"proxy_error","code":"gateway_timeout","message":"upstream or client timeout"}}"#
            }
            _ => {
                br#"{"error":{"type":"proxy_error","code":"proxy_error","message":"request failed"}}"#
            }
        }
    }
}

impl From<u16> for WireError {
    fn from(status: u16) -> Self {
        Self::from_status(status)
    }
}

pub type WireResult<T> = std::result::Result<T, WireError>;

pub fn count_redactions(body: &[u8]) -> u64 {
    memmem::find_iter(body, MARK).count() as u64
}

pub struct Head {
    storage: Secret,
    end: usize,
    used: usize,
}

impl Head {
    pub async fn read(io: &mut (impl AsyncRead + Unpin)) -> Option<Self> {
        let mut storage = Zeroizing::new(vec![0; HEAD]);
        let mut used: usize = 0;
        loop {
            if used >= HEAD {
                return None;
            }
            let start = used.saturating_sub(3);
            let n = io.read(&mut storage[used..]).await.ok()?;
            if n == 0 {
                return None;
            }
            used += n;
            if let Some(i) = memmem::find(&storage[start..used], b"\r\n\r\n") {
                let end = start + i + 4;
                if storage[..end]
                    .windows(2)
                    .any(|w| (w[0] == b'\r') != (w[1] == b'\n'))
                    || !storage[0].is_ascii_alphabetic()
                {
                    return None;
                }
                return Some(Self { storage, end, used });
            }
        }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.storage[..self.end]
    }

    pub fn tail(&self) -> &[u8] {
        &self.storage[self.end..self.used]
    }

    pub async fn body(
        &self,
        io: &mut (impl AsyncRead + Unpin),
        frame: Frame,
        upstream: bool,
    ) -> WireResult<Secret> {
        let io_err = if upstream { 502 } else { 400 };
        let tail = self.tail();
        let mut stream = tail.chain(io);
        match frame {
            Frame::Length(len) => {
                if len > LIMIT {
                    return Err(WireError::new(413, "body_too_large"));
                }
                if tail.len() > len {
                    return Err(WireError::from_status(io_err));
                }
                let mut data = Zeroizing::new(vec![0; len]);
                stream
                    .read_exact(&mut data)
                    .await
                    .map_err(|_| WireError::from_status(io_err))?;
                Ok(data)
            }
            Frame::Chunked => chunks(&mut stream, io_err).await,
            Frame::Eof => {
                let mut data = Zeroizing::new(Vec::with_capacity(STREAM_BUF));
                stream
                    .take((LIMIT + 1) as u64)
                    .read_to_end(&mut data)
                    .await
                    .map_err(|_| WireError::from_status(io_err))?;
                if data.len() > LIMIT {
                    return Err(WireError::new(413, "body_too_large"));
                }
                Ok(data)
            }
        }
    }
}

pub enum Frame {
    Length(usize),
    Chunked,
    Eof,
}

// Even identical duplicates are rejected for all fields that affect forwarding.
pub fn single<'a>(headers: &[Header<'a>], name: &str) -> Option<Option<&'a [u8]>> {
    let mut matches = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name));
    let value = matches.next().map(|h| h.value);
    matches.next().is_none().then_some(value)
}

pub fn framing(headers: &[Header<'_>], upstream: bool) -> WireResult<Frame> {
    let bad = if upstream { 502 } else { 400 };
    let cl = single(headers, "content-length").ok_or_else(|| WireError::from_status(bad))?;
    let te = single(headers, "transfer-encoding").ok_or_else(|| WireError::from_status(bad))?;
    let ce = single(headers, "content-encoding").ok_or_else(|| WireError::from_status(bad))?;
    if ce.is_some_and(|v| !v.eq_ignore_ascii_case(b"identity")) {
        return Err(if upstream {
            WireError::new(502, "unsupported_upstream_encoding")
        } else {
            WireError::from_status(400)
        });
    }
    if single(headers, "upgrade")
        .ok_or_else(|| WireError::from_status(bad))?
        .is_some()
        || single(headers, "trailer")
            .ok_or_else(|| WireError::from_status(bad))?
            .is_some()
        || single(headers, "expect")
            .ok_or_else(|| WireError::from_status(bad))?
            .is_some()
    {
        return Err(WireError::from_status(bad));
    }
    match (cl, te) {
        (Some(n), None) if !n.is_empty() && n.iter().all(u8::is_ascii_digit) => {
            let len = std::str::from_utf8(n)
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(|| WireError::from_status(bad))?;
            Ok(Frame::Length(len))
        }
        (None, Some(t)) if t.eq_ignore_ascii_case(b"chunked") => Ok(Frame::Chunked),
        (None, None) if upstream => Ok(Frame::Eof),
        (None, None) => Ok(Frame::Length(0)),
        _ => Err(WireError::from_status(bad)),
    }
}

async fn read_chunk_len(
    stream: &mut (impl AsyncRead + Unpin),
    idle: Option<Duration>,
    io_err: u16,
) -> WireResult<u64> {
    let mut line = Zeroizing::new(Vec::with_capacity(64));
    let max_line = 1024;
    loop {
        let byte = match idle {
            Some(dur) => timeout(dur, stream.read_u8())
                .await
                .map_err(|_| WireError::from_status(504))?
                .map_err(|_| WireError::from_status(io_err))?,
            None => stream
                .read_u8()
                .await
                .map_err(|_| WireError::from_status(io_err))?,
        };
        if line.len() >= max_line {
            return Err(WireError::from_status(io_err));
        }
        line.push(byte);
        if line.ends_with(b"\r\n") {
            break;
        }
    }
    let content = &line[..line.len() - 2];
    if content.contains(&b'\r') || content.contains(&b'\n') {
        return Err(WireError::from_status(io_err));
    }
    let size_part = match content.iter().position(|&b| b == b';') {
        Some(idx) => {
            let ext = &content[idx + 1..];
            if !ext
                .iter()
                .all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b))
            {
                return Err(WireError::from_status(io_err));
            }
            content[..idx].trim_ascii_end()
        }
        None => content,
    };
    if size_part.is_empty() || size_part.len() > 16 || !size_part.iter().all(u8::is_ascii_hexdigit)
    {
        return Err(WireError::from_status(io_err));
    }
    let mut check = Zeroizing::new(Vec::with_capacity(size_part.len() + 2));
    check.extend_from_slice(size_part);
    check.extend_from_slice(b"\r\n");
    let Status::Complete((_, count)) =
        httparse::parse_chunk_size(&check).map_err(|_| WireError::from_status(io_err))?
    else {
        return Err(WireError::from_status(io_err));
    };
    Ok(count)
}

async fn chunks(stream: &mut (impl AsyncRead + Unpin), io_err: u16) -> WireResult<Secret> {
    let mut data = Zeroizing::new(Vec::with_capacity(STREAM_BUF));
    let mut crlf = Zeroizing::new([0u8; 2]);
    for _ in 0..=MAX_CHUNKS {
        let count = read_chunk_len(stream, None, io_err).await?;
        let start = data.len();
        let added = usize::try_from(count).map_err(|_| WireError::new(413, "body_too_large"))?;
        let end = start
            .checked_add(added)
            .ok_or_else(|| WireError::new(413, "body_too_large"))?;
        if end > LIMIT {
            return Err(WireError::new(413, "body_too_large"));
        }
        data.resize(end, 0);
        stream
            .read_exact(&mut data[start..])
            .await
            .map_err(|_| WireError::from_status(io_err))?;
        stream
            .read_exact(&mut crlf[..])
            .await
            .map_err(|_| WireError::from_status(io_err))?;
        if &*crlf != b"\r\n" {
            return Err(WireError::from_status(io_err));
        }
        if count == 0 {
            return Ok(data);
        }
    }
    Err(WireError::from_status(io_err))
}

fn extract_safe_headers(headers: &[Header<'_>]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for h in headers {
        if out.len() >= 16 {
            break;
        }
        if h.name.len() > 64
            || !h
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            continue;
        }
        let is_retry = h.name.eq_ignore_ascii_case("retry-after");
        let is_rl = h.name.len() > "x-ratelimit-".len()
            && h.name[.."x-ratelimit-".len()].eq_ignore_ascii_case("x-ratelimit-");
        if !is_retry && !is_rl {
            continue;
        }
        if h.value.is_empty()
            || h.value.len() > 64
            || !h.value.iter().all(|&b| b == b' ' || b.is_ascii_graphic())
        {
            continue;
        }
        let Ok(val) = std::str::from_utf8(h.value) else {
            continue;
        };
        let canonical = if is_retry {
            "Retry-After".to_owned()
        } else {
            h.name.to_ascii_lowercase()
        };
        if out
            .iter()
            .any(|(k, _): &(String, String)| k.eq_ignore_ascii_case(&canonical))
        {
            continue;
        }
        out.push((canonical, val.to_owned()));
    }
    out
}

pub struct Reply {
    pub status: u16,
    pub media: &'static str,
    pub pass_headers: Vec<(String, String)>,
    pub body: Secret,
}

pub struct ResponseHead {
    pub status: u16,
    pub media: &'static str,
    pub pass_headers: Vec<(String, String)>,
    pub frame: Frame,
    pub head: Head,
}

pub async fn read_response_head(io: &mut (impl AsyncRead + Unpin)) -> WireResult<ResponseHead> {
    let head = Head::read(io)
        .await
        .ok_or_else(|| WireError::from_status(502))?;
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut parsed = httparse::Response::new(&mut headers);
    if parsed
        .parse(head.bytes())
        .map_err(|_| WireError::from_status(502))?
        != Status::Complete(head.bytes().len())
    {
        return Err(WireError::from_status(502));
    }
    let status = parsed.code.ok_or_else(|| WireError::from_status(502))?;
    if !matches!(status, 200..=299 | 400..=599) {
        return Err(WireError::from_status(502));
    }
    let mime = single(parsed.headers, "content-type")
        .ok_or_else(|| WireError::from_status(502))?
        .unwrap_or_default()
        .split(|b| *b == b';')
        .next()
        .ok_or_else(|| WireError::from_status(502))?
        .trim_ascii();
    // Only allowlisted response headers and media types are copied to the client.
    let media = [
        "application/json",
        "application/problem+json",
        "text/plain",
        "text/event-stream",
        "application/xml",
    ]
    .into_iter()
    .find(|s| mime.eq_ignore_ascii_case(s.as_bytes()))
    .unwrap_or("application/octet-stream");
    let frame = framing(parsed.headers, true)?;
    let frame = match (status, frame) {
        (204 | 205, Frame::Length(0) | Frame::Eof) => Frame::Length(0),
        (204 | 205, _) => return Err(WireError::from_status(502)),
        (_, other) => other,
    };
    let pass_headers = extract_safe_headers(parsed.headers);
    Ok(ResponseHead {
        status,
        media,
        pass_headers,
        frame,
        head,
    })
}

fn push_unique(list: &mut Vec<Zeroizing<Vec<u8>>>, candidate: Zeroizing<Vec<u8>>) {
    if !candidate.is_empty()
        && list
            .iter()
            .all(|item| item.as_slice() != candidate.as_slice())
    {
        list.push(candidate);
    }
}

fn build_variants(credential: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let mut variants = Vec::with_capacity(3);
    push_unique(&mut variants, Zeroizing::new(credential.to_vec()));

    // URL percent-encoded form (uppercase hex)
    const HEX: &[u8] = b"0123456789ABCDEF";
    let mut url_enc = Zeroizing::new(Vec::with_capacity(credential.len() * 3));
    for &b in credential {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            url_enc.push(b);
        } else {
            url_enc.push(b'%');
            url_enc.push(HEX[(b >> 4) as usize]);
            url_enc.push(HEX[(b & 0xf) as usize]);
        }
    }
    push_unique(&mut variants, url_enc);

    // Common JSON-escaped form (`/` -> `\/`, `-` -> `\u002d`)
    let mut json_enc = Zeroizing::new(Vec::with_capacity(credential.len() * 6));
    for &b in credential {
        match b {
            b'/' => json_enc.extend_from_slice(br"\/"),
            b'-' => json_enc.extend_from_slice(br"\u002d"),
            _ => json_enc.push(b),
        }
    }
    push_unique(&mut variants, json_enc);
    variants
}

fn replace_one(data: Secret, needle: &[u8], limit: usize) -> WireResult<Secret> {
    let finder = memmem::Finder::new(needle);
    let mut cursor = 0;
    let mut clean = Zeroizing::new(Vec::new());
    for pos in finder.find_iter(&data) {
        let added = (pos - cursor)
            .checked_add(MARK.len())
            .ok_or_else(|| WireError::new(413, "body_too_large"))?;
        if clean.len().checked_add(added).is_none_or(|n| n > limit) {
            return Err(WireError::new(413, "body_too_large"));
        }
        if cursor == 0 {
            clean.reserve_exact(data.len().max(MARK.len()).min(limit));
        }
        clean.extend_from_slice(&data[cursor..pos]);
        clean.extend_from_slice(MARK);
        cursor = pos + needle.len();
    }
    if cursor == 0 {
        return Ok(data);
    }
    let tail_len = data.len() - cursor;
    if clean.len().checked_add(tail_len).is_none_or(|n| n > limit) {
        return Err(WireError::new(413, "body_too_large"));
    }
    clean.extend_from_slice(&data[cursor..]);
    Ok(clean)
}

#[cfg(test)]
pub async fn filtered(io: &mut (impl AsyncRead + Unpin), credential: &[u8]) -> HttpResult<Reply> {
    let resp = read_response_head(io).await.map_err(|e| e.status)?;
    finish_buffered(resp, io, credential)
        .await
        .map_err(|e| e.status)
}

pub async fn finish_buffered(
    resp: ResponseHead,
    io: &mut (impl AsyncRead + Unpin),
    credential: &[u8],
) -> WireResult<Reply> {
    let mut body = resp.head.body(io, resp.frame, true).await?;
    for variant in build_variants(credential) {
        body = replace_one(body, &variant, LIMIT)?;
    }
    Ok(Reply {
        status: resp.status,
        media: resp.media,
        pass_headers: resp.pass_headers,
        body,
    })
}

/// Fixed-capacity streaming redactor supporting arbitrary UTF-8 credentials and common escapes.
pub struct StreamRedactor {
    variants: Vec<Zeroizing<Vec<u8>>>,
    max_hold: usize,
    pending: Zeroizing<Vec<u8>>,
}

impl StreamRedactor {
    pub fn new(credential: &[u8]) -> Self {
        let variants = build_variants(credential);
        let max_hold = variants
            .iter()
            .map(|v| v.len().saturating_sub(1))
            .max()
            .unwrap_or(0);
        Self {
            variants,
            max_hold,
            pending: Zeroizing::new(Vec::with_capacity(STREAM_BUF + max_hold + 128)),
        }
    }

    fn overlap_len(&self, buf: &[u8]) -> usize {
        let mut hold = 0usize;
        for variant in &self.variants {
            let max_k = buf.len().min(variant.len().saturating_sub(1));
            for k in (1..=max_k).rev() {
                if k <= hold {
                    break;
                }
                if buf[buf.len() - k..] == variant[..k] {
                    hold = k;
                    break;
                }
            }
        }
        hold
    }

    fn scrub_slice(&self, slice: &[u8]) -> WireResult<Zeroizing<Vec<u8>>> {
        let mut cur = Zeroizing::new(slice.to_vec());
        for variant in &self.variants {
            let next_limit = cur.len().saturating_add(MARK.len() * 64).min(LIMIT);
            cur = replace_one(cur, variant, next_limit)?;
        }
        Ok(cur)
    }

    pub fn push(&mut self, chunk: &[u8]) -> WireResult<Zeroizing<Vec<u8>>> {
        // Reserve up front if chunk is unexpectedly larger than STREAM_BUF.
        let need = self.pending.len().saturating_add(chunk.len());
        if need > self.pending.capacity() {
            let mut grown = Zeroizing::new(Vec::with_capacity(need + self.max_hold));
            grown.extend_from_slice(&self.pending);
            self.pending = grown;
        }
        self.pending.extend_from_slice(chunk);

        // First collapse any complete matches already inside `pending`.
        let mut cur = std::mem::take(&mut self.pending);
        for variant in &self.variants {
            let limit = cur.len().saturating_add(MARK.len() * 64).max(STREAM_BUF);
            cur = replace_one(cur, variant, limit)?;
        }

        // Only retain bytes matching a real prefix of any variant so normal SSE tokens flush immediately.
        let hold = self.overlap_len(&cur);
        let emit_len = cur.len() - hold;
        let out = Zeroizing::new(cur[..emit_len].to_vec());
        let mut remain = Zeroizing::new(Vec::with_capacity(STREAM_BUF + self.max_hold + 128));
        remain.extend_from_slice(&cur[emit_len..]);
        cur.zeroize();
        self.pending = remain;
        Ok(out)
    }

    pub fn finish(&mut self) -> WireResult<Zeroizing<Vec<u8>>> {
        if self.pending.is_empty() {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let flushed = self.scrub_slice(&self.pending)?;
        self.pending.zeroize();
        self.pending.clear();
        Ok(flushed)
    }
}

async fn write_chunk(
    client: &mut (impl AsyncWrite + Unpin),
    bytes: &[u8],
    write_timeout: Duration,
) -> WireResult<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let header = format!("{:x}\r\n", bytes.len());
    timeout(write_timeout, async {
        client.write_all(header.as_bytes()).await?;
        client.write_all(bytes).await?;
        client.write_all(b"\r\n").await?;
        client.flush().await
    })
    .await
    .map_err(|_| WireError::from_status(504))?
    .map_err(|_| WireError::from_status(502))
}

/// Streams an SSE response incrementally without buffering the whole body.
/// On error or quota breach, returns `Err` without sending the terminating `0\r\n\r\n` chunk.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit timeouts and metric hooks"
)]
pub async fn stream_sse(
    resp: ResponseHead,
    upstream: &mut (impl AsyncRead + Unpin),
    client: &mut (impl AsyncWrite + Unpin),
    credential: &[u8],
    idle_timeout: Duration,
    write_timeout: Duration,
    mut on_bytes: impl FnMut(usize) -> HttpResult<()>,
    mut on_redacted: impl FnMut(u64),
) -> WireResult<()> {
    let mut redactor = StreamRedactor::new(credential);
    let mut buf = Zeroizing::new(vec![0u8; STREAM_BUF]);
    let mut stream = resp.head.tail().chain(upstream);

    match resp.frame {
        Frame::Chunked => {
            let mut crlf = Zeroizing::new([0u8; 2]);
            loop {
                let count = read_chunk_len(&mut stream, Some(idle_timeout), 502).await?;
                if count == 0 {
                    timeout(idle_timeout, stream.read_exact(&mut crlf[..]))
                        .await
                        .map_err(|_| WireError::from_status(504))?
                        .map_err(|_| WireError::from_status(502))?;
                    if &*crlf != b"\r\n" {
                        return Err(WireError::from_status(502));
                    }
                    break;
                }
                let mut left = count;
                while left > 0 {
                    let take = (left as usize).min(STREAM_BUF);
                    timeout(idle_timeout, stream.read_exact(&mut buf[..take]))
                        .await
                        .map_err(|_| WireError::from_status(504))?
                        .map_err(|_| WireError::from_status(502))?;
                    let out = redactor.push(&buf[..take])?;
                    buf[..take].zeroize();
                    if !out.is_empty() {
                        on_redacted(count_redactions(&out));
                        on_bytes(out.len())?;
                        write_chunk(client, &out, write_timeout).await?;
                    }
                    left -= take as u64;
                }
                timeout(idle_timeout, stream.read_exact(&mut crlf[..]))
                    .await
                    .map_err(|_| WireError::from_status(504))?
                    .map_err(|_| WireError::from_status(502))?;
                if &*crlf != b"\r\n" {
                    return Err(WireError::from_status(502));
                }
            }
        }
        Frame::Length(total) => {
            let mut left = total;
            while left > 0 {
                let take = left.min(STREAM_BUF);
                timeout(idle_timeout, stream.read_exact(&mut buf[..take]))
                    .await
                    .map_err(|_| WireError::from_status(504))?
                    .map_err(|_| WireError::from_status(502))?;
                let out = redactor.push(&buf[..take])?;
                buf[..take].zeroize();
                if !out.is_empty() {
                    on_redacted(count_redactions(&out));
                    on_bytes(out.len())?;
                    write_chunk(client, &out, write_timeout).await?;
                }
                left -= take;
            }
        }
        Frame::Eof => loop {
            let n = timeout(idle_timeout, stream.read(&mut buf[..]))
                .await
                .map_err(|_| WireError::from_status(504))?
                .map_err(|_| WireError::from_status(502))?;
            if n == 0 {
                break;
            }
            let out = redactor.push(&buf[..n])?;
            buf[..n].zeroize();
            if !out.is_empty() {
                on_redacted(count_redactions(&out));
                on_bytes(out.len())?;
                write_chunk(client, &out, write_timeout).await?;
            }
        },
    }

    let tail = redactor.finish()?;
    if !tail.is_empty() {
        on_redacted(count_redactions(&tail));
        on_bytes(tail.len())?;
        write_chunk(client, &tail, write_timeout).await?;
    }
    timeout(write_timeout, async {
        client.write_all(b"0\r\n\r\n").await?;
        client.flush().await
    })
    .await
    .map_err(|_| WireError::from_status(504))?
    .map_err(|_| WireError::from_status(502))
}
