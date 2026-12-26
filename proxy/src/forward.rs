use crate::{
    routes::{Route, Routes},
    session::Quota,
    wire::{
        self, Head, MAX_HEADERS, Reply, WireError, WireResult, count_redactions, framing, single,
    },
};
use memchr::memmem;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, client::Resumption, pki_types::ServerName},
};
use usbvault_core::crypto::Secret;

pub struct Gateway<'a> {
    pub address: SocketAddr,
    pub routes: &'a Routes,
    pub credentials: &'a [Secret],
    pub permit: &'a [u8],
    pub tls: TlsConnector,
    pub quota: &'a Quota,
}

pub fn connector() -> TlsConnector {
    with_roots(RootCertStore::from_iter(
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
    ))
}

pub(crate) fn provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    // The MSVC build uses conventional TLS 1.2/1.3, with no hybrid PQ suites.
    #[expect(deprecated, reason = "conventional ring TLS provider on MSVC")]
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

pub(crate) fn with_roots(roots: RootCertStore) -> TlsConnector {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("TLS configuration")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    TlsConnector::from(Arc::new(config))
}

struct Request<'a> {
    route_idx: usize,
    route: &'a Route,
    credential: &'a [u8],
    method: &'a str,
    target: &'a str,
    media: &'a str,
    extra_headers: Vec<(&'a str, &'a str)>,
    body: Secret,
}

fn filter_pass_headers(
    headers: Vec<(String, String)>,
    credential: &[u8],
    permit: &[u8],
) -> Vec<(String, String)> {
    headers
        .into_iter()
        .filter(|(_, val)| {
            let b = val.as_bytes();
            memmem::find(b, credential).is_none() && memmem::find(b, permit).is_none()
        })
        .collect()
}

fn format_pass_headers(buf: &mut String, headers: &[(String, String)]) {
    for (name, val) in headers {
        buf.push_str(name);
        buf.push_str(": ");
        buf.push_str(val);
        buf.push_str("\r\n");
    }
}

impl Gateway<'_> {
    async fn parse<'a>(&'a self, head: &'a Head, io: &mut TcpStream) -> WireResult<Request<'a>> {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut req = httparse::Request::new(&mut headers);
        if req.parse(head.bytes()) != Ok(httparse::Status::Complete(head.bytes().len()))
            || req.version != Some(1)
            || single(req.headers, "host") != Some(Some(self.address.to_string().as_bytes()))
        {
            return Err(WireError::from_status(400));
        }
        let auth_header =
            single(req.headers, "authorization").ok_or_else(|| WireError::from_status(401))?;
        let supplied = match auth_header {
            Some(val) => val
                .strip_prefix(b"Bearer ")
                .ok_or_else(|| WireError::from_status(401))?,
            None => {
                let x_api =
                    single(req.headers, "x-api-key").ok_or_else(|| WireError::from_status(401))?;
                let x_goog = single(req.headers, "x-goog-api-key")
                    .ok_or_else(|| WireError::from_status(401))?;
                match (x_api, x_goog) {
                    (Some(v), None) | (None, Some(v)) => v,
                    _ => return Err(WireError::from_status(401)),
                }
            }
        };
        if !bool::from(self.permit.ct_eq(supplied)) {
            return Err(WireError::from_status(401));
        }

        let method = req.method.ok_or_else(|| WireError::from_status(400))?;
        if !matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
            return Err(WireError::from_status(405));
        }
        let raw = req.path.ok_or_else(|| WireError::from_status(400))?;
        if raw.len() > 8192
            || raw.contains(['#', '\\'])
            || !raw.bytes().all(|c| c.is_ascii_graphic())
        {
            return Err(WireError::from_status(400));
        }
        let relative = raw
            .strip_prefix("/r/")
            .ok_or_else(|| WireError::from_status(404))?;
        let split = relative
            .find('/')
            .ok_or_else(|| WireError::from_status(404))?;
        let (id, target) = relative.split_at(split);
        let idx = self
            .routes
            .items
            .iter()
            .position(|r| r.route_id == id)
            .ok_or_else(|| WireError::from_status(404))?;
        let route = &self.routes.items[idx];
        let path = target.split_once('?').map_or(target, |(p, _)| p);
        if !route.allows(path) {
            return Err(WireError::from_status(403));
        }

        let media = single(req.headers, "content-type")
            .ok_or_else(|| WireError::from_status(400))?
            .unwrap_or_default();
        if media.len() > 512 || !media.iter().all(|b| *b == b' ' || b.is_ascii_graphic()) {
            return Err(WireError::from_status(400));
        }

        let mut extra_headers = Vec::new();
        for name in &route.pass_headers {
            if let Some(raw_val) =
                single(req.headers, name).ok_or_else(|| WireError::from_status(400))?
            {
                if raw_val.len() > 1024
                    || !raw_val.iter().all(|b| *b == b' ' || b.is_ascii_graphic())
                    || memmem::find(raw_val, self.permit).is_some()
                {
                    return Err(WireError::from_status(400));
                }
                let val = std::str::from_utf8(raw_val).map_err(|_| WireError::from_status(400))?;
                extra_headers.push((name.as_str(), val));
            }
        }

        let frame = framing(req.headers, false)?;
        let body = timeout(route.body_timeout(), head.body(io, frame, false))
            .await
            .map_err(|_| WireError::from_status(504))??;
        if [target.as_bytes(), media, &body]
            .iter()
            .any(|v| memmem::find(v, self.permit).is_some())
        {
            return Err(WireError::from_status(400));
        }
        Ok(Request {
            route_idx: idx,
            route,
            credential: &self.credentials[idx],
            method,
            target,
            media: std::str::from_utf8(media).map_err(|_| WireError::from_status(400))?,
            extra_headers,
            body,
        })
    }

    async fn exchange_into(
        &self,
        req: &Request<'_>,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        client: &mut TcpStream,
        active: &impl Fn(),
    ) -> WireResult<Option<Reply>> {
        let resp = timeout(req.route.head_timeout(), async {
            req.send(stream).await?;
            wire::read_response_head(stream).await
        })
        .await
        .map_err(|_| WireError::from_status(504))??;

        if resp.status == 200 && resp.media == "text/event-stream" {
            if !req.route.allow_stream {
                return Err(WireError::new(403, "stream_not_enabled_for_route"));
            }
            let Some(_slot) = self.quota.try_acquire_stream() else {
                return Err(WireError::from_status(429));
            };
            let _ = client.set_nodelay(true);
            let safe_headers =
                filter_pass_headers(resp.pass_headers.clone(), req.credential, self.permit);
            let mut header = String::from(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n",
            );
            format_pass_headers(&mut header, &safe_headers);
            header.push_str("\r\n");
            let write_timeout = req.route.write_timeout();
            timeout(write_timeout, async {
                client.write_all(header.as_bytes()).await?;
                client.flush().await
            })
            .await
            .map_err(|_| {
                self.quota.metrics().record_sse_error();
                WireError::from_status(504)
            })?
            .map_err(|_| {
                self.quota.metrics().record_sse_error();
                WireError::from_status(502)
            })?;

            let result = wire::stream_sse(
                resp,
                stream,
                client,
                req.credential,
                req.route.stream_idle(),
                write_timeout,
                |bytes| {
                    self.quota.add_rx(req.route_idx, req.route, bytes as u64)?;
                    active();
                    Ok(())
                },
                |count| {
                    self.quota.metrics().record_redacted(count);
                },
            )
            .await;
            if let Err(err) = result {
                self.quota.metrics().record_sse_error();
                if err.status == 504 {
                    self.quota.metrics().record_timeout();
                }
            }
            let _ = client.shutdown().await;
            // Header already sent; return None so caller does not append a second HTTP response.
            return Ok(None);
        }

        let mut reply = timeout(
            req.route.body_timeout(),
            wire::finish_buffered(resp, stream, req.credential),
        )
        .await
        .map_err(|_| WireError::from_status(504))??;
        reply.pass_headers = filter_pass_headers(reply.pass_headers, req.credential, self.permit);
        self.quota
            .add_rx(req.route_idx, req.route, reply.body.len() as u64)?;
        Ok(Some(reply))
    }

    async fn handle(
        &self,
        client: &mut TcpStream,
        active: impl Fn(),
        tracked: &mut bool,
    ) -> WireResult<Option<Reply>> {
        let head = timeout(Duration::from_secs(30), Head::read(client))
            .await
            .map_err(|_| WireError::from_status(504))?
            .ok_or_else(|| WireError::from_status(400))?;
        let req = self.parse(&head, client).await?;

        // Enforce request/rate/tx quota strictly before refreshing idle time or connecting upstream.
        self.quota
            .check_request(req.route_idx, req.route, req.body.len() as u64)?;
        *tracked = true;
        active();

        let route = req.route;
        // The TCP destination, SNI and Host all come from the same validated record.
        let tcp = timeout(
            Duration::from_secs(30),
            TcpStream::connect((route.host.as_str(), route.port)),
        )
        .await
        .map_err(|_| WireError::from_status(504))?
        .map_err(|_| WireError::from_status(502))?;
        if route.scheme == "https" {
            let name = ServerName::try_from(route.host.clone())
                .map_err(|_| WireError::from_status(502))?;
            let mut tls = timeout(Duration::from_secs(30), self.tls.connect(name, tcp))
                .await
                .map_err(|_| WireError::from_status(504))?
                .map_err(|_| WireError::from_status(502))?;
            self.exchange_into(&req, &mut tls, client, &active).await
        } else if cfg!(any(test, all(debug_assertions, feature = "loopback-test")))
            && route.scheme == "http"
            && route.host == "127.0.0.1"
        {
            let mut local = tcp;
            self.exchange_into(&req, &mut local, client, &active).await
        } else {
            Err(WireError::from_status(502))
        }
    }

    pub async fn serve(&self, mut client: TcpStream, active: impl Fn()) {
        let mut tracked = false;
        let (reply, write_timeout) = match self.handle(&mut client, active, &mut tracked).await {
            Ok(Some(r)) => {
                self.quota
                    .metrics()
                    .record_redacted(count_redactions(&r.body));
                self.quota.emit_stats_if_enabled();
                (r, Duration::from_secs(30))
            }
            Ok(None) => {
                self.quota.emit_stats_if_enabled();
                return;
            }
            Err(err) => {
                if err.status == 504 {
                    self.quota.metrics().record_timeout();
                }
                if tracked || err.status == 429 || err.status == 504 {
                    self.quota.emit_stats_if_enabled();
                }
                let body = zeroize::Zeroizing::new(err.to_json_body().to_vec());
                (
                    Reply {
                        status: err.status,
                        media: "application/json",
                        pass_headers: Vec::new(),
                        body,
                    },
                    Duration::from_secs(5),
                )
            }
        };
        // Do not reuse upstream reason phrases, cookies, Location, trailers or error text.
        let length = if reply.status == 204 {
            String::new()
        } else {
            format!("Content-Length: {}\r\n", reply.body.len())
        };
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Type: {}\r\n{}",
            reply.status,
            if reply.status < 400 { "OK" } else { "Error" },
            reply.media,
            length,
        );
        format_pass_headers(&mut head, &reply.pass_headers);
        head.push_str("\r\n");
        let _ = timeout(write_timeout, async {
            client.write_all(head.as_bytes()).await?;
            client.write_all(&reply.body).await?;
            client.shutdown().await
        })
        .await;
    }
}

impl Request<'_> {
    async fn send(&self, stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> WireResult<()> {
        let r = self.route;
        let omit_port =
            (r.scheme == "https" && r.port == 443) || (r.scheme == "http" && r.port == 80);
        let mut public = if omit_port {
            format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\n",
                self.method,
                self.target,
                r.host,
                self.body.len()
            )
        } else {
            format!(
                "{} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\n",
                self.method,
                self.target,
                r.host,
                r.port,
                self.body.len()
            )
        };
        let has_ua = self
            .extra_headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"));
        if !has_ua {
            public.push_str("User-Agent: NightShield-Proxy/1.3\r\n");
        }
        if !self.media.is_empty() {
            public.push_str("Content-Type: ");
            public.push_str(self.media);
            public.push_str("\r\n");
        }
        for &(name, val) in &self.extra_headers {
            public.push_str(name);
            public.push_str(": ");
            public.push_str(val);
            public.push_str("\r\n");
        }
        public.push_str(&r.header);
        public.push_str(": ");
        public.push_str(&r.prefix);
        // Keep the selected value out of formatting, logs and ordinary HTTP header maps.
        for part in [public.as_bytes(), self.credential, b"\r\n\r\n", &self.body] {
            stream
                .write_all(part)
                .await
                .map_err(|_| WireError::from_status(502))?;
        }
        stream
            .flush()
            .await
            .map_err(|_| WireError::from_status(502))
    }
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "test helper mirrors Request fields"
)]
pub async fn test_send_request(
    route: &Route,
    credential: &[u8],
    method: &str,
    target: &str,
    media: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> WireResult<()> {
    let req = Request {
        route_idx: 0,
        route,
        credential,
        method,
        target,
        media,
        extra_headers: extra_headers.to_vec(),
        body: zeroize::Zeroizing::new(body.to_vec()),
    };
    req.send(stream).await
}
