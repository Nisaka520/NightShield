use crate::{
    Result,
    forward::{Gateway, connector},
    routes::{Route, Routes},
    wire::HttpResult,
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::{
    cell::{Cell, RefCell},
    ffi::OsString,
    io::{self, Write},
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    process::ExitStatus,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    process::Command,
    time::{Instant, sleep_until},
};
use usbvault_core::crypto::Secret;
use zeroize::Zeroizing;

#[derive(Default)]
pub struct Metrics {
    pub requests: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub blocked_429: AtomicU64,
    pub redacted: AtomicU64,
    pub sse_errors: AtomicU64,
    pub timeouts: AtomicU64,
}

impl Metrics {
    pub fn record_request(&self, tx: u64) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(tx, Ordering::Relaxed);
    }

    pub fn record_rx(&self, rx: u64) {
        self.rx_bytes.fetch_add(rx, Ordering::Relaxed);
    }

    pub fn record_blocked_429(&self) {
        self.blocked_429.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_redacted(&self, count: u64) {
        if count > 0 {
            self.redacted.fetch_add(count, Ordering::Relaxed);
        }
    }

    pub fn record_sse_error(&self) {
        self.sse_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_timeout(&self) {
        self.timeouts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> (u64, u64, u64, u64, u64, u64, u64) {
        (
            self.requests.load(Ordering::Relaxed),
            self.rx_bytes.load(Ordering::Relaxed),
            self.tx_bytes.load(Ordering::Relaxed),
            self.blocked_429.load(Ordering::Relaxed),
            self.redacted.load(Ordering::Relaxed),
            self.sse_errors.load(Ordering::Relaxed),
            self.timeouts.load(Ordering::Relaxed),
        )
    }

    pub fn format_stats_json(&self) -> String {
        let (requests, rx_bytes, tx_bytes, blocked_429, redacted, sse_errors, timeouts) =
            self.snapshot();
        format!(
            "{{\"event\":\"stats\",\"requests\":{requests},\"rx_bytes\":{rx_bytes},\"tx_bytes\":{tx_bytes},\"blocked_429\":{blocked_429},\"redacted\":{redacted},\"sse_errors\":{sse_errors},\"timeouts\":{timeouts}}}"
        )
    }
}

pub(crate) fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if c.is_control() => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn format_ready_json(addr: SocketAddr, token: &str, routes: &Routes) -> String {
    let addr_esc = json_escape(&addr.to_string());
    let token_esc = json_escape(token);
    let mut route_list = String::new();
    for (i, r) in routes.items.iter().enumerate() {
        if i > 0 {
            route_list.push(',');
        }
        route_list.push('"');
        route_list.push_str(&json_escape(&r.route_id));
        route_list.push('"');
    }
    format!(
        "{{\"event\":\"ready\",\"addr\":\"{addr_esc}\",\"token\":\"{token_esc}\",\"routes\":[{route_list}]}}"
    )
}

pub(crate) fn emit_json_line(line: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(line.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}

fn spawn_stats_writer() -> Option<mpsc::SyncSender<String>> {
    let (tx, rx) = mpsc::sync_channel::<String>(64);
    std::thread::Builder::new()
        .name("uvpx-stats".into())
        .spawn(move || {
            let mut out = io::stdout().lock();
            while let Ok(line) = rx.recv() {
                if out.write_all(line.as_bytes()).is_err()
                    || out.write_all(b"\n").is_err()
                    || out.flush().is_err()
                {
                    break;
                }
            }
        })
        .ok()
        .map(|_| tx)
}

struct RouteUsage {
    requests: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    minute_start: Instant,
    minute_count: u32,
}

struct QuotaInner {
    per_route: Vec<RouteUsage>,
    active_streams: usize,
    max_streams: usize,
}

/// Single-threaded quota tracker. Every borrow ends before any `.await`.
pub struct Quota {
    inner: RefCell<QuotaInner>,
    metrics: Arc<Metrics>,
    stats_tx: Option<mpsc::SyncSender<String>>,
}

pub struct StreamGuard<'a>(&'a Quota);
impl Drop for StreamGuard<'_> {
    fn drop(&mut self) {
        let mut inner = self.0.inner.borrow_mut();
        inner.active_streams = inner.active_streams.saturating_sub(1);
    }
}

impl Quota {
    pub fn new(route_count: usize, max_streams: usize) -> Self {
        Self::with_metrics_sink(route_count, max_streams, Arc::new(Metrics::default()), None)
    }

    #[cfg(test)]
    pub fn with_metrics(
        route_count: usize,
        max_streams: usize,
        metrics: Arc<Metrics>,
        _emit_stats: bool,
    ) -> Self {
        Self::with_metrics_sink(route_count, max_streams, metrics, None)
    }

    pub fn with_metrics_sink(
        route_count: usize,
        max_streams: usize,
        metrics: Arc<Metrics>,
        stats_tx: Option<mpsc::SyncSender<String>>,
    ) -> Self {
        let now = Instant::now();
        let per_route = (0..route_count)
            .map(|_| RouteUsage {
                requests: 0,
                tx_bytes: 0,
                rx_bytes: 0,
                minute_start: now,
                minute_count: 0,
            })
            .collect();
        Self {
            inner: RefCell::new(QuotaInner {
                per_route,
                active_streams: 0,
                max_streams,
            }),
            metrics,
            stats_tx,
        }
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    pub fn emit_stats_if_enabled(&self) {
        if let Some(tx) = &self.stats_tx {
            // Bounded non-blocking send: drop stats line when full so the reactor never blocks.
            let _ = tx.try_send(self.metrics.format_stats_json());
        }
    }

    pub fn check_request(&self, idx: usize, route: &Route, tx_len: u64) -> HttpResult<()> {
        let mut inner = self.inner.borrow_mut();
        let u = inner.per_route.get_mut(idx).ok_or(500u16)?;
        let now = Instant::now();
        if now.duration_since(u.minute_start) >= Duration::from_secs(60) {
            u.minute_start = now;
            u.minute_count = 0;
        }
        let next_req = match u.requests.checked_add(1) {
            Some(v) => v,
            None => {
                self.metrics.record_blocked_429();
                return Err(429);
            }
        };
        let next_min = match u.minute_count.checked_add(1) {
            Some(v) => v,
            None => {
                self.metrics.record_blocked_429();
                return Err(429);
            }
        };
        let next_tx = match u.tx_bytes.checked_add(tx_len) {
            Some(v) => v,
            None => {
                self.metrics.record_blocked_429();
                return Err(429);
            }
        };
        if route.max_requests.is_some_and(|cap| next_req > cap)
            || route.rate_per_min.is_some_and(|cap| next_min > cap)
            || route.max_tx_bytes.is_some_and(|cap| next_tx > cap)
        {
            self.metrics.record_blocked_429();
            return Err(429);
        }
        u.requests = next_req;
        u.minute_count = next_min;
        u.tx_bytes = next_tx;
        self.metrics.record_request(tx_len);
        Ok(())
    }

    pub fn add_rx(&self, idx: usize, route: &Route, rx_len: u64) -> HttpResult<()> {
        let mut inner = self.inner.borrow_mut();
        let u = inner.per_route.get_mut(idx).ok_or(500u16)?;
        let next_rx = match u.rx_bytes.checked_add(rx_len) {
            Some(v) => v,
            None => {
                self.metrics.record_blocked_429();
                return Err(429);
            }
        };
        if route.max_rx_bytes.is_some_and(|cap| next_rx > cap) {
            self.metrics.record_blocked_429();
            return Err(429);
        }
        u.rx_bytes = next_rx;
        self.metrics.record_rx(rx_len);
        Ok(())
    }

    pub fn try_acquire_stream(&self) -> Option<StreamGuard<'_>> {
        let mut inner = self.inner.borrow_mut();
        if inner.active_streams >= inner.max_streams {
            self.metrics.record_blocked_429();
            return None;
        }
        inner.active_streams += 1;
        Some(StreamGuard(self))
    }
}

pub struct Session {
    pub(crate) listener: TcpListener,
    pub(crate) permit: Zeroizing<String>,
    routes: Routes,
    credentials: Vec<Secret>,
}

fn issue() -> Result<Zeroizing<String>> {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut entropy = Zeroizing::new([0u8; 16]);
    getrandom::fill(&mut *entropy).map_err(|_| "系统随机源不可用")?;
    let mut value = Zeroizing::new(String::with_capacity(64));
    value.push_str("uvpx-ephemeral-");
    for b in entropy.iter() {
        value.push(HEX[(b >> 4) as usize] as char);
        value.push(HEX[(b & 15) as usize] as char);
    }
    Ok(value)
}

impl Session {
    pub async fn bind(routes: Routes, credentials: Vec<Secret>) -> Result<Self> {
        if routes.items.len() != credentials.len() {
            return Err("路由条目不完整");
        }
        let permit = issue()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| "无法绑定回环地址")?;
        Ok(Self {
            listener,
            permit,
            routes,
            credentials,
        })
    }

    fn command(&self, path: &Path, args: &[OsString]) -> Result<Command> {
        if !path.is_absolute()
            || !path
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
        {
            return Err("子进程必须使用绝对 EXE 路径");
        }
        let addr = self.listener.local_addr().map_err(|_| "无法获取监听地址")?;
        let mut cmd = Command::new(path);
        cmd.kill_on_drop(true)
            .args(args)
            .env_clear()
            .env("SystemRoot", crate::platform::system_root()?)
            .env("UVPX_TOKEN", self.permit.as_str());
        for r in &self.routes.items {
            let url = format!("http://{addr}/r/{}", r.route_id);
            cmd.env(
                format!("UVPX_BASE_URL_{}", r.route_id.to_ascii_uppercase()),
                &url,
            );
            if self.routes.items.len() == 1 {
                cmd.env("UVPX_BASE_URL", url);
            }
        }
        Ok(cmd)
    }

    pub async fn serve(self, stop: impl Future<Output = ()>) -> Result<()> {
        let address = self.listener.local_addr().map_err(|_| "无法获取监听地址")?;
        let ready = format_ready_json(address, self.permit.as_str(), &self.routes);
        emit_json_line(&ready).map_err(|_| "无法输出就绪事件")?;
        let stats_tx = spawn_stats_writer();
        let metrics = Arc::new(Metrics::default());
        let quota = Quota::with_metrics_sink(
            self.routes.items.len(),
            self.routes.max_streams,
            metrics,
            stats_tx,
        );
        let gateway = Gateway {
            address,
            routes: &self.routes,
            credentials: &self.credentials,
            permit: self.permit.as_bytes(),
            tls: connector(),
            quota: &quota,
        };
        tokio::pin!(stop);
        // Futures borrow the session. No detached task or connection pool can outlive it.
        let mut work = FuturesUnordered::new();
        loop {
            tokio::select! {
                biased;
                () = &mut stop => return Ok(()),
                _ = work.next(), if !work.is_empty() => {}
                result = self.listener.accept(), if work.len() < self.routes.max_connections => {
                    let (stream, peer) = result.map_err(|_| "接入失败")?;
                    if peer.ip() == Ipv4Addr::LOCALHOST {
                        work.push(gateway.serve(stream, || {}));
                    }
                }
            }
        }
    }

    pub async fn run(
        self,
        path: &Path,
        args: &[OsString],
        stop: impl Future<Output = ()>,
    ) -> Result<ExitStatus> {
        let quota = Quota::new(self.routes.items.len(), self.routes.max_streams);
        let gateway = Gateway {
            address: self.listener.local_addr().map_err(|_| "无法获取监听地址")?,
            routes: &self.routes,
            credentials: &self.credentials,
            permit: self.permit.as_bytes(),
            tls: connector(),
            quota: &quota,
        };
        tokio::pin!(stop);
        let mut child = tokio::select! {
            biased;
            () = &mut stop => return Err("会话已撤销"),
            () = std::future::ready(()) => self.command(path, args)?.spawn().map_err(|_| "无法启动子进程")?,
        };
        let start = Instant::now();
        let last = Cell::new(start);
        let expires = start + self.routes.lifetime;
        // Futures borrow the session. No detached task or connection pool can outlive it.
        let mut work = FuturesUnordered::new();
        loop {
            let idle = last.get() + self.routes.idle;
            tokio::select! {
                biased;
                status = child.wait() => return status.map_err(|_| "子进程状态不可用"),
                () = &mut stop => return Err("会话已撤销"),
                () = sleep_until(expires.min(idle)) => {
                    let now = Instant::now();
                    if now >= expires || now >= last.get() + self.routes.idle {
                        return Err("会话超时");
                    }
                }
                _ = work.next(), if !work.is_empty() => {}
                result = self.listener.accept(), if work.len() < self.routes.max_connections => {
                    let (stream, peer) = result.map_err(|_| "接入失败")?;
                    if peer.ip() == Ipv4Addr::LOCALHOST {
                        work.push(gateway.serve(stream, || last.set(Instant::now())));
                    }
                }
            }
        }
    }
}
