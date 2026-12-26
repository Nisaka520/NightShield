use crate::Result;
use serde::Deserialize;
use std::{collections::HashSet, net::Ipv4Addr, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default = "default_idle")]
    idle_seconds: u64,
    #[serde(default = "default_lifetime")]
    lifetime_seconds: u64,
    #[serde(default = "default_max_streams")]
    max_streams: usize,
    #[serde(default = "default_max_connections")]
    max_connections: usize,
    routes: Vec<Route>,
}

fn default_idle() -> u64 {
    300
}
fn default_lifetime() -> u64 {
    3600
}
fn default_max_streams() -> usize {
    8
}
fn default_max_connections() -> usize {
    32
}

pub struct Routes {
    pub idle: Duration,
    pub lifetime: Duration,
    pub max_streams: usize,
    pub max_connections: usize,
    pub items: Vec<Route>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub route_id: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub paths: Vec<String>,
    pub header: String,
    #[serde(default)]
    pub prefix: String,
    pub reference: String,
    #[serde(default)]
    pub allow_stream: bool,
    #[serde(default)]
    pub pass_headers: Vec<String>,
    #[serde(default)]
    pub max_requests: Option<u64>,
    #[serde(default)]
    pub rate_per_min: Option<u32>,
    #[serde(default)]
    pub max_tx_bytes: Option<u64>,
    #[serde(default)]
    pub max_rx_bytes: Option<u64>,
    #[serde(default)]
    pub stream_idle_seconds: Option<u64>,
    #[serde(default)]
    pub head_timeout_seconds: Option<u64>,
    #[serde(default)]
    pub body_timeout_seconds: Option<u64>,
    #[serde(default)]
    pub write_timeout_seconds: Option<u64>,
}

impl Routes {
    pub fn parse(input: &str) -> Result<Self> {
        let raw: Config = toml::from_str(input).map_err(|_| "路由配置格式错误")?;
        if !(1..=64).contains(&raw.routes.len())
            || !(1..=3600).contains(&raw.idle_seconds)
            || !(1..=86400).contains(&raw.lifetime_seconds)
            || !(1..=32).contains(&raw.max_streams)
            || !(1..=128).contains(&raw.max_connections)
        {
            return Err("路由数量或会话时限超出范围");
        }
        let mut seen = HashSet::new();
        for route in &raw.routes {
            if !route.valid() || !seen.insert(route.route_id.to_ascii_uppercase()) {
                return Err("路由无效或重复");
            }
        }
        Ok(Self {
            items: raw.routes,
            idle: Duration::from_secs(raw.idle_seconds),
            lifetime: Duration::from_secs(raw.lifetime_seconds),
            max_streams: raw.max_streams,
            max_connections: raw.max_connections,
        })
    }
}

impl Route {
    pub fn parts(&self) -> Option<(&str, &str)> {
        let (group, title) = self.reference.strip_prefix("uvref://")?.split_once('/')?;
        (!title.is_empty()
            && ![group, title].iter().any(|s| {
                s.len() > 1024
                    || s.contains(['/', '\\', '?', '#'])
                    || s.chars().any(char::is_control)
            }))
        .then_some((group, title))
    }

    pub fn stream_idle(&self) -> Duration {
        Duration::from_secs(self.stream_idle_seconds.unwrap_or(180))
    }

    pub fn head_timeout(&self) -> Duration {
        Duration::from_secs(self.head_timeout_seconds.unwrap_or(180))
    }

    pub fn body_timeout(&self) -> Duration {
        Duration::from_secs(self.body_timeout_seconds.unwrap_or(180))
    }

    pub fn write_timeout(&self) -> Duration {
        Duration::from_secs(self.write_timeout_seconds.unwrap_or(30))
    }

    fn valid(&self) -> bool {
        let permitted = match self.scheme.as_str() {
            "https" => valid_host(&self.host),
            "http" => {
                cfg!(any(test, all(debug_assertions, feature = "loopback-test")))
                    && self.host == "127.0.0.1"
            }
            _ => false,
        };
        let mut seen_pass = HashSet::new();
        let pass_ok = self.pass_headers.len() <= 16
            && self.pass_headers.iter().all(|h| {
                let lower = h.to_ascii_lowercase();
                valid_header(h)
                    && !lower.eq_ignore_ascii_case(&self.header)
                    && !matches!(
                        lower.as_str(),
                        "authorization" | "x-api-key" | "x-goog-api-key" | "cookie" | "set-cookie"
                    )
                    && seen_pass.insert(lower)
            });
        let quotas_ok = self.max_requests != Some(0)
            && self.rate_per_min != Some(0)
            && self.max_tx_bytes != Some(0)
            && self.max_rx_bytes != Some(0)
            && self
                .stream_idle_seconds
                .is_none_or(|s| (1..=3600).contains(&s))
            && self
                .head_timeout_seconds
                .is_none_or(|s| (5..=600).contains(&s))
            && self
                .body_timeout_seconds
                .is_none_or(|s| (5..=600).contains(&s))
            && self
                .write_timeout_seconds
                .is_none_or(|s| (5..=300).contains(&s));
        permitted
            && self.port != 0
            && (1..=48).contains(&self.route_id.len())
            && self
                .route_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            && (1..=64).contains(&self.paths.len())
            && self.paths.iter().all(|path| valid_path(path))
            && valid_header(&self.header)
            && pass_ok
            && quotas_ok
            && self.prefix.len() <= 64
            && self
                .prefix
                .bytes()
                .all(|c| c == b' ' || c.is_ascii_graphic())
            && self.parts().is_some()
    }

    pub fn allows(&self, path: &str) -> bool {
        valid_path(path)
            && self.paths.iter().any(|p| {
                path.strip_prefix(p).is_some_and(|tail| {
                    tail.is_empty() || p.ends_with('/') || tail.starts_with('/')
                })
            })
    }
}

fn valid_host(host: &str) -> bool {
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    host.len() <= 253
        && host
            .rsplit('.')
            .next()
            .is_some_and(|s| s.bytes().any(|c| c.is_ascii_alphabetic()))
        && host.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => unreachable!(),
    }
}

fn valid_path(s: &str) -> bool {
    if s.len() > 4096 || !s.starts_with('/') || s.contains("//") {
        return false;
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return false;
            };
            if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
                return false;
            }
            let val = (hex_val(h1) << 4) | hex_val(h2);
            if matches!(val, 0x00 | 0x25 | 0x2e | 0x2f | 0x5c) {
                return false;
            }
            i += 3;
            continue;
        }
        if !(b.is_ascii_alphanumeric() || b"/-._~:".contains(&b)) {
            return false;
        }
        i += 1;
    }
    !s.split('/').any(|part| part == "." || part.ends_with('.'))
}

fn valid_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    (1..=64).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphabetic()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !lower.starts_with("proxy-")
        && !lower.starts_with("content-")
        && !lower.starts_with("x-forwarded-")
        && !matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "close"
                | "keep-alive"
                | "te"
                | "transfer-encoding"
                | "trailer"
                | "upgrade"
                | "expect"
                | "accept-encoding"
                | "forwarded"
                | "via"
                | "x-original-url"
                | "x-rewrite-url"
                | "x-http-method-override"
        )
}
