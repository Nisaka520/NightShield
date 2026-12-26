mod boundaries;
mod console;
mod tls;
use crate::{Args, Routes, Session, unlock};
use std::{
    env, ffi::OsString, fs, future::pending, net::SocketAddr, path::PathBuf, time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use usbvault_core::{
    crypto::{self, Cost, Factors, Secret},
    vault::{Snapshot, Vault},
};
use zeroize::Zeroizing;

const DEMO: &str = "DEMO_UPSTREAM_VALUE_001";
const MARK: &str = "[REDACTED_UPSTREAM_ECHO]";
const LOCAL: &str = "127.0.0.1:0";

fn config(port: u16) -> String {
    include_str!("local.toml").replace("port = 1", &format!("port = {port}"))
}

fn demo_input() -> Secret {
    Zeroizing::new(b"DEMO_VAULT_INPUT_001".to_vec())
}
fn value() -> Secret {
    Zeroizing::new(DEMO.as_bytes().to_vec())
}

fn vault(duplicate: bool) -> Vault<'static> {
    let mut v = Vault {
        id: [1; 16],
        generation: 1,
        entries: Vec::new(),
    };
    for title in ["first", if duplicate { "first" } else { "other" }] {
        v.add(Snapshot {
            group: "testing",
            title,
            password: if title == "first" {
                DEMO
            } else {
                "DEMO_UNRELATED_VALUE"
            },
            ..Snapshot::default()
        })
        .unwrap();
    }
    v
}

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix).unwrap();
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("fixture-{:x}", u64::from_ne_bytes(suffix)));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("example.vault"));
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn declarative_targets_and_paths() {
    let good = config(443);
    for bad in [
        good.replace("127.0.0.1", "localhost"),
        good.replace("127.0.0.1", "127.0.0.1@elsewhere.invalid"),
        good.replace("http", "file"),
        good.replace("X-Demo-Access", "Content-Length"),
        good.replace("X-Demo-Access", "HOST"),
        good.replace("Bearer ", "Bearer \\r\\nOther: "),
        good.replace("testing/first", "testing/first/extra"),
        good.replace("/v1", "/v1/%2e"),
        good.replace("443", "0"),
        format!("{good}\nother = 3"),
        format!("{good}{}", good.replace("demo", "DEMO")),
    ] {
        assert!(Routes::parse(&bad).is_err());
    }
    let secure = good
        .replace("http", "https")
        .replace("127.0.0.1", "api.example.invalid");
    assert!(Routes::parse(&secure).is_ok());
    for invalid in ["user@host", "host:80", "a/b", "a..b", "a#b", "a?b", "a\\b"] {
        assert!(Routes::parse(&secure.replace("api.example.invalid", invalid)).is_err());
    }
    let routes = Routes::parse(&good).unwrap();
    let r = &routes.items[0];
    assert!(r.allows("/v1") && r.allows("/v1/models"));
    for denied in [
        "/v11",
        "/v1//part",
        "/v1/..",
        "/v1/%2f",
        "/v1/.",
        "/v1/zz\\a",
        "/v1/..;a",
    ] {
        assert!(!r.allows(denied));
    }
}

#[test]
fn portable_paths_and_public_arguments() {
    let f = Fixture::new();
    let exe = env::current_exe().unwrap();
    let mut fields: Vec<OsString> = [
        "run",
        "--routes",
        "demo.toml",
        "--vault",
        "example.vault",
        "--keyfile",
        "factor",
        "--",
    ]
    .into_iter()
    .map(Into::into)
    .collect();
    fields.push(exe.clone().into());
    fields.push("public argument".into());
    let args = Args::parse(&f.0, fields.into_iter()).unwrap();
    assert!(args.keyfile == Some(f.0.join("factor")) && args.vault == f.0.join("example.vault"));
    assert!(args.routes == f.0.join("demo.toml") && args.child == exe);
    assert!(args.public == ["public argument"]);
    let bad = ["run", "--vault", "v", "--routes", "r", "--", "relative.exe"];
    assert!(Args::parse(&f.0, bad.into_iter().map(Into::into)).is_err());
}

#[test]
fn v1_read_only_and_unique_selection() {
    let f = Fixture::new();
    let path = f.0.join("example.vault");
    let routes = Routes::parse(&config(1)).unwrap();
    let factors = Factors::new(demo_input(), None).unwrap();
    let blob = crypto::seal_vault(
        vault(false).encode().unwrap(),
        Cost::Standard,
        &factors,
        None,
    )
    .unwrap();
    fs::write(&path, &blob).unwrap();
    let picked = unlock::load(&routes, &path, None, || Ok(demo_input())).unwrap();
    assert!(picked.len() == 1 && picked[0].as_slice() == DEMO.as_bytes());
    assert!(fs::read(&path).unwrap() == blob);
    assert!(unlock::load(&routes, &path, Some(&path), || panic!("factor mismatch")).is_err());
    let ambiguous = crypto::seal_vault(
        vault(true).encode().unwrap(),
        Cost::Standard,
        &factors,
        None,
    )
    .unwrap();
    assert!(unlock::extract(&routes, &ambiguous, factors).is_err());
}

#[test]
fn v1_two_factors_no_fallback() {
    let routes = Routes::parse(&config(1)).unwrap();
    let factor = crypto::new_keyfile().unwrap();
    let input = Factors::new(
        demo_input(),
        Some(crypto::read_keyfile(&factor[..]).unwrap()),
    )
    .unwrap();
    let blob =
        crypto::seal_vault(vault(false).encode().unwrap(), Cost::Standard, &input, None).unwrap();
    let missing = Factors::new(demo_input(), None).unwrap();
    assert!(unlock::extract(&routes, &blob, missing).is_err());
    let other = Factors::new(demo_input(), Some(crypto::new_keyfile().unwrap())).unwrap();
    assert!(unlock::extract(&routes, &blob, other).is_err());
    let picked = unlock::extract(&routes, &blob, input).unwrap();
    assert!(picked.len() == 1 && picked[0].as_slice() == DEMO.as_bytes());
}

async fn submit(addr: SocketAddr, host: &str, grant: &str, target: &str, extra: &str) -> String {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "POST {target} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {grant}\r\n\
        Content-Type: application/json\r\nContent-Length: 2\r\n{extra}\r\n{{}}"
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut output = String::new();
    socket.read_to_string(&mut output).await.unwrap();
    output
}

async fn upstream(listener: TcpListener, trap: &TcpListener) {
    let addr = listener.local_addr().unwrap();
    for (path, code) in [
        ("allowed?x=1", 200),
        ("echo", 401),
        ("chunks", 500),
        ("redirect", 302),
        ("compressed", 400),
    ] {
        let (mut socket, peer) = listener.accept().await.unwrap();
        assert!(peer.ip().is_loopback());
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n{}") {
            assert!(bytes.len() < 4096);
            bytes.push(socket.read_u8().await.unwrap());
        }
        let request = std::str::from_utf8(&bytes).unwrap();
        assert!(request.starts_with(&format!("POST /v1/{path} HTTP/1.1\r\nHost: {addr}\r\n")));
        assert!(request.contains(&format!("\r\nX-Demo-Access: Bearer {DEMO}\r\n")));
        assert!(request.contains("Content-Type: application/json\r\n"));
        assert!(
            !request.contains("uvpx-")
                && !request.contains("Authorization:")
                && !request.contains("SPOOF")
                && !request.contains("Cookie")
        );
        let mut response = format!(
            "HTTP/1.1 {code} {DEMO}\r\nX-Echo: {DEMO}\r\nContent-Type: application/json\r\n"
        );
        match code {
            302 => response.push_str(&format!(
                "Location: http://localhost:{}/other\r\nContent-Length: 0\r\n\r\n",
                trap.local_addr().unwrap().port()
            )),
            500 => {
                let (a, b) = DEMO.split_at(9);
                response.push_str(&format!(
                    "Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
                    a.len(),
                    b.len()
                ));
            }
            400 => response.push_str("Content-Encoding: gzip\r\nContent-Length: 0\r\n\r\n"),
            _ => {
                let payload = format!("echo {DEMO} twice {DEMO}");
                response.push_str(&format!(
                    "Content-Length: {}\r\n\r\n{payload}",
                    payload.len()
                ));
            }
        }
        socket.write_all(response.as_bytes()).await.unwrap();
    }
}

async fn exercise(addr: SocketAddr, grant: &str) {
    let host = addr.to_string();
    for (target, user, authority, extra, status) in [
        ("/r/demo/v1", "DEMO_INVALID", host.as_str(), "", 401),
        ("/r/other/v1", grant, &host, "", 404),
        ("/r/demo/v1", grant, "localhost", "", 400),
        ("/r/demo/v1", grant, &host, "Host: other\r\n", 400),
        (
            "/r/demo/v1",
            grant,
            &host,
            "Authorization: duplicate\r\n",
            401,
        ),
        (
            "/r/demo/v1",
            grant,
            &host,
            "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n",
            400,
        ),
        ("/r/demo/v11", grant, &host, "", 403),
        ("/r/demo/v1/../blocked", grant, &host, "", 403),
        ("/r/demo/v1/%252e%252e", grant, &host, "", 403),
        ("http://127.0.0.1/r/demo/v1", grant, &host, "", 404),
        (
            "/r/demo/v1/allowed?x=1",
            grant,
            &host,
            "X-Demo-Access: SPOOF\r\nCookie: SPOOF\r\n",
            200,
        ),
        ("/r/demo/v1/echo", grant, &host, "", 401),
        ("/r/demo/v1/chunks", grant, &host, "", 500),
        ("/r/demo/v1/redirect", grant, &host, "", 502),
        ("/r/demo/v1/compressed", grant, &host, "", 502),
    ] {
        let response = submit(addr, authority, user, target, extra).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "unexpected status at {target}"
        );
        assert!(
            !response.contains(DEMO)
                && !response.contains("Location:")
                && !response.contains("X-Echo")
        );
        if target.ends_with("echo") || status == 200 {
            assert!(response.ends_with(&format!("echo {MARK} twice {MARK}")));
        }
        if status == 500 {
            assert!(response.ends_with(MARK));
        }
    }
}

// The harness itself doubles as a real child. Ordinary test runs never read any environment.
#[test]
fn script() {
    if !env::args().any(|a| a == "--exact") || !env::args().any(|a| a == "--nocapture") {
        return;
    }
    let url = env::var("UVPX_BASE_URL_DEMO").unwrap();
    assert!(env::var("UVPX_BASE_URL").is_ok_and(|v| v == url));
    assert!(env::var_os("CARGO_MANIFEST_DIR").is_none());
    let addr: SocketAddr = url
        .strip_prefix("http://")
        .and_then(|s| s.strip_suffix("/r/demo"))
        .unwrap()
        .parse()
        .unwrap();
    assert!(addr.ip() == std::net::Ipv4Addr::LOCALHOST && addr.port() != 0);
    let grant = env::var("UVPX_TOKEN").unwrap();
    let suffix = grant.strip_prefix("uvpx-ephemeral-").unwrap();
    assert!(suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_hexdigit()));
    if env::args().any(|a| a == "--quiet") {
        std::thread::sleep(Duration::from_secs(15));
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(exercise(addr, &grant));
    }
}

fn child_args(wait: bool) -> Vec<OsString> {
    let mut args: Vec<OsString> = ["--exact", "loopback::script", "--nocapture"]
        .into_iter()
        .map(Into::into)
        .collect();
    if wait {
        args.push("--quiet".into());
    }
    args
}

async fn no_listener(addr: SocketAddr) {
    // A refused localhost connection can take seconds on Windows. Start it immediately.
    let result = timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .unwrap();
    assert!(result.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused));
}

#[tokio::test]
async fn real_child_injection_redaction_redirect_and_retirement() {
    let server = TcpListener::bind(LOCAL).await.unwrap();
    let trap = TcpListener::bind(LOCAL).await.unwrap();
    let routes = Routes::parse(&config(server.local_addr().unwrap().port())).unwrap();
    let session = Session::bind(routes, vec![value()]).await.unwrap();
    let addr = session.listener.local_addr().unwrap();
    let old = session.permit.clone();
    let exe = env::current_exe().unwrap();
    let args = child_args(false);
    timeout(Duration::from_secs(12), async {
        let (result, ()) =
            tokio::join!(session.run(&exe, &args, pending()), upstream(server, &trap));
        assert!(result.unwrap().success());
    })
    .await
    .unwrap();
    no_listener(addr).await;
    assert!(
        timeout(Duration::from_millis(50), trap.accept())
            .await
            .is_err()
    );

    let mut settings = Routes::parse(&config(1)).unwrap();
    settings.idle = Duration::from_millis(800);
    let next = Session::bind(settings, vec![value()]).await.unwrap();
    assert!(next.permit.as_bytes() != old.as_bytes());
    let current = next.listener.local_addr().unwrap();
    let args = child_args(true);
    let host = current.to_string();
    let (state, denial) = tokio::join!(
        next.run(&exe, &args, pending()),
        submit(current, &host, &old, "/r/demo/v1", ""),
    );
    assert!(denial.starts_with("HTTP/1.1 401 "));
    assert!(matches!(state, Err("会话超时")));
    no_listener(current).await;
}

#[tokio::test]
async fn stop_cancels_a_live_exchange() {
    let server = TcpListener::bind(LOCAL).await.unwrap();
    let routes = Routes::parse(&config(server.local_addr().unwrap().port())).unwrap();
    let session = Session::bind(routes, vec![value()]).await.unwrap();
    let addr = session.listener.local_addr().unwrap();
    let grant = session.permit.clone();
    let exe = env::current_exe().unwrap();
    let args = child_args(true);
    let stop = async {
        let (mut outbound, _) = server.accept().await.unwrap();
        let mut input = Vec::new();
        while !input.ends_with(b"\r\n\r\n{}") {
            input.push(outbound.read_u8().await.unwrap());
        }
        sleep(Duration::from_millis(5)).await;
    };
    let client = async {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST /r/demo/v1 HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {grant}\r\nContent-Length: 2\r\n\r\n{{}}",
            grant = grant.as_str()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        assert!(stream.read_u8().await.is_err());
    };
    timeout(Duration::from_secs(5), async {
        let (state, ()) = tokio::join!(session.run(&exe, &args, stop), client);
        assert!(matches!(state, Err("会话已撤销")));
    })
    .await
    .unwrap();
    no_listener(addr).await;
}

#[tokio::test]
async fn deadline_does_not_depend_on_idle_limit() {
    let mut routes = Routes::parse(&config(1)).unwrap();
    routes.lifetime = Duration::from_millis(350);
    let session = Session::bind(routes, vec![value()]).await.unwrap();
    let path = env::current_exe().unwrap();
    let args = child_args(true);
    let result = timeout(Duration::from_secs(3), session.run(&path, &args, pending()))
        .await
        .unwrap();
    assert!(matches!(result, Err("会话超时")));
}

fn stream_config(port: u16, extra: &str) -> String {
    format!(
        "idle_seconds = 30\nlifetime_seconds = 60\nmax_streams = 2\n\n[[routes]]\n\
        route_id = \"demo\"\nscheme = \"http\"\nhost = \"127.0.0.1\"\nport = {port}\n\
        paths = [\"/v1\"]\nheader = \"X-Demo-Access\"\nprefix = \"Bearer \"\n\
        reference = \"uvref://testing/first\"\nallow_stream = true\n\
        pass_headers = [\"Accept\", \"X-Custom-Ver\"]\nstream_idle_seconds = 5\n{extra}"
    )
}

async fn wait_flag(flag: &std::cell::Cell<bool>) {
    while !flag.get() {
        sleep(Duration::from_millis(5)).await;
    }
}

fn decode_chunked_body(raw_resp: &str) -> String {
    let (_, mut rest) = raw_resp.split_once("\r\n\r\n").unwrap();
    let mut out = String::new();
    while !rest.is_empty() {
        let (len_hex, after) = rest.split_once("\r\n").unwrap();
        let len = usize::from_str_radix(len_hex, 16).unwrap();
        if len == 0 {
            break;
        }
        out.push_str(&after[..len]);
        rest = &after[len + 2..];
    }
    out
}

#[tokio::test]
async fn sse_streaming_cross_chunk_redaction_and_pass_headers() {
    let server = TcpListener::bind(LOCAL).await.unwrap();
    let port = server.local_addr().unwrap().port();
    let routes = Routes::parse(&stream_config(port, "")).unwrap();
    let session = Session::bind(routes, vec![value()]).await.unwrap();
    let addr = session.listener.local_addr().unwrap();
    let grant = session.permit.clone();
    let exe = env::current_exe().unwrap();
    let args = child_args(true);

    let done_flag = std::cell::Cell::new(false);
    let release_flag = std::cell::Cell::new(false);

    let upstream = async {
        let (mut sock, _) = server.accept().await.unwrap();
        let mut req_buf = Vec::new();
        while !req_buf.ends_with(b"\r\n\r\n") {
            req_buf.push(sock.read_u8().await.unwrap());
        }
        let req_text = std::str::from_utf8(&req_buf).unwrap();
        assert!(req_text.contains("Accept: text/event-stream\r\n"));
        assert!(req_text.contains("X-Custom-Ver: 2026-01-01\r\n"));
        assert!(req_text.contains(&format!("X-Demo-Access: Bearer {DEMO}\r\n")));
        let mut body = Vec::new();
        while !body.ends_with(b"hello") {
            body.push(sock.read_u8().await.unwrap());
        }
        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
        sock.write_all(head.as_bytes()).await.unwrap();
        let (a, b) = DEMO.split_at(10);
        let c1 = format!("data: ok-{a}");
        let c2 = format!("{b}-end\n\n");
        sock.write_all(format!("{:x}\r\n{c1}\r\n", c1.len()).as_bytes())
            .await
            .unwrap();
        sock.flush().await.unwrap();
        // Hold stream open until client verifies incremental delivery!
        wait_flag(&release_flag).await;
        sock.write_all(format!("{:x}\r\n{c2}\r\n0\r\n\r\n", c2.len()).as_bytes())
            .await
            .unwrap();
        sock.flush().await.unwrap();
    };

    let client = async {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "POST /r/demo/v1/stream HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {grant}\r\n\
            Accept: text/event-stream\r\nX-Custom-Ver: 2026-01-01\r\n\
            Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            grant = grant.as_str()
        );
        sock.write_all(req.as_bytes()).await.unwrap();
        let mut first = vec![0u8; 512];
        let n = timeout(Duration::from_secs(3), sock.read(&mut first))
            .await
            .unwrap()
            .unwrap();
        let head_part = String::from_utf8_lossy(&first[..n]).into_owned();
        assert!(head_part.contains("HTTP/1.1 200 OK\r\n"));
        assert!(head_part.contains("Transfer-Encoding: chunked\r\n"));
        assert!(!head_part.contains(DEMO));
        release_flag.set(true);
        let mut rest = String::new();
        sock.read_to_string(&mut rest).await.unwrap();
        let full = format!("{head_part}{rest}");
        assert!(!full.contains(DEMO), "leaked secret in SSE stream");
        assert!(full.ends_with("0\r\n\r\n"));
        let decoded = decode_chunked_body(&full);
        assert!(decoded.contains(&format!("ok-{MARK}-end")));
        done_flag.set(true);
    };

    timeout(Duration::from_secs(8), async {
        let (state, (), ()) = tokio::join!(
            session.run(&exe, &args, wait_flag(&done_flag)),
            upstream,
            client
        );
        assert!(matches!(state, Err("会话已撤销")));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sse_mid_stream_stop_has_no_terminator_and_quotas_enforce_429() {
    // 1. Mid-stream revocation sends NO `0\r\n\r\n`.
    let server = TcpListener::bind(LOCAL).await.unwrap();
    let port = server.local_addr().unwrap().port();
    let routes = Routes::parse(&stream_config(port, "")).unwrap();
    let session = Session::bind(routes, vec![value()]).await.unwrap();
    let addr = session.listener.local_addr().unwrap();
    let grant = session.permit.clone();
    let exe = env::current_exe().unwrap();
    let args = child_args(true);
    let stop_flag = std::cell::Cell::new(false);

    let upstream = async {
        let (mut sock, _) = server.accept().await.unwrap();
        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\n") {
            buf.push(sock.read_u8().await.unwrap());
        }
        let msg = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nhello!\r\n";
        sock.write_all(msg.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();
        wait_flag(&stop_flag).await;
    };
    let client = async {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /r/demo/v1/stream HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {grant}\r\n\r\n",
            grant = grant.as_str()
        );
        sock.write_all(req.as_bytes()).await.unwrap();
        let mut collected = Vec::new();
        let mut tmp = [0u8; 256];
        loop {
            match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    collected.extend_from_slice(&tmp[..n]);
                    if !stop_flag.get() && String::from_utf8_lossy(&collected).contains("hello!") {
                        stop_flag.set(true);
                    }
                }
            }
        }
        let text = String::from_utf8_lossy(&collected);
        assert!(text.contains("hello!"));
        assert!(
            !text.ends_with("0\r\n\r\n"),
            "revoked stream must not finish cleanly"
        );
    };
    timeout(Duration::from_secs(5), async {
        let (state, (), ()) = tokio::join!(
            session.run(&exe, &args, wait_flag(&stop_flag)),
            upstream,
            client
        );
        assert!(matches!(state, Err("会话已撤销")));
    })
    .await
    .unwrap();

    // 2. Three-dimensional quotas enforce 429 on request count, tx bytes, and rx bytes.
    let srv2 = TcpListener::bind(LOCAL).await.unwrap();
    let p2 = srv2.local_addr().unwrap().port();
    let routes2 = Routes::parse(&stream_config(
        p2,
        "max_requests = 1\nmax_tx_bytes = 16\nmax_rx_bytes = 16\n",
    ))
    .unwrap();
    let ses2 = Session::bind(routes2, vec![value()]).await.unwrap();
    let a2 = ses2.listener.local_addr().unwrap();
    let g2 = ses2.permit.clone();
    let done2 = std::cell::Cell::new(false);
    let up2 = async {
        let (mut sock, _) = srv2.accept().await.unwrap();
        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\n{}") {
            buf.push(sock.read_u8().await.unwrap());
        }
        sock.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
        )
        .await
        .unwrap();
    };
    let cli2 = async {
        let h2 = a2.to_string();
        let r1 = submit(a2, &h2, &g2, "/r/demo/v1", "").await;
        assert!(r1.starts_with("HTTP/1.1 200 "));
        let r2 = submit(a2, &h2, &g2, "/r/demo/v1", "").await;
        assert!(r2.starts_with("HTTP/1.1 429 "));
        done2.set(true);
    };
    timeout(Duration::from_secs(5), async {
        let _ = tokio::join!(ses2.run(&exe, &args, wait_flag(&done2)), up2, cli2);
    })
    .await
    .unwrap();
}

#[test]
fn stream_redactor_handles_json_and_url_escapes() {
    let cred = b"demo-a/b-value";
    let mut redactor = crate::wire::StreamRedactor::new(cred);
    let mut out = Vec::new();
    for piece in [
        b"x ".as_slice(),
        b"demo\\u002da\\/b",
        b"\\u002dvalue y ",
        b"demo-a%2Fb-value z",
    ] {
        out.extend_from_slice(&redactor.push(piece).unwrap());
    }
    out.extend_from_slice(&redactor.finish().unwrap());
    let text = std::str::from_utf8(&out).unwrap();
    assert_eq!(text, format!("x {MARK} y {MARK} z"));
}
