use super::*;
use crate::{
    forward::{Gateway, connector},
    wire,
};

#[test]
fn example_is_valid_and_allows_only_two_endpoints() {
    let config = include_str!("../../examples/proxy-routes.toml");
    let routes = Routes::parse(config).unwrap();
    let r = &routes.items[0];
    assert!(r.scheme == "https" && r.parts() == Some(("演示", "接口一")));
    assert!(r.allows("/v1/messages/123") && r.allows("/v1/models"));
    assert!(!r.allows("/v1/models-admin") && !r.allows("/v1"));
}

#[tokio::test]
async fn broken_or_ambiguous_responses_are_never_sent() {
    for input in [
        "Content-Length: 4194305\r\n\r\n",
        "Content-Length: 3\r\n\r\nX",
        "Content-Length: 1\r\nContent-Length: 1\r\n\r\nX",
        "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\nX",
        "Transfer-Encoding: chunked\r\n\r\n3\r\nXX",
        "Transfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: a\r\n\r\n",
        "Content-Length: 1\nOther: X\r\n\r\nX",
    ] {
        let raw = format!("HTTP/1.1 200 OK\r\n{input}");
        let result = wire::filtered(&mut raw.as_bytes(), DEMO.as_bytes()).await;
        assert!(matches!(result, Err(502)));
    }
    let raw = format!("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n{DEMO}");
    let result = wire::filtered(&mut raw.as_bytes(), DEMO.as_bytes())
        .await
        .unwrap();
    assert!(result.status == 403 && result.body.as_slice() == MARK.as_bytes());
}

#[tokio::test]
async fn second_route_selects_its_own_entry_header_and_port() {
    let first = TcpListener::bind(LOCAL).await.unwrap();
    let second = TcpListener::bind(LOCAL).await.unwrap();
    let here = TcpListener::bind(LOCAL).await.unwrap();
    let addr = here.local_addr().unwrap();
    let other = config(second.local_addr().unwrap().port())
        .replace("demo", "secondary")
        .replace("first", "other")
        .replace("X-Demo-Access", "X-Other")
        .replace("prefix = \"Bearer \"", "");
    let routes = Routes::parse(&(config(first.local_addr().unwrap().port()) + &other)).unwrap();
    let input = Factors::new(demo_input(), None).unwrap();
    let blob =
        crypto::seal_vault(vault(false).encode().unwrap(), Cost::Standard, &input, None).unwrap();
    let selected = unlock::extract(&routes, &blob, input).unwrap();
    let access = "DEMO_LOCAL_CAPABILITY";
    let quota = crate::session::Quota::new(routes.items.len(), routes.max_streams);
    let gateway = Gateway {
        address: addr,
        routes: &routes,
        credentials: &selected,
        permit: access.as_bytes(),
        tls: connector(),
        quota: &quota,
    };
    let proxy = async {
        let (stream, _) = here.accept().await.unwrap();
        gateway.serve(stream, || {}).await;
    };
    let server = async {
        let (mut outbound, _) = second.accept().await.unwrap();
        let mut input = Vec::new();
        while !input.ends_with(b"\r\n\r\n{}") {
            input.push(outbound.read_u8().await.unwrap());
        }
        let head = std::str::from_utf8(&input).unwrap();
        let other = "DEMO_UNRELATED_VALUE";
        assert!(!head.contains(DEMO) && head.contains(&format!("\r\nX-Other: {other}\r\n")));
        let body = format!(
            "HTTP/1.1 400 Error\r\nContent-Length: {}\r\n\r\n{other}",
            other.len()
        );
        outbound.write_all(body.as_bytes()).await.unwrap();
    };
    let request = async {
        let result = submit(addr, &addr.to_string(), access, "/r/secondary/v1", "").await;
        assert!(result.ends_with(MARK));
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(proxy, server, request);
    })
    .await
    .unwrap();
    assert!(
        timeout(Duration::from_millis(25), first.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn guard_detects_loss_of_media_and_lock_state() {
    let fixture = Fixture::new();
    let path = fixture.0.join("example.vault");
    fs::write(&path, []).unwrap();
    let guard = crate::platform::guard_while(vec![path.clone()], || true).unwrap();
    tokio::pin!(guard);
    assert!(
        timeout(Duration::from_millis(25), &mut guard)
            .await
            .is_err()
    );
    fs::remove_file(path).unwrap();
    timeout(Duration::from_secs(2), &mut guard).await.unwrap();
    let locked = crate::platform::guard_while(Vec::new(), || false).unwrap();
    timeout(Duration::from_millis(100), locked).await.unwrap();
}

async fn submit_raw(
    addr: SocketAddr,
    host: &str,
    auth_header: &str,
    target: &str,
    extra: &str,
) -> String {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "POST {target} HTTP/1.1\r\nHost: {host}\r\n{auth_header}\r\n\
        Content-Type: application/json\r\nContent-Length: 2\r\n{extra}\r\n{{}}"
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut output = String::new();
    socket.read_to_string(&mut output).await.unwrap();
    output
}

#[tokio::test]
async fn multi_sdk_auth_headers_never_forward_and_reject_invalid() {
    let upstream_listener = TcpListener::bind(LOCAL).await.unwrap();
    let proxy_listener = TcpListener::bind(LOCAL).await.unwrap();
    let addr = proxy_listener.local_addr().unwrap();
    let cfg = config(upstream_listener.local_addr().unwrap().port());
    let routes = Routes::parse(&cfg).unwrap();
    let creds = [value()];
    let access = "DEMO_LOCAL_CAPABILITY";
    let quota = crate::session::Quota::new(routes.items.len(), routes.max_streams);
    let gateway = Gateway {
        address: addr,
        routes: &routes,
        credentials: &creds,
        permit: access.as_bytes(),
        tls: connector(),
        quota: &quota,
    };

    let proxy = async {
        for _ in 0..5 {
            let (stream, _) = proxy_listener.accept().await.unwrap();
            gateway.serve(stream, || {}).await;
        }
    };
    let server = async {
        for expected_ua in ["NightShield-Proxy/1.3", "NightShield-Proxy/1.3"] {
            let (mut outbound, _) = upstream_listener.accept().await.unwrap();
            let mut input = Vec::new();
            while !input.ends_with(b"\r\n\r\n{}") {
                input.push(outbound.read_u8().await.unwrap());
            }
            let head = std::str::from_utf8(&input).unwrap();
            let lower = head.to_ascii_lowercase();
            assert!(!lower.contains("x-api-key:"));
            assert!(!lower.contains("x-goog-api-key:"));
            assert!(!lower.contains("authorization:"));
            assert!(!head.contains(access));
            assert!(head.contains(&format!("\r\nUser-Agent: {expected_ua}\r\n")));
            assert!(head.contains(&format!("\r\nX-Demo-Access: Bearer {DEMO}\r\n")));
            outbound
                .write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 12\r\nX-RateLimit-Remaining: 0\r\nX-Echo: secret\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
                )
                .await
                .unwrap();
        }
    };
    let client = async {
        let host = addr.to_string();
        // 1. x-api-key with valid permit succeeds, Retry-After & x-ratelimit-* pass through.
        let r1 = submit_raw(
            addr,
            &host,
            &format!("x-api-key: {access}"),
            "/r/demo/v1",
            "",
        )
        .await;
        assert!(r1.starts_with("HTTP/1.1 429 "));
        assert!(r1.contains("\r\nRetry-After: 12\r\n"));
        assert!(r1.contains("\r\nx-ratelimit-remaining: 0\r\n"));
        assert!(!r1.contains("X-Echo"));

        // 2. x-goog-api-key with valid permit succeeds.
        let r2 = submit_raw(
            addr,
            &host,
            &format!("x-goog-api-key: {access}"),
            "/r/demo/v1",
            "",
        )
        .await;
        assert!(r2.starts_with("HTTP/1.1 429 "));
        assert!(r2.contains("\r\nRetry-After: 12\r\n"));

        // 3. Invalid x-api-key rejected with static JSON 401.
        let r3 = submit_raw(addr, &host, "x-api-key: WRONG_TOKEN", "/r/demo/v1", "").await;
        assert!(r3.starts_with("HTTP/1.1 401 "));
        assert!(r3.contains("\r\nContent-Type: application/json\r\n"));
        assert!(r3.contains("\"error\"") && r3.contains("\"message\""));
        assert!(!r3.contains("WRONG_TOKEN"));

        // 4. Invalid x-goog-api-key rejected with static JSON 401.
        let r4 = submit_raw(addr, &host, "x-goog-api-key: WRONG_TOKEN", "/r/demo/v1", "").await;
        assert!(r4.starts_with("HTTP/1.1 401 "));
        assert!(r4.contains("\r\nContent-Type: application/json\r\n"));
        assert!(r4.contains("\"error\"") && r4.contains("\"message\""));

        // 5. Ambiguous x-api-key + x-goog-api-key without Authorization rejected with 401.
        let r5 = submit_raw(
            addr,
            &host,
            &format!("x-api-key: {access}\r\nx-goog-api-key: {access}"),
            "/r/demo/v1",
            "",
        )
        .await;
        assert!(r5.starts_with("HTTP/1.1 401 "));
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(proxy, server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn host_omits_default_port_and_respects_custom_user_agent() {
    let routes_https = Routes::parse(
        "[[routes]]\nroute_id = \"gem\"\nscheme = \"https\"\nhost = \"api.example.invalid\"\n\
        port = 443\npaths = [\"/v1beta/models\"]\nheader = \"x-goog-api-key\"\n\
        reference = \"uvref://testing/first\"\npass_headers = [\"User-Agent\"]\n",
    )
    .unwrap();
    let r = &routes_https.items[0];
    assert!(r.allows("/v1beta/models/gemini-2.5-flash:generateContent"));
    assert!(r.allows("/v1beta/models/foo%20bar"));
    for denied in [
        "/v1beta/models/%2f",
        "/v1beta/models/%2F",
        "/v1beta/models/%2e",
        "/v1beta/models/%2E",
        "/v1beta/models/%5c",
        "/v1beta/models/%5C",
        "/v1beta/models/%00",
        "/v1beta/models/%252e",
        "/v1beta/models/%2",
        "/v1beta/models/%zz",
    ] {
        assert!(!r.allows(denied), "should deny {denied}");
    }

    // Verify send_raw omits default port for https:443 & http:80 and keeps custom User-Agent.
    let (mut client_io, mut server_io) = tokio::io::duplex(4096);
    let route_http80 = Routes::parse(
        "[[routes]]\nroute_id = \"h80\"\nscheme = \"http\"\nhost = \"127.0.0.1\"\n\
        port = 80\npaths = [\"/v1\"]\nheader = \"X-Demo\"\n\
        reference = \"uvref://testing/first\"\npass_headers = [\"User-Agent\"]\n",
    )
    .unwrap();
    crate::forward::test_send_request(
        &route_http80.items[0],
        DEMO.as_bytes(),
        "GET",
        "/v1/test",
        "",
        &[("User-Agent", "CustomSDK/9.9")],
        b"",
        &mut client_io,
    )
    .await
    .unwrap();
    drop(client_io);
    let mut sent = String::new();
    server_io.read_to_string(&mut sent).await.unwrap();
    assert!(sent.contains("\r\nHost: 127.0.0.1\r\n"));
    assert!(!sent.contains("\r\nHost: 127.0.0.1:80\r\n"));
    assert!(sent.contains("\r\nUser-Agent: CustomSDK/9.9\r\n"));
    assert!(!sent.contains("NightShield-Proxy/1.3"));
}

#[tokio::test]
async fn oversized_body_413_unsupported_encoding_502_and_stream_not_enabled() {
    // 1. Oversized Content-Length returns 413 body_too_large.
    let too_big =
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 16777217\r\n\r\n";
    let resp = wire::read_response_head(&mut too_big.as_bytes())
        .await
        .unwrap();
    let err = wire::finish_buffered(resp, &mut &b""[..], DEMO.as_bytes())
        .await
        .err()
        .unwrap();
    assert_eq!(err.status, 413);
    assert_eq!(err.code, "body_too_large");
    assert!(String::from_utf8_lossy(err.to_json_body()).contains("body_too_large"));

    // 2. Unsupported Content-Encoding returns 502 unsupported_upstream_encoding.
    let gzip = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n";
    let err = wire::read_response_head(&mut gzip.as_bytes())
        .await
        .err()
        .unwrap();
    assert_eq!(err.status, 502);
    assert_eq!(err.code, "unsupported_upstream_encoding");
    assert!(String::from_utf8_lossy(err.to_json_body()).contains("unsupported_upstream_encoding"));

    // 3. Chunk extensions (`;ext`) are accepted.
    let chunked_ext = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n0;last=yes\r\n\r\n";
    let reply = wire::filtered(&mut chunked_ext.as_bytes(), DEMO.as_bytes())
        .await
        .unwrap();
    assert_eq!(reply.body.as_slice(), b"hello");

    // 3b. Chunk timeout returns 504 while malformed chunk returns 502.
    let (mut client_w, client_r) = tokio::io::duplex(256);
    let (_up_w, mut up_r) = tokio::io::duplex(256);
    let sse_head =
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
    let resp = wire::read_response_head(&mut sse_head.as_bytes())
        .await
        .unwrap();
    let timeout_err = wire::stream_sse(
        resp,
        &mut up_r,
        &mut client_w,
        DEMO.as_bytes(),
        Duration::from_millis(50),
        Duration::from_secs(1),
        |_| Ok(()),
        |_| {},
    )
    .await
    .err()
    .unwrap();
    assert_eq!(timeout_err.status, 504);

    let bad_chunk = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n";
    let resp2 = wire::read_response_head(&mut bad_chunk.as_bytes())
        .await
        .unwrap();
    let bad_err = wire::stream_sse(
        resp2,
        &mut &b""[..],
        &mut client_w,
        DEMO.as_bytes(),
        Duration::from_secs(1),
        Duration::from_secs(1),
        |_| Ok(()),
        |_| {},
    )
    .await
    .err()
    .unwrap();
    assert_eq!(bad_err.status, 502);
    drop(client_w);
    drop(client_r);

    // 4. text/event-stream when allow_stream = false returns static JSON stream_not_enabled_for_route.
    let upstream_listener = TcpListener::bind(LOCAL).await.unwrap();
    let proxy_listener = TcpListener::bind(LOCAL).await.unwrap();
    let addr = proxy_listener.local_addr().unwrap();
    let cfg = config(upstream_listener.local_addr().unwrap().port());
    let routes = Routes::parse(&cfg).unwrap();
    assert!(!routes.items[0].allow_stream);
    let creds = [value()];
    let access = "DEMO_LOCAL_CAPABILITY";
    let quota = crate::session::Quota::new(routes.items.len(), routes.max_streams);
    let gateway = Gateway {
        address: addr,
        routes: &routes,
        credentials: &creds,
        permit: access.as_bytes(),
        tls: connector(),
        quota: &quota,
    };
    let proxy = async {
        let (stream, _) = proxy_listener.accept().await.unwrap();
        gateway.serve(stream, || {}).await;
    };
    let server = async {
        let (mut outbound, _) = upstream_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\n{}") {
            buf.push(outbound.read_u8().await.unwrap());
        }
        outbound
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .unwrap();
    };
    let client = async {
        let resp = submit(addr, &addr.to_string(), access, "/r/demo/v1", "").await;
        assert!(resp.starts_with("HTTP/1.1 403 "));
        assert!(resp.contains("\r\nContent-Type: application/json\r\n"));
        assert!(resp.contains("stream_not_enabled_for_route"));
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(proxy, server, client);
    })
    .await
    .unwrap();
}

#[test]
fn config_defaults_and_timeout_connection_bounds() {
    let base = config(8080);
    let parsed = Routes::parse(&base).unwrap();
    assert_eq!(parsed.max_streams, 8);
    assert_eq!(parsed.max_connections, 32);
    assert_eq!(parsed.items[0].head_timeout(), Duration::from_secs(180));
    assert_eq!(parsed.items[0].body_timeout(), Duration::from_secs(180));
    assert_eq!(parsed.items[0].write_timeout(), Duration::from_secs(30));

    let custom = format!(
        "max_streams = 32\nmax_connections = 128\n{base}\
        head_timeout_seconds = 600\nbody_timeout_seconds = 300\nwrite_timeout_seconds = 120\n"
    );
    let parsed_custom = Routes::parse(&custom).unwrap();
    assert_eq!(parsed_custom.max_streams, 32);
    assert_eq!(parsed_custom.max_connections, 128);
    assert_eq!(
        parsed_custom.items[0].head_timeout(),
        Duration::from_secs(600)
    );
    assert_eq!(
        parsed_custom.items[0].body_timeout(),
        Duration::from_secs(300)
    );
    assert_eq!(
        parsed_custom.items[0].write_timeout(),
        Duration::from_secs(120)
    );

    for bad in [
        format!("max_streams = 33\n{base}"),
        format!("max_streams = 0\n{base}"),
        format!("max_connections = 129\n{base}"),
        format!("max_connections = 0\n{base}"),
        format!("{base}head_timeout_seconds = 4\n"),
        format!("{base}head_timeout_seconds = 601\n"),
        format!("{base}body_timeout_seconds = 4\n"),
        format!("{base}body_timeout_seconds = 601\n"),
        format!("{base}write_timeout_seconds = 4\n"),
        format!("{base}write_timeout_seconds = 301\n"),
        format!("{base}pass_headers = [\"x-api-key\"]\n"),
        format!("{base}pass_headers = [\"x-goog-api-key\"]\n"),
    ] {
        assert!(Routes::parse(&bad).is_err(), "expected error for:\n{bad}");
    }
}
