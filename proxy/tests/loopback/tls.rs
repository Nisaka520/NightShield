use super::*;
use crate::forward::{Gateway, connector, provider, with_roots};
use std::sync::Arc;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer},
};

async fn handshake(subject: &str, trusted: bool, success: bool) {
    let local = TcpListener::bind(LOCAL).await.unwrap();
    let addr = local.local_addr().unwrap();
    let server = TcpListener::bind(LOCAL).await.unwrap();
    let settings = config(server.local_addr().unwrap().port())
        .replace("http", "https")
        .replace("X-Demo-Access", "Authorization");
    let routes = Routes::parse(&settings).unwrap();
    let fixture = rcgen::generate_simple_self_signed(vec![subject.to_owned()]).unwrap();
    let der = fixture.cert.der().clone();
    let private = PrivatePkcs8KeyDer::from(fixture.signing_key.serialize_der());
    let acceptor = TlsAcceptor::from(Arc::new(
        ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], private.into())
            .unwrap(),
    ));
    let tls = if trusted {
        let mut roots = RootCertStore::empty();
        roots.add(der).unwrap();
        with_roots(roots)
    } else {
        connector()
    };
    let selected = [value()];
    let access = "DEMO_LOCAL_CAPABILITY";
    let quota = crate::session::Quota::new(routes.items.len(), routes.max_streams);
    let gateway = Gateway {
        address: addr,
        routes: &routes,
        credentials: &selected,
        permit: access.as_bytes(),
        tls,
        quota: &quota,
    };
    let proxy = async {
        let (io, _) = local.accept().await.unwrap();
        gateway.serve(io, || {}).await;
    };
    let upstream = async {
        let (io, _) = server.accept().await.unwrap();
        let connected = acceptor.accept(io).await;
        if !success {
            assert!(connected.is_err());
            return;
        }
        let mut io = connected.unwrap();
        let mut data = Vec::new();
        while !data.ends_with(b"\r\n\r\n{}") {
            assert!(data.len() < 4096);
            data.push(io.read_u8().await.unwrap());
        }
        let head = std::str::from_utf8(&data).unwrap();
        assert!(
            head.contains(&format!("Authorization: Bearer {DEMO}\r\n")) && !head.contains(access)
        );
        io.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        let _ = io.shutdown().await;
    };
    let client = async {
        let reply = submit(addr, &addr.to_string(), access, "/r/demo/v1/api", "").await;
        let expected = if success {
            "HTTP/1.1 204 "
        } else {
            "HTTP/1.1 502 "
        };
        assert!(reply.starts_with(expected) && !reply.contains(DEMO));
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(proxy, upstream, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn local_tls_checks_trust_and_identity_before_injection() {
    handshake("127.0.0.1", true, true).await;
    handshake("127.0.0.1", false, false).await;
    handshake("other.invalid", true, false).await;
}
