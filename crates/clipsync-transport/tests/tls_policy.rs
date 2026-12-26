// Copyright the ClipSync contributors.
// SPDX-License-Identifier: MIT
//! Controlled private-CA HTTPS/WSS endpoints. Each client runs in a child
//! process so the CA environment and cached TLS configuration cannot leak into
//! other tests or mutate the host's trust store.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use clipsync_protocol::ControlMessage;
use clipsync_transport::{configure_reqwest, Incoming, RelayConnection, CA_FILE_ENV};
use futures_util::{SinkExt, StreamExt};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;

const CHILD_MODE: &str = "CLIPSYNC_TEST_TLS_MODE";
const CHILD_URL: &str = "CLIPSYNC_TEST_TLS_URL";
/// Backdating `notBefore` by a day keeps the fixtures valid on hosts whose
/// clock is slightly behind the one that minted them.
const CERTIFICATE_BACKDATE: Duration = Duration::from_secs(24 * 60 * 60);
/// A week comfortably outlives any test run while staying short-lived.
const CERTIFICATE_LIFETIME: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Self-signed root plus the issuer (subject name, key identifier method, key
/// usages and signing key) that leaves are signed with.
fn private_ca() -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, "ClipSync private-CA regression root");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let now = SystemTime::now();
    params.not_before = (now - CERTIFICATE_BACKDATE).into();
    params.not_after = (now + CERTIFICATE_LIFETIME).into();
    let key = KeyPair::generate().unwrap();
    CertifiedIssuer::self_signed(params, key).unwrap()
}

async fn private_server(websocket: bool) -> (u16, tempfile::TempDir, tokio::task::JoinHandle<()>) {
    let ca = private_ca();
    let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let now = SystemTime::now();
    params.not_before = (now - CERTIFICATE_BACKDATE).into();
    params.not_after = (now + CERTIFICATE_LIFETIME).into();
    let key = KeyPair::generate().unwrap();
    let leaf = params.signed_by(&key, &ca).unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let roots = tempfile::tempdir().unwrap();
    std::fs::write(roots.path().join("trusted.pem"), ca.pem()).unwrap();
    let unrelated = private_ca();
    std::fs::write(roots.path().join("unrelated.pem"), unrelated.pem()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let server = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                // Rejected client certificates are expected in the negative cases.
                let Ok(mut stream) = acceptor.accept(socket).await else {
                    return;
                };
                if websocket {
                    let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                    while let Some(Ok(message)) = ws.next().await {
                        if let Message::Text(text) = message {
                            if let Ok(ControlMessage::Ping { ts: 42 }) =
                                ControlMessage::decode(&text)
                            {
                                ws.send(Message::Text(
                                    ControlMessage::Pong { ts: 42 }.encode().unwrap().into(),
                                ))
                                .await
                                .unwrap();
                                // Keep the positive TLS endpoint alive until
                                // the client has observed Pong and sends Close.
                                // Dropping TLS here races buffered delivery on
                                // Windows and tests truncation rather than trust.
                            }
                        }
                    }
                } else {
                    let mut request = Vec::new();
                    while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                        let mut buffer = [0; 1024];
                        let count = stream.read(&mut buffer).await.unwrap();
                        assert_ne!(count, 0);
                        request.extend_from_slice(&buffer[..count]);
                        assert!(request.len() < 16_384);
                    }
                    assert!(request.starts_with(b"GET /healthz HTTP/1.1\r\n"));
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\ntrusted")
                        .await
                        .unwrap();
                    stream.shutdown().await.unwrap();
                }
            });
        }
    });
    (port, roots, server)
}

async fn exercise_private_trust(websocket: bool) {
    let (port, roots, server) = private_server(websocket).await;
    let scheme = if websocket { "wss" } else { "https" };
    for (mode, host, root) in [
        ("accept", "localhost", "trusted.pem"),
        ("reject", "127.0.0.1", "trusted.pem"),
        ("reject", "localhost", "unrelated.pem"),
    ] {
        let mut client = Command::new(std::env::current_exe().unwrap());
        client
            .args(["--exact", "tls_client_child", "--nocapture"])
            .env(CHILD_MODE, mode)
            .env(CHILD_URL, format!("{scheme}://{host}:{port}/healthz"))
            .env(CA_FILE_ENV, roots.path().join(root))
            .kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(15), client.output())
            .await
            .unwrap_or_else(|_| {
                panic!("{scheme} mode={mode} host={host} root={root}: client timed out")
            })
            .unwrap();
        assert!(
            output.status.success(),
            "{scheme} mode={mode} host={host} root={root}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    server.abort();
}

#[tokio::test]
async fn private_ca_https_trust_preserves_hostname_and_issuer_checks() {
    exercise_private_trust(false).await;
}

#[tokio::test]
async fn private_ca_wss_trust_preserves_hostname_and_issuer_checks() {
    exercise_private_trust(true).await;
}

#[tokio::test]
async fn tls_client_child() {
    let Ok(mode) = std::env::var(CHILD_MODE) else {
        return;
    };
    let url = std::env::var(CHILD_URL).unwrap();
    let accept = mode == "accept";
    if url.starts_with("https:") {
        let builder = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5));
        let client = configure_reqwest(builder).unwrap().build().unwrap();
        let response = client.get(url).send().await;
        if accept {
            assert_eq!(response.unwrap().text().await.unwrap(), "trusted");
        } else {
            assert!(
                response.unwrap_err().is_connect(),
                "TLS policy must reject the connection"
            );
        }
    } else {
        let connection =
            tokio::time::timeout(Duration::from_secs(5), RelayConnection::connect(&url))
                .await
                .expect("TLS connection must finish within the test deadline");
        if accept {
            let mut connection = connection.unwrap();
            connection
                .send_control(ControlMessage::Ping { ts: 42 })
                .await
                .unwrap();
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(5), connection.incoming.recv())
                    .await
                    .unwrap(),
                Some(Incoming::Pong)
            ));
            connection.close().await;
        } else {
            assert!(connection.is_err(), "TLS policy must reject the connection");
        }
    }
}
