//! A fake Relay Enrollment and Tunnel server over real TLS, for the tests that enroll
//! a Node against one or connect a Tunnel to one. It presents `[leaf, CA]` the way the
//! Relay's node plane does, counts the `Enroll` calls it receives, and records the
//! Enrollment Tokens and labels it saw. The fake Tunnel ([`start_fake_tunnel`]) records
//! when each connection was accepted and each `Open` arrived, and the kinds of the first
//! messages a daemon sends; it can require a client certificate
//! ([`start_fake_tunnel_requiring_client_cert`]) and then records the leaf each `Open`
//! presented. [`start_live_tunnel`] hands the test the Relay's end of one stream to drive
//! message by message. It writes no file and spawns no process.
//!
//! Each [`pki`] call mints a fresh CA, so two fakes have distinct CAs.

use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use relay_proto::{
    daemon_message, relay_message, DaemonMessage, EnrollRequest, EnrollResponse, Ping, RelayMessage,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateSigningRequestDer;
use tokio::sync::mpsc;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::codegen::{http, BoxFuture, Context, Poll, Service};
use tonic::transport::server::{ServerTlsConfig, TcpIncoming};
use tonic::transport::{Identity as TlsIdentity, Server};
use x509_parser::prelude::FromDer;

/// A CA and a leaf it signed.
pub struct Pki {
    pub ca_pem: String,
    pub ca_der: Vec<u8>,
    ca_params: rcgen::CertificateParams,
    ca_key: rcgen::KeyPair,
    leaf_pem: String,
    leaf_key_pem: String,
}

/// A client certificate a [`Pki`] signed, with its key and its DER.
pub struct ClientCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub der: Vec<u8>,
}

impl Pki {
    /// A client certificate this CA signed, valid now.
    pub fn client_cert(&self) -> ClientCert {
        self.issue_client(false)
    }

    /// A client certificate this CA signed whose validity ended in 2021.
    pub fn expired_client_cert(&self) -> ClientCert {
        self.issue_client(true)
    }

    fn issue_client(&self, expired: bool) -> ClientCert {
        let key = rcgen::KeyPair::generate().expect("client key");
        let mut params =
            rcgen::CertificateParams::new(vec!["client".to_string()]).expect("client params");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        if expired {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        }
        let cert = params
            .signed_by(
                &key,
                &rcgen::Issuer::from_params(&self.ca_params, &self.ca_key),
            )
            .expect("client cert");
        ClientCert {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            der: cert.der().to_vec(),
        }
    }
}

/// Mints a CA and a leaf for `leaf_name`; an IP address string becomes an IP SAN,
/// anything else a DNS SAN.
pub fn pki(leaf_name: &str) -> Pki {
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let mut ca_params = rcgen::CertificateParams::new(vec![]).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).expect("ca cert");
    let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
    let leaf = rcgen::CertificateParams::new(vec![leaf_name.to_string()])
        .expect("leaf params")
        .signed_by(&leaf_key, &rcgen::Issuer::from_params(&ca_params, &ca_key))
        .expect("leaf cert");
    Pki {
        ca_pem: ca.pem(),
        ca_der: ca.der().to_vec(),
        ca_params,
        ca_key,
        leaf_pem: leaf.pem(),
        leaf_key_pem: leaf_key.serialize_pem(),
    }
}

/// What the fake Relay saw.
#[derive(Default)]
pub struct Seen {
    pub enroll_calls: AtomicUsize,
    /// The Enrollment Token of each `Enroll` call.
    pub tokens: Mutex<Vec<String>>,
    /// The labels of each `Enroll` call, exactly as received (`node:` prefixed).
    pub self_labels: Mutex<Vec<(String, String)>>,
}

impl Seen {
    pub fn calls(&self) -> usize {
        self.enroll_calls.load(Ordering::SeqCst)
    }
}

/// What the fake answers `Enroll` with.
#[derive(Clone)]
enum Answer {
    /// Signs the CSR and returns this CA bundle.
    Enrolled { ca_bundle_pem: Arc<String> },
    /// Refuses with a message carrying a control character, so a test can check
    /// that Relay-supplied text is escaped before it is shown.
    Rejected,
}

/// The message [`start_rejecting_relay`] refuses with: it contains an ESC byte.
pub const REJECTION_MESSAGE: &str = "token \u{1b}[31mrejected";

#[derive(Clone)]
struct FakeEnrollment {
    seen: Arc<Seen>,
    ca_params: Arc<rcgen::CertificateParams>,
    ca_key: Arc<rcgen::KeyPair>,
    answer: Answer,
}

impl tonic::server::UnaryService<EnrollRequest> for FakeEnrollment {
    type Response = EnrollResponse;
    type Future = BoxFuture<tonic::Response<EnrollResponse>, tonic::Status>;

    fn call(&mut self, req: tonic::Request<EnrollRequest>) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            let req = req.into_inner();
            this.seen.enroll_calls.fetch_add(1, Ordering::SeqCst);
            this.seen
                .tokens
                .lock()
                .unwrap()
                .push(req.enrollment_token.clone());
            this.seen.self_labels.lock().unwrap().extend(
                req.self_labels
                    .iter()
                    .map(|l| (l.key.clone(), l.value.clone())),
            );
            let ca_bundle_pem = match &this.answer {
                Answer::Enrolled { ca_bundle_pem } => ca_bundle_pem,
                Answer::Rejected => {
                    return Err(tonic::Status::permission_denied(REJECTION_MESSAGE))
                }
            };
            let csr = String::from_utf8(req.csr).expect("csr utf8");
            let cert = sign_csr(&csr, &this.ca_params, &this.ca_key);
            Ok(tonic::Response::new(EnrollResponse {
                node_id: "node-join-test".to_string(),
                certificate: cert.pem().into_bytes(),
                ca_bundle: ca_bundle_pem.as_bytes().to_vec(),
                ..Default::default()
            }))
        })
    }
}

impl Service<http::Request<tonic::body::Body>> for FakeEnrollment {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Infallible>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        let svc = self.clone();
        Box::pin(async move {
            if req.uri().path() != "/relay.v1.Enrollment/Enroll" {
                return Ok(tonic::Status::unimplemented("not Enroll").into_http());
            }
            let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default());
            Ok(grpc.unary(svc, req).await)
        })
    }
}

async fn start(server: &Pki, answer: Answer) -> (u16, Arc<Seen>) {
    start_at(server, answer, ([127, 0, 0, 1], 0).into())
        .await
        .expect("bind")
}

async fn start_at(
    server: &Pki,
    answer: Answer,
    addr: std::net::SocketAddr,
) -> std::io::Result<(u16, Arc<Seen>)> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let incoming = TcpIncoming::bind(addr)?;
    let port = incoming.local_addr()?.port();
    let seen = Arc::new(Seen::default());
    let svc = FakeEnrollment {
        seen: Arc::clone(&seen),
        ca_params: Arc::new(server.ca_params.clone()),
        ca_key: Arc::new(rcgen::KeyPair::from_pem(&server.ca_key.serialize_pem()).expect("ca key")),
        answer,
    };
    let chain = format!("{}{}", server.leaf_pem, server.ca_pem);
    let tls = ServerTlsConfig::new().identity(TlsIdentity::from_pem(chain, &server.leaf_key_pem));
    let builder = Server::builder().tls_config(tls).expect("server tls");
    tokio::spawn(async move {
        let _ = builder.serve_with_incoming(svc, incoming).await;
    });
    Ok((port, seen))
}

/// Starts the fake Relay presenting `server`'s leaf and CA, answering `Enroll`
/// with `ca_bundle_pem` as the CA bundle. Returns its port and what it saw.
pub async fn start_fake_relay(server: &Pki, ca_bundle_pem: String) -> (u16, Arc<Seen>) {
    start(
        server,
        Answer::Enrolled {
            ca_bundle_pem: Arc::new(ca_bundle_pem),
        },
    )
    .await
}

/// As [`start_fake_relay`], listening on the IPv6 loopback `[::1]`. `None`, after
/// printing `skipped: ...` to stderr, when `[::1]` cannot be bound (IPv6 disabled
/// on this host), so a caller skips loudly rather than passing silently.
pub async fn start_fake_relay_on_ipv6_loopback(
    server: &Pki,
    ca_bundle_pem: String,
) -> Option<(u16, Arc<Seen>)> {
    let answer = Answer::Enrolled {
        ca_bundle_pem: Arc::new(ca_bundle_pem),
    };
    match start_at(server, answer, (std::net::Ipv6Addr::LOCALHOST, 0).into()).await {
        Ok(started) => Some(started),
        Err(e) => {
            eprintln!("skipped: IPv6 loopback [::1] cannot be bound here: {e}");
            None
        }
    }
}

/// As [`start_fake_relay`], but every `Enroll` is refused with
/// `PERMISSION_DENIED` and [`REJECTION_MESSAGE`].
pub async fn start_rejecting_relay(server: &Pki) -> (u16, Arc<Seen>) {
    start(server, Answer::Rejected).await
}

/// A listener that accepts connections and never answers, so a TLS handshake
/// against it stays pending for as long as the returned task lives.
pub async fn start_silent_listener() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    (port, task)
}

/// How the fake Tunnel answers `Open`.
#[derive(Clone, Copy)]
pub enum TunnelAnswer {
    /// Refuses every `Open` at once with `UNAUTHENTICATED`, reading nothing.
    RefuseOpen,
    /// Reads the daemon's first three messages, answers with one `Ping`, and ends
    /// the stream.
    PingThenEnd,
}

/// What the fake Tunnel saw.
#[derive(Default)]
pub struct TunnelSeen {
    /// When each TCP connection was accepted, before any TLS handshake.
    pub accepts: Mutex<Vec<std::time::Instant>>,
    /// When each `Tunnel.Open` call reached the service.
    pub opens: Mutex<Vec<std::time::Instant>>,
    /// For each `Open` that was answered, the kinds of the first three messages the
    /// daemon sent, in order: `hello`, `heartbeat`, `task_result`, `stream_chunk`,
    /// `policy`, `policy_verdict`, `templates` or `empty`.
    pub first_messages: Mutex<Vec<Vec<&'static str>>>,
    /// The `raw_exec_enabled` of each `PolicySnapshot` among those messages.
    pub raw_exec_reported: Mutex<Vec<bool>>,
    /// For each `Open` that reached the service, the DER of the leaf client
    /// certificate the daemon presented; empty unless the fake asks for one.
    pub client_certs: Mutex<Vec<Vec<u8>>>,
}

fn body_kind(body: &Option<daemon_message::Body>) -> &'static str {
    match body {
        Some(daemon_message::Body::Hello(_)) => "hello",
        Some(daemon_message::Body::Heartbeat(_)) => "heartbeat",
        Some(daemon_message::Body::TaskResult(_)) => "task_result",
        Some(daemon_message::Body::StreamChunk(_)) => "stream_chunk",
        Some(daemon_message::Body::Policy(_)) => "policy",
        Some(daemon_message::Body::PolicyVerdict(_)) => "policy_verdict",
        Some(daemon_message::Body::Templates(_)) => "templates",
        None => "empty",
    }
}

/// The Relay's end of one stream, driven by the test.
pub struct LiveTunnel {
    pub port: u16,
    /// Sends the daemon a message. Dropping it ends the stream cleanly.
    pub to_daemon: mpsc::Sender<Result<RelayMessage, tonic::Status>>,
    /// Every message the daemon sends, in order. Ends when the daemon closes its
    /// half of the stream.
    pub from_daemon: mpsc::UnboundedReceiver<DaemonMessage>,
}

/// The service's halves of a [`LiveTunnel`], taken by the first `Open`.
struct LiveEnds {
    to_daemon: mpsc::Receiver<Result<RelayMessage, tonic::Status>>,
    from_daemon: mpsc::UnboundedSender<DaemonMessage>,
}

#[derive(Clone)]
enum FakeAnswer {
    Fixed(TunnelAnswer),
    Live(Arc<Mutex<Option<LiveEnds>>>),
}

#[derive(Clone)]
struct FakeTunnel {
    seen: Arc<TunnelSeen>,
    answer: FakeAnswer,
}

impl tonic::server::StreamingService<DaemonMessage> for FakeTunnel {
    type Response = RelayMessage;
    type ResponseStream = tonic::codegen::BoxStream<RelayMessage>;
    type Future = BoxFuture<tonic::Response<Self::ResponseStream>, tonic::Status>;

    fn call(&mut self, req: tonic::Request<tonic::Streaming<DaemonMessage>>) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            this.seen
                .opens
                .lock()
                .unwrap()
                .push(std::time::Instant::now());
            if let Some(leaf) = req.peer_certs().and_then(|certs| certs.first().cloned()) {
                this.seen
                    .client_certs
                    .lock()
                    .unwrap()
                    .push(leaf.as_ref().to_vec());
            }
            let mut inbound = req.into_inner();
            match &this.answer {
                FakeAnswer::Fixed(TunnelAnswer::PingThenEnd) => {}
                FakeAnswer::Fixed(TunnelAnswer::RefuseOpen) => {
                    return Err(tonic::Status::unauthenticated(
                        "the fake Relay refuses Open",
                    ));
                }
                FakeAnswer::Live(ends) => {
                    let ends = ends.lock().unwrap().take();
                    let ends = ends.ok_or_else(|| {
                        tonic::Status::unavailable("a live tunnel serves one Open")
                    })?;
                    tokio::spawn(async move {
                        while let Ok(Some(message)) = inbound.message().await {
                            if ends.from_daemon.send(message).is_err() {
                                break;
                            }
                        }
                    });
                    let stream: Self::ResponseStream =
                        Box::pin(ReceiverStream::new(ends.to_daemon));
                    return Ok(tonic::Response::new(stream));
                }
            }
            let mut kinds = Vec::new();
            while kinds.len() < 3 {
                let Ok(Some(message)) = inbound.message().await else {
                    break;
                };
                if let Some(daemon_message::Body::Policy(snapshot)) = &message.body {
                    this.seen
                        .raw_exec_reported
                        .lock()
                        .unwrap()
                        .push(snapshot.raw_exec_enabled);
                }
                kinds.push(body_kind(&message.body));
            }
            this.seen.first_messages.lock().unwrap().push(kinds);
            let ping = RelayMessage {
                body: Some(relay_message::Body::Ping(Ping { unix_millis: 0 })),
            };
            let stream: Self::ResponseStream =
                Box::pin(tonic::codegen::tokio_stream::once(Ok(ping)));
            Ok(tonic::Response::new(stream))
        })
    }
}

impl Service<http::Request<tonic::body::Body>> for FakeTunnel {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Infallible>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        let svc = self.clone();
        Box::pin(async move {
            if req.uri().path() != "/relay.v1.Tunnel/Open" {
                return Ok(tonic::Status::unimplemented("not Tunnel.Open").into_http());
            }
            let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default());
            Ok(grpc.streaming(svc, req).await)
        })
    }
}

/// Starts a fake Relay Tunnel on the IPv4 loopback, answering `Open` as `answer`
/// says. It presents `server`'s leaf and CA over TLS, asking for no client
/// certificate; `None` serves plaintext, for a test that hands the daemon a
/// channel directly. Returns its port and what it saw.
pub async fn start_fake_tunnel(
    server: Option<&Pki>,
    answer: TunnelAnswer,
) -> (u16, Arc<TunnelSeen>) {
    start_tunnel(server, FakeAnswer::Fixed(answer), false).await
}

/// Starts a plaintext fake Relay Tunnel that serves one `Open`, whose Relay end
/// the test holds. It sends nothing of its own, the opening `Ping` included.
pub async fn start_live_tunnel() -> LiveTunnel {
    let (to_daemon, relay_messages) = mpsc::channel(8);
    let (daemon_messages, from_daemon) = mpsc::unbounded_channel();
    let ends = LiveEnds {
        to_daemon: relay_messages,
        from_daemon: daemon_messages,
    };
    let answer = FakeAnswer::Live(Arc::new(Mutex::new(Some(ends))));
    let (port, _) = start_tunnel(None, answer, false).await;
    LiveTunnel {
        port,
        to_daemon,
        from_daemon,
    }
}

/// As [`start_fake_tunnel`] over TLS, but the handshake requires a client
/// certificate that chains to `server`'s CA and is in date, and each `Open`
/// records the leaf presented ([`TunnelSeen::client_certs`]).
pub async fn start_fake_tunnel_requiring_client_cert(
    server: &Pki,
    answer: TunnelAnswer,
) -> (u16, Arc<TunnelSeen>) {
    start_tunnel(Some(server), FakeAnswer::Fixed(answer), true).await
}

async fn start_tunnel(
    server: Option<&Pki>,
    answer: FakeAnswer,
    client_auth: bool,
) -> (u16, Arc<TunnelSeen>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let incoming = TcpIncoming::bind(([127, 0, 0, 1], 0).into()).expect("bind");
    let port = incoming.local_addr().expect("local_addr").port();
    let seen = Arc::new(TunnelSeen::default());
    let accepted = Arc::clone(&seen);
    let incoming = tonic::codegen::tokio_stream::StreamExt::map(incoming, move |socket| {
        accepted
            .accepts
            .lock()
            .unwrap()
            .push(std::time::Instant::now());
        socket
    });
    let svc = FakeTunnel {
        seen: Arc::clone(&seen),
        answer,
    };
    let mut builder = Server::builder();
    if let Some(server) = server {
        let chain = format!("{}{}", server.leaf_pem, server.ca_pem);
        let mut tls =
            ServerTlsConfig::new().identity(TlsIdentity::from_pem(chain, &server.leaf_key_pem));
        if client_auth {
            tls = tls.client_ca_root(tonic::transport::Certificate::from_pem(&server.ca_pem));
        }
        builder = builder.tls_config(tls).expect("server tls");
    }
    tokio::spawn(async move {
        let _ = builder.serve_with_incoming(svc, incoming).await;
    });
    (port, seen)
}

/// A CSR's SubjectPublicKeyInfo, adapted to rcgen's signing API.
struct CsrPublicKey(Vec<u8>);

impl rcgen::PublicKeyData for CsrPublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

/// Parses and signs `csr_pem` as the CA self-signed from `ca_params`/`ca_kp`,
/// after checking its self-signature and that it carries the P-256/ecdsa-
/// with-SHA256, empty-subject shape the daemon's `build_keypair_and_csr` produces.
///
/// Signs without rcgen's `x509-parser` dev feature, which would bring a second
/// ASN.1 stack (x509-parser 0.16) into Cargo.lock. The leaf gets the CSR's (empty)
/// subject and no extensions.
pub fn sign_csr(
    csr_pem: &str,
    ca_params: &rcgen::CertificateParams,
    ca_kp: &rcgen::KeyPair,
) -> rcgen::Certificate {
    let der = CertificateSigningRequestDer::from_pem_slice(csr_pem.as_bytes()).expect("CSR PEM");
    let (remainder, csr) =
        x509_parser::certification_request::X509CertificationRequest::from_der(der.as_ref())
            .expect("parse CSR");
    assert!(remainder.is_empty(), "trailing bytes after CSR DER");

    // Checks the CSR's self-signature, as the Relay does.
    csr.verify_signature().expect("CSR self-signature");

    let subject_pki = &csr.certification_request_info.subject_pki;
    assert_eq!(
        subject_pki.algorithm.algorithm,
        x509_parser::oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY,
        "CSR public key is not an EC key"
    );
    // A future key-type or curve change should fail loudly here instead of
    // being mis-signed as P-256.
    let curve_oid = subject_pki
        .algorithm
        .parameters
        .as_ref()
        .expect("EC SPKI carries curve parameters")
        .as_oid()
        .expect("curve parameters are an OID");
    assert_eq!(
        curve_oid,
        x509_parser::oid_registry::OID_EC_P256,
        "CSR public key is not on the P-256 curve"
    );
    assert_eq!(
        csr.signature_algorithm.algorithm,
        x509_parser::oid_registry::OID_SIG_ECDSA_WITH_SHA256,
        "CSR is not signed with ecdsa-with-SHA256"
    );
    assert!(
        csr.certification_request_info
            .subject
            .iter_rdn()
            .next()
            .is_none(),
        "CSR subject must be empty; the helper would otherwise drop it"
    );

    // CertificateParams::default() sets CN=rcgen self signed cert, which would
    // give the leaf the same subject as its issuer; the CSR's empty subject is
    // what the Relay's CA would keep.
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();

    params
        .signed_by(
            &CsrPublicKey(subject_pki.subject_public_key.data.to_vec()),
            &rcgen::Issuer::from_params(ca_params, ca_kp),
        )
        .expect("sign CSR")
}
