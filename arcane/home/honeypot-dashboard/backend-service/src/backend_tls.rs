//! Mutual TLS for the API listeners (#3577, transport decision on #3870).
//!
//! A dashboard on another host reaches the backend over TLS with a private
//! CA: the backend presents a server certificate from that CA, and the
//! dashboard must present a client certificate from it. There is no
//! server-only mode and no switch that turns verification off. A wrong
//! host name, a certificate from another CA, an expired certificate, a
//! revoked certificate, no client certificate or a missing chain all fail
//! the handshake, before any HTTP is read.
//!
//! The TLS listener is a second listener next to the plain `LISTEN_ADDR`
//! one, serving the same router. The plain listener stays for the
//! in-container healthcheck and the co-located dashboard on the `honeynet`
//! bridge (never published). Only the TLS listener is published, so every
//! route on it, `/healthz` and `/metrics` included, needs a client
//! certificate.
//!
//! Configuration (all file paths, read once at start; a renewal swaps the
//! files and restarts the container):
//! - `TLS_LISTEN_ADDR`: e.g. `0.0.0.0:8443`. Unset or empty: no TLS
//!   listener, exactly the pre-#3577 behaviour.
//! - `TLS_CERT_FILE`: the server certificate chain (PEM, leaf first).
//! - `TLS_KEY_FILE`: its private key (PEM).
//! - `TLS_CLIENT_CA_FILE`: the CA bundle client certificates must chain to
//!   (PEM; old and new CA side by side during a CA rotation).
//! - `TLS_CLIENT_CRL_FILE` (optional): revoked client certificates (PEM CRLs).
//!
//! A partial or unreadable configuration, an expired or not yet valid
//! server certificate, or a key that does not match it refuses to start.
//! Runbook: docs/BACKEND-TLS.md.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use rustls::{
    crypto::CryptoProvider,
    pki_types::{pem::PemObject, CertificateDer, CertificateRevocationListDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig,
};
use sha2::{Digest, Sha256};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, Semaphore},
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

/// Every variable this module reads. A worker sets none of them.
pub const VARS: &[&str] = &[
    "TLS_LISTEN_ADDR",
    "TLS_CERT_FILE",
    "TLS_KEY_FILE",
    "TLS_CLIENT_CA_FILE",
    "TLS_CLIENT_CRL_FILE",
];

/// A handshake that has not finished in this time is dropped, so a peer
/// that opens connections and sends nothing cannot hold a slot.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// At most this many handshakes run at once; further connections wait.
const MAX_HANDSHAKES: usize = 256;

/// Warn in the boot line when the server certificate has less than this
/// left (the renewal point in the runbook).
pub const RENEW_WARN_DAYS: i64 = 30;

/// The loaded TLS listener configuration.
pub struct TlsSettings {
    pub listen: SocketAddr,
    pub config: Arc<ServerConfig>,
    /// Names, counts and dates only, for the boot line.
    pub description: String,
    /// Server certificate expiry (unix seconds), for the boot warning.
    pub not_after: i64,
}

/// The configuration problem, by variable name; never a file's content.
#[derive(Debug)]
pub struct TlsRefusal(pub String);

impl std::fmt::Display for TlsRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[E-BACKEND-TLS] {}", self.0)
    }
}

impl std::error::Error for TlsRefusal {}

fn refuse(msg: impl Into<String>) -> TlsRefusal {
    TlsRefusal(msg.into())
}

/// Reads the TLS settings from the environment. `None` when
/// `TLS_LISTEN_ADDR` is unset or empty and no other `TLS_*` is set.
pub fn from_env(
    env: &dyn Fn(&str) -> Option<String>,
    now: i64,
) -> Result<Option<TlsSettings>, TlsRefusal> {
    let value = |key: &str| {
        env(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let Some(listen) = value("TLS_LISTEN_ADDR") else {
        let stray: Vec<&str> = VARS
            .iter()
            .copied()
            .filter(|k| value(k).is_some())
            .collect();
        if !stray.is_empty() {
            return Err(refuse(format!(
                "{} set without TLS_LISTEN_ADDR; set it too, or unset them",
                stray.join(", ")
            )));
        }
        return Ok(None);
    };
    let listen: SocketAddr = listen
        .parse()
        .map_err(|_| refuse("TLS_LISTEN_ADDR is not an address:port"))?;
    let need = |key: &str| {
        value(key).ok_or_else(|| refuse(format!("TLS_LISTEN_ADDR is set but {key} is not")))
    };
    let cert = need("TLS_CERT_FILE")?;
    let key = need("TLS_KEY_FILE")?;
    let ca = need("TLS_CLIENT_CA_FILE")?;
    let crl = value("TLS_CLIENT_CRL_FILE");
    load(listen, &cert, &key, &ca, crl.as_deref(), now).map(Some)
}

/// A worker serves no API, so it must not be given a TLS listener: refuse
/// rather than ignore a configuration that would never take effect.
pub fn refuse_for_worker(env: &dyn Fn(&str) -> Option<String>) -> Result<(), TlsRefusal> {
    let set: Vec<&str> = VARS
        .iter()
        .copied()
        .filter(|k| env(k).is_some_and(|v| !v.trim().is_empty()))
        .collect();
    if set.is_empty() {
        Ok(())
    } else {
        Err(refuse(format!(
            "{} set on BACKEND_ROLE=worker, which serves no API",
            set.join(", ")
        )))
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Builds the server configuration from files.
pub fn load(
    listen: SocketAddr,
    cert_file: &str,
    key_file: &str,
    ca_file: &str,
    crl_file: Option<&str>,
    now: i64,
) -> Result<TlsSettings, TlsRefusal> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_file)
        .map_err(|e| refuse(format!("TLS_CERT_FILE unreadable: {}", pem_error(&e))))?
        .collect::<Result<_, _>>()
        .map_err(|e| {
            refuse(format!(
                "TLS_CERT_FILE is not PEM certificates: {}",
                pem_error(&e)
            ))
        })?;
    let Some(leaf) = chain.first() else {
        return Err(refuse("TLS_CERT_FILE holds no certificate"));
    };
    let (not_before, not_after) =
        validity(leaf).map_err(|e| refuse(format!("TLS_CERT_FILE leaf certificate: {e}")))?;
    if now < not_before {
        return Err(refuse("TLS_CERT_FILE certificate is not valid yet"));
    }
    if now >= not_after {
        return Err(refuse(
            "TLS_CERT_FILE certificate has expired; renew it (docs/BACKEND-TLS.md)",
        ));
    }
    let key = PrivateKeyDer::from_pem_file(key_file).map_err(|e| {
        refuse(format!(
            "TLS_KEY_FILE is not a readable PEM private key: {}",
            pem_error(&e)
        ))
    })?;

    let mut roots = RootCertStore::empty();
    let mut anchors = 0usize;
    for ca in CertificateDer::pem_file_iter(ca_file)
        .map_err(|e| refuse(format!("TLS_CLIENT_CA_FILE unreadable: {}", pem_error(&e))))?
    {
        let ca = ca.map_err(|e| {
            refuse(format!(
                "TLS_CLIENT_CA_FILE is not PEM certificates: {}",
                pem_error(&e)
            ))
        })?;
        roots.add(ca).map_err(|e| {
            refuse(format!(
                "TLS_CLIENT_CA_FILE holds an unusable CA certificate: {e}"
            ))
        })?;
        anchors += 1;
    }
    if anchors == 0 {
        return Err(refuse("TLS_CLIENT_CA_FILE holds no CA certificate"));
    }

    let mut crls: Vec<CertificateRevocationListDer<'static>> = Vec::new();
    if let Some(crl_file) = crl_file {
        for crl in CertificateRevocationListDer::pem_file_iter(crl_file)
            .map_err(|e| refuse(format!("TLS_CLIENT_CRL_FILE unreadable: {}", pem_error(&e))))?
        {
            crls.push(crl.map_err(|e| {
                refuse(format!(
                    "TLS_CLIENT_CRL_FILE is not PEM CRLs: {}",
                    pem_error(&e)
                ))
            })?);
        }
        if crls.is_empty() {
            return Err(refuse("TLS_CLIENT_CRL_FILE holds no CRL"));
        }
    }
    let crl_count = crls.len();

    let provider = provider();
    // Client authentication is mandatory (no allow_unauthenticated), the
    // chain must end in one of our CAs, and the leaf must carry the
    // clientAuth EKU, so a server certificate cannot be used as a client.
    let mut verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
    if !crls.is_empty() {
        verifier = verifier.with_crls(crls).only_check_end_entity_revocation();
    }
    let verifier = verifier
        .build()
        .map_err(|e| refuse(format!("client verifier: {e}")))?;

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| refuse(format!("TLS 1.3: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain.clone(), key)
        .map_err(|e| refuse(format!("TLS_CERT_FILE / TLS_KEY_FILE: {e}")))?;
    // axum serves HTTP/1.1 here (no http2 feature).
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let days_left = (not_after - now) / 86_400;
    let expires = chrono::DateTime::from_timestamp(not_after, 0)
        .map(|t| t.format("%Y-%m-%dT%H:%MZ").to_string())
        .unwrap_or_default();
    let description = format!(
        "listen={listen} tls=1.3 client_auth=required chain={} client_cas={anchors} crls={crl_count} \
         cert_fingerprint={} cert_expires={expires} days_left={days_left}",
        chain.len(),
        fingerprint(leaf),
    );
    Ok(TlsSettings {
        listen,
        config: Arc::new(config),
        description,
        not_after,
    })
}

/// The PEM error without file content (the variants carry only kinds and
/// io errors).
fn pem_error(e: &rustls::pki_types::pem::Error) -> String {
    match e {
        rustls::pki_types::pem::Error::Io(io) => io.kind().to_string(),
        other => format!("{other:?}").chars().take(80).collect(),
    }
}

/// SHA-256 of a certificate's DER, first 16 hex digits: enough to tell
/// certificates apart in a log, and public data.
pub fn fingerprint(cert: &CertificateDer<'_>) -> String {
    let digest = Sha256::digest(cert.as_ref());
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// One DER TLV: (tag, content, rest).
fn tlv(data: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let (&tag, rest) = data.split_first().ok_or("truncated DER")?;
    let (&first, rest) = rest.split_first().ok_or("truncated DER length")?;
    let (len, rest) = if first & 0x80 == 0 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return Err("unsupported DER length".into());
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | *b as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return Err("truncated DER content".into());
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

fn der_time(tag: u8, raw: &[u8]) -> Result<i64, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "certificate time is not ASCII")?;
    let full = match tag {
        // UTCTime YYMMDDHHMMSSZ: 50..99 is 19xx (RFC 5280 4.1.2.5.1).
        0x17 => {
            let yy: i32 = text
                .get(..2)
                .and_then(|y| y.parse().ok())
                .ok_or("bad UTCTime")?;
            format!("{}{}", if yy >= 50 { 19 } else { 20 }, text)
        }
        0x18 => text.to_string(),
        _ => return Err("certificate time has an unknown type".into()),
    };
    let stamp = full
        .strip_suffix('Z')
        .ok_or("certificate time is not UTC")?;
    chrono::NaiveDateTime::parse_from_str(stamp, "%Y%m%d%H%M%S")
        .map(|t| t.and_utc().timestamp())
        .map_err(|_| "certificate time does not parse".into())
}

/// notBefore and notAfter of a certificate, as unix seconds.
pub fn validity(cert: &CertificateDer<'_>) -> Result<(i64, i64), String> {
    let (_, certificate, _) = tlv(cert.as_ref())?;
    let (_, tbs, _) = tlv(certificate)?;
    let mut rest = tbs;
    let (tag, _, after) = tlv(rest)?;
    if tag == 0xa0 {
        rest = after; // explicit version
    }
    let (_, _, rest) = tlv(rest)?; // serial
    let (_, _, rest) = tlv(rest)?; // signature algorithm
    let (_, _, rest) = tlv(rest)?; // issuer
    let (_, validity, _) = tlv(rest)?;
    let (t1, nb, after) = tlv(validity)?;
    let (t2, na, _) = tlv(after)?;
    Ok((der_time(t1, nb)?, der_time(t2, na)?))
}

/// A TLS listener for `axum::serve`: TCP accepts and handshakes run in
/// their own tasks (a slow or hostile handshake never blocks the accept
/// loop), and only completed, verified connections are handed to axum.
pub struct TlsListener {
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    local: SocketAddr,
}

impl TlsListener {
    pub async fn bind(settings: &TlsSettings) -> io::Result<Self> {
        Self::from_tcp(
            TcpListener::bind(settings.listen).await?,
            settings.config.clone(),
        )
    }

    pub fn from_tcp(tcp: TcpListener, config: Arc<ServerConfig>) -> io::Result<Self> {
        let local = tcp.local_addr()?;
        let acceptor = TlsAcceptor::from(config);
        let (tx, rx) = mpsc::channel(64);
        let slots = Arc::new(Semaphore::new(MAX_HANDSHAKES));
        tokio::spawn(async move {
            loop {
                let (stream, peer) = match tcp.accept().await {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        tracing::warn!(error = %e, "[E-BACKEND-TLS] accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(slot) = slots.clone().acquire_owned().await else {
                    return;
                };
                let (acceptor, tx) = (acceptor.clone(), tx.clone());
                tokio::spawn(async move {
                    let _slot = slot;
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => {
                            let client = tls
                                .get_ref()
                                .1
                                .peer_certificates()
                                .and_then(|certs| certs.first())
                                .map(fingerprint)
                                .unwrap_or_default();
                            tracing::info!(%peer, client_cert = %client, "backend tls peer accepted");
                            let _ = tx.send((tls, peer)).await;
                        }
                        // The rustls error names the reason (unknown issuer,
                        // expired, revoked, no certificate, ...); it carries
                        // no key or certificate material.
                        Ok(Err(e)) => {
                            tracing::warn!(%peer, reason = %e, "[E-BACKEND-TLS] handshake refused")
                        }
                        Err(_) => tracing::warn!(%peer, "[E-BACKEND-TLS] handshake timed out"),
                    }
                });
            }
        });
        Ok(Self { rx, local })
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(connection) => connection,
            // The accept task only ends with the runtime.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        CertificateParams, CertificateRevocationListParams, DnType, ExtendedKeyUsagePurpose, IsCa,
        Issuer, KeyIdMethod, KeyPair, RevokedCertParams, SerialNumber,
    };
    use std::path::{Path, PathBuf};

    struct Ca {
        issuer: Issuer<'static, KeyPair>,
        pem: String,
    }

    fn ca(name: &str) -> Ca {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        Ca {
            pem: cert.pem(),
            issuer: Issuer::new(params, key),
        }
    }

    struct Leaf {
        cert: String,
        key: String,
    }

    fn leaf(
        ca: &Ca,
        names: &[&str],
        eku: ExtendedKeyUsagePurpose,
        serial: u64,
        window: Option<(i64, i64)>,
    ) -> Leaf {
        let mut params =
            CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
                .unwrap();
        params.distinguished_name.push(
            DnType::CommonName,
            names.first().copied().unwrap_or("client"),
        );
        params.extended_key_usages = vec![eku];
        params.serial_number = Some(SerialNumber::from(serial));
        if let Some((from, until)) = window {
            params.not_before = rcgen::date_time_ymd(1970, 1, 1) + time_secs(from);
            params.not_after = rcgen::date_time_ymd(1970, 1, 1) + time_secs(until);
        }
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca.issuer).unwrap();
        Leaf {
            cert: cert.pem(),
            key: key.serialize_pem(),
        }
    }

    fn time_secs(secs: i64) -> std::time::Duration {
        std::time::Duration::from_secs(secs as u64)
    }

    fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    fn write(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("apiary-backend-tls-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct Server {
        addr: SocketAddr,
        ca_pem: String,
        ca: Ca,
    }

    async fn serve(tag: &str, crl_serial: Option<u64>) -> Server {
        let dir = tmpdir(tag);
        let ca = ca("apiary-backend-test-ca");
        let server = leaf(
            &ca,
            &["backend.test"],
            ExtendedKeyUsagePurpose::ServerAuth,
            1,
            None,
        );
        let cert = write(&dir, "server.crt", &server.cert);
        let key = write(&dir, "server.key", &server.key);
        let ca_file = write(&dir, "ca.crt", &ca.pem);
        let crl_file = crl_serial.map(|serial| {
            let crl = CertificateRevocationListParams {
                this_update: rcgen::date_time_ymd(2026, 1, 1),
                next_update: rcgen::date_time_ymd(2036, 1, 1),
                crl_number: SerialNumber::from(1u64),
                issuing_distribution_point: None,
                revoked_certs: vec![RevokedCertParams {
                    serial_number: SerialNumber::from(serial),
                    revocation_time: rcgen::date_time_ymd(2026, 1, 1),
                    reason_code: None,
                    invalidity_date: None,
                }],
                key_identifier_method: KeyIdMethod::Sha256,
            }
            .signed_by(&ca.issuer)
            .unwrap();
            write(&dir, "ca.crl", &crl.pem().unwrap())
        });
        let settings = load(
            "127.0.0.1:0".parse().unwrap(),
            cert.to_str().unwrap(),
            key.to_str().unwrap(),
            ca_file.to_str().unwrap(),
            crl_file.as_ref().map(|p| p.to_str().unwrap()),
            now(),
        )
        .unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let listener = TlsListener::from_tcp(tcp, settings.config.clone()).unwrap();
        let app = axum::Router::new().route("/healthz", axum::routing::get(|| async { "ok" }));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Server {
            addr,
            ca_pem: ca.pem.clone(),
            ca,
        }
    }

    fn client(server: &Server, identity: Option<&Leaf>) -> reqwest::Client {
        let roots = reqwest::Certificate::from_pem_bundle(server.ca_pem.as_bytes()).unwrap();
        let mut builder = reqwest::Client::builder()
            .tls_certs_only(roots)
            .resolve("backend.test", server.addr)
            .resolve("wrong.test", server.addr)
            .timeout(Duration::from_secs(5));
        if let Some(id) = identity {
            let pem = format!("{}{}", id.cert, id.key);
            builder = builder.identity(reqwest::Identity::from_pem(pem.as_bytes()).unwrap());
        }
        builder.build().unwrap()
    }

    async fn get(client: &reqwest::Client, server: &Server, host: &str) -> Result<String, String> {
        let url = format!("https://{host}:{}/healthz", server.addr.port());
        match client.get(url).send().await {
            Ok(r) => r.text().await.map_err(|e| e.to_string()),
            Err(e) => Err(format!("{e:?}")),
        }
    }

    #[tokio::test]
    async fn right_peer_works_and_every_wrong_peer_is_refused() {
        let server = serve("peers", None).await;
        let good = leaf(
            &server.ca,
            &["dashboard:test"],
            ExtendedKeyUsagePurpose::ClientAuth,
            10,
            None,
        );
        assert_eq!(
            get(&client(&server, Some(&good)), &server, "backend.test")
                .await
                .unwrap(),
            "ok"
        );

        // Wrong host: the server certificate does not name it.
        assert!(get(&client(&server, Some(&good)), &server, "wrong.test")
            .await
            .is_err());
        // No client certificate.
        assert!(get(&client(&server, None), &server, "backend.test")
            .await
            .is_err());
        // A client certificate from another CA.
        let other = ca("someone-else");
        let foreign = leaf(
            &other,
            &["dashboard:test"],
            ExtendedKeyUsagePurpose::ClientAuth,
            11,
            None,
        );
        assert!(
            get(&client(&server, Some(&foreign)), &server, "backend.test")
                .await
                .is_err()
        );
        // An expired client certificate from the right CA.
        let n = now();
        let expired = leaf(
            &server.ca,
            &["dashboard:test"],
            ExtendedKeyUsagePurpose::ClientAuth,
            12,
            Some((n - 10 * 86_400, n - 86_400)),
        );
        assert!(
            get(&client(&server, Some(&expired)), &server, "backend.test")
                .await
                .is_err()
        );
        // A server certificate from the right CA, used as a client one.
        let wrong_eku = leaf(
            &server.ca,
            &["dashboard:test"],
            ExtendedKeyUsagePurpose::ServerAuth,
            13,
            None,
        );
        assert!(
            get(&client(&server, Some(&wrong_eku)), &server, "backend.test")
                .await
                .is_err()
        );
        // The client does not trust the server's CA (missing chain).
        let stranger = reqwest::Client::builder()
            .tls_certs_only(reqwest::Certificate::from_pem_bundle(other.pem.as_bytes()).unwrap())
            .identity(
                reqwest::Identity::from_pem(format!("{}{}", good.cert, good.key).as_bytes())
                    .unwrap(),
            )
            .resolve("backend.test", server.addr)
            .build()
            .unwrap();
        assert!(get(&stranger, &server, "backend.test").await.is_err());
        // ...and each for the expected reason, not some unrelated failure.
        for (id, host, reason) in [
            (Some(&good), "wrong.test", "NotValidForName"),
            (None, "backend.test", "CertificateRequired"),
            (Some(&foreign), "backend.test", "UnknownCA"),
            (Some(&expired), "backend.test", "CertificateExpired"),
            (Some(&wrong_eku), "backend.test", "UnsupportedCertificate"),
        ] {
            let err = get(&client(&server, id), &server, host)
                .await
                .err()
                .unwrap();
            assert!(err.contains(reason), "expected {reason}: {err}");
        }
        // Still serving the right peer afterwards.
        assert_eq!(
            get(&client(&server, Some(&good)), &server, "backend.test")
                .await
                .unwrap(),
            "ok"
        );
    }

    #[tokio::test]
    async fn a_revoked_client_certificate_is_refused() {
        let server = serve("crl", Some(20)).await;
        let revoked = leaf(
            &server.ca,
            &["dashboard:old"],
            ExtendedKeyUsagePurpose::ClientAuth,
            20,
            None,
        );
        let current = leaf(
            &server.ca,
            &["dashboard:new"],
            ExtendedKeyUsagePurpose::ClientAuth,
            21,
            None,
        );
        assert!(
            get(&client(&server, Some(&revoked)), &server, "backend.test")
                .await
                .is_err()
        );
        assert_eq!(
            get(&client(&server, Some(&current)), &server, "backend.test")
                .await
                .unwrap(),
            "ok"
        );
    }

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn unset_is_off_and_partial_configuration_refuses() {
        assert!(from_env(&env_of(&[]), now()).unwrap().is_none());
        assert!(from_env(&env_of(&[("TLS_LISTEN_ADDR", "  ")]), now())
            .unwrap()
            .is_none());
        let stray = from_env(&env_of(&[("TLS_CERT_FILE", "/x")]), now())
            .err()
            .unwrap();
        assert!(
            stray.to_string().contains("without TLS_LISTEN_ADDR"),
            "{stray}"
        );
        let partial = from_env(
            &env_of(&[("TLS_LISTEN_ADDR", "0.0.0.0:8443"), ("TLS_CERT_FILE", "/x")]),
            now(),
        )
        .err()
        .unwrap();
        assert!(partial.to_string().contains("TLS_KEY_FILE"), "{partial}");
        let missing = from_env(
            &env_of(&[
                ("TLS_LISTEN_ADDR", "0.0.0.0:8443"),
                ("TLS_CERT_FILE", "/nonexistent/server.crt"),
                ("TLS_KEY_FILE", "/nonexistent/server.key"),
                ("TLS_CLIENT_CA_FILE", "/nonexistent/ca.crt"),
            ]),
            now(),
        )
        .err()
        .unwrap();
        assert!(
            missing.to_string().contains("TLS_CERT_FILE unreadable"),
            "{missing}"
        );
        assert!(refuse_for_worker(&env_of(&[])).is_ok());
        assert!(refuse_for_worker(&env_of(&[("TLS_LISTEN_ADDR", "0.0.0.0:8443")])).is_err());
    }

    #[test]
    fn an_expired_or_mismatched_server_certificate_refuses_to_start() {
        let dir = tmpdir("boot");
        let ca = ca("apiary-backend-test-ca");
        let n = now();
        let expired = leaf(
            &ca,
            &["backend.test"],
            ExtendedKeyUsagePurpose::ServerAuth,
            1,
            Some((n - 864_000, n - 60)),
        );
        let other = leaf(
            &ca,
            &["backend.test"],
            ExtendedKeyUsagePurpose::ServerAuth,
            2,
            None,
        );
        let ca_file = write(&dir, "ca.crt", &ca.pem);
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let p = |name: &str, body: &str| write(&dir, name, body).to_str().unwrap().to_string();
        let err = load(
            addr,
            &p("e.crt", &expired.cert),
            &p("e.key", &expired.key),
            ca_file.to_str().unwrap(),
            None,
            n,
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("expired"), "{err}");
        let good = leaf(
            &ca,
            &["backend.test"],
            ExtendedKeyUsagePurpose::ServerAuth,
            3,
            None,
        );
        let err = load(
            addr,
            &p("g.crt", &good.cert),
            &p("o.key", &other.key),
            ca_file.to_str().unwrap(),
            None,
            n,
        )
        .err()
        .unwrap();
        assert!(
            err.to_string().contains("TLS_CERT_FILE / TLS_KEY_FILE"),
            "{err}"
        );
        let ok = load(
            addr,
            &p("g2.crt", &good.cert),
            &p("g2.key", &good.key),
            ca_file.to_str().unwrap(),
            None,
            n,
        )
        .unwrap();
        assert!(ok.description.contains("client_auth=required"));
        assert!(!ok.description.contains("PRIVATE"));
    }

    #[test]
    fn validity_reads_both_time_forms() {
        let ca = ca("t");
        let n = now();
        let l = leaf(
            &ca,
            &["x.test"],
            ExtendedKeyUsagePurpose::ServerAuth,
            5,
            Some((n - 100, n + 100)),
        );
        let der = CertificateDer::from_pem_slice(l.cert.as_bytes()).unwrap();
        let (nb, na) = validity(&der).unwrap();
        assert_eq!((nb, na), (n - 100, n + 100));
        assert_eq!(der_time(0x17, b"491231235959Z").unwrap(), 2_524_607_999);
        assert_eq!(der_time(0x18, b"20500101000000Z").unwrap(), 2_524_608_000);
    }
}
