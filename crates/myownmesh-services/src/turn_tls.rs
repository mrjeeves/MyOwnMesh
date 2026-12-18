//! Native TURN TLS. Only the listener and certificate lifecycle live here.
//! Every accepted stream uses the ordinary bounded TURN bridge.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use myownmesh_core::config::TurnTlsConfig;
use rustls::pki_types::{pem::PemObject, CertificateDer, DnsName, PrivateKeyDer};
use rustls::server::ResolvesServerCertUsingSni;
use rustls::{sign::CertifiedKey, ServerConfig};
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};
use x509_parser::parse_x509_certificate;

use crate::turn_stream::TurnTcpBridge;

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

struct Identity {
    expires: i64,
    acceptor: TlsAcceptor,
}

// Parse the complete chain and verify the leaf, SNI and key before publishing
// a replacement. Clients still authenticate the chain against their own roots.
fn read_pair(domain: &str, cert: &Path, key: &Path) -> io::Result<Identity> {
    let chain = CertificateDer::pem_file_iter(cert)
        .map_err(invalid)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(invalid)?;
    let leaf = chain
        .first()
        .ok_or_else(|| invalid("empty certificate chain"))?;
    let (_, parsed) =
        parse_x509_certificate(leaf).map_err(|_| invalid("invalid leaf certificate"))?;
    if !parsed.validity().is_valid() {
        return Err(invalid("TURN certificate is outside its validity period"));
    }
    let expires = parsed.validity().not_after.timestamp();
    let key = PrivateKeyDer::from_pem_file(key).map_err(invalid)?;
    let provider = rustls::crypto::ring::default_provider();
    let certified = CertifiedKey::from_der(chain, key, &provider).map_err(invalid)?;
    let mut names = ResolvesServerCertUsingSni::new();
    names.add(domain, certified).map_err(invalid)?;
    let server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(invalid)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(names));
    Ok(Identity {
        expires,
        acceptor: TlsAcceptor::from(Arc::new(server)),
    })
}

fn load(config: &TurnTlsConfig) -> io::Result<Identity> {
    let domain = config.domain.to_ascii_lowercase();
    DnsName::try_from(domain.as_str()).map_err(|_| invalid("invalid TURN TLS domain"))?;
    let storage = match (&config.caddy_storage, &config.cert_file, &config.key_file) {
        (None, Some(cert), Some(key)) => return read_pair(&domain, cert, key),
        (Some(storage), None, None) => storage,
        _ => {
            return Err(invalid(
                "specify caddy_storage or both cert_file and key_file",
            ))
        }
    };
    // Issuers can change on renewal. Only inspect the configured DNS name
    // under each issuer, and prefer the valid pair with the latest expiry.
    let mut best: Option<Identity> = None;
    let mut error = invalid(format!(
        "no Caddy certificate for {domain} in {}",
        storage.display()
    ));
    for issuer in std::fs::read_dir(storage.join("certificates"))? {
        let path = issuer?.path().join(&domain);
        let cert = path.join(format!("{domain}.crt"));
        match cert.try_exists() {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) => {
                error = e;
                continue;
            }
        }
        match read_pair(&domain, &cert, &path.join(format!("{domain}.key"))) {
            Ok(pair) if best.as_ref().is_none_or(|old| old.expires < pair.expires) => {
                best = Some(pair)
            }
            Ok(_) => (),
            Err(e) => error = e,
        }
    }
    best.ok_or(error)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnTlsStatus {
    WaitingForCertificate,
    WaitingForPort,
    Listening(SocketAddr),
}

pub(crate) struct TurnTls {
    status: watch::Receiver<TurnTlsStatus>,
    task: JoinHandle<()>,
}

struct Running {
    bridge: TurnTcpBridge,
    acceptor: watch::Sender<TlsAcceptor>,
    addr: SocketAddr,
    expires: i64,
}

impl TurnTls {
    pub(crate) async fn start(
        config: TurnTlsConfig,
        bind: SocketAddr,
        server: Arc<turn::server::Server>,
        capacity: Arc<Semaphore>,
    ) -> Self {
        let (tx, mut status) = watch::channel(TurnTlsStatus::WaitingForCertificate);
        let task = tokio::spawn(async move {
            let mut running: Option<Running> = None;
            let mut previous_error = None;
            loop {
                let source = config.clone();
                let result = tokio::task::spawn_blocking(move || load(&source)).await;
                let mut state = TurnTlsStatus::WaitingForCertificate;
                let refresh = async {
                    let identity = result.map_err(io::Error::other)??;
                    if let Some(active) = running.as_mut().filter(|r| !r.bridge.finished()) {
                        // Existing TLS sessions keep their own keys.
                        active.acceptor.send_replace(identity.acceptor);
                        active.expires = identity.expires;
                    } else {
                        state = TurnTlsStatus::WaitingForPort;
                        let listener = TcpListener::bind(bind).await?;
                        let addr = listener.local_addr()?;
                        let (acceptor, rx) = watch::channel(identity.acceptor);
                        let bridge = TurnTcpBridge::start(
                            listener,
                            server.clone(),
                            capacity.clone(),
                            Some(rx),
                        )?;
                        running = Some(Running {
                            bridge,
                            acceptor,
                            expires: identity.expires,
                            addr,
                        });
                    }
                    io::Result::Ok(())
                }
                .await;
                // A partial renewal (e.g. the certificate changed before the
                // key) must not displace the working pair or drop allocations.
                if running.as_ref().is_some_and(|r| {
                    r.expires <= rustls::pki_types::UnixTime::now().as_secs() as i64
                }) {
                    if let Some(expired) = running.take() {
                        expired.bridge.stop().await;
                    }
                }
                if let Some(active) = running.as_ref().filter(|r| !r.bridge.finished()) {
                    state = TurnTlsStatus::Listening(active.addr);
                }
                let retry = match refresh {
                    Ok(()) => {
                        if previous_error.take().is_some() {
                            info!(%bind, "TURN TLS ready");
                        }
                        Duration::from_secs(60)
                    }
                    Err(error) => {
                        if previous_error.as_ref() != Some(&error.to_string()) {
                            warn!(%bind, domain = %config.domain, %error, "TURN TLS refresh failed, will retry");
                            previous_error = Some(error.to_string());
                        }
                        // A legacy Caddy listener may still be releasing the port.
                        if state == TurnTlsStatus::WaitingForPort {
                            Duration::from_secs(2)
                        } else {
                            Duration::from_secs(15)
                        }
                    }
                };
                tx.send_replace(state);
                tokio::select! {
                    _ = tx.closed() => break,
                    _ = tokio::time::sleep(retry) => {}
                }
            }
            if let Some(active) = running {
                active.bridge.stop().await;
            }
        });
        // Report the result of the first attempt to the installer. No wait
        // for ACME issuance or for the previous listener to drain.
        let _ = status.changed().await;
        Self { status, task }
    }

    pub(crate) fn status(&self) -> TurnTlsStatus {
        *self.status.borrow()
    }

    pub(crate) async fn stop(self) {
        drop(self.status);
        let _ = self.task.await;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const DOMAIN: &str = "turn.example.test";

    pub(crate) fn issue(dir: &std::path::Path) -> tokio_rustls::TlsConnector {
        let cert = rcgen::generate_simple_self_signed(vec![DOMAIN.to_owned()]).unwrap();
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(format!("{DOMAIN}.crt")), cert.cert.pem()).unwrap();
        std::fs::write(
            dir.join(format!("{DOMAIN}.key")),
            cert.key_pair.serialize_pem(),
        )
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(client))
    }

    pub(crate) fn caddy_config(root: &std::path::Path) -> TurnTlsConfig {
        TurnTlsConfig {
            domain: DOMAIN.into(),
            port: 0,
            caddy_storage: Some(root.into()),
            ..Default::default()
        }
    }

    async fn refresh(tls: &mut TurnTls) {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::time::resume();
        tokio::time::timeout(Duration::from_secs(3), tls.status.changed())
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn delayed_issuance_and_two_file_renewal_keep_last_good_pair() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("certificates/issuer").join(DOMAIN);
        let cfg = caddy_config(root.path());
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let engine = crate::turn::TurnServer::start(&crate::turn::tests::loopback_config())
            .await
            .unwrap();
        let mut tls = TurnTls::start(
            cfg.clone(),
            bind,
            engine.server.clone(),
            Arc::new(Semaphore::new(4)),
        )
        .await;
        assert_eq!(tls.status(), TurnTlsStatus::WaitingForCertificate);
        let first = issue(&dir);
        refresh(&mut tls).await;
        let TurnTlsStatus::Listening(addr) = tls.status() else {
            panic!("missing listener")
        };
        let connect = || async { tokio::net::TcpStream::connect(addr).await.unwrap() };
        let name: rustls::pki_types::ServerName = DOMAIN.try_into().unwrap();
        let key = dir.join(format!("{DOMAIN}.key"));
        let old_key = std::fs::read(&key).unwrap();
        let second = issue(&dir);
        let new_key = std::fs::read(&key).unwrap();
        std::fs::write(&key, old_key).unwrap();
        assert!(load(&cfg).is_err());
        refresh(&mut tls).await;
        first.connect(name.clone(), connect().await).await.unwrap();
        std::fs::write(&key, new_key).unwrap();
        refresh(&mut tls).await;
        assert!(first.connect(name.clone(), connect().await).await.is_err());
        second.connect(name, connect().await).await.unwrap();
        tls.stop().await;
        engine.stop().await.unwrap();
    }
}
