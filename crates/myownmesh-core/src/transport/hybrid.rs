//! Mutually pinned TLS 1.3 records over the ordered WebRTC data channel.
//! The DTLS/SRTP media lanes have their own keys and are outside this layer.

use std::io::{Read, Write};
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, ClientConnection, Connection, DigitallySignedStruct, DistinguishedName,
    NamedGroup, ServerConfig, ServerConnection, SignatureScheme,
};

use crate::error::{Error, Result};

// JSON mesh frames cannot start with NUL. The outer RTC message preserves
// the boundary of each complete TLS flight or each encoded mesh frame.
pub(crate) const PREFIX: &[u8] = b"\0MOMTLS\x01";
const ALPN: &[u8] = b"myownmesh-data-v1";
pub(crate) const MAX_FRAME: usize = 16 * 1024 * 1024;
pub(crate) const MAX_WIRE_FRAME: usize = MAX_FRAME + 64 * 1024;

fn error(error: impl std::fmt::Display) -> Error {
    Error::Transport(format!("hybrid TLS: {error}"))
}

fn provider() -> &'static Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER.get_or_init(|| {
        let mut provider = rustls::crypto::ring::default_provider();
        // There is a separate, explicit legacy path. This TLS connection
        // has exactly one acceptable group and cannot negotiate classical.
        provider.kx_groups = vec![&rustls_pq_addon::X25519MLKEM768];
        Arc::new(provider)
    })
}

#[derive(Debug)]
struct PeerKey(Vec<u8>);

impl PeerKey {
    fn from_device_id(id: &str) -> Result<Self> {
        let bytes = BASE32_NOPAD
            .decode(id.to_ascii_uppercase().as_bytes())
            .map_err(error)?;
        let key = VerifyingKey::from_bytes(
            &bytes
                .try_into()
                .map_err(|_| error("invalid device key length"))?,
        )
        .map_err(error)?;
        Ok(Self(
            key.to_public_key_der().map_err(error)?.as_bytes().to_vec(),
        ))
    }

    fn check(
        &self,
        key: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
    ) -> std::result::Result<(), rustls::Error> {
        if key.as_ref() != self.0 || !chain.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(())
    }

    fn verify_signature(
        &self,
        msg: &[u8],
        key: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.check(key, &[])?;
        rustls::crypto::verify_tls13_signature_with_raw_key(
            msg,
            &SubjectPublicKeyInfoDer::from(key.as_ref()),
            sig,
            &provider().signature_verification_algorithms,
        )
    }
}

impl ServerCertVerifier for PeerKey {
    fn verify_server_cert(
        &self,
        key: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        self.check(key, chain)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "hybrid link requires TLS 1.3".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        key: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_signature(msg, key, sig)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for PeerKey {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        key: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        self.check(key, chain)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "hybrid link requires TLS 1.3".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        key: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_signature(msg, key, sig)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

pub(crate) struct HybridChannel(Connection);

pub(crate) struct Received {
    pub reply: Option<Bytes>,
    pub payload: Option<Bytes>,
    pub completed: bool,
}

impl HybridChannel {
    pub fn is_handshaking(&self) -> bool {
        self.0.is_handshaking()
    }

    pub fn new(local: &SigningKey, peer: &str, client: bool) -> Result<Self> {
        let peer = Arc::new(PeerKey::from_device_id(peer)?);
        let pkcs8 = local.to_pkcs8_der().map_err(error)?;
        let private = PrivatePkcs8KeyDer::from(pkcs8.as_bytes());
        let key = rustls::crypto::ring::sign::any_eddsa_type(&private).map_err(error)?;
        let public = local.verifying_key().to_public_key_der().map_err(error)?;
        let certified = Arc::new(rustls::sign::CertifiedKey::new(
            vec![CertificateDer::from(public.as_bytes().to_vec())],
            key,
        ));
        let mut connection = if client {
            let mut config = ClientConfig::builder_with_provider(provider().clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(error)?
                .dangerous()
                .with_custom_certificate_verifier(peer)
                .with_client_cert_resolver(Arc::new(
                    rustls::client::AlwaysResolvesClientRawPublicKeys::new(certified),
                ));
            config.alpn_protocols.push(ALPN.to_vec());
            config.resumption = rustls::client::Resumption::disabled();
            let name = ServerName::try_from("myownmesh.invalid").map_err(error)?;
            Connection::Client(ClientConnection::new(Arc::new(config), name).map_err(error)?)
        } else {
            let mut config = ServerConfig::builder_with_provider(provider().clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(error)?
                .with_client_cert_verifier(peer)
                .with_cert_resolver(Arc::new(
                    rustls::server::AlwaysResolvesServerRawPublicKeys::new(certified),
                ));
            config.alpn_protocols.push(ALPN.to_vec());
            config.send_tls13_tickets = 0;
            Connection::Server(ServerConnection::new(Arc::new(config)).map_err(error)?)
        };
        // Each write is bounded by MAX_FRAME. A single mesh frame can be
        // larger than rustls's default output queue, so let it allocate up
        // to that explicit bound and immediately drain the TLS records.
        connection.set_buffer_limit(None);
        Ok(Self(connection))
    }

    pub fn flush(&mut self) -> Result<Option<Bytes>> {
        if !self.0.wants_write() {
            return Ok(None);
        }
        let mut wire = PREFIX.to_vec();
        while self.0.wants_write() {
            self.0.write_tls(&mut wire).map_err(error)?;
        }
        Ok(Some(Bytes::from(wire)))
    }

    pub fn seal(&mut self, payload: &[u8]) -> Result<Bytes> {
        if self.0.is_handshaking() || payload.is_empty() || payload.len() > MAX_FRAME {
            return Err(error("cannot send application frame"));
        }
        self.0.writer().write_all(payload).map_err(error)?;
        self.flush()?
            .ok_or_else(|| error("no ciphertext for application frame"))
    }

    pub fn receive(&mut self, mut wire: &[u8]) -> Result<Received> {
        if wire.is_empty() || wire.len() > MAX_WIRE_FRAME {
            return Err(error("invalid record length"));
        }
        let was_handshaking = self.0.is_handshaking();
        let mut payload = Vec::new();
        while !wire.is_empty() {
            if self.0.read_tls(&mut wire).map_err(error)? == 0 {
                return Err(error("unexpected EOF"));
            }
            let state = self.0.process_new_packets().map_err(error)?;
            let new_len = payload.len() + state.plaintext_bytes_to_read();
            if new_len > MAX_FRAME || state.peer_has_closed() {
                return Err(error("invalid plaintext length or closed connection"));
            }
            let start = payload.len();
            payload.resize(new_len, 0);
            self.0
                .reader()
                .read_exact(&mut payload[start..])
                .map_err(error)?;
        }
        let completed = was_handshaking && !self.0.is_handshaking();
        if completed
            && (self.0.alpn_protocol() != Some(ALPN)
                || self
                    .0
                    .negotiated_key_exchange_group()
                    .map(|group| group.name())
                    != Some(NamedGroup::X25519MLKEM768))
        {
            return Err(error("unexpected negotiated protection"));
        }
        Ok(Received {
            reply: self.flush()?,
            payload: (!payload.is_empty()).then(|| Bytes::from(payload)),
            completed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(key: &SigningKey) -> String {
        BASE32_NOPAD.encode(key.verifying_key().as_bytes())
    }

    #[test]
    fn hybrid_tls_authenticates_both_devices_and_encrypts_large_frames() {
        let alice = SigningKey::from_bytes(&[11; 32]);
        let bob = SigningKey::from_bytes(&[22; 32]);
        let mut client = HybridChannel::new(&alice, &id(&bob), true).unwrap();
        let mut server = HybridChannel::new(&bob, &id(&alice), false).unwrap();
        let hello = client.flush().unwrap().unwrap();
        let flight = server.receive(&hello[PREFIX.len()..]).unwrap();
        assert!(!flight.completed);
        let reply = flight.reply.unwrap();
        let flight = client.receive(&reply[PREFIX.len()..]).unwrap();
        assert!(flight.completed);
        let reply = flight.reply.unwrap();
        assert!(server.receive(&reply[PREFIX.len()..]).unwrap().completed);

        let payload = vec![b'x'; 256 * 1024];
        let records = client.seal(&payload).unwrap();
        assert!(!records.windows(128).any(|window| window == [b'x'; 128]));
        let ciphertext = &records[PREFIX.len()..];
        assert_eq!(
            server.receive(ciphertext).unwrap().payload.as_deref(),
            Some(payload.as_slice()),
        );
        assert!(server.receive(ciphertext).is_err());
    }

    #[test]
    fn hybrid_tls_rejects_a_different_device_key() {
        let alice = SigningKey::from_bytes(&[11; 32]);
        let bob = SigningKey::from_bytes(&[22; 32]);
        let wrong = SigningKey::from_bytes(&[33; 32]);
        let mut client = HybridChannel::new(&alice, &id(&bob), true).unwrap();
        let mut server = HybridChannel::new(&wrong, &id(&alice), false).unwrap();
        let hello = client.flush().unwrap().unwrap();
        let reply = server
            .receive(&hello[PREFIX.len()..])
            .unwrap()
            .reply
            .unwrap();
        assert!(client.receive(&reply[PREFIX.len()..]).is_err());
    }
}
