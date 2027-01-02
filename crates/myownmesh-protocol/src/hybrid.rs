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

// Each ordered RTC message carries a slice of the same TLS stream.
// Application frame lengths travel inside TLS, independent of SCTP boundaries.
pub const PREFIX: &[u8] = b"\0MOMTLS\x01";
const ALPN: &[u8] = b"myownmesh-framed-data-v1";
pub const MAX_FRAME: usize = 16 * 1024 * 1024;
// webrtc 0.13 receives into a u16::MAX buffer. Include the prefix in the budget.
pub const MAX_PACKET: usize = u16::MAX as usize;

fn error(error: impl std::fmt::Display) -> Error {
    Error::Verification(format!("hybrid TLS: {error}"))
}

fn provider() -> &'static Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER.get_or_init(|| {
        // Ring supplies the other primitives. Replace its default key
        // exchange list in full before constructing either TLS config.
        #[allow(deprecated)]
        let mut provider = rustls::crypto::ring::default_provider();
        // There is a separate, explicit legacy path. This TLS connection
        // has exactly one acceptable group and cannot negotiate classical.
        #[cfg(feature = "native-tls")]
        {
            provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        }
        #[cfg(not(feature = "native-tls"))]
        {
            static GROUP: OnceLock<rustls_pq_addon::X25519MlKem768> = OnceLock::new();
            provider.kx_groups =
                vec![GROUP
                    .get_or_init(|| rustls_pq_addon::X25519MlKem768::new(provider.secure_random))];
        }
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

pub struct HybridChannel {
    tls: Connection,
    pending: Vec<u8>,
    alpn: Vec<u8>,
}

pub struct Received {
    pub reply: Option<Bytes>,
    pub payload: Option<Bytes>,
    pub completed: bool,
}

impl HybridChannel {
    pub fn is_handshaking(&self) -> bool {
        self.tls.is_handshaking()
    }

    pub fn new(local: &SigningKey, peer: &str, client: bool) -> Result<Self> {
        Self::with_alpn(local, peer, client, ALPN.to_vec())
    }

    /// Pinned endpoint TLS over the relay channel. Bind the protocol and mesh
    /// in the TLS transcript, independently of the untrusted outer envelope.
    pub fn routed(
        local: &SigningKey,
        peer: &str,
        client: bool,
        app_id: &str,
        network: &str,
    ) -> Result<Self> {
        let room = crate::room::derive_room_handle(app_id, network);
        Self::with_alpn(
            local,
            peer,
            client,
            format!("myownmesh-route-v1/{room}").into_bytes(),
        )
    }

    fn with_alpn(local: &SigningKey, peer: &str, client: bool, alpn: Vec<u8>) -> Result<Self> {
        let pkcs8 = local.to_pkcs8_der().map_err(error)?;
        let private = PrivatePkcs8KeyDer::from(pkcs8.as_bytes());
        let key = rustls::crypto::ring::sign::any_eddsa_type(&private).map_err(error)?;
        Self::with_key(&local.verifying_key(), key, peer, client, alpn)
    }

    /// Use a signing provider without serializing the private key. The peer
    /// still verifies the same pinned Ed25519 raw public key and transcript.
    pub fn with_signer(
        public: &VerifyingKey,
        key: Arc<dyn rustls::sign::SigningKey>,
        peer: &str,
        client: bool,
    ) -> Result<Self> {
        Self::with_key(public, key, peer, client, ALPN.to_vec())
    }

    fn with_key(
        public: &VerifyingKey,
        key: Arc<dyn rustls::sign::SigningKey>,
        peer: &str,
        client: bool,
        alpn: Vec<u8>,
    ) -> Result<Self> {
        let peer = Arc::new(PeerKey::from_device_id(peer)?);
        if key.algorithm() != rustls::SignatureAlgorithm::ED25519 {
            return Err(error("expected Ed25519 signer"));
        }
        let public = public.to_public_key_der().map_err(error)?;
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
            config.alpn_protocols.push(alpn.clone());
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
            config.alpn_protocols.push(alpn.clone());
            config.send_tls13_tickets = 0;
            Connection::Server(ServerConnection::new(Arc::new(config)).map_err(error)?)
        };
        // Each write is bounded by MAX_FRAME. A single mesh frame can be
        // larger than rustls's default output queue, so let it allocate up
        // to that explicit bound and immediately drain the TLS records.
        connection.set_buffer_limit(None);
        Ok(Self {
            tls: connection,
            pending: Vec::new(),
            alpn,
        })
    }

    pub fn flush(&mut self) -> Result<Option<Bytes>> {
        if !self.tls.wants_write() {
            return Ok(None);
        }
        let mut wire = PREFIX.to_vec();
        while self.tls.wants_write() {
            self.tls.write_tls(&mut wire).map_err(error)?;
        }
        Ok(Some(Bytes::from(wire)))
    }

    pub fn seal(&mut self, payload: &[u8]) -> Result<Bytes> {
        if self.tls.is_handshaking() || payload.is_empty() || payload.len() > MAX_FRAME {
            return Err(error("cannot send application frame"));
        }
        let mut writer = self.tls.writer();
        writer
            .write_all(&(payload.len() as u32).to_be_bytes())
            .map_err(error)?;
        writer.write_all(payload).map_err(error)?;
        self.flush()?
            .ok_or_else(|| error("no ciphertext for application frame"))
    }

    pub fn receive(&mut self, mut wire: &[u8]) -> Result<Received> {
        if wire.is_empty() || wire.len() > MAX_PACKET - PREFIX.len() {
            return Err(error("invalid record length"));
        }
        let was_handshaking = self.tls.is_handshaking();
        let payload = &mut self.pending;
        while !wire.is_empty() {
            if self.tls.read_tls(&mut wire).map_err(error)? == 0 {
                return Err(error("unexpected EOF"));
            }
            let state = self.tls.process_new_packets().map_err(error)?;
            let new_len = payload.len() + state.plaintext_bytes_to_read();
            if new_len > MAX_FRAME + 4 || state.peer_has_closed() {
                return Err(error("invalid plaintext length or closed connection"));
            }
            let start = payload.len();
            payload.resize(new_len, 0);
            self.tls
                .reader()
                .read_exact(&mut payload[start..])
                .map_err(error)?;
        }
        let completed = was_handshaking && !self.tls.is_handshaking();
        if completed
            && (self.tls.alpn_protocol() != Some(self.alpn.as_slice())
                || self
                    .tls
                    .negotiated_key_exchange_group()
                    .map(|group| group.name())
                    != Some(NamedGroup::X25519MLKEM768))
        {
            return Err(error("unexpected negotiated protection"));
        }
        let payload = if payload.len() < 4 {
            None
        } else {
            let size = u32::from_be_bytes(payload[..4].try_into().unwrap()) as usize;
            if size == 0 || size > MAX_FRAME || payload.len() > size + 4 {
                return Err(error("invalid mesh frame length"));
            }
            (payload.len() == size + 4).then(|| Bytes::from(std::mem::take(payload)).slice(4..))
        };
        Ok(Received {
            reply: self.flush()?,
            payload,
            completed,
        })
    }
}

/// Split one prefixed flight into SCTP messages. Most flights fit in
/// one message and never need another allocation.
pub fn packets(mut wire: Bytes) -> impl Iterator<Item = Bytes> {
    let first = wire.split_to(wire.len().min(MAX_PACKET));
    std::iter::once(first).chain(std::iter::from_fn(move || {
        if wire.is_empty() {
            return None;
        }
        let fragment = wire.split_to(wire.len().min(MAX_PACKET - PREFIX.len()));
        Some(Bytes::from([PREFIX, &fragment].concat()))
    }))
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
        let mut received = None;
        let ciphertext = &records[PREFIX.len()..];
        for packet in packets(records.clone()) {
            assert!(received.is_none());
            assert!(packet.len() <= MAX_PACKET);
            received = server
                .receive(packet.strip_prefix(PREFIX).unwrap())
                .unwrap()
                .payload;
        }
        assert_eq!(received.as_deref(), Some(payload.as_slice()));
        assert!(server.receive(&ciphertext[..1024 * 20]).is_err());
    }

    #[test]
    fn external_signer_interoperates_with_native_in_both_directions() {
        let local = SigningKey::from_bytes(&[12; 32]);
        let peer = SigningKey::from_bytes(&[13; 32]);
        for client in [false, true] {
            let der = local.to_pkcs8_der().unwrap();
            let key = rustls::crypto::ring::sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(
                der.as_bytes(),
            ))
            .unwrap();
            let external =
                HybridChannel::with_signer(&local.verifying_key(), key, &id(&peer), client)
                    .unwrap();
            let native = HybridChannel::new(&peer, &id(&local), !client).unwrap();
            let (mut sender, mut receiver) = if client {
                (external, native)
            } else {
                (native, external)
            };
            let hello = sender.flush().unwrap().unwrap();
            let response = receiver
                .receive(&hello[PREFIX.len()..])
                .unwrap()
                .reply
                .unwrap();
            let finished = sender.receive(&response[PREFIX.len()..]).unwrap();
            assert!(finished.completed);
            assert!(
                receiver
                    .receive(&finished.reply.unwrap()[PREFIX.len()..])
                    .unwrap()
                    .completed
            );
            let record = receiver.seal(b"ready").unwrap();
            assert_eq!(
                sender
                    .receive(&record[PREFIX.len()..])
                    .unwrap()
                    .payload
                    .unwrap(),
                b"ready".as_slice()
            );
        }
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
