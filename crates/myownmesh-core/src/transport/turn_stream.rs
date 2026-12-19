//! Native TURN over TCP/TLS for webrtc-rs 0.13.
//!
//! ICE accepts only UDP TURN URLs and also tries STUN on every URL.
//! Give the TURN client a private route on this transport's Net. A
//! stream's mapped TCP address is never a usable UDP ICE candidate.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::Mutex;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};
use tokio::time::{timeout, Duration};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tracing::debug;
// Import through the client so a missing workspace TURN patch is a build
// error, never a silent loss of TCP and TLS fallback.
use webrtc::turn::client::PacketDialer;
use webrtc::util::{Conn, Error as NetError};

use crate::config::TurnServer;

const MAX_TURN_FRAME: usize = 65_556;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const ROUTE_SUFFIX: &str = ".turn-stream.invalid:3478";

trait TurnStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> TurnStream for T {}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct StreamEndpoint {
    host: String,
    port: u16,
    tls: bool,
}

#[derive(Default)]
pub(crate) struct StreamRoutes {
    entries: Mutex<HashMap<String, (StreamEndpoint, CancellationToken)>>,
}

/// Registration lasts for one PeerSession. A new ICE gather can dial the
/// same endpoint again but always gets an independent TURN allocation.
pub(crate) struct SessionStreams {
    routes: Arc<StreamRoutes>,
    names: HashMap<StreamEndpoint, String>,
    stop: CancellationToken,
}

impl Drop for SessionStreams {
    fn drop(&mut self) {
        self.stop();
    }
}

impl SessionStreams {
    pub(crate) fn new(routes: Arc<StreamRoutes>) -> Self {
        Self {
            routes,
            names: HashMap::new(),
            stop: CancellationToken::new(),
        }
    }

    pub(crate) fn stop(&self) {
        self.stop.cancel();
        let mut entries = self.routes.entries.lock();
        for name in self.names.values() {
            entries.remove(name);
        }
    }

    pub(crate) fn rewrite(&mut self, servers: &[TurnServer]) -> Vec<TurnServer> {
        let mut servers = servers.to_vec();
        for server in &mut servers {
            for url in &mut server.urls {
                let Some(endpoint) = parse_stream_url(url) else {
                    continue;
                };
                let name = self.names.entry(endpoint).or_insert_with_key(|endpoint| {
                    let name = format!("{:032x}{ROUTE_SUFFIX}", rand::random::<u128>());
                    self.routes
                        .entries
                        .lock()
                        .insert(name.clone(), (endpoint.clone(), self.stop.clone()));
                    name
                });
                *url = format!("turn:{name}?transport=udp");
            }
        }
        servers
    }
}

#[async_trait]
impl PacketDialer for StreamRoutes {
    fn handles(&self, address: &str) -> bool {
        address.ends_with(ROUTE_SUFFIX)
    }

    async fn dial(&self, address: &str) -> Result<Arc<dyn Conn + Send + Sync>, NetError> {
        let (endpoint, stop) = self
            .entries
            .lock()
            .get(address)
            .cloned()
            .ok_or(NetError::ErrUseClosedNetworkConn)?;
        tokio::select! {
            biased;
            _ = stop.cancelled() => Err(NetError::ErrUseClosedNetworkConn),
            conn = connect(endpoint, stop.child_token()) => Ok(Arc::new(conn?)),
        }
    }
}

fn parse_stream_url(url: &str) -> Option<StreamEndpoint> {
    let (tls, rest) = if let Some(rest) = url.strip_prefix("turns:") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("turn:") {
        (false, rest)
    } else {
        return None;
    };
    let (authority, query) = rest
        .trim_start_matches("//")
        .split_once('?')
        .unwrap_or((rest, ""));
    let is_tcp = tls
        || query
            .split('&')
            .any(|part| part.eq_ignore_ascii_case("transport=tcp"));
    if !is_tcp {
        return None;
    }
    let default_port = if tls { 5349 } else { 3478 };
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let (host, suffix) = after.split_once(']')?;
        let port = suffix
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        (host.to_string(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host.to_string(), port.parse().ok()?)
    } else {
        (authority.to_string(), default_port)
    };
    (!host.is_empty()).then_some(StreamEndpoint { host, port, tls })
}

/// The single reader and writer own the framed stream. Cancelling an ICE
/// operation can never leave a partial read or write for the next one.
struct StreamConn {
    local: SocketAddr,
    remote: SocketAddr,
    outbound: mpsc::Sender<Vec<u8>>,
    inbound: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    stop: CancellationToken,
}

#[async_trait]
impl Conn for StreamConn {
    async fn connect(&self, addr: SocketAddr) -> Result<(), NetError> {
        if addr != self.remote {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "wrong TURN stream peer").into(),
            );
        }
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize, NetError> {
        let frame = self
            .inbound
            .lock()
            .await
            .recv()
            .await
            .ok_or(NetError::ErrUseClosedNetworkConn)?;
        if frame.len() > buf.len() {
            return Err(NetError::ErrPacketTooBig);
        }
        buf[..frame.len()].copy_from_slice(&frame);
        Ok(frame.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), NetError> {
        Ok((self.recv(buf).await?, self.remote))
    }

    async fn send(&self, buf: &[u8]) -> Result<usize, NetError> {
        // A stalled stream must not block ICE teardown behind a send.
        // As with UDP, preserve datagram boundaries under backpressure.
        self.outbound
            .try_send(buf.to_vec())
            .map_err(|error| match error {
                mpsc::error::TrySendError::Closed(_) => NetError::ErrUseClosedNetworkConn,
                mpsc::error::TrySendError::Full(_) => NetError::ErrBufferFull,
            })?;
        Ok(buf.len())
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> Result<usize, NetError> {
        self.connect(target).await?;
        self.send(buf).await
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        Ok(self.local)
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.remote)
    }
    async fn close(&self) -> Result<(), NetError> {
        self.stop.cancel();
        Ok(())
    }
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}

async fn connect(endpoint: StreamEndpoint, stop: CancellationToken) -> io::Result<StreamConn> {
    let tcp = timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TURN TCP connect timed out"))??;
    tcp.set_nodelay(true)?;
    let local = tcp.local_addr()?;
    let remote = tcp.peer_addr()?;
    let stream: Box<dyn TurnStream> = if endpoint.tls {
        let config = myownmesh_signaling::relay_tls_config();
        let name = ServerName::try_from(endpoint.host.clone())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TURN TLS name"))?;
        Box::new(
            timeout(
                CONNECT_TIMEOUT,
                TlsConnector::from(config).connect(name, tcp),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TURN TLS timed out"))??,
        )
    } else {
        Box::new(tcp)
    };
    let (outbound, packets) = mpsc::channel(128);
    let (frames, inbound) = mpsc::channel(128);
    let cancel = stop.clone();
    tokio::spawn(async move {
        tokio::select! {
            result = pump(stream, packets, frames) => {
                if let Err(error) = result {
                    debug!(%error, "TURN stream connection ended");
                }
            }
            _ = cancel.cancelled() => {}
        }
    });
    Ok(StreamConn {
        local,
        remote,
        outbound,
        inbound: tokio::sync::Mutex::new(inbound),
        stop,
    })
}

async fn pump(
    stream: Box<dyn TurnStream>,
    mut packets: mpsc::Receiver<Vec<u8>>,
    frames: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    // Keep both pumps alive. Cancelling a partially completed read_exact
    // whenever ICE sends a packet would desynchronize the stream.
    let activity = Notify::new();
    let upstream = async {
        while let Some(packet) = packets.recv().await {
            write_frame(&mut writer, &packet).await?;
            activity.notify_one();
        }
        writer.shutdown().await
    };
    let downstream = async {
        loop {
            let frame = read_frame(&mut reader).await?;
            if frames.send(frame).await.is_err() {
                return Ok(());
            }
            activity.notify_one();
        }
    };
    let idle = async {
        while timeout(CLIENT_IDLE_TIMEOUT, activity.notified())
            .await
            .is_ok()
        {}
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TURN stream idle timeout",
        ))
    };
    tokio::select! {
        result = upstream => result,
        result = downstream => result,
        result = idle => result,
    }
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    let body = u16::from_be_bytes([header[2], header[3]]) as usize;
    let channel = header[0] & 0xc0 == 0x40;
    let len = if channel {
        4 + body
    } else if header[0] & 0xc0 == 0 {
        20 + body
    } else {
        0
    };
    if !(4..=MAX_TURN_FRAME).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TURN stream frame",
        ));
    }
    let padded = if channel { (len + 3) & !3 } else { len };
    let mut frame = vec![0; padded];
    frame[..4].copy_from_slice(&header);
    reader.read_exact(&mut frame[4..]).await?;
    frame.truncate(len);
    Ok(frame)
}

async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &[u8]) -> io::Result<()> {
    writer.write_all(frame).await?;
    if frame.first().is_some_and(|b| b & 0xc0 == 0x40) {
        let pad = (4 - frame.len() % 4) % 4;
        writer.write_all(&[0u8; 3][..pad]).await?;
    }
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_tcp_and_tls_turn_urls_only() {
        assert!(parse_stream_url("turn:host:3478").is_none());
        assert_eq!(
            parse_stream_url("turn:host:3478?transport=tcp")
                .unwrap()
                .port,
            3478
        );
        let tls = parse_stream_url("turns:turn.example.com:5349?transport=tcp").unwrap();
        assert!(tls.tls);
        assert_eq!(tls.host, "turn.example.com");
    }

    #[tokio::test]
    async fn retiring_one_peer_cancels_only_its_own_streams() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = TurnServer {
            urls: vec![format!(
                "turn:{}?transport=tcp",
                listener.local_addr().unwrap()
            )],
            username: None,
            credential: None,
        };
        let routes = Arc::new(StreamRoutes::default());
        let mut first = SessionStreams::new(routes.clone());
        let mut next = SessionStreams::new(routes.clone());
        let name = |owner: &mut SessionStreams| {
            let turn = owner.rewrite(std::slice::from_ref(&server));
            turn[0].urls[0]
                .trim_start_matches("turn:")
                .trim_end_matches("?transport=udp")
                .to_owned()
        };
        let old = name(&mut first);
        let new = name(&mut next);
        assert_ne!(old, new);
        assert_eq!(old, name(&mut first));
        let net = super::super::udp_socket::real_network().with_packet_dialer(routes.clone());
        assert!(net.resolve_addr(true, &old).await.is_err());
        assert!(net.packet_dialer("127.0.0.1:3478").is_none());
        let _old_conn = routes.dial(&old).await.unwrap();
        let (mut old_sock, _) = listener.accept().await.unwrap();
        let fresh = routes.dial(&new).await.unwrap();
        let (mut new_sock, _) = listener.accept().await.unwrap();
        first.stop();
        assert!(routes.dial(&old).await.is_err());
        timeout(Duration::from_secs(3), async {
            assert_eq!(old_sock.read(&mut [0]).await.unwrap(), 0);
            let data = [0x40, 1, 0, 1, 42];
            fresh.send(&data).await.unwrap();
            assert_eq!(read_frame(&mut new_sock).await.unwrap(), data);
            drop(next);
            assert_eq!(new_sock.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .unwrap();
        assert!(routes.entries.lock().is_empty());
    }

    #[tokio::test]
    async fn session_teardown_interrupts_a_stalled_tls_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let routes = Arc::new(StreamRoutes::default());
        let mut owner = SessionStreams::new(routes.clone());
        let server = TurnServer {
            urls: vec![format!("turns:{}", listener.local_addr().unwrap())],
            username: None,
            credential: None,
        };
        owner.rewrite(&[server]);
        let name = owner.names.values().next().unwrap().clone();
        let dial = tokio::spawn(async move { routes.dial(&name).await });
        timeout(Duration::from_secs(3), async {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut hello = [0; 1];
            tcp.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [0x16]);
            drop(owner);
            assert!(dial.await.unwrap().is_err());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rewritten_tcp_url_round_trips_a_turn_frame() {
        #[cfg(windows)]
        if std::env::var("MYOWNMESH_RUN_LAN_TESTS").as_deref() != Ok("1") {
            eprintln!(
                "SKIP TURN stream socket test on Windows: set MYOWNMESH_RUN_LAN_TESTS=1 to permit the live listener/firewall test"
            );
            return;
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = listener.local_addr().unwrap();
        let (split, ready) = tokio::sync::oneshot::channel();
        let responder = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let frame = read_frame(&mut stream).await.unwrap();
            stream.write_all(&frame[..6]).await.unwrap();
            split.send(()).unwrap();
            assert_eq!(read_frame(&mut stream).await.unwrap(), frame);
            stream.write_all(&frame[6..]).await.unwrap();
            // No remote FIN and no idle timeout. The peer owns teardown.
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        });

        let routes = Arc::new(StreamRoutes::default());
        let mut streams = SessionStreams::new(routes.clone());
        let rewritten = streams.rewrite(&[TurnServer {
            urls: vec![format!("turn:{remote}?transport=tcp")],
            username: Some("guest".into()),
            credential: Some("password".into()),
        }]);
        let address = rewritten[0].urls[0]
            .trim_start_matches("turn:")
            .trim_end_matches("?transport=udp");
        let client = routes.dial(address).await.unwrap();
        let peer = client.remote_addr().unwrap();
        let request = [
            0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ];
        client.send_to(&request, peer).await.unwrap();
        timeout(Duration::from_secs(2), ready)
            .await
            .unwrap()
            .unwrap();
        // Traffic in the other direction must not cancel a partial read.
        client.send_to(&request, peer).await.unwrap();
        let mut response = [0u8; 64];
        let (received, _) = timeout(Duration::from_secs(2), client.recv_from(&mut response))
            .await
            .expect("TURN frame timed out")
            .unwrap();
        assert_eq!(&response[..received], &request);
        drop(streams);
        timeout(Duration::from_secs(3), responder)
            .await
            .unwrap()
            .unwrap();
    }
}
