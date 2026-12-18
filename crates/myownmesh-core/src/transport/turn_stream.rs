//! Local TURN stream adapters for webrtc-rs.
//!
//! webrtc-rs 0.13 only gathers relay candidates from UDP TURN URLs. This
//! adapter exposes each configured TCP/TLS TURN endpoint as a loopback UDP
//! listener, then carries the same TURN messages over a persistent RFC 8656
//! stream. The peer connection still receives a normal relayed candidate;
//! only the client-to-TURN-server transport is adapted.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinSet;
use tokio::time::{timeout, Duration};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::config::TurnServer;

const MAX_TURN_FRAME: usize = 65_556;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);

trait TurnStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> TurnStream for T {}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct StreamEndpoint {
    host: String,
    port: u16,
    tls: bool,
}

#[derive(Default)]
pub(crate) struct TurnStreamBridges {
    bridges: HashMap<StreamEndpoint, SocketAddr>,
    stop: CancellationToken,
}

impl Drop for TurnStreamBridges {
    fn drop(&mut self) {
        self.stop();
    }
}

impl TurnStreamBridges {
    pub(crate) fn stop(&self) {
        self.stop.cancel();
    }

    pub(crate) async fn rewrite(&mut self, servers: &[TurnServer]) -> Vec<TurnServer> {
        let mut rewritten = Vec::with_capacity(servers.len());
        for server in servers {
            let mut urls = Vec::with_capacity(server.urls.len());
            for url in &server.urls {
                let Some(endpoint) = parse_stream_url(url) else {
                    urls.push(url.clone());
                    continue;
                };
                match self.ensure(endpoint).await {
                    Ok(addr) => urls.push(format!("turn:{addr}?transport=udp")),
                    Err(error) => warn!(%url, %error, "TURN stream fallback unavailable"),
                }
            }
            if !urls.is_empty() {
                rewritten.push(TurnServer {
                    urls,
                    username: server.username.clone(),
                    credential: server.credential.clone(),
                });
            }
        }
        rewritten
    }

    async fn ensure(&mut self, endpoint: StreamEndpoint) -> io::Result<SocketAddr> {
        if let Some(&addr) = self.bridges.get(&endpoint) {
            return Ok(addr);
        }
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let addr = socket.local_addr()?;
        self.bridges.insert(endpoint.clone(), addr);
        let stop = self.stop.clone();
        tokio::spawn(async move {
            if let Err(error) = run_local_bridge(socket, &endpoint, stop).await {
                warn!(host = %endpoint.host, port = endpoint.port, %error, "TURN stream bridge stopped");
            }
        });
        Ok(addr)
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

async fn run_local_bridge(
    socket: Arc<UdpSocket>,
    endpoint: &StreamEndpoint,
    stop: CancellationToken,
) -> io::Result<()> {
    let mut clients: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut datagram = vec![0u8; MAX_TURN_FRAME];
    loop {
        let (n, client) = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {
                clients.retain(|_, tx| !tx.is_closed());
                continue;
            }
            received = socket.recv_from(&mut datagram) => received?,
        };
        let mut packet = datagram[..n].to_vec();
        if let Some(tx) = clients.get(&client) {
            match tx.try_send(packet) {
                Ok(()) => continue,
                Err(TrySendError::Full(_)) => {
                    warn!(%client, "TURN stream bridge queue full; dropping datagram");
                    continue;
                }
                Err(TrySendError::Closed(p)) => packet = p,
            }
        }
        let (tx, rx) = mpsc::channel(128);
        tx.try_send(packet)
            .map_err(|_| io::Error::other("TURN stream bridge queue closed"))?;
        clients.insert(client, tx);
        let udp = socket.clone();
        let target = endpoint.clone();
        tasks.spawn(async move {
            if let Err(error) = bridge_client(udp, client, target, rx).await {
                debug!(%client, %error, "TURN stream connection ended");
            }
        });
    }
    // Allow a queued zero-lifetime Refresh to leave, but never leave a
    // stalled connect, TLS handshake or write detached from the peer.
    drop(clients);
    let _ = timeout(Duration::from_secs(1), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

async fn bridge_client(
    udp: Arc<UdpSocket>,
    client: SocketAddr,
    endpoint: StreamEndpoint,
    mut packets: mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let tcp = timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TURN TCP connect timed out"))??;
    tcp.set_nodelay(true)?;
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
            udp.send_to(&frame, client).await?;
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

        let mut bridges = TurnStreamBridges::default();
        let rewritten = bridges
            .rewrite(&[TurnServer {
                urls: vec![format!("turn:{remote}?transport=tcp")],
                username: Some("guest".into()),
                credential: Some("password".into()),
            }])
            .await;
        let local: SocketAddr = rewritten[0].urls[0]
            .trim_start_matches("turn:")
            .trim_end_matches("?transport=udp")
            .parse()
            .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let request = [
            0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ];
        client.send_to(&request, local).await.unwrap();
        timeout(Duration::from_secs(2), ready)
            .await
            .unwrap()
            .unwrap();
        // Traffic in the other direction must not cancel a partial read.
        client.send_to(&request, local).await.unwrap();
        let mut response = [0u8; 64];
        let (received, _) = timeout(Duration::from_secs(2), client.recv_from(&mut response))
            .await
            .expect("local TURN stream bridge timed out")
            .unwrap();
        assert_eq!(&response[..received], &request);
        drop(bridges);
        timeout(Duration::from_secs(3), responder)
            .await
            .unwrap()
            .unwrap();
    }
}
