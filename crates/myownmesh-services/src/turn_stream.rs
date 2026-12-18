//! TURN-over-TCP stream front-end for the UDP TURN allocation engine.
//!
//! TURN messages are self-framing on streams: STUN carries its body length in
//! bytes 2-3, while ChannelData carries its payload length there and is padded
//! to a four-byte boundary on TCP. One connected UDP socket per TCP client
//! preserves a stable five-tuple at the existing TURN server, so allocation,
//! authentication, permissions, relay sockets, and QoS stay in one engine.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Notify, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

// Every accepted stream owns a UDP socket and a pair of frame buffers.
// Bound even unauthenticated clients without queueing behind a slow reader.
pub(crate) const MAX_TCP_CLIENTS: usize = 256;
const MAX_TURN_FRAME: usize = 65_556;
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);

pub(crate) struct TurnTcpBridge {
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl TurnTcpBridge {
    pub(crate) fn start(
        listener: TcpListener,
        udp_target: SocketAddr,
        capacity: Arc<Semaphore>,
        tls: Option<watch::Receiver<TlsAcceptor>>,
    ) -> io::Result<Self> {
        let secure = tls.is_some();
        let local_addr = listener.local_addr()?;
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => break,
                    finished = clients.join_next(), if !clients.is_empty() => {
                        if let Some(Err(error)) = finished {
                            warn!(%error, "TURN TCP client task failed");
                        }
                    }
                    accepted = listener.accept() => match accepted {
                        Ok((stream, peer)) => {
                            // One budget across TCP and TLS, including handshakes.
                            let Ok(permit) = capacity.clone().try_acquire_owned() else {
                                debug!(%peer, "TURN stream client limit reached");
                                continue;
                            };
                            let acceptor = tls.as_ref().map(|rx| rx.borrow().clone());
                            clients.spawn(async move {
                                let _permit = permit;
                                if let Err(error) = serve_stream(stream, udp_target, acceptor).await {
                                    debug!(%peer, %error, "TURN stream client closed");
                                }
                            });
                        }
                        Err(error) => {
                            warn!(%error, "TURN TCP accept failed");
                            break;
                        }
                    }
                }
            }
            // Also interrupts a blocked socket write before stop returns.
            clients.shutdown().await;
        });
        info!(%local_addr, %udp_target, secure, "TURN stream listening");
        Ok(Self {
            cancel,
            task: Some(task),
        })
    }

    pub(crate) fn finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub(crate) async fn stop(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for TurnTcpBridge {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn serve_stream(
    stream: TcpStream,
    udp_target: SocketAddr,
    acceptor: Option<TlsAcceptor>,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    if let Some(acceptor) = acceptor {
        let secure = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        bridge_connection(secure, udp_target).await
    } else {
        bridge_connection(stream, udp_target).await
    }
}

async fn bridge_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    udp_target: SocketAddr,
) -> io::Result<()> {
    let udp_bind = match udp_target.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    };
    let udp = UdpSocket::bind(udp_bind).await?;
    udp.connect(udp_target).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    // read_exact is not cancellation-safe. Keep both copies alive for
    // the whole connection so a relay reply cannot discard a partial frame.
    let activity = Notify::new();
    let upstream = async {
        loop {
            let frame = read_turn_stream_frame(&mut reader).await?;
            udp.send(&frame).await?;
            activity.notify_one();
        }
    };
    let downstream = async {
        let mut datagram = vec![0u8; MAX_TURN_FRAME];
        loop {
            let n = udp.recv(&mut datagram).await?;
            write_turn_stream_frame(&mut writer, &datagram[..n]).await?;
            activity.notify_one();
        }
    };
    let idle = async {
        while tokio::time::timeout(CLIENT_IDLE_TIMEOUT, activity.notified())
            .await
            .is_ok()
        {}
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TURN TCP idle timeout",
        ))
    };
    tokio::select! {
        result = upstream => result,
        result = downstream => result,
        result = idle => result,
    }
}

pub(crate) async fn read_turn_stream_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    let body_len = u16::from_be_bytes([header[2], header[3]]) as usize;
    let channel_data = header[0] & 0b1100_0000 == 0b0100_0000;
    let message_len = if channel_data {
        4usize.checked_add(body_len)
    } else if header[0] & 0b1100_0000 == 0 {
        20usize.checked_add(body_len)
    } else {
        None
    }
    .filter(|len| *len >= 4 && *len <= MAX_TURN_FRAME)
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid TURN stream frame"))?;
    let padded_len = if channel_data {
        (message_len + 3) & !3
    } else {
        message_len
    };
    let mut frame = vec![0u8; padded_len];
    frame[..4].copy_from_slice(&header);
    reader.read_exact(&mut frame[4..]).await?;
    frame.truncate(message_len);
    Ok(frame)
}

pub(crate) async fn write_turn_stream_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
) -> io::Result<()> {
    writer.write_all(frame).await?;
    if frame
        .first()
        .is_some_and(|b| b & 0b1100_0000 == 0b0100_0000)
    {
        let padding = (4 - frame.len() % 4) % 4;
        if padding != 0 {
            writer.write_all(&[0u8; 3][..padding]).await?;
        }
    }
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn split_frame_survives_reverse_traffic_and_clients_stop_with_listener() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = TurnTcpBridge::start(
                listener,
                backend.local_addr().unwrap(),
                Arc::new(Semaphore::new(1)),
                None,
            )
            .unwrap();
            let mut client = TcpStream::connect(addr).await.unwrap();
            let frame = [0x40, 1, 0, 4, 1, 2, 3, 4];
            let mut buf = [0; 8];
            client.write_all(&frame).await.unwrap();
            let (_, bridge) = backend.recv_from(&mut buf).await.unwrap();
            let mut extra = TcpStream::connect(addr).await.unwrap();
            assert!(!matches!(extra.read(&mut buf).await, Ok(n) if n > 0));
            client.write_all(&frame[..5]).await.unwrap();
            backend.send_to(&frame, bridge).await.unwrap();
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, frame);
            client.write_all(&frame[5..]).await.unwrap();
            assert_eq!(
                backend.recv_from(&mut buf).await.unwrap(),
                (frame.len(), bridge)
            );
            assert_eq!(buf, frame);
            server.stop().await;
            assert!(!matches!(client.read(&mut buf).await, Ok(n) if n > 0));
        })
        .await
        .expect("bridge stalled");
    }

    #[tokio::test]
    async fn stream_frames_stun_and_padded_channel_data() {
        let stun = [
            0x00, 0x01, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4,
        ];
        let channel = [0x40, 0x01, 0x00, 0x03, 7, 8, 9];
        let mut wire = Vec::new();
        write_turn_stream_frame(&mut wire, &stun).await.unwrap();
        write_turn_stream_frame(&mut wire, &channel).await.unwrap();
        assert_eq!(wire.len(), stun.len() + 8);

        let mut cursor = std::io::Cursor::new(wire);
        assert_eq!(read_turn_stream_frame(&mut cursor).await.unwrap(), stun);
        assert_eq!(read_turn_stream_frame(&mut cursor).await.unwrap(), channel);
    }
}
