//! Framed TCP and TLS transports for the shared TURN allocation engine.
//! The stream is the allocation's control socket. No intermediate UDP
//! sockets or independent allocation lifetime are needed.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use turn::server::Server;
use webrtc_util::Conn;

// Match the allocation ceiling across TCP and TLS, including handshakes.
// The engine itself owns expiry once authentication and allocation succeed.
pub(crate) const MAX_TCP_CLIENTS: usize = 1024;
const MAX_TURN_FRAME: usize = 65_556;
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct TurnTcpBridge {
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl TurnTcpBridge {
    pub(crate) fn start(
        listener: TcpListener,
        server: Arc<Server>,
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
                            let server = server.clone();
                            let stop = task_cancel.clone();
                            clients.spawn(async move {
                                let _permit = permit;
                                if let Err(error) = serve_stream(stream, server, acceptor, stop).await {
                                    debug!(%peer, %error, "TURN stream client closed");
                                }
                            });
                        }
                        Err(error) => {
                            warn!(%error, "TURN TCP accept failed");
                            // A transient accept error (including EMFILE) must
                            // not permanently disable this listener or its peers.
                            tokio::select! {
                                _ = task_cancel.cancelled() => break,
                                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                            }
                        }
                    }
                }
            }
            // Each stream retires its own allocation before returning its slot.
            while clients.join_next().await.is_some() {}
        });
        info!(%local_addr, secure, "TURN stream listening");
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
    server: Arc<Server>,
    acceptor: Option<TlsAcceptor>,
    stop: CancellationToken,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let local = stream.local_addr()?;
    let peer = stream.peer_addr()?;
    if let Some(acceptor) = acceptor {
        let secure = tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            result = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)) => {
                result.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??
            }
        };
        bridge_connection(secure, server, local, peer, stop).await
    } else {
        bridge_connection(stream, server, local, peer, stop).await
    }
}

// Replies and relay traffic share one bounded writer. A slow reader can
// only stall its own stream, never allocation admission or other peers.
struct StreamSink {
    local: SocketAddr,
    peer: SocketAddr,
    replies: mpsc::Sender<Vec<u8>>,
    closed: CancellationToken,
}

type ConnResult<T> = Result<T, webrtc_util::Error>;

#[async_trait::async_trait]
impl Conn for StreamSink {
    async fn send(&self, data: &[u8]) -> ConnResult<usize> {
        // Apply backpressure to this stream alone. The writer has a
        // deadline and drops the receiver if the socket stops draining.
        self.replies
            .send(data.to_vec())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Ok(data.len())
    }
    async fn send_to(&self, data: &[u8], target: SocketAddr) -> ConnResult<usize> {
        if target != self.peer {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        self.send(data).await
    }
    fn local_addr(&self) -> ConnResult<SocketAddr> {
        Ok(self.local)
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }
    async fn close(&self) -> ConnResult<()> {
        // Allocation expiry or authenticated deletion. The request handler
        // may still enqueue the final Refresh success before it returns.
        self.closed.cancel();
        Ok(())
    }
    async fn connect(&self, _: SocketAddr) -> ConnResult<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported).into())
    }
    async fn recv(&self, _: &mut [u8]) -> ConnResult<usize> {
        Err(io::Error::from(io::ErrorKind::Unsupported).into())
    }
    async fn recv_from(&self, _: &mut [u8]) -> ConnResult<(usize, SocketAddr)> {
        Err(io::Error::from(io::ErrorKind::Unsupported).into())
    }
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}

async fn bridge_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    server: Arc<Server>,
    local: SocketAddr,
    peer: SocketAddr,
    stop: CancellationToken,
) -> io::Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (replies, mut frames) = mpsc::channel(32);
    let closed = CancellationToken::new();
    let sink = Arc::new(StreamSink {
        local,
        peer,
        replies,
        closed: closed.clone(),
    });
    let mut request = server.stream_request(sink).map_err(io::Error::other)?;
    // Reject a reused tuple while its previous owner is winding down.
    request.stream_allocated().await.map_err(io::Error::other)?;
    let upstream = async {
        let deadline = tokio::time::sleep(SETUP_TIMEOUT);
        tokio::pin!(deadline);
        let mut allocated = false;
        loop {
            request.buff = tokio::select! {
                biased;
                _ = closed.cancelled() => return Ok(()),
                _ = &mut deadline, if !allocated => return Err(io::ErrorKind::TimedOut.into()),
                frame = read_turn_stream_frame(&mut reader) => frame?,
            };
            if let Err(error) = request.handle_request().await {
                debug!(%peer, %error, "TURN stream request");
            }
            if !allocated {
                allocated = request.stream_allocated().await.map_err(io::Error::other)?;
            }
        }
    };
    let downstream = async {
        while let Some(frame) = frames.recv().await {
            tokio::time::timeout(WRITE_TIMEOUT, write_turn_stream_frame(&mut writer, &frame))
                .await
                .map_err(|_| io::ErrorKind::TimedOut)??;
        }
        writer.shutdown().await
    };
    tokio::pin!(downstream);
    let result = tokio::select! {
        _ = stop.cancelled() => Ok(()),
        result = upstream => result,
        result = &mut downstream => result,
    };
    request.retire_stream().await;
    drop(request);
    // Only drain after the allocation ended normally. EOF, listener stop
    // and failed writes must release capacity even for a blocked socket.
    if closed.is_cancelled() && result.is_ok() && !stop.is_cancelled() {
        tokio::time::timeout(WRITE_TIMEOUT, downstream)
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
    }
    result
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
    async fn setup_budget_returns_on_eof_without_waiting_for_idle() {
        let engine = crate::turn::TurnServer::start(&crate::turn::tests::loopback_config())
            .await
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let slots = Arc::new(Semaphore::new(1));
        let server =
            TurnTcpBridge::start(listener, engine.server.clone(), slots.clone(), None).unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let frame = [
            0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ];
        client.write_all(&frame).await.unwrap();
        read_turn_stream_frame(&mut client).await.unwrap();
        assert_eq!(slots.available_permits(), 0);
        let mut extra = TcpStream::connect(addr).await.unwrap();
        assert!(!matches!(extra.read(&mut [0]).await, Ok(n) if n > 0));
        drop(client);
        let permit = tokio::time::timeout(Duration::from_secs(2), slots.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(permit);
        server.stop().await;
        engine.stop().await.unwrap();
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
