use std::{future::Future, io, time::Duration};

/// The caller races this loop against the reply and both close signals.
/// Report a missing route once per query until a successful send.
pub(super) async fn repeat<F: Future<Output = io::Result<usize>>>(
    interval: Duration,
    mut send: impl FnMut() -> F,
    mut report: impl FnMut(&io::Error),
) {
    let mut retry = None;
    loop {
        match send().await {
            Ok(_) => retry = None,
            Err(err) => {
                if retry.is_none() {
                    report(&err);
                }
                retry = Some(
                    retry
                        .unwrap_or(interval)
                        .saturating_mul(2)
                        .clamp(Duration::from_secs(1), Duration::from_secs(30))
                        .max(interval),
                );
            }
        }
        tokio::time::sleep(retry.unwrap_or(interval)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::*;
    use tokio::time::{timeout, Instant};

    #[tokio::test(start_paused = true)]
    async fn failed_sends_back_off_and_recover_on_success() {
        let start = Instant::now();
        let mut attempts = Vec::new();
        let mut reports = Vec::new();
        let sends = repeat(
            Duration::from_secs(1),
            || {
                attempts.push(start.elapsed().as_secs());
                std::future::ready(if attempts.len() == 7 {
                    Ok(1)
                } else {
                    Err(io::ErrorKind::NetworkUnreachable.into())
                })
            },
            |_| reports.push(start.elapsed().as_secs()),
        );
        assert!(timeout(Duration::from_secs(92), sends).await.is_err());
        assert_eq!(attempts, [0, 2, 6, 14, 30, 60, 90, 91]);
        assert_eq!(reports, [0, 91]);
    }

    #[tokio::test]
    async fn closing_server_releases_pending_query_without_caller_signal() -> Result<()> {
        // Loopback only. The test does not need a multicast-capable interface.
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let (close_server, server_rx) = mpsc::channel(1);
        let server = DnsConn {
            dst_addr: socket.local_addr()?,
            socket: Arc::new(socket),
            query_interval: Duration::from_secs(30),
            queries: Arc::new(Mutex::new(vec![])),
            is_server_closed: Arc::new(atomic::AtomicBool::new(false)),
            close_server,
        };
        let (_keep_open, rx) = mpsc::channel(1);
        // Simulate an ICE caller dropping its future without signalling.
        // The next registration must not leave the abandoned entry behind.
        let (_cancel, stale_rx) = mpsc::channel(1);
        assert!(timeout(
            Duration::from_millis(20),
            server.query("abandoned.local", stale_rx)
        )
        .await
        .is_err());
        let mut query = std::pin::pin!(server.query("missing.local", rx));
        assert!(timeout(Duration::from_millis(20), &mut query)
            .await
            .is_err());
        assert_eq!(server.queries.lock().await.len(), 1);
        drop(server_rx);
        let result = timeout(Duration::from_millis(500), query).await.unwrap();
        assert!(matches!(result, Err(Error::ErrConnectionClosed)));
        assert!(server.queries.lock().await.is_empty());
        Ok(())
    }
}
