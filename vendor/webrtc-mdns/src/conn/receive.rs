use std::{io, net::SocketAddr, time::Duration};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{sleep, Instant};

const INITIAL: Duration = Duration::from_millis(100);
const MAX_DELAY: Duration = Duration::from_secs(5);
const REPORT_INTERVAL: Duration = Duration::from_secs(60);

pub(super) trait DatagramSource {
    async fn read(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
}

impl DatagramSource for UdpSocket {
    async fn read(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.recv_from(buf).await
    }
}

/// A disconnected socket may return an error immediately on every poll.
/// Keep shutdown live through both the receive and sleep. A successful
/// datagram ends the failure streak, so the next receive starts fresh.
pub(super) async fn next(
    closed: &mut mpsc::Receiver<()>,
    source: &impl DatagramSource,
    buf: &mut [u8],
    mut report: impl FnMut(&io::Error, u64),
) -> Option<(usize, SocketAddr)> {
    tokio::select! {
        biased;
        _ = closed.recv() => None,
        value = async {
            let mut delay = INITIAL;
            let mut next_report = None;
            let mut suppressed = 0;
            loop {
                match source.read(buf).await {
                    Ok(value) => break value,
                    Err(err) => {
                        let now = Instant::now();
                        if next_report.is_none_or(|deadline| now >= deadline) {
                            report(&err, suppressed);
                            suppressed = 0;
                            next_report = Some(now + REPORT_INTERVAL);
                        } else {
                            suppressed += 1;
                        }
                        sleep(delay).await;
                        delay = (delay * 2).min(MAX_DELAY);
                    }
                }
            }
        } => Some(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct FakeSocket<F>(RefCell<F>);

    impl<F: FnMut() -> io::Result<usize>> DatagramSource for FakeSocket<F> {
        async fn read(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            (self.0.borrow_mut())().map(|n| (n, ([127, 0, 0, 1], 5353).into()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_receive_errors_back_off_report_then_reset_on_success() {
        let (_tx, mut rx) = mpsc::channel(1);
        for failures in [22, 1] {
            let mut attempts = Vec::new();
            let mut reports = Vec::new();
            let start = Instant::now();
            let value = next(
                &mut rx,
                &FakeSocket(RefCell::new(|| {
                    attempts.push(start.elapsed());
                    if attempts.len() <= failures {
                        Err(io::ErrorKind::NotConnected.into())
                    } else {
                        Ok(42)
                    }
                })),
                &mut [0; 64],
                |err, count| {
                    assert_eq!(err.kind(), io::ErrorKind::NotConnected);
                    reports.push((start.elapsed(), count));
                },
            )
            .await;
            assert_eq!(value.unwrap().0, 42);
            assert_eq!(attempts.len(), failures + 1);
            assert_eq!(attempts[0], Duration::ZERO);
            let mut expected = INITIAL;
            for pair in attempts.windows(2) {
                assert_eq!(pair[1] - pair[0], expected);
                expected = (expected * 2).min(MAX_DELAY);
            }
            assert_eq!(reports[0], (Duration::ZERO, 0));
            if failures == 1 {
                assert_eq!(reports.len(), 1);
            } else {
                assert_eq!(reports.len(), 2);
                assert!(reports[1].0 >= REPORT_INTERVAL);
                assert_eq!(reports[1].1, 16);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn close_interrupts_even_the_longest_retry_sleep() {
        let (tx, mut rx) = mpsc::channel(1);
        let mut attempts = 0;
        let start = Instant::now();
        let value = next(
            &mut rx,
            &FakeSocket(RefCell::new(|| {
                attempts += 1;
                assert!(attempts <= 7);
                if attempts == 7 {
                    tx.try_send(()).unwrap();
                }
                Err(io::Error::from(io::ErrorKind::NotConnected))
            })),
            &mut [0; 64],
            |_, _| {},
        )
        .await;
        assert!(value.is_none());
        assert_eq!(attempts, 7);
        assert_eq!(start.elapsed(), Duration::from_millis(6300));
    }
}
