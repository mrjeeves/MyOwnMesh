/// Time-to-live on the hello → auth_response watchdog. If the
/// peer doesn't reply in this window the connection is torn down
/// and rebuilt from scratch.
pub const HANDSHAKE_TIMEOUT_MS: u64 = 30_000;

/// Delays between hello retries inside a single handshake.
/// Three attempts: first at +5 s, second at +7 s, third at +10 s.
/// Not exponential — the second attempt is fast (before the user
/// gets impatient) and the third backs off so we don't fill the
/// data channel with retries when the other side is genuinely
/// not coming back.
pub const HANDSHAKE_HELLO_RETRY_SCHEDULE_MS: &[u64] = &[5_000, 7_000, 10_000];

/// Heartbeat ping cadence on active connections.
pub const HEARTBEAT_INTERVAL_MS: u64 = 30_000;

/// Peer silent past this (no inbound ping or app frame) triggers a
/// drop + rebuild — the link is treated as dead and re-established
/// from scratch rather than restarted in place.
pub const HEARTBEAT_TIMEOUT_MS: u64 = 30_000;

/// Tick gap above this counts as a wake event (~ resume from sleep).
pub const WAKE_DETECTION_THRESHOLD_MS: u64 = HEARTBEAT_INTERVAL_MS * 2;

/// Discovery outages are independent of authenticated channel liveness.
pub fn peer_timed_out(silent_ms: u64) -> bool {
    silent_ms > HEARTBEAT_TIMEOUT_MS + WAKE_DETECTION_THRESHOLD_MS
}
/// Deterministic ±15% jitter on a timer, seeded from the device id and a
/// per-use salt, so co-restarted nodes (a site-wide power blip, a relay
/// outage ending) don't fire their timers in lockstep forever. Pure —
/// same inputs, same wait — which keeps tests exact.
pub fn jittered_ms(base_ms: u64, seed: &str, salt: u64) -> u64 {
    use sha2::{Digest, Sha256};
    if base_ms == 0 {
        return 0;
    }
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    hasher.update(salt.to_le_bytes());
    let digest = hasher.finalize();
    let raw = u64::from_le_bytes(digest[..8].try_into().expect("8 bytes"));
    // Map to [-15%, +15%] of base.
    let span = base_ms * 30 / 100;
    if span == 0 {
        return base_ms;
    }
    let offset = raw % (span + 1);
    base_ms - (base_ms * 15 / 100) + offset
}

/// A WebSocket upgrade is not proof that a Nostr relay admitted the
/// session. Public relays commonly upgrade first, then send a NOTICE and
/// close over policy/capacity. Only an EOSE for our room subscription proves
/// the session is usable; it must then remain up long enough to reset retry
/// history, or a fast-closing relay can trap us in a two-second flap forever.
pub const RELAY_STABLE_SESSION_MS: u64 = 10_000;

#[derive(Debug, Default)]
pub struct RelayRetryState {
    backoff_attempt: u32,
    failed_attempts: u32,
    ever_admitted: bool,
}

impl RelayRetryState {
    pub fn note_failure(&mut self) -> u32 {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        self.failed_attempts
    }

    pub fn note_admitted(&mut self) -> bool {
        let first = !self.ever_admitted;
        self.ever_admitted = true;
        first
    }

    pub fn note_stable(&mut self) -> u32 {
        let recovered_after = self.failed_attempts;
        self.failed_attempts = 0;
        self.backoff_attempt = 0;
        recovered_after
    }

    pub fn reset_forced_reconnect(&mut self) {
        self.backoff_attempt = 0;
    }

    pub fn next_wait_ms(&mut self, seed: &str) -> u64 {
        self.backoff_attempt = (self.backoff_attempt + 1).min(6);
        let base_ms = (1u64 << self.backoff_attempt).min(60) * 1_000;
        jittered_ms(base_ms, seed, self.backoff_attempt as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relay_failure_does_not_reset_or_expire_a_peer() {
        let mut retry = RelayRetryState::default();
        let mut elapsed = 0;
        for _ in 0..4 {
            retry.note_failure();
            elapsed += retry.next_wait_ms("device:room:relay");
            assert!(!peer_timed_out(elapsed));
        }
        assert_eq!(retry.note_stable(), 4);
        assert!(!peer_timed_out(90_000));
        assert!(peer_timed_out(90_001));
    }
}
