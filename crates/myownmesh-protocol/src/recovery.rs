//! Decisions shared by native and browser hosts. The host owns the clock,
//! the current PeerConnection generation and all I/O. No independent timers.
use super::liveness::RELAY_STABLE_SESSION_MS;

pub const INITIAL_OFFER_REPLAY_MS: u64 = 8_000;
pub const DATA_CHANNEL_OPEN_TIMEOUT_MS: u64 = 30_000;
pub const FALLBACK_ACTIVATION_GRACE_MS: u64 = 20_000;
pub const MAX_PENDING_REMOTE_CANDIDATES: usize = 256;

pub fn unanswered_delay_ms(attempt: usize) -> u64 {
    const STEPS: [u64; 5] = [2_000, 8_000, 30_000, 60_000, 120_000];
    STEPS[attempt.min(STEPS.len() - 1)]
}

/// A sighting can repair missing signaling, but cannot extend the watchdog.
pub fn replay_due(since_send_ms: u64, remote_description: bool, open: bool) -> bool {
    !open && !remote_description && since_send_ms >= INITIAL_OFFER_REPLAY_MS
}

/// A subsequent media offer or restart must not displace an established
/// session via the initial dial tie break.
#[derive(PartialEq, Eq, Debug, Copy, Clone)]
pub enum InitialOffer {
    Proceed,
    Ignore,
    Yield,
}

pub fn incoming_offer(
    local: &str,
    remote: &str,
    pending: bool,
    applied: bool,
    open: bool,
) -> InitialOffer {
    if !pending || applied || open {
        InitialOffer::Proceed
    } else if local > remote {
        InitialOffer::Yield
    } else {
        InitialOffer::Ignore
    }
}

/// Compare transport credentials across the entire bundle. A same-ID offer
/// must never move the answer (or candidates) to a different ICE generation.
/// Gathering can change candidates, connection addresses and default ports.
pub fn same_offer_generation(applied: &str, replay: &str) -> bool {
    fn attributes(sdp: &str) -> Vec<(&str, &str)> {
        sdp.lines()
            .map(str::trim)
            .filter_map(|line| line.split_once(':'))
            .filter(|(k, _)| matches!(*k, "a=fingerprint" | "a=ice-ufrag" | "a=ice-pwd" | "a=mid"))
            .map(|(k, v)| (k, v.trim()))
            .collect()
    }
    let old = attributes(applied);
    if !["a=fingerprint", "a=ice-ufrag", "a=ice-pwd"]
        .iter()
        .all(|key| old.iter().any(|(k, v)| k == key && !v.is_empty()))
    {
        return false;
    }
    let next = attributes(replay);
    old.len() == next.len()
        && old.iter().zip(next).all(|(&(k, a), (other, b))| {
            k == other
                && if k == "a=fingerprint" {
                    a.eq_ignore_ascii_case(b)
                } else {
                    a == b
                }
        })
}

/// Every primary Venue has its own admission and stability state. Standby
/// belongs to the mesh. Hold it across a short reconnection instead of
/// tearing it down on the first subscription acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StandbyAction {
    Hold,
    Activate,
    Retire,
}

/// Identity is independent of mesh membership and of the ICE services
/// attached to a venue. Do not collapse two paths on the same host.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct VenueKey {
    pub surface: String,
    pub endpoint: String,
}

impl VenueKey {
    pub fn nostr(url: &str) -> Self {
        // WebSocket clients serialize an omitted root as "/".
        let endpoint = match url.split_once("://") {
            Some((_, host)) if host.ends_with('/') && host.matches('/').count() == 1 => {
                &url[..url.len() - 1]
            }
            _ => url,
        };
        Self {
            surface: "nostr".into(),
            endpoint: endpoint.into(),
        }
    }
}

/// Feed only admitted primary subscriptions, never WebSocket upgrades or
/// fallback subscriptions. Each owner serializes transitions and supplies
/// monotonic time relative to the mesh's creation.
#[derive(Default, Debug)]
pub struct VenueRecovery {
    admitted: std::collections::BTreeMap<VenueKey, u64>,
    down_since: u64,
}

impl VenueRecovery {
    pub fn admitted(&mut self, key: VenueKey, now: u64) {
        self.admitted.entry(key).or_insert(now);
    }
    pub fn lost(&mut self, key: &VenueKey, now: u64) {
        if self.admitted.remove(key).is_some() && self.admitted.is_empty() {
            self.down_since = now;
        }
    }
    /// Milliseconds until a change can occur without further I/O. Hosts
    /// with a supervisor tick may sample instead of scheduling a wake-up.
    pub fn next_ms(&self, active: bool, now: u64, grace: u64) -> Option<u64> {
        match (self.admitted.values().min(), active) {
            (None, false) => Some(grace.saturating_sub(now.saturating_sub(self.down_since))),
            (Some(&since), true) => {
                Some(RELAY_STABLE_SESSION_MS.saturating_sub(now.saturating_sub(since)))
            }
            _ => None,
        }
    }
    pub fn action(&self, active: bool, now: u64, grace: u64) -> StandbyAction {
        match self.next_ms(active, now, grace) {
            Some(0) if active => StandbyAction::Retire,
            Some(0) => StandbyAction::Activate,
            _ => StandbyAction::Hold,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_initial_glare_yields_and_ids_choose_the_same_winner() {
        use InitialOffer::*;
        assert_eq!(incoming_offer("b", "a", true, false, false), Yield);
        assert_eq!(incoming_offer("a", "b", true, false, false), Ignore);
        assert_eq!(incoming_offer("b", "a", true, true, false), Proceed);
        assert_eq!(incoming_offer("b", "a", true, false, true), Proceed);
        assert_eq!(incoming_offer("b", "a", false, false, false), Proceed);
    }

    #[test]
    fn replay_is_bound_to_the_whole_bundle() {
        let s = "a=fingerprint:sha-256 AA\r\na=ice-ufrag:X\r\na=ice-pwd:Y\r\na=mid:0\r\na=fingerprint:sha-256 BB\r\n";
        assert!(same_offer_generation(
            s,
            &format!("{s}a=candidate:extra\r\n")
        ));
        assert!(same_offer_generation(s, &s.replace("AA", "aa")));
        for altered in [
            s.replace("BB", "CC"),
            s.replace("X", "Z"),
            s.replace("Y", "Z"),
            s.replace("mid:0", "mid:1"),
        ] {
            assert!(!same_offer_generation(s, &altered));
        }
        assert!(!same_offer_generation("", ""));
    }
}
