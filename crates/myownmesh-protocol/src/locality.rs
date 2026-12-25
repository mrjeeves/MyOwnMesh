//! Optional routing advice. Never use this for identity, admission or liveness.
//! One table per room. Both native and WASM sign the resulting message.
use crate::signaling::SignalingMessage;
use std::{collections::HashMap, net::IpAddr};

/// The venue can compare its own observations without publishing either IP.
/// No evidence is the compatibility path for ordinary Nostr relays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Nearby,
    Remote,
}

fn local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_link_local()
                || v4.is_loopback()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_loopback()
                || v6.is_unspecified()
        }
    }
}

/// Do not guess across address families or treat a local proxy's address as
/// the public egress of its clients. A v6 LAN normally has distinct hosts.
pub fn compare_sources(a: IpAddr, b: IpAddr) -> Option<Scope> {
    let (a, b) = (a.to_canonical(), b.to_canonical());
    if local(a) || local(b) {
        return None;
    }
    let nearby = match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a == b,
        (IpAddr::V6(a), IpAddr::V6(b)) => a.segments()[..4] == b.segments()[..4],
        _ => return None,
    };
    Some(if nearby { Scope::Nearby } else { Scope::Remote })
}

// Cover one native 120s announce interval including its jitter. Never tie
// this to the lifetime of the authenticated connection or a saved roster.
const TTL: u64 = 150;
const MAX_PEERS: usize = 512;

#[derive(Default)]
pub struct EndpointPolicy {
    observations: HashMap<String, (u64, Scope)>,
}

impl EndpointPolicy {
    /// Only accept observations attached to a verified, correctly addressed
    /// event. The annotation is advice, never a grant of additional access.
    pub fn observe(&mut self, peer: &str, scope: Scope, created: u64, now: u64) {
        if peer.is_empty() || peer.len() > 128 || created.abs_diff(now) > 120 {
            return;
        }
        // Keep nearby observations too. An older delivery arriving from a
        // slower venue must not undo a handoff. At equal times prefer remote.
        let timestamp = created.min(now);
        if let Some(&(last, previous)) = self.observations.get(peer) {
            if last > timestamp || (last == timestamp && previous == Scope::Remote) {
                return;
            }
        } else if self.observations.len() >= MAX_PEERS {
            if let Some(oldest) = self
                .observations
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(k, _)| k.clone())
            {
                self.observations.remove(&oldest);
            }
        }
        self.observations.insert(peer.into(), (timestamp, scope));
    }

    pub fn remote(&self, peer: &str, now: u64) -> bool {
        matches!(self.observations.get(peer), Some((timestamp, Scope::Remote))
            if now.abs_diff(*timestamp) < TTL)
    }
}

fn private_address(address: &str) -> bool {
    address
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .ends_with(".local")
        || address.parse::<IpAddr>().is_ok_and(local)
}

/// ICE host endpoints may be literal IPs or browser-generated mDNS names.
/// Keep usable public host, server-reflexive and TURN addresses. Related
/// addresses can leak the same LAN IP even without a host candidate.
fn public_candidate(line: &str) -> Option<String> {
    let mut fields: Vec<_> = line.split_ascii_whitespace().collect();
    if fields.len() < 8 || !fields[6].eq_ignore_ascii_case("typ") {
        return Some(line.to_owned());
    }
    if private_address(fields[4]) {
        return None;
    }
    let mut replaced = false;
    for pair in fields[8..].chunks_exact_mut(2) {
        if pair[0].eq_ignore_ascii_case("raddr") && private_address(pair[1]) {
            pair[1] = if pair[1].contains(':') {
                "::"
            } else {
                "0.0.0.0"
            };
            replaced = true;
        }
    }
    if replaced {
        for pair in fields[8..].chunks_exact_mut(2) {
            if pair[0].eq_ignore_ascii_case("rport") {
                pair[1] = "0";
            }
        }
        Some(fields.join(" "))
    } else {
        Some(line.to_owned())
    }
}

pub fn private_candidate(line: &str) -> bool {
    line.split_ascii_whitespace()
        .nth(4)
        .is_some_and(private_address)
}

/// A retry SDP can contain every gathered candidate even if the original
/// offer had none. Filter both, preserving credentials, media and line ends.
fn public_sdp(sdp: &str) -> String {
    let mut result = String::with_capacity(sdp.len());
    for raw in sdp.split_inclusive('\n') {
        let line = raw.trim_end_matches(['\r', '\n']);
        let end = &raw[line.len()..];
        if line.starts_with("a=candidate:") {
            if let Some(candidate) = public_candidate(line) {
                result.push_str(&candidate);
                result.push_str(end);
            }
        } else if line.starts_with("a=remote-candidates:") {
            // Optional selected-pair addresses have no role in initial discovery.
            continue;
        } else if line.starts_with("c=") || line.starts_with("o=") || line.starts_with("a=rtcp:") {
            if let Some((prefix, address)) =
                line.rsplit_once(' ').filter(|(_, a)| private_address(a))
            {
                result.push_str(prefix);
                result.push_str(if address.contains(':') {
                    " ::"
                } else {
                    " 0.0.0.0"
                });
                result.push_str(end);
            } else {
                result.push_str(raw);
            }
        } else {
            result.push_str(raw);
        }
    }
    result
}

/// Never rewrite a signed event in transit. Suppress a private-only trickle
/// candidate before signing, or send the public subset of an offer/answer.
pub fn public_endpoints(mut msg: SignalingMessage) -> Option<SignalingMessage> {
    use SignalingMessage::*;
    match &mut msg {
        Offer { sdp, .. } | Answer { sdp, .. } => *sdp = public_sdp(sdp),
        Candidate { candidate, .. } => *candidate = public_candidate(candidate)?,
        _ => {}
    }
    Some(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use SignalingMessage::*;

    #[test]
    fn source_comparison_is_conservative() {
        let compare = |a: &str, b: &str| compare_sources(a.parse().unwrap(), b.parse().unwrap());
        assert_eq!(
            compare("203.0.113.4", "::ffff:203.0.113.4"),
            Some(Scope::Nearby)
        );
        assert_eq!(compare("203.0.113.4", "203.0.113.5"), Some(Scope::Remote));
        assert_eq!(compare("2001:db8::1", "2001:db8::2"), Some(Scope::Nearby));
        assert_eq!(
            compare("2001:db8::1", "2001:db8:0:1::2"),
            Some(Scope::Remote)
        );
        for (a, b) in [
            ("127.0.0.1", "127.0.0.1"),
            ("192.168.2.1", "192.168.2.2"),
            ("fd00::1", "fd00::2"),
            ("100.64.0.1", "203.0.113.1"),
            ("2001:db8::1", "203.0.113.5"),
        ] {
            assert_eq!(compare(a, b), None);
        }
    }

    #[test]
    fn fresh_observations_move_with_peers_and_expire() {
        let mut policy = EndpointPolicy::default();
        policy.observe("phone", Scope::Remote, 200, 200);
        policy.observe("phone", Scope::Nearby, 199, 201);
        assert!(policy.remote("phone", 202));
        assert!(!policy.remote("other", 202));
        policy.observe("phone", Scope::Nearby, 203, 203);
        policy.observe("phone", Scope::Remote, 201, 204);
        assert!(!policy.remote("phone", 204));
        policy.observe("phone", Scope::Remote, 300, 300);
        assert!(!policy.remote("phone", 300 + TTL));
        policy.observe("phone", Scope::Remote, 301, 500);
        assert!(!policy.remote("phone", 500));
        for i in 0..MAX_PEERS + 20 {
            policy.observe(&i.to_string(), Scope::Remote, 500, 500);
        }
        assert_eq!(policy.observations.len(), MAX_PEERS);
    }

    #[test]
    fn remote_trickle_and_sdp_retries_keep_only_public_paths() {
        let mut sdp = String::from(
            "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\nc=IN IP6 fd00::7\r\na=ice-ufrag:original\r\n",
        );
        for host in [
            "192.168.1.1",
            "169.254.1.1",
            "10.0.0.1",
            "172.20.1.1",
            "phone.LOCAL.",
            "100.100.10.1",
            "fd12::9",
            "fe80::a",
            "::ffff:10.0.0.2",
        ] {
            let candidate = format!("candidate:1 1 udp 10 {host} 4000 typ host");
            sdp.push_str(&format!("a={candidate}\r\n"));
            assert!(public_endpoints(Candidate {
                candidate,
                peer_id: "a".into(),
                sdp_mid: None,
                sdp_mline_index: None,
                username_fragment: None,
            })
            .is_none());
        }
        sdp.push_str("a=candidate:2 1 udp 9 203.0.113.7 5010 typ srflx raddr 192.168.1.8 rport 4000 generation 0\r\na=candidate:3 1 udp 8 203.0.113.8 5011 typ relay\r\na=candidate:4 1 udp 7 2001:db8::8 5012 typ host\r\na=remote-candidates:1 10.0.0.9 4000\r\na=end-of-candidates\r\n");
        let public = public_sdp(&sdp);
        assert_eq!(public.matches("a=candidate:").count(), 3);
        assert!(public.contains("typ srflx raddr 0.0.0.0 rport 0 generation 0\r\n"));
        assert!(public.contains("a=ice-ufrag:original\r\n"));
        assert!(public.ends_with("a=end-of-candidates\r\n"));
        for local in ["127.0.", "fd00:", "192.168.", "10.0.", ".LOCAL"] {
            assert!(!public.contains(local));
        }
        assert_eq!(public_sdp(&public), public);
    }
}
