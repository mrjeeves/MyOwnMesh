//! Virtual clock, no live endpoints. Drive the production supervisor and
//! signed wire codec. WebRTC itself is exercised by the engine and AMS tests.
use myownmesh_protocol::{
    liveness::{peer_timed_out, RelayRetryState, RELAY_STABLE_SESSION_MS},
    recovery::*,
};

#[derive(Default)]
struct Route {
    policy: VenueRecovery,
    public: bool,
    active: bool,
    changes: usize,
}

impl Route {
    fn tick(&mut self, now: u64) {
        if !self.public {
            return;
        }
        match self
            .policy
            .action(self.active, now, FALLBACK_ACTIVATION_GRACE_MS)
        {
            StandbyAction::Activate => self.active = true,
            StandbyAction::Retire => self.active = false,
            StandbyAction::Hold => return,
        }
        self.changes += 1;
    }
}

#[test]
fn venues_are_surface_and_endpoint_not_host_or_mesh() {
    let first = VenueKey::nostr("wss://a.example");
    assert_eq!(first, VenueKey::nostr("wss://a.example/"));
    assert_ne!(first, VenueKey::nostr("wss://a.example/office"));
    assert_ne!(
        first,
        VenueKey {
            surface: "local".into(),
            endpoint: first.endpoint.clone()
        }
    );
    let mut v = VenueRecovery::default();
    v.admitted(first.clone(), 100);
    v.admitted(VenueKey::nostr("wss://a.example/office"), 9_000);
    v.lost(&first, 9_500);
    assert_eq!(v.next_ms(true, 10_100, 20_000), Some(8900));
    // A repeated EOSE on wake is not a new session.
    v.admitted(VenueKey::nostr("wss://a.example/office"), 10_200);
    assert_eq!(v.action(true, 19_000, 20_000), StandbyAction::Retire);
}

#[test]
fn three_days_of_handoffs_flaps_sleep_and_staggered_returns() {
    let key = VenueKey::nostr("wss://primary.example");
    let grace = FALLBACK_ACTIVATION_GRACE_MS;
    let stable = RELAY_STABLE_SESSION_MS;
    let mut wake_delays = std::collections::BTreeSet::new();
    for id in 0..512 {
        let mut route = Route {
            public: id % 4 != 0,
            ..Default::default()
        };
        let mut retry = RelayRetryState::default();
        let seed = format!("peer-{id}");
        for hour in 0..72 {
            let t = hour * 3_600_000;
            route.policy.admitted(key.clone(), t);
            route.tick(t);
            route.policy.lost(&key, t + 100);
            // Wi-Fi disappears. Repeated close callbacks must not extend grace.
            route.policy.lost(&key, t + 500);
            route.tick(t + 100 + grace - 1);
            assert!(!route.active);
            let wake = t + if hour % 3 == 0 { 300_000 } else { 100 + grace };
            if hour % 3 == 0 {
                assert!(peer_timed_out(wake - t));
            } else {
                assert!(!peer_timed_out(wake - t));
            }
            route.tick(wake);
            assert_eq!(route.active, route.public);
            retry.note_failure();
            retry.reset_forced_reconnect();
            let delay = retry.next_wait_ms(&seed);
            wake_delays.insert(delay);
            let at = wake + delay;
            retry.note_admitted();
            route.policy.admitted(key.clone(), at);
            route.tick(at + stable - 1);
            route.policy.lost(&key, at + stable - 1);
            retry.note_failure();
            let next = retry.next_wait_ms(&seed);
            assert!(next > delay);
            let restored = at + stable + next;
            route.policy.admitted(key.clone(), restored);
            route.tick(restored + stable - 1);
            assert_eq!(route.active, route.public);
            route.tick(restored + stable);
            assert!(!route.active);
            assert_eq!(retry.note_stable(), 2);
        }
        assert_eq!(route.changes, if route.public { 144 } else { 0 });
    }
    assert!(
        wake_delays.len() > 100,
        "the whole fleet must not redial together"
    );
}

#[cfg(feature = "nostr")]
mod signed {
    use super::*;
    use myownmesh_protocol::{signaling::SignalingMessage, venue::Venue};
    use serde_json::{json, Value};

    fn send(
        src: &Venue,
        dst: &mut Venue,
        to: &str,
        msg: SignalingMessage,
        time: u64,
        drop: bool,
    ) -> Option<SignalingMessage> {
        let raw = src.publish(Some(to.into()), msg, time).unwrap();
        let event: Value = serde_json::from_str(&raw).unwrap();
        let wire = json!(["EVENT", "negotiation", event[1]]).to_string();
        if drop {
            return None;
        }
        let first = dst.receive(&wire, time)?;
        assert!(
            dst.receive(&wire, time).is_none(),
            "a second Venue must not redeliver a copy"
        );
        Some(first.msg)
    }

    // The higher ID can be the only pinned caller. Crossed pins must
    // converge to the lower ID, even when every event arrives twice.
    #[test]
    fn dropped_offers_answers_and_crossed_pins() {
        for (pinned, both) in [("a", false), ("b", false), ("b", true)] {
            let other = if pinned == "a" { "b" } else { "a" };
            let (caller, callee) =
                if incoming_offer(pinned, other, both, false, false) == InitialOffer::Yield {
                    (other, pinned)
                } else {
                    (pinned, other)
                };
            for (offers, answers) in [(0, 0), (1, 0), (0, 1), (1, 2), (0, 4)] {
                let mut a = Venue::new("room", caller.into());
                let mut b = Venue::new("room", callee.into());
                let mut last = None;
                let mut applied = None;
                let mut completed = None;
                let mut sent = 0;
                for ms in (0..DATA_CHANNEL_OPEN_TIMEOUT_MS).step_by(250) {
                    if let Some(at) = last {
                        if !replay_due(ms - at, completed.is_some(), completed.is_some()) {
                            continue;
                        }
                    }
                    last = Some(ms);
                    sent += 1;
                    let offer=SignalingMessage::Offer{
                        peer_id:caller.into(),offer_id:"pinned".into(),
                        sdp:format!("a=ice-ufrag:u\r\na=ice-pwd:p\r\na=fingerprint:sha-256 AA\r\na=mid:0\r\na=candidate:{sent}\r\n")
                    };
                    let Some(SignalingMessage::Offer { sdp, offer_id, .. }) =
                        send(&a, &mut b, callee, offer, ms / 1000, sent <= offers)
                    else {
                        continue;
                    };
                    assert!(same_offer_generation(
                        applied.get_or_insert(sdp.clone()),
                        &sdp
                    ));
                    let answer = SignalingMessage::Answer {
                        peer_id: callee.into(),
                        offer_id,
                        sdp: "cached answer".into(),
                    };
                    if let Some(SignalingMessage::Answer { offer_id, .. }) = send(
                        &b,
                        &mut a,
                        caller,
                        answer,
                        ms / 1000,
                        sent <= offers + answers,
                    ) {
                        assert_eq!(offer_id, "pinned");
                        completed = Some(ms);
                    }
                }
                assert_eq!(sent, (1 + offers + answers).min(4));
                assert_eq!(
                    completed,
                    ((offers + answers) < 4)
                        .then_some((offers + answers) * INITIAL_OFFER_REPLAY_MS)
                );
            }
        }
    }
}
