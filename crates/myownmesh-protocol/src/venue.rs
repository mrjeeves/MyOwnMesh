//! Socket-independent signaling codec. The driver provides the clock,
//! subscriptions and socket lifecycle. One session per joined venue.
use crate::{
    event::{self, NostrEvent, NostrIdentity, SIGNALING_EPHEMERAL_KIND, SIGNALING_EVENT_KIND},
    room::derive_room_handle,
    signaling::{SignalingEnvelope, SignalingMessage, SIG_CAP_PTAG},
    TRYSTERO_APP_ID,
};
use serde_json::json;
use std::collections::VecDeque;

pub struct Venue {
    room: String,
    device: String,
    identity: NostrIdentity,
    seen: VecDeque<String>,
}

impl Venue {
    pub fn new(network: &str, device: String) -> Self {
        Self {
            room: derive_room_handle(TRYSTERO_APP_ID, network),
            device,
            identity: NostrIdentity::generate(),
            seen: VecDeque::new(),
        }
    }

    /// A directory lookup subscribes to presence only.
    pub fn subscriptions(&self, now: u64, discovery_only: bool) -> Vec<String> {
        let since = now.saturating_sub(120);
        let presence = json!({
            "kinds": [SIGNALING_EVENT_KIND], "#r": [self.room],
            "since": since, "limit": if discovery_only {512} else {32}
        });
        let mut subscriptions = vec![json!(["REQ", "presence", presence]).to_string()];
        if !discovery_only {
            let directed = json!({
                "kinds": [SIGNALING_EPHEMERAL_KIND], "#r": [self.room],
                "#p": [self.device], "since": since
            });
            subscriptions.push(json!(["REQ", "negotiation", directed]).to_string());
        }
        subscriptions
    }

    pub fn publish(
        &self,
        to: Option<String>,
        mut msg: SignalingMessage,
        now: u64,
    ) -> Option<String> {
        if msg.peer_id() != self.device {
            return None;
        }
        match &mut msg {
            SignalingMessage::Announce { caps, .. } if to.is_none() => {
                *caps = vec![SIG_CAP_PTAG.into()]
            }
            SignalingMessage::Announce { .. } | SignalingMessage::Leave { .. } => return None,
            _ if to.is_none() => return None,
            _ => {}
        }
        let envelope = SignalingEnvelope {
            from: self.device.clone(),
            to,
            msg,
        };
        Some(
            json!([
                "EVENT",
                event::sign_envelope(&self.identity, &self.room, &envelope, now)
            ])
            .to_string(),
        )
    }

    pub fn receive(&mut self, raw: &str, now: u64) -> Option<SignalingEnvelope> {
        if raw.len() > 65536 {
            return None;
        }
        let (ty, sub, event): (String, String, NostrEvent) = serde_json::from_str(raw).ok()?;
        if ty != "EVENT"
            || event.pubkey == self.identity.pubkey_hex()
            || event.created_at.abs_diff(now) > 120
            || !event
                .tags
                .iter()
                .any(|tag| tag.first().is_some_and(|t| t == "r") && tag.get(1) == Some(&self.room))
            || self.seen.contains(&event.id)
        {
            return None;
        }
        let msg: SignalingEnvelope = serde_json::from_str(&event.content).ok()?;
        let expected = match msg.msg {
            SignalingMessage::Announce { .. } => ("presence", SIGNALING_EVENT_KIND),
            // The relay cannot end an authenticated session.
            SignalingMessage::Leave { .. } => return None,
            _ => ("negotiation", SIGNALING_EPHEMERAL_KIND),
        };
        if (sub.as_str(), event.kind) != expected
            || msg.from == self.device
            || !msg.addressed_to(&self.device)
            || !event.verify()
        {
            return None;
        }
        if self.seen.len() >= 256 {
            self.seen.pop_front();
        }
        self.seen.push_back(event.id);
        Some(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_offers_are_bound_to_room_recipient_and_subscription() {
        let a = Venue::new("team", "a".into());
        let mut b = Venue::new("team", "b".into());
        let offer = SignalingMessage::Offer {
            peer_id: "a".into(),
            offer_id: "id".into(),
            sdp: "sdp".into(),
        };
        let raw = a.publish(Some("b".into()), offer.clone(), 200).unwrap();
        let event: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let raw = json!(["EVENT", "negotiation", event[1]]).to_string();
        assert!(Venue::new("other", "b".into()).receive(&raw, 200).is_none());
        assert!(Venue::new("team", "c".into()).receive(&raw, 200).is_none());
        assert!(b
            .receive(&raw.replace("negotiation", "presence"), 200)
            .is_none());
        assert!(b.receive(&raw, 400).is_none());
        assert!(b.receive(&raw.replace("sdp", "tampered"), 200).is_none());
        assert_eq!(b.receive(&raw, 200).unwrap().msg, offer);
        assert!(b.receive(&raw, 200).is_none());
    }
}
