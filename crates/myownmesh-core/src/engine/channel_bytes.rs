//! A direct peer may negotiate an opaque body on an ordinary Channel frame.
//! The existing session provides framing, protection, admission and ordering.
//! Compact JSON escapes LF, so only the first LF separates header from body.
use super::{Bytes, Error, MeshMessage, Result};
use crate::channels::ChannelBytes;
use crate::protocol::features::{peer_supports, Feature};

const MAGIC: &[u8] = b"\0MC\x01";

pub(super) fn supported(features: &[String]) -> bool {
    peer_supports(features, Feature::CHANNEL_BYTES)
}

pub(super) fn encode(
    msg: &MeshMessage,
    data: Option<&ChannelBytes>,
    binary: bool,
) -> Result<Vec<u8>> {
    let Some(data) = data else {
        return serde_json::to_vec(msg).map_err(Error::Serde);
    };
    let MeshMessage::Channel { channel, payload } = msg else {
        return Err(invalid());
    };
    if !ChannelBytes::valid(channel, payload, data.as_slice().len()) {
        return Err(invalid());
    }
    if !binary {
        let mut payload = payload.clone();
        data.restore(&mut payload);
        return serde_json::to_vec(&MeshMessage::Channel {
            channel: channel.clone(),
            payload,
        })
        .map_err(Error::Serde);
    }
    let mut out = Vec::with_capacity(data.as_slice().len() + 256);
    out.extend_from_slice(MAGIC);
    serde_json::to_writer(&mut out, msg).map_err(Error::Serde)?;
    out.push(b'\n');
    out.extend_from_slice(data.as_slice());
    Ok(out)
}

fn invalid() -> Error {
    Error::Network("invalid binary channel frame".into())
}

pub(super) fn decode(frame: &Bytes) -> Result<(MeshMessage, Option<ChannelBytes>)> {
    let Some(rest) = frame.strip_prefix(MAGIC) else {
        return Ok((serde_json::from_slice(frame).map_err(Error::Serde)?, None));
    };
    let end = rest.iter().position(|&b| b == b'\n').ok_or_else(invalid)?;
    let msg = serde_json::from_slice(&rest[..end]).map_err(Error::Serde)?;
    let MeshMessage::Channel { channel, payload } = &msg else {
        return Err(invalid());
    };
    let data = frame.slice(MAGIC.len() + end + 1..);
    let data = ChannelBytes::from_parts(channel, payload, data).ok_or_else(invalid)?;
    Ok((msg, Some(data)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message() -> MeshMessage {
        MeshMessage::Channel {
            channel: "transfer".into(),
            payload: serde_json::json!({"route":"a\nb","data":""}),
        }
    }

    #[test]
    fn binary_and_legacy_have_identical_contents() {
        let data = ChannelBytes(Bytes::from(
            (0..=255).cycle().take(40 * 1024).collect::<Vec<u8>>(),
        ));
        let binary = Bytes::from(encode(&message(), Some(&data), true).unwrap());
        let legacy = Bytes::from(encode(&message(), Some(&data), false).unwrap());
        assert!(binary.len() < data.as_slice().len() + 150);
        assert!(legacy.len() > binary.len() + 13 * 1024);
        let (MeshMessage::Channel { mut payload, .. }, Some(raw)) = decode(&binary).unwrap() else {
            panic!()
        };
        assert_eq!(raw.as_slice(), data.as_slice());
        raw.restore(&mut payload);
        let (MeshMessage::Channel { payload: old, .. }, None) = decode(&legacy).unwrap() else {
            panic!()
        };
        assert_eq!(payload, old);
    }

    #[test]
    fn invalid_bodies_never_become_control_frames() {
        let mut raw = MAGIC.to_vec();
        raw.extend(serde_json::to_vec(&message()).unwrap());
        assert!(decode(&Bytes::copy_from_slice(&raw)).is_err());
        raw.push(b'\n');
        assert!(decode(&Bytes::copy_from_slice(&raw)).is_err());
        raw.resize(raw.len() + ChannelBytes::MAX_LEN, 0xff);
        assert!(decode(&Bytes::copy_from_slice(&raw)).is_ok());
        raw.push(0);
        assert!(decode(&Bytes::from(raw)).is_err());
        assert!(!ChannelBytes::valid(
            crate::services::relay::RELAY_CHANNEL,
            &serde_json::json!({"data":""}),
            1
        ));
        assert!(!ChannelBytes::valid(
            "transfer",
            &serde_json::json!({"data":"existing"}),
            1
        ));
    }
}
