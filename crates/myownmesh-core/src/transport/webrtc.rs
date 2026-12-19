//! WebRTC peer connection wrapper. Bridges webrtc-rs's callback-
//! driven API to a single mpsc the engine drains in its main loop.
//!
//! Lifecycle per peer:
//!
//! 1. Engine calls [`Transport::open_peer`] with [`Role::Offerer`]
//!    or [`Role::Answerer`]. A fresh [`PeerSession`] is returned.
//! 2. Offerer: [`PeerSession::create_offer`], then ship the SDP via
//!    signaling. Answerer: receive remote SDP, call
//!    [`PeerSession::set_remote_description`], then `create_answer`,
//!    then ship the SDP back.
//! 3. ICE candidates flow both ways via signaling; engine pushes
//!    inbound candidates into [`PeerSession::add_ice_candidate`].
//! 4. Once the data channel opens, the engine can [`PeerSession::send`]
//!    and observe [`TransportEvent::Message`] frames.
//! 5. Drop the [`PeerSession`] to tear down, or call
//!    [`PeerSession::close`] for explicit shutdown.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, Mutex};
use tracing::{debug, info, trace, warn};
use webrtc::api::interceptor_registry::{configure_rtcp_reports, configure_twcc_receiver_only};
use webrtc::api::media_engine::{MediaEngine, MIME_TYPE_H264, MIME_TYPE_OPUS};
use webrtc::api::setting_engine::SettingEngine;
use webrtc::api::APIBuilder;
use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
use webrtc::data_channel::data_channel_message::DataChannelMessage;
use webrtc::data_channel::RTCDataChannel;
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::ice_transport::ice_connection_state::RTCIceConnectionState;
use webrtc::ice_transport::ice_gatherer_state::RTCIceGathererState;
use webrtc::interceptor::nack::generator::Generator;
use webrtc::interceptor::nack::responder::Responder;
use webrtc::interceptor::registry::Registry;
use webrtc::media::Sample;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::sdp::sdp_type::RTCSdpType;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::signaling_state::RTCSignalingState;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::rtp_transceiver::rtp_codec::{RTCRtpCodecCapability, RTPCodecType};
use webrtc::rtp_transceiver::RTCPFeedback;
use webrtc::track::track_local::track_local_static_sample::TrackLocalStaticSample;
use webrtc::track::track_local::TrackLocal;
use webrtc::track::track_remote::TrackRemote;

use crate::error::{Error, Result};

use super::ice::build_rtc_configuration;
use super::turn_stream::{SessionStreams, StreamRoutes};

/// Interface-name prefixes for virtual / container / overlay networks
/// whose host addresses can never be reached by a remote peer. Gathering
/// ICE host candidates on them only bloats the candidate set and slows
/// the connectivity-check phase — a storage box running Docker routinely
/// carries three or more bridge gateways (`docker0`, `br-…`), each adding
/// a dead `172.x.0.1` host candidate that every peer then has to pair and
/// time out against. Real interfaces — physical NICs, Wi-Fi, and the
/// Tailscale tunnel (`tailscale0` / `utun*` / `wg*`), which is a
/// legitimate peer path — are deliberately *not* listed, so they keep
/// gathering candidates.
const VIRTUAL_IFACE_PREFIXES: &[&str] = &[
    "docker",    // docker0 and the default bridge
    "br-",       // docker user-defined bridge networks
    "veth",      // per-container veth pairs
    "virbr",     // libvirt
    "vmnet",     // vmware / parallels host-only nets
    "cni",       // container network interface plugins (k8s)
    "flannel",   // flannel overlay
    "cali",      // calico
    "kube",      // kube-* bridges
    "vethernet", // Windows Hyper-V / WSL virtual Ethernet
    "vswitch",   // Windows Hyper-V virtual switches
    "hyper-v",   // explicit Hyper-V adapter labels
];

/// True when `name` is a virtual interface we exclude from ICE gathering
/// (see [`VIRTUAL_IFACE_PREFIXES`]). Prefix match: `docker0`, `br-abc123`,
/// and `veth9f2` all hit; `eth0`, `wlan0`, `enp3s0`, and `tailscale0`
/// don't.
pub(crate) fn is_virtual_interface(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    VIRTUAL_IFACE_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// Stable label for the application data channel. Receivers can
/// filter the incoming [`on_data_channel`] event on this so other
/// channels (e.g. browser-initiated debug) don't get routed into
/// the mesh frame path.
pub const APP_DATA_CHANNEL_LABEL: &str = "myownmesh";

/// The stock webrtc-rs NACK generator remembers 8,192 sequence numbers and
/// requests every unresolved hole again every 100 ms. A single discontinuity
/// can therefore turn into hundreds of megabits of stale video retransmits.
/// Keep history for the current 96 KiB + 256 Mbps/20ms shaped burst. The old
/// 512-packet history forgot early holes in ~627 KiB keyframes before their
/// first NACK, even while the assembler was still waiting for those repairs.
/// Remember 1024 packets, but retain the old maximum of 512 requested packets
/// per feedback tick; history and retransmission work are separate bounds.
/// Let eight newer packets settle before declaring a gap.
/// The shorter tick is important: a large motion-heavy access unit must not
/// advance an early hole out of the history before its first NACK is emitted.
/// AllMyStuff's access-unit sequence and key/GDR recovery still owns losses
/// that age out of this deliberately finite transport window.
pub(super) const NACK_GENERATOR_LOG2_SIZE_MINUS_6: u8 = 4; // 64 << 4 = 1024 packets
pub(super) const NACK_MAX_REQUESTS_PER_TICK: usize = 512;
pub(super) const NACK_REORDER_TAIL_PACKETS: u16 = 8;
pub(super) const NACK_INTERVAL: Duration = Duration::from_millis(20);
const NACK_RESPONDER_LOG2_SIZE: u8 = 13; // retain 8,192 sent packets
/// NACK resends the original SSRC/sequence, not an RTX stream. The encrypted
/// receive window must therefore admit an unseen repair anywhere in the
/// sender's retained history. The default 64-packet SRTP window rejected
/// valid repairs before they reached NACK tracking or H.264 assembly.
/// This is a replay bitmap, not a media queue; duplicate rejection stays on.
pub(super) const SRTP_REPLAY_WINDOW_PACKETS: usize = 1 << NACK_RESPONDER_LOG2_SIZE;

#[cfg(test)]
const NACK_GENERATOR_PACKETS: usize = 64 << NACK_GENERATOR_LOG2_SIZE_MINUS_6;
/// 1,200-byte outbound MTU minus the RTP and FU-A headers.
#[cfg(test)]
const RTP_OUTBOUND_PACKET_BYTES: usize = 1_200 - 12 - 2;

fn register_media_interceptors(
    mut registry: Registry,
    media_engine: &mut MediaEngine,
) -> webrtc::error::Result<Registry> {
    for parameter in ["", "pli"] {
        media_engine.register_feedback(
            RTCPFeedback {
                typ: "nack".to_owned(),
                parameter: parameter.to_owned(),
            },
            RTPCodecType::Video,
        );
    }

    registry.add(Box::new(
        Responder::builder().with_log2_size(NACK_RESPONDER_LOG2_SIZE),
    ));
    registry.add(Box::new(super::rtp_replay::ReplayFence(
        SRTP_REPLAY_WINDOW_PACKETS,
    )));
    registry.add(Box::new(
        Generator::builder()
            .with_log2_size_minus_6(NACK_GENERATOR_LOG2_SIZE_MINUS_6)
            .with_skip_last_n(NACK_REORDER_TAIL_PACKETS)
            .with_max_nacks_per_tick(NACK_MAX_REQUESTS_PER_TICK)
            .with_interval(NACK_INTERVAL),
    ));
    registry = configure_rtcp_reports(registry);
    configure_twcc_receiver_only(registry, media_engine)
}

/// Who initiated this peer pairing. Drives whether we create the
/// data channel pre-offer (offerer) or wait for the peer to open
/// it (answerer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Offerer,
    Answerer,
}

/// Transport-layer event surfaced to the engine. The engine pumps
/// these on the network's main loop; nothing here lives across
/// tokio runtime ticks.
#[derive(Debug)]
pub enum TransportEvent {
    /// A locally-gathered ICE candidate the engine should ship to
    /// the peer over signaling. `None` after gathering completes.
    LocalIceCandidate(Option<LocalIceCandidate>),
    /// ICE gathering entered a new generation or completed one. The
    /// engine uses this boundary to distinguish a genuinely empty gather
    /// from cumulative candidate diagnostics and duplicate completion
    /// sentinels.
    IceGatheringStateChanged(RTCIceGathererState),
    /// ICE connection state changed.
    IceConnectionStateChanged(RTCIceConnectionState),
    /// PeerConnection state changed (covers the full DTLS+ICE
    /// lifecycle, including `Failed` and `Closed`).
    PeerConnectionStateChanged(RTCPeerConnectionState),
    /// Data channel opened — peer is reachable for app traffic.
    DataChannelOpen,
    /// Inbound application frame.
    Message(Bytes),
    /// Data channel closed (peer initiated or local error).
    DataChannelClosed,
    /// The local track set changed (a media lane opened or closed) and
    /// the SDP no longer matches — the engine should renegotiate in
    /// place (fresh offer, same DTLS fingerprint). Coalesced by the
    /// engine per peer, so a burst of lane changes costs one offer.
    RenegotiationNeeded,
    /// One assembled access unit from the peer's video track lane.
    VideoSample(VideoSample),
    /// The receiver abandoned a damaged H.264 access unit after its bounded
    /// retransmit window. The consumer applies its negotiated codec recovery
    /// policy (key reset or gradual convergence) before decoding later units.
    VideoDiscontinuity {
        lane: u8,
        rtp_timestamp: u32,
        sequence: u64,
        diagnostic: VideoRecoveryDiagnostic,
    },
    /// One encoded audio frame from the peer's audio track lane.
    AudioSample(AudioSample),
}

/// Local recovery evidence, not part of the media wire format. Report the
/// first abandoned sample in a loss episode rather than tracing every packet.
#[derive(Debug, Clone)]
pub struct VideoRecoveryDiagnostic {
    /// Local monotonic time; separates recovery detection from a delayed
    /// engine event consumer. Never serialized onto the media wire.
    pub observed_at: Instant,
    pub reason: &'static str,
    pub pending_samples: usize,
    pub pending_frames: usize,
    pub pending_packets: usize,
    pub blocked_ms: u64,
}

/// One H.264 access unit off a peer's video track — Annex-B bytes
/// ready for a decoder. `rtp_timestamp` ticks at the 90 kHz video
/// clock; `key` marks an IDR (a safe decode entry point); `lane` is
/// which of the peer's video lanes it arrived on (see [`MEDIA_LANES`]).
#[derive(Debug, Clone)]
pub struct VideoSample {
    pub rtp_timestamp: u32,
    pub key: bool,
    pub lane: u8,
    /// Monotonic per remote track, including discontinuity events. Consumers
    /// can detect an access unit shed by an internal bounded fan-out without
    /// interpreting codec timestamps or payloads.
    pub sequence: u64,
    pub data: Bytes,
}

/// One Opus frame off a peer's audio track — exactly one frame per
/// RTP packet (RFC 7587), so there is no reassembly: the payload is
/// decoder-ready as it arrives. `rtp_timestamp` ticks at the 48 kHz
/// Opus clock; `lane` is which of the peer's audio lanes it arrived on.
/// Frames are surfaced in arrival order; a reordered packet (rare on
/// the paths this rides) costs one frame of fidelity, never a wedged
/// stream.
#[derive(Debug, Clone)]
pub struct AudioSample {
    pub rtp_timestamp: u32,
    pub lane: u8,
    pub data: Bytes,
}

/// Ceiling on independent media lanes (RTP tracks) a peer connection
/// may hold per kind, video and audio alike. Lanes are **not**
/// provisioned up front: a fresh connection carries exactly
/// [`PRE_PROVISIONED_LANES`] (lane 0 — the original single lane, so a
/// pre-lifecycle peer negotiates just it and everything still works),
/// and lanes 1+ come into being on demand — an explicit
/// `open_*_lane`, or transparently on the first write to a lane that
/// doesn't exist yet. Each open adds one track (id `video-N` /
/// `audio-N`) and renegotiates in place; a close *drains* — the track
/// stays attached through [`LANE_DRAIN_GRACE`] so an immediate reopen
/// is free, and only a drain that outlives the grace is actually torn
/// down (one renegotiation per reap sweep). Media capacity is still
/// paid only while a session actually uses it.
///
/// `MYOWNMESH_MEDIA_LANES` still caps the ceiling per device (clamped
/// to `1..=MEDIA_LANES`): a data-only appliance sets `1` and no lane
/// beyond 0 can ever be opened toward it locally, exactly as before —
/// except the SDP no longer hauls idle m-lines for anyone.
pub const MEDIA_LANES: usize = 8;

/// Lanes created at connection setup, before any media flows: lane 0
/// only. Everything else is lifecycle-managed (see [`MEDIA_LANES`]).
///
/// These pre-provisioned lanes are also **pinned**: once negotiated they
/// are never reaped for the connection's life. A close still drains them
/// (silent — no RTP), but the track stays attached indefinitely, so a
/// re-open always takes the zero-SDP free-revive path instead of the
/// recycled-m-line renegotiation that does not reliably re-`ontrack` on
/// the viewer. [`LANE_DRAIN_GRACE`] governs only the transient lanes
/// (1+); the pinned lane needs no timer. This costs one always-present
/// m-line per connection — the one that was pre-provisioned anyway — and
/// removes the per-stop→start reap↔re-add churn on the common
/// single-stream path (screen share, CEC console).
pub const PRE_PROVISIONED_LANES: usize = 1;

/// How long a closed lane keeps its track attached before the reaper
/// finalizes the teardown (`remove_track` + one in-place renegotiation).
///
/// This grace is what makes a stop→start cycle — a settings change, a
/// stream restart, a viewer toggling a feed — cost **zero SDP work**:
/// the close only marks the slot draining, and a reopen inside the
/// grace revives the same negotiated track, so samples flow again on
/// the first write. That is exactly the smoothness the pre-lifecycle
/// transport had (every lane always open); the grace buys it back
/// without re-paying the always-on SDP tax.
///
/// The window has to cover a *human* stop→start, not just an app-level
/// reconfigure: a technician closing a console and re-opening it seconds
/// later must land on the free-revive path, because the alternative —
/// reaping the track and negotiating a fresh recycled m-line — does not
/// reliably re-`ontrack` on the viewer (screen re-opens sat at "connecting"
/// with no frames arriving, fixed only by a full peer restart). 5s missed
/// that by a mile (a real re-open is 8–15s), so widen to 90s.
///
/// This costs nothing on the wire: a draining lane is *silent* — the app
/// writes no samples, so no RTP flows; the grace only keeps the (already
/// negotiated) m-line alive a little longer before the reaper removes it.
/// A genuinely-abandoned lane is still reaped, just after a session-sized
/// window instead of a machine-sized one — quiet network intact, and one
/// fewer reap↔re-add renegotiation churn per stop→start cycle. Override
/// with `MYOWNMESH_LANE_DRAIN_SECS` (clamped 1..=600) for tuning.
pub static LANE_DRAIN_GRACE: std::sync::LazyLock<Duration> = std::sync::LazyLock::new(|| {
    let secs = std::env::var("MYOWNMESH_LANE_DRAIN_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(90)
        .clamp(1, 600);
    Duration::from_secs(secs)
});

/// Per-device media-lane ceiling, resolved once at transport
/// construction. `MYOWNMESH_MEDIA_LANES` overrides the [`MEDIA_LANES`]
/// default; clamped to `1..=MEDIA_LANES` so track-id parsing (capped at
/// [`MEDIA_LANES`]) stays coherent and lane 0 always exists.
fn resolve_media_lanes() -> usize {
    match std::env::var("MYOWNMESH_MEDIA_LANES") {
        Ok(v) => match v.trim().parse::<usize>() {
            Ok(n) => n.clamp(1, MEDIA_LANES),
            Err(_) => MEDIA_LANES,
        },
        Err(_) => MEDIA_LANES,
    }
}

/// The process-wide resolved lane ceiling — how many simultaneous
/// lanes a client may hold toward one peer on this device. Public so
/// the control plane's Status can report it: apps size their
/// concurrent streams to this. (Lanes open on demand up to it; nothing
/// is pre-provisioned beyond lane 0.)
pub fn resolved_media_lanes() -> usize {
    resolve_media_lanes()
}

fn lane_of_track_id(id: &str) -> u8 {
    id.rsplit_once('-')
        .and_then(|(_, n)| n.parse::<u8>().ok())
        .filter(|n| (*n as usize) < MEDIA_LANES)
        .unwrap_or(0)
}

/// One locally-gathered ICE candidate, in the form the signaling
/// layer needs (matches the webrtc-rs `RTCIceCandidateInit` shape).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalIceCandidate {
    pub candidate: String,
    pub sdp_mid: Option<String>,
    pub sdp_mline_index: Option<u16>,
    pub username_fragment: Option<String>,
}

impl LocalIceCandidate {
    fn into_init(self) -> RTCIceCandidateInit {
        RTCIceCandidateInit {
            candidate: self.candidate,
            sdp_mid: self.sdp_mid,
            sdp_mline_index: self.sdp_mline_index,
            username_fragment: self.username_fragment,
        }
    }
}

/// Engine-owned WebRTC factory. Construct once per [`crate::Mesh`]
/// instance; cheap to clone.
#[derive(Clone)]
pub struct Transport {
    api: Arc<webrtc::api::API>,
    stream_routes: Arc<StreamRoutes>,
    relay_only: bool,
    /// Media lanes provisioned per peer connection (see [`resolve_media_lanes`]).
    media_lanes: usize,
}

impl Transport {
    /// Build a fresh transport with the default media engine and
    /// interceptors. The webrtc-rs defaults cover everything we
    /// need for data-channel-only operation.
    pub fn new() -> Result<Self> {
        // webrtc-dtls builds its verifier with the process default. Rustls
        // can't infer one with ring and AWS-LC both compiled in. Preserve
        // an embedder's choice, otherwise retain WebRTC's previous provider.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        let mut media_engine = MediaEngine::default();
        media_engine
            .register_default_codecs()
            .map_err(|e| Error::Transport(format!("register codecs: {e}")))?;
        let mut registry = Registry::new();
        registry = register_media_interceptors(registry, &mut media_engine)
            .map_err(|e| Error::Transport(format!("register interceptors: {e}")))?;

        // Trim ICE candidate gathering to interfaces that can actually
        // carry peer traffic. Without this the agent gathers a host
        // candidate on every up interface — including Docker bridges and
        // other virtual nets whose `172.x.0.1`-style gateway addresses no
        // remote peer can ever reach — which bloats the candidate set and
        // drags out the connectivity-check phase. The Tailscale tunnel is
        // intentionally *kept* (it's a real path); only the dead virtual
        // interfaces in `VIRTUAL_IFACE_PREFIXES` are dropped.
        let mut setting_engine = SettingEngine::default();
        // Despite the upstream setter's name, this is a real OS network,
        // retaining normal ICE candidate/port selection and socket ownership.
        let stream_routes = Arc::new(StreamRoutes::default());
        let net = super::udp_socket::real_network().with_packet_dialer(stream_routes.clone());
        setting_engine.set_vnet(Some(Arc::new(net)));
        setting_engine.set_srtp_replay_protection_window(SRTP_REPLAY_WINDOW_PACKETS);
        setting_engine.set_interface_filter(Box::new(|name: &str| {
            let keep = !is_virtual_interface(name);
            // Instrumentation: a one-liner per excluded interface so a log
            // (with our crate at DEBUG) confirms exactly which interfaces
            // the filter pruned — the direct check that the candidate
            // explosion is actually being trimmed on a given box.
            if !keep {
                debug!(
                    interface = name,
                    "ICE: excluding virtual interface from candidate gathering"
                );
            }
            keep
        }));
        // Drop link-local addresses (v6 `fe80::/10`, v4 `169.254/16`) from
        // gathering. They can't be bound without a scope/zone id, so the
        // agent's bind fails on every one — a dozen per gather on a typical
        // macOS box — flooding the log with `could not listen udp fe80::… :
        // Can't assign requested address` while producing zero usable
        // candidates. Returning `false` excludes the address; routable host
        // addresses (global v4/v6, RFC-1918, ULA `fc00::/7`) and the
        // STUN/TURN base addresses are all kept. Loopback is already
        // excluded upstream unless explicitly enabled.
        setting_engine.set_ip_filter(Box::new(|ip: std::net::IpAddr| !is_link_local_ip(&ip)));

        let api = APIBuilder::new()
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .with_setting_engine(setting_engine)
            .build();
        // One startup line. The excluded prefixes live in the structured
        // field for anyone who needs them; the message stays a clean
        // one-liner rather than dumping the whole array into the stream.
        info!(
            excluded = VIRTUAL_IFACE_PREFIXES.len(),
            "ICE interface filter active — Docker/virtual interfaces excluded from candidate gathering"
        );
        let media_lanes = resolve_media_lanes();
        // A malformed override must be LOUD: it silently resolves to the
        // 8-lane default, which on a slow single-core device silently restores
        // the exact 16-m-line connect churn the variable exists to prevent —
        // and because resolved == default, the override info-line below never
        // fires either. A typo in an init script would otherwise be invisible
        // until the device wedges.
        if let Ok(v) = std::env::var("MYOWNMESH_MEDIA_LANES") {
            if v.trim().parse::<usize>().is_err() {
                warn!(
                    value = %v,
                    default = MEDIA_LANES,
                    "MYOWNMESH_MEDIA_LANES is set but not a number — using the default lane count"
                );
            }
        }
        if media_lanes != MEDIA_LANES {
            info!(
                media_lanes,
                default = MEDIA_LANES,
                "media-lane pool overridden via MYOWNMESH_MEDIA_LANES"
            );
        }
        // Surface the resolved drain grace once at startup. It governs how
        // long a closed media lane stays re-openable onto its already-
        // negotiated track (the free-revive path) before the reaper removes
        // it — the difference between a console re-open that resumes silently
        // and one forced into a fresh renegotiation. Logging it means field
        // logs self-verify which grace a daemon is actually running, instead
        // of guessing whether the new binary is live. Traffic-neutral: a
        // draining lane sends no RTP; this only sets the reap deadline.
        info!(
            secs = LANE_DRAIN_GRACE.as_secs(),
            overridden = std::env::var("MYOWNMESH_LANE_DRAIN_SECS").is_ok(),
            "media-lane drain grace active"
        );
        Ok(Self {
            api: Arc::new(api),
            stream_routes,
            relay_only: std::env::var("MYOWNMESH_ICE_RELAY_ONLY").as_deref() == Ok("1"),
            media_lanes,
        })
    }

    /// Open a new [`PeerSession`] for the given peer with the
    /// supplied STUN/TURN configuration. The session immediately
    /// installs all webrtc callbacks; events flow out the returned
    /// receiver until the session is dropped.
    pub async fn open_peer(
        &self,
        role: Role,
        stun: &[crate::config::StunServer],
        turn: &[crate::config::TurnServer],
    ) -> Result<(PeerSession, mpsc::UnboundedReceiver<TransportEvent>)> {
        // Each ICE agent owns its TURN transports. A replacement peer must
        // never inherit the sockets or tasks of the previous generation.
        let mut streams = SessionStreams::new(self.stream_routes.clone());
        let turn = streams.rewrite(turn);
        let mut config = build_rtc_configuration(stun, &turn);
        if self.relay_only {
            config.ice_transport_policy =
                webrtc::peer_connection::policy::ice_transport_policy::RTCIceTransportPolicy::Relay;
        }
        let (mut session, events) = self.open_peer_with_config(role, config).await?;
        session.turn_streams = streams;
        Ok((session, events))
    }

    /// Lower-level entry point that takes an explicit
    /// `RTCConfiguration`. Tests can use this to short-circuit
    /// the user-config path.
    pub async fn open_peer_with_config(
        &self,
        role: Role,
        config: RTCConfiguration,
    ) -> Result<(PeerSession, mpsc::UnboundedReceiver<TransportEvent>)> {
        let pc = self
            .api
            .new_peer_connection(config)
            .await
            .map_err(|e| Error::Transport(format!("new_peer_connection: {e}")))?;
        let pc = Arc::new(pc);

        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let data_channel = Arc::new(Mutex::new(None::<Arc<RTCDataChannel>>));

        register_callbacks(&pc, &events_tx, &data_channel);

        // Media lanes are lifecycle-managed: only lane 0 exists at
        // setup (the original single lane, so pre-lifecycle peers
        // negotiate exactly what they always did), and lanes 1+ are
        // added on demand — an explicit open, or the first write to a
        // lane that doesn't exist yet — with an in-place renegotiation
        // carrying the new m-line. Slots are pre-sized to the device
        // ceiling so a lane index is stable for the session's life.
        let mut video_tracks: Vec<Option<LaneSlot>> = vec![None; self.media_lanes];
        let mut audio_tracks: Vec<Option<LaneSlot>> = vec![None; self.media_lanes];
        for lane in 0..PRE_PROVISIONED_LANES.min(self.media_lanes) {
            let video_track = make_media_track(LaneKind::Video, lane as u8);
            attach_track(&pc, &video_track).await?;
            video_tracks[lane] = Some(LaneSlot::Open(video_track));
            let audio_track = make_media_track(LaneKind::Audio, lane as u8);
            attach_track(&pc, &audio_track).await?;
            audio_tracks[lane] = Some(LaneSlot::Open(audio_track));
        }

        // Offerer creates the data channel synchronously so the
        // resulting SDP includes it. Answerer waits for the
        // `on_data_channel` callback that fires when the peer's
        // offer is applied.
        if role == Role::Offerer {
            let dc = pc
                .create_data_channel(
                    APP_DATA_CHANNEL_LABEL,
                    Some(RTCDataChannelInit {
                        ordered: Some(true),
                        ..Default::default()
                    }),
                )
                .await
                .map_err(|e| Error::Transport(format!("create_data_channel: {e}")))?;
            install_data_channel_handlers(dc.clone(), events_tx.clone());
            *data_channel.lock().await = Some(dc);
        }

        Ok((
            PeerSession {
                turn_streams: SessionStreams::new(self.stream_routes.clone()),
                pc,
                data_channel,
                local_ufrag: parking_lot::Mutex::new(None),
                hybrid: std::sync::OnceLock::new(),
                video_tracks: std::sync::Mutex::new(video_tracks),
                audio_tracks: std::sync::Mutex::new(audio_tracks),
                rtcp_receivers: parking_lot::Mutex::new(HashMap::new()),
                max_lanes: self.media_lanes,
                events_tx,
                role,
            },
            events_rx,
        ))
    }
}

/// Which media pool a lane belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaneKind {
    Video,
    Audio,
}

/// One lifecycle-managed lane slot's state. (`None` in the pool =
/// never opened / fully reaped.)
#[derive(Clone)]
enum LaneSlot {
    /// Negotiated (or negotiating) and writable.
    Open(Arc<TrackLocalStaticSample>),
    /// Closed by the app, track still attached: a reopen within
    /// [`LANE_DRAIN_GRACE`] revives it with zero SDP work; the reaper
    /// tears it down for real once the grace lapses.
    Draining {
        track: Arc<TrackLocalStaticSample>,
        since: Instant,
    },
}

/// Build the local track for one lane. The id carries the lane index
/// (`video-3`) — that's how the far side routes inbound samples.
fn make_media_track(kind: LaneKind, lane: u8) -> Arc<TrackLocalStaticSample> {
    let (mime, prefix) = match kind {
        LaneKind::Video => (MIME_TYPE_H264, "video"),
        LaneKind::Audio => (MIME_TYPE_OPUS, "audio"),
    };
    Arc::new(TrackLocalStaticSample::new(
        RTCRtpCodecCapability {
            mime_type: mime.to_owned(),
            ..Default::default()
        },
        format!("{prefix}-{lane}"),
        "myownmesh".to_string(),
    ))
}

/// Attach a local track to the connection and drain its sender's RTCP
/// so the interceptors (NACK responder, reports) actually run; the
/// drain task ends with the connection.
async fn attach_track(
    pc: &Arc<RTCPeerConnection>,
    track: &Arc<TrackLocalStaticSample>,
) -> Result<()> {
    let sender = pc
        .add_track(Arc::clone(track) as Arc<dyn TrackLocal + Send + Sync>)
        .await
        .map_err(|e| Error::Transport(format!("add_track ({}): {e}", track.id())))?;
    tokio::spawn(async move {
        let mut buf = vec![0u8; 1500];
        while sender.read(&mut buf).await.is_ok() {}
    });
    Ok(())
}

fn register_callbacks(
    pc: &Arc<RTCPeerConnection>,
    events_tx: &mpsc::UnboundedSender<TransportEvent>,
    data_channel: &Arc<Mutex<Option<Arc<RTCDataChannel>>>>,
) {
    // Local ICE candidate gathered — ship via signaling.
    {
        let tx = events_tx.clone();
        pc.on_ice_candidate(Box::new(move |cand| {
            let tx = tx.clone();
            Box::pin(async move {
                let msg = match cand {
                    Some(c) => match c.to_json() {
                        Ok(init) => Some(LocalIceCandidate {
                            candidate: init.candidate,
                            sdp_mid: init.sdp_mid,
                            sdp_mline_index: init.sdp_mline_index,
                            username_fragment: init.username_fragment,
                        }),
                        Err(e) => {
                            warn!("ice_candidate to_json: {e}");
                            return;
                        }
                    },
                    None => None,
                };
                let _ = tx.send(TransportEvent::LocalIceCandidate(msg));
            })
        }));
    }

    // ICE gathering generation changed. Keep this separate from the
    // candidate callback: a gather that cannot allocate even one socket
    // produces no `Some(candidate)` event, so only this boundary lets the
    // engine identify the empty generation reliably.
    {
        let tx = events_tx.clone();
        pc.on_ice_gathering_state_change(Box::new(move |state| {
            let tx = tx.clone();
            Box::pin(async move {
                let _ = tx.send(TransportEvent::IceGatheringStateChanged(state));
            })
        }));
    }

    // ICE connection state changed.
    {
        let tx = events_tx.clone();
        pc.on_ice_connection_state_change(Box::new(move |state| {
            let tx = tx.clone();
            Box::pin(async move {
                let _ = tx.send(TransportEvent::IceConnectionStateChanged(state));
            })
        }));
    }

    // PeerConnection state changed.
    {
        let tx = events_tx.clone();
        pc.on_peer_connection_state_change(Box::new(move |state| {
            let tx = tx.clone();
            Box::pin(async move {
                let _ = tx.send(TransportEvent::PeerConnectionStateChanged(state));
            })
        }));
    }

    // Answerer side: data channel arrives via callback.
    {
        let tx = events_tx.clone();
        let dc_slot = data_channel.clone();
        pc.on_data_channel(Box::new(move |dc| {
            let tx = tx.clone();
            let dc_slot = dc_slot.clone();
            Box::pin(async move {
                if dc.label() != APP_DATA_CHANNEL_LABEL {
                    trace!(label = dc.label(), "ignoring non-app data channel");
                    return;
                }
                install_data_channel_handlers(dc.clone(), tx);
                *dc_slot.lock().await = Some(dc);
            })
        }));
    }

    // A peer track lane went live — pump its RTP until the track
    // (i.e. the connection) ends: video into assembled access units,
    // audio straight through (one Opus frame per packet).
    {
        let tx = events_tx.clone();
        pc.on_track(Box::new(move |track, _receiver, _transceiver| {
            let tx = tx.clone();
            Box::pin(async move {
                match track.kind() {
                    RTPCodecType::Video => {
                        tokio::spawn(pump_video_track(track, tx));
                    }
                    RTPCodecType::Audio => {
                        tokio::spawn(pump_audio_track(track, tx));
                    }
                    kind => trace!(?kind, "ignoring unknown track kind"),
                }
            })
        }));
    }
}

/// Drain one remote audio track: every RTP packet carries exactly one
/// Opus frame (RFC 7587 — no fragmentation, no aggregation), so each
/// non-empty payload surfaces directly as [`TransportEvent::AudioSample`].
/// Ends when the track does (peer connection closed).
async fn pump_audio_track(track: Arc<TrackRemote>, tx: mpsc::UnboundedSender<TransportEvent>) {
    let lane = lane_of_track_id(&track.id());
    loop {
        let pkt = match track.read_rtp().await {
            Ok((pkt, _)) => pkt,
            Err(_) => break, // track ended with its connection
        };
        if pkt.payload.is_empty() {
            continue; // padding / probe
        }
        let sample = AudioSample {
            rtp_timestamp: pkt.header.timestamp,
            lane,
            data: pkt.payload.clone(),
        };
        if tx.send(TransportEvent::AudioSample(sample)).is_err() {
            break;
        }
    }
}

/// Drain one remote video track: depacketize H.264 RTP into access
/// units and surface each as [`TransportEvent::VideoSample`]. Ends
/// when the track does (peer connection closed).
async fn pump_video_track(track: Arc<TrackRemote>, tx: mpsc::UnboundedSender<TransportEvent>) {
    let lane = lane_of_track_id(&track.id());
    let mut assembler = H264AuAssembler::default();
    let mut sequence = 0u64;
    // Detailed logs only. One aggregate per five seconds, no packet dump or
    // extra polling task. Read await includes both network and scheduling time.
    let detailed = tracing::enabled!(target: "myownmesh_core::video_timing", tracing::Level::DEBUG);
    let mut window = Instant::now();
    let (mut packets, mut forward_skips, mut reordered, mut max_release) =
        (0u64, 0u64, 0u64, 0usize);
    let (mut max_read, mut max_handoff) = (Duration::ZERO, Duration::ZERO);
    let mut previous_seq: Option<u16> = None;
    loop {
        let read_started = detailed.then(Instant::now);
        let pkt = match track.read_rtp().await {
            Ok((pkt, _)) => pkt,
            Err(_) => break, // track ended with its connection
        };
        let arrived = read_started.map(|start| {
            let now = Instant::now();
            max_read = max_read.max(now.duration_since(start));
            packets += 1;
            let seq = pkt.header.sequence_number;
            if let Some(previous) = previous_seq {
                let advance = seq.wrapping_sub(previous) as i16;
                if advance > 1 {
                    forward_skips += (advance - 1) as u64;
                }
                if advance <= 0 {
                    reordered += 1;
                }
                if advance > 0 {
                    previous_seq = Some(seq);
                }
            } else {
                previous_seq = Some(seq);
            }
            now
        });
        match assembler.push_events(&pkt) {
            Ok(events) => {
                if detailed {
                    max_release = max_release.max(events.len());
                }
                for event in events {
                    sequence = sequence.wrapping_add(1);
                    if sequence == 0 {
                        sequence = 1;
                    }
                    let sent = match event {
                        H264AssemblyEvent::Sample(mut sample) => {
                            sample.lane = lane;
                            sample.sequence = sequence;
                            tx.send(TransportEvent::VideoSample(sample))
                        }
                        H264AssemblyEvent::Discontinuity {
                            rtp_timestamp,
                            diagnostic,
                        } => tx.send(TransportEvent::VideoDiscontinuity {
                            lane,
                            rtp_timestamp,
                            sequence,
                            diagnostic,
                        }),
                    };
                    if sent.is_err() {
                        return;
                    }
                    // A repaired hole can release a few already-complete access
                    // units at once. Give the engine/IPC/decoder tasks a chance
                    // to drain between them without adding a pacing delay.
                    tokio::task::yield_now().await;
                }
            }
            // A malformed packet (or one straddling a loss the NACK
            // retransmit didn't cover) costs the current unit only —
            // the stream re-syncs on the next timestamp, and the
            // sender's periodic IDR bounds any visible damage.
            Err(e) => trace!("video depacketize: {e}"),
        }
        if let Some(arrived) = arrived {
            let now = Instant::now();
            max_handoff = max_handoff.max(now.duration_since(arrived));
            if now.duration_since(window) >= Duration::from_secs(5) {
                debug!(target: "myownmesh_core::video_timing",
                    ssrc = track.ssrc(), lane, rtp_timestamp = pkt.header.timestamp,
                    rtp_sequence = pkt.header.sequence_number,
                    window_ms = now.duration_since(window).as_millis() as u64,
                    packets, forward_skips, reordered, max_release,
                    read_wait_max_ms = max_read.as_millis() as u64,
                    handoff_max_ms = max_handoff.as_millis() as u64,
                    pending_samples = assembler.pending.len(),
                    "video RTP receive timing");
                window = now;
                (packets, forward_skips, reordered, max_release) = (0, 0, 0, 0);
                (max_read, max_handoff) = (Duration::ZERO, Duration::ZERO);
            }
        }
    }
}

/// Reassembles H.264 access units from RTP, loss- and reorder-aware:
/// payloads collect per RTP timestamp keyed by *unwrapped sequence
/// number*, and a unit is emitted only when the chain from its first
/// packet to its marker packet is **contiguous** — so a packet lost
/// mid-unit can never splice the survivors into a corrupt unit that
/// reaches a decoder (the bug shape: at streaming bitrates a keyframe
/// spans hundreds of packets, and one hole per keyframe means a decode
/// error every time). A hole simply waits — the NACK interceptor's
/// retransmit fills it out of order and the unit still emits. Newer access
/// units wait behind a hole for a short, bounded recovery window: the next
/// frame commonly arrives before a NACK can make one network round trip.
/// When recovery fails, one discontinuity is surfaced before complete units
/// resume; the consumer chooses key-reset versus gradual recovery. Late
/// retransmits of an abandoned unit cannot clobber the live stream.
/// Depacketization runs per-unit in sequence order, so FU-A fragment state
/// never straddles a loss.
#[derive(Default)]
struct H264AuAssembler {
    /// Access units in RTP timestamp order. Only the front may emit; newer
    /// complete units remain here while a missing reference is recoverable.
    pending: std::collections::VecDeque<PendingH264Au>,
    /// Unwrapped seq of the last *emitted* unit's marker — the next unit
    /// must start at exactly +1, which is what makes the contiguity
    /// check exact. `None` after an abandoned unit (the anchor is lost);
    /// the next unit then re-anchors on a payload that *starts* an AU.
    prev_end: Option<i64>,
    /// Sequence unwrapper state: (last raw seq, its unwrapped value).
    last_seq: Option<(u16, i64)>,
    /// Newest RTP timestamp admitted. Unknown older timestamps are stale
    /// retransmits for units that have already emitted or been abandoned.
    newest_timestamp: Option<u32>,
    /// Coalesces consecutive damaged units until one complete AU is emitted.
    /// Recovery policy belongs to the consumer, not the RTP transport.
    gap_open: bool,
}

struct PendingH264Au {
    timestamp: u32,
    parts: std::collections::BTreeMap<i64, Bytes>,
    marker_seq: Option<i64>,
    /// Starts only once a hole is observable (marker/newer timestamp), so a
    /// large access unit does not spend its recovery budget while arriving.
    blocked_since: Option<Instant>,
    overflowed: bool,
}

enum H264AssemblyEvent {
    Sample(VideoSample),
    Discontinuity {
        rtp_timestamp: u32,
        diagnostic: VideoRecoveryDiagnostic,
    },
}

/// More packets than any sane unit (a 40 Mbps keyframe is ~400): a unit
/// this size means the stream is wedged — drop it rather than balloon.
const MAX_AU_PARTS: usize = 2048;
/// Count encoded-picture timestamps, not marker-delimited paced samples.
/// One picture can contain many samples; counting those used to cancel the
/// retransmit grace after only a few milliseconds. Packet and time bounds
/// below remain independent. Cooperative downstream handoffs drain releases;
/// their queue capacities must not define the RTP repair window.
const MAX_PENDING_FRAMES: usize = 15;
/// Maximum distinct picture timestamps released by one receive repair pass:
/// the pending window plus the arriving picture that closes/overflows it.
/// Local handoffs must accommodate this existing burst without manufacturing
/// new loss merely because their socket writer has not been scheduled yet.
pub const VIDEO_RECEIVE_REPAIR_MAX_FRAMES: usize = MAX_PENDING_FRAMES + 1;
/// Aggregate per-track memory guard (roughly 5 MiB at normal RTP MTUs).
const MAX_PENDING_PARTS: usize = 4096;
/// Long enough for several NACK attempts plus the measured 55 ms live-path
/// RTT, while still bounding visible recovery latency on genuinely lost
/// packets.
const RETRANSMIT_GRACE: Duration = Duration::from_millis(150);

impl H264AuAssembler {
    fn push_events(&mut self, pkt: &webrtc::rtp::packet::Packet) -> Result<Vec<H264AssemblyEvent>> {
        self.push_at(pkt, Instant::now())
    }

    /// Keep focused assembler tests terse while production drains every event.
    #[cfg(test)]
    fn push(&mut self, pkt: &webrtc::rtp::packet::Packet) -> Result<Option<VideoSample>> {
        Ok(self
            .push_events(pkt)?
            .into_iter()
            .find_map(|event| match event {
                H264AssemblyEvent::Sample(sample) => Some(sample),
                H264AssemblyEvent::Discontinuity { .. } => None,
            }))
    }

    fn push_at(
        &mut self,
        pkt: &webrtc::rtp::packet::Packet,
        now: Instant,
    ) -> Result<Vec<H264AssemblyEvent>> {
        if pkt.payload.is_empty() {
            return self.collect_ready(now); // padding / probe still advances expiry
        }
        let seq = self.unwrap_seq(pkt.header.sequence_number);
        let ts = pkt.header.timestamp;
        let pos = if let Some(pos) = self.pending_position(ts, seq) {
            pos
        } else {
            let mut insert_at = self.pending.len();
            let mut blocked_since = None;
            if let Some(newest) = self.newest_timestamp {
                if ts == newest {
                    // A TrackLocal sample owns one RTP marker, but paced
                    // callers may deliberately write several samples at the
                    // same timestamp. Once the preceding sample emitted, a
                    // higher sequence number starts the next one. A late
                    // retransmit from an already-emitted sample is at or
                    // behind `prev_end` and remains stale.
                    if self.prev_end.is_none_or(|end| seq <= end) {
                        return self.collect_ready(now);
                    }
                } else if !newer_rtp_ts(ts, newest) {
                    // A whole picture can arrive after a newer timestamp:
                    // none of its packets need have created a pending entry
                    // yet. Admit it only into an unretired sequence hole,
                    // bounded by the already-observed neighboring pictures.
                    // Timestamp age alone is not evidence of a stale repair.
                    let Some(end) = self.prev_end else {
                        return self.collect_ready(now);
                    };
                    let Some(next) = self
                        .pending
                        .iter()
                        .position(|au| newer_rtp_ts(au.timestamp, ts))
                    else {
                        return self.collect_ready(now);
                    };
                    let right = &self.pending[next];
                    let left = next.checked_sub(1).map(|index| &self.pending[index]);
                    if seq <= end
                        || right
                            .parts
                            .first_key_value()
                            .is_none_or(|(&first, _)| seq >= first)
                        || left.is_some_and(|au| {
                            (ts != au.timestamp && !newer_rtp_ts(ts, au.timestamp))
                                || au
                                    .parts
                                    .last_key_value()
                                    .is_some_and(|(&last, _)| seq <= last)
                        })
                    {
                        return self.collect_ready(now);
                    }
                    insert_at = next;
                    // The left neighbor may be an earlier paced sample of
                    // this same picture. Its marker/sequence bound, not strict
                    // timestamp advancement, proves this sample is unretired.
                    // The newer picture exposed this hole already. Inserting
                    // its delayed predecessor must not restart repair grace.
                    blocked_since = right.blocked_since.or(Some(now));
                }
            }
            if self
                .newest_timestamp
                .is_none_or(|newest| newer_rtp_ts(ts, newest))
            {
                self.newest_timestamp = Some(ts);
            }
            self.pending.insert(
                insert_at,
                PendingH264Au {
                    timestamp: ts,
                    parts: std::collections::BTreeMap::new(),
                    marker_seq: None,
                    blocked_since,
                    overflowed: false,
                },
            );
            insert_at
        };

        let mut split_tail = None;
        {
            let au = &mut self.pending[pos];
            if !au.parts.contains_key(&seq) {
                if au.parts.len() >= MAX_AU_PARTS {
                    au.overflowed = true;
                } else {
                    au.parts.insert(seq, pkt.payload.clone());
                }
            }
            if pkt.header.marker {
                // Several TrackLocal samples may deliberately share one RTP
                // timestamp (AllMyStuff's paced-video fragments do). If a
                // packet in sample A is missing, packets from sample B can
                // arrive before A's marker/retransmit. Preserve the marker as
                // a hard sample boundary and move already-seen later packets
                // into their own pending unit instead of permanently merging
                // A and B when the hole is repaired.
                let previous_marker = au.marker_seq;
                au.marker_seq = Some(seq);
                let tail = au.parts.split_off(&seq.saturating_add(1));
                if !tail.is_empty() {
                    split_tail = Some(PendingH264Au {
                        timestamp: ts,
                        parts: tail,
                        marker_seq: previous_marker.filter(|end| *end > seq),
                        // The later marker already exposed this hole before
                        // its earlier boundary arrived. Splitting must not
                        // restart the existing packet-repair grace.
                        blocked_since: au.blocked_since,
                        overflowed: false,
                    });
                }
            }
        }
        if let Some(tail) = split_tail {
            self.pending.insert(pos + 1, tail);
        }
        self.collect_ready(now)
    }

    /// Locate the marker-delimited TrackLocal sample that owns `seq`.
    /// Timestamp alone is insufficient because paced callers intentionally
    /// write multiple samples at duration zero. Marker sequence numbers make
    /// those samples unambiguous even while an earlier packet awaits NACK.
    fn pending_position(&self, timestamp: u32, seq: i64) -> Option<usize> {
        let mut lower = self.prev_end;
        for (pos, au) in self.pending.iter().enumerate() {
            if au.timestamp != timestamp {
                continue;
            }
            let above_lower = lower.is_none_or(|end| seq > end);
            let below_upper = au.marker_seq.is_none_or(|end| seq <= end);
            if above_lower && below_upper {
                return Some(pos);
            }
            if let Some(end) = au.marker_seq {
                lower = Some(end);
            }
        }
        None
    }

    fn collect_ready(&mut self, now: Instant) -> Result<Vec<H264AssemblyEvent>> {
        let mut events = Vec::new();
        // Start each observable hole's clock when its marker or a later
        // sample arrives, even behind another hole. Starting only at the head
        // charged another full grace per damaged slice in a bunched frame.
        let pending_len = self.pending.len();
        for (index, au) in self.pending.iter_mut().enumerate() {
            if au.marker_seq.is_some() || index + 1 < pending_len {
                au.blocked_since.get_or_insert(now);
            }
        }
        loop {
            let total_parts: usize = self.pending.iter().map(|au| au.parts.len()).sum();
            // Pending samples are timestamp-ordered and equal timestamps are
            // contiguous, including reordered markers split by push_at.
            let mut previous_timestamp = None;
            let mut pending_frames = 0;
            for au in &self.pending {
                if previous_timestamp != Some(au.timestamp) {
                    pending_frames += 1;
                    previous_timestamp = Some(au.timestamp);
                }
            }
            let mut abandon_reason = if self.pending.front().is_some_and(|au| au.overflowed) {
                Some("sample_packet_limit")
            } else if total_parts > MAX_PENDING_PARTS {
                Some("pending_packet_limit")
            } else if pending_frames > MAX_PENDING_FRAMES {
                Some("pending_frame_limit")
            } else {
                None
            };

            let complete = match self.pending.front() {
                Some(au) if !au.overflowed => match self.depacketize_if_complete(au) {
                    Ok(complete) => complete,
                    Err(e) => {
                        // A syntactically complete but invalid AU is just as
                        // unsafe as a packet hole. Consume it through the same
                        // single discontinuity/key fence instead of retrying
                        // the same bad bytes on every subsequent packet.
                        trace!("video depacketize: {e}");
                        abandon_reason = Some("invalid_payload");
                        None
                    }
                },
                Some(_) => None,
                None => break,
            };
            if let Some((sample, end)) = complete {
                self.pending.pop_front();
                self.prev_end = Some(end);
                self.gap_open = false;
                events.push(H264AssemblyEvent::Sample(sample));
                continue;
            }

            let observable_hole = self
                .pending
                .front()
                .is_some_and(|au| au.marker_seq.is_some())
                || self.pending.len() > 1;
            if observable_hole {
                let front = self.pending.front_mut().expect("front checked above");
                let blocked_since = front.blocked_since.get_or_insert(now);
                if abandon_reason.is_none() && now.duration_since(*blocked_since) < RETRANSMIT_GRACE
                {
                    break;
                }
            } else if abandon_reason.is_none() {
                break;
            }

            let pending_samples = self.pending.len();
            let abandoned = self.pending.pop_front().expect("front checked above");
            // A received marker still provides the exact anchor for the next
            // AU. Without it, the next AU must prove that its first payload
            // really starts an access unit before it can re-anchor.
            self.prev_end = abandoned.marker_seq;
            if !self.gap_open {
                self.gap_open = true;
                events.push(H264AssemblyEvent::Discontinuity {
                    rtp_timestamp: abandoned.timestamp,
                    diagnostic: VideoRecoveryDiagnostic {
                        observed_at: now,
                        reason: abandon_reason.unwrap_or("retransmit_deadline"),
                        pending_samples,
                        pending_frames,
                        pending_packets: total_parts,
                        blocked_ms: abandoned
                            .blocked_since
                            .map_or(0, |at| now.duration_since(at).as_millis() as u64),
                    },
                });
            }
        }
        Ok(events)
    }

    /// Depacketize the front unit only when its exact sequence chain is whole.
    fn depacketize_if_complete(&self, au: &PendingH264Au) -> Result<Option<(VideoSample, i64)>> {
        let Some(end) = au.marker_seq else {
            return Ok(None);
        };
        let start = match self.prev_end {
            Some(prev) => prev + 1,
            None => {
                // No anchor (stream start, or the previous unit was
                // abandoned): accept the lowest packet we hold only if it
                // plausibly *begins* a unit — a mid-unit join waits for
                // the next one instead of emitting a headless tail.
                let Some((&lo, first)) = au.parts.iter().next() else {
                    return Ok(None);
                };
                if !payload_starts_au(first) {
                    return Ok(None);
                }
                lo
            }
        };
        if end < start {
            return Ok(None); // a stale marker from before the anchor
        }
        let need = (end - start + 1) as usize;
        if au.parts.range(start..=end).count() < need {
            return Ok(None); // a hole — wait for the retransmit
        }
        // Complete: depacketize in sequence order with fresh FU state.
        use webrtc::rtp::packetizer::Depacketizer;
        let mut depacketizer = webrtc::rtp::codecs::h264::H264Packet::default();
        let mut data = Vec::new();
        let mut failed = None;
        for (_, payload) in au.parts.range(start..=end) {
            match depacketizer.depacketize(payload) {
                Ok(part) => data.extend_from_slice(&part),
                Err(e) => {
                    failed = Some(format!("h264 depacketize: {e}"));
                    break;
                }
            }
        }
        if let Some(e) = failed {
            return Err(Error::Transport(e));
        }
        if data.is_empty() {
            return Ok(None);
        }
        let data = Bytes::from(data);
        Ok(Some((
            VideoSample {
                rtp_timestamp: au.timestamp,
                key: au_has_idr(&data),
                // The pump that owns the track stamps the real lane; the
                // assembler is lane-agnostic.
                lane: 0,
                sequence: 0,
                data,
            },
            end,
        )))
    }

    /// Map a raw 16-bit RTP sequence number onto an unbounded line, so
    /// ordering survives wraparound. The anchor only advances forward;
    /// older arrivals (retransmits) resolve to their original position.
    fn unwrap_seq(&mut self, raw: u16) -> i64 {
        match self.last_seq {
            None => {
                let unwrapped = i64::from(raw);
                self.last_seq = Some((raw, unwrapped));
                unwrapped
            }
            Some((last_raw, last_unwrapped)) => {
                let delta = i64::from(raw.wrapping_sub(last_raw) as i16);
                let unwrapped = last_unwrapped + delta;
                if delta > 0 {
                    self.last_seq = Some((raw, unwrapped));
                }
                unwrapped
            }
        }
    }
}

/// RTP timestamp `a` is newer than `b` (mod 2³², shortest distance).
fn newer_rtp_ts(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < u32::MAX / 2
}

/// Whether an RTP payload can be the *first* packet of an access unit:
/// a single NAL (types 1–23), a STAP-A aggregate (24), or a fragment
/// with its start bit set (FU-A/FU-B, 28/29). Mid-unit fragments fail.
fn payload_starts_au(payload: &Bytes) -> bool {
    let Some(&b0) = payload.first() else {
        return false;
    };
    match b0 & 0x1F {
        1..=23 => true,
        24 => true,
        28 | 29 => payload.get(1).is_some_and(|b1| b1 & 0x80 != 0),
        _ => false,
    }
}

/// Whether an Annex-B access unit contains an IDR slice (NAL type 5)
/// — a safe decoder entry point. (SPS/PPS ride along with IDRs but
/// don't make a frame decodable by themselves.)
fn au_has_idr(data: &[u8]) -> bool {
    annexb_nal_types(data).any(|t| t == 5)
}

/// Iterate the NAL unit types of an Annex-B stream (both 3- and
/// 4-byte start codes).
fn annexb_nal_types(data: &[u8]) -> impl Iterator<Item = u8> + '_ {
    let mut i = 0usize;
    std::iter::from_fn(move || {
        while i + 3 <= data.len() {
            if data[i] == 0 && data[i + 1] == 0 {
                if data[i + 2] == 1 {
                    if i + 3 < data.len() {
                        let t = data[i + 3] & 0x1F;
                        i += 4;
                        return Some(t);
                    }
                    i += 3;
                    continue;
                }
                if i + 4 <= data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                    if i + 4 < data.len() {
                        let t = data[i + 4] & 0x1F;
                        i += 5;
                        return Some(t);
                    }
                    i += 4;
                    continue;
                }
            }
            i += 1;
        }
        None
    })
}

fn install_data_channel_handlers(
    dc: Arc<RTCDataChannel>,
    tx: mpsc::UnboundedSender<TransportEvent>,
) {
    {
        let tx = tx.clone();
        dc.on_open(Box::new(move || {
            let tx = tx.clone();
            Box::pin(async move {
                let _ = tx.send(TransportEvent::DataChannelOpen);
            })
        }));
    }
    {
        let tx = tx.clone();
        dc.on_close(Box::new(move || {
            let tx = tx.clone();
            Box::pin(async move {
                let _ = tx.send(TransportEvent::DataChannelClosed);
            })
        }));
    }
    {
        let tx = tx.clone();
        dc.on_message(Box::new(move |msg: DataChannelMessage| {
            let tx = tx.clone();
            Box::pin(async move {
                let _ = tx.send(TransportEvent::Message(msg.data));
            })
        }));
    }
    {
        let tx = tx.clone();
        dc.on_error(Box::new(move |err| {
            let tx = tx.clone();
            Box::pin(async move {
                warn!("data channel error: {err}");
                let _ = tx.send(TransportEvent::DataChannelClosed);
            })
        }));
    }
}

/// True if `ip` is a private / local-scope address — RFC1918 v4
/// (`10/8`, `172.16/12`, `192.168/16`), v4 link-local (`169.254/16`),
/// v6 unique-local (`fc00::/7`), or v6 link-local (`fe80::/10`).
/// Carrier-grade NAT space (`100.64/10`) is deliberately excluded: it's
/// reachable only via the carrier, not a LAN. Used to classify a
/// connected ICE pair as a direct local link from its endpoint address
/// rather than trusting the ICE candidate type alone — a peer-reflexive
/// candidate on a `192.168.x.x` address is still the LAN.
fn is_private_lan_ip(ip: &str) -> bool {
    use std::net::IpAddr;
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_private() || v4.is_link_local(),
        Ok(IpAddr::V6(v6)) => {
            let seg = v6.segments();
            // fc00::/7 (unique-local) or fe80::/10 (link-local).
            (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

/// True for v4 link-local (`169.254/16`) or v6 link-local (`fe80::/10`)
/// addresses. These can't be bound for ICE gathering without a
/// scope/zone id, so the agent's bind fails on every one; we filter them
/// out of gathering up front (see the `set_ip_filter` call in
/// [`Transport::new`]) instead of letting each fail and log. Unlike
/// [`is_private_lan_ip`], unique-local (`fc00::/7`) is deliberately *not*
/// matched — ULAs are bindable, routable on the local network, and make
/// perfectly good host candidates.
pub(crate) fn is_link_local_ip(ip: &std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        // fe80::/10 — the first 10 bits are 1111 1110 10.
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Render an ICE candidate as a compact `kind net addr:port` string
/// for the connectivity-check snapshot — e.g. `host udp4
/// 192.168.1.50:54321`. Keeps the log line readable while still
/// showing the exact address so the user can spot a wrong subnet, a
/// link-local IPv6 that won't route, or a srflx that resolved to an
/// unexpected public IP.
fn fmt_candidate(
    t: webrtc::ice::candidate::CandidateType,
    net: webrtc::ice::network_type::NetworkType,
    ip: &str,
    port: u16,
) -> String {
    use webrtc::ice::candidate::CandidateType;
    let kind = match t {
        CandidateType::Host => "host",
        CandidateType::ServerReflexive => "srflx",
        CandidateType::PeerReflexive => "prflx",
        CandidateType::Relay => "relay",
        CandidateType::Unspecified => "?",
    };
    format!("{kind} {net} {ip}:{port}")
}

/// Lower-case wire name for a candidate-pair check state, matching the
/// strings [`super::diag::IceCheckSnapshot`] compares against.
fn pair_state_str(s: webrtc::ice::candidate::CandidatePairState) -> String {
    use webrtc::ice::candidate::CandidatePairState as S;
    match s {
        S::Waiting => "waiting",
        S::InProgress => "in-progress",
        S::Failed => "failed",
        S::Succeeded => "succeeded",
        S::Unspecified => "unspecified",
    }
    .to_string()
}

/// One peer's WebRTC session — peer connection, application data
/// channel, the provisioned pool of video + audio track lanes (see
/// [`MEDIA_LANES`]), and transport-level event sink.
/// Extract the DTLS fingerprint (`a=fingerprint:<hash> <value>`) from an SDP
/// blob, lowercased for stable comparison. Returns the first one found —
/// session-level or the first media section; for our single-bundle sessions
/// they're identical. Used to tell a peer's in-place ICE restart (same
/// fingerprint) from a full rebuild (new fingerprint) on the answerer side.
pub(crate) fn sdp_fingerprint(sdp: &str) -> Option<String> {
    sdp.lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("a=fingerprint:"))
        .map(|v| v.trim().to_ascii_lowercase())
}

/// Every remote ICE username fragment advertised by an SDP. Bundle sessions
/// normally repeat one value, but collecting all media sections avoids assuming
/// that every peer presents the exact SDP shape we generate.
pub(crate) fn sdp_ice_ufrags(sdp: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in sdp.lines().map(str::trim) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("a=ice-ufrag") {
            let value = value.trim();
            if !value.is_empty() && !out.iter().any(|known| known == value) {
                out.push(value.to_string());
            }
        }
    }
    out
}

/// Candidate generation marker. Modern signaling carries it in the structured
/// field; some stacks only append the optional `ufrag <value>` extension to the
/// candidate line, so recognize both representations.
pub(crate) fn candidate_ufrag(candidate: &LocalIceCandidate) -> Option<&str> {
    if let Some(value) = candidate
        .username_fragment
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Some(value);
    }
    let mut tokens = candidate.candidate.split_ascii_whitespace();
    while let Some(token) = tokens.next() {
        if token.eq_ignore_ascii_case("ufrag") {
            return tokens.next().filter(|value| !value.is_empty());
        }
    }
    None
}

pub(crate) fn candidate_matches_ufrags(
    candidate: &LocalIceCandidate,
    active_ufrags: &[String],
) -> bool {
    active_ufrags.is_empty()
        || candidate_ufrag(candidate)
            .map(|candidate_ufrag| active_ufrags.iter().any(|active| active == candidate_ufrag))
            .unwrap_or(true)
}

pub struct PeerSession {
    turn_streams: SessionStreams,
    pc: Arc<RTCPeerConnection>,
    data_channel: Arc<Mutex<Option<Arc<RTCDataChannel>>>>,
    // webrtc-rs omits username_fragment from trickled candidates. Keep
    // the generation of our bundled local description for signaling.
    local_ufrag: parking_lot::Mutex<Option<String>>,
    // Taking the TLS state through a send makes cancellation fail closed.
    // Reusing it after losing a queued record would desynchronize TLS.
    hybrid: std::sync::OnceLock<Mutex<Option<super::hybrid::HybridChannel>>>,
    /// Lifecycle-managed lane slots, index = lane id. `None` = lane
    /// never opened (or fully reaped); see [`LaneSlot`] for the
    /// open/draining split. Slot count is fixed at
    /// [`PeerSession::max_lanes`] so ids stay stable; a std Mutex
    /// because holders only clone the Arc out (never held across an
    /// await).
    video_tracks: std::sync::Mutex<Vec<Option<LaneSlot>>>,
    audio_tracks: std::sync::Mutex<Vec<Option<LaneSlot>>>,
    rtcp_receivers: parking_lot::Mutex<HashMap<usize, tokio::task::AbortHandle>>,
    /// Device lane ceiling (see [`resolve_media_lanes`]).
    max_lanes: usize,
    events_tx: mpsc::UnboundedSender<TransportEvent>,
    role: Role,
}

/// A TLS record consumes a sequence number before SCTP accepts it. Losing
/// such a write (including future cancellation) invalidates this session.
/// Reuse the epoch-tagged DataChannelClosed path for recovery and replay.
struct PendingTlsWrite<'a> {
    events: &'a mpsc::UnboundedSender<TransportEvent>,
    slot: &'a mut Option<super::hybrid::HybridChannel>,
    channel: Option<super::hybrid::HybridChannel>,
}

impl<'a> PendingTlsWrite<'a> {
    fn start(
        events: &'a mpsc::UnboundedSender<TransportEvent>,
        slot: &'a mut Option<super::hybrid::HybridChannel>,
    ) -> Result<Self> {
        let channel = slot
            .take()
            .ok_or_else(|| Error::Transport("hybrid channel closed".into()))?;
        Ok(Self {
            events,
            slot,
            channel: Some(channel),
        })
    }

    fn commit(mut self) {
        *self.slot = self.channel.take();
    }
}

impl Drop for PendingTlsWrite<'_> {
    fn drop(&mut self) {
        if self.channel.is_some() {
            let _ = self.events.send(TransportEvent::DataChannelClosed);
        }
    }
}

impl PeerSession {
    fn remember_local_generation(&self, sdp: &str) {
        let mut ufrags = sdp_ice_ufrags(sdp);
        *self.local_ufrag.lock() = if ufrags.len() == 1 {
            ufrags.pop()
        } else {
            None
        };
    }

    pub(crate) fn tag_local_candidate(&self, candidate: &mut LocalIceCandidate) {
        if candidate_ufrag(candidate).is_none() {
            candidate.username_fragment = self.local_ufrag.lock().clone();
        }
    }

    pub fn role(&self) -> Role {
        self.role
    }

    /// True once the data channel is established on this side
    /// (open and `on_open` fired).
    pub async fn has_data_channel(&self) -> bool {
        self.data_channel.lock().await.is_some()
    }

    /// Build an offer SDP. Offerer-only (answerer never calls this).
    ///
    /// The stage logs exist because this pair is the engine's
    /// inline-on-the-driver excursion into webrtc-rs: it wedges on the NanoKVM
    /// with nothing inside logging, so knowing *which* stage stopped is what
    /// turns an invisible freeze into a diagnosis.
    ///
    /// They were INFO on the premise that they "fire once per connect attempt —
    /// negligible in a healthy log". That premise is what broke: an unhealthy
    /// mesh renegotiates constantly, and at ~12 lines per peer per attempt
    /// across 20+ peers this became the single largest contributor to a
    /// multi-gigabyte syslog. Precisely when the daemon is sickest, its logs
    /// grow fastest — and the disk that fills takes the diagnosis with it.
    ///
    /// So they are DEBUG now, and the field workflow is unchanged in substance:
    /// `MYOWNMESH_LOG_EXTRA=myownmesh_core=debug` (what `just serve-trace`
    /// already sets) brings every one of them back verbatim.
    pub async fn create_offer(&self) -> Result<RTCSessionDescription> {
        debug!("create_offer: building SDP (pc.create_offer)");
        let offer = self
            .pc
            .create_offer(None)
            .await
            .map_err(|e| Error::Transport(format!("create_offer: {e}")))?;
        debug!(
            sdp_bytes = offer.sdp.len(),
            "create_offer: applying local description (starts ICE gathering)"
        );
        self.pc
            .set_local_description(offer.clone())
            .await
            .map_err(|e| Error::Transport(format!("set_local_description (offer): {e}")))?;
        self.remember_local_generation(&offer.sdp);
        debug!("create_offer: local description applied");
        Ok(offer)
    }

    /// Apply the remote SDP. Both sides call this — offerer with
    /// the answer they got back, answerer with the offer they
    /// received first. Stage-logged like create_offer: the answer path runs
    /// the same inline-on-the-driver webrtc-rs machinery (and processes the
    /// REMOTE side's media sections regardless of our own lane count), so it
    /// is equally capable of freezing the engine invisibly.
    pub async fn set_remote_description(&self, desc: RTCSessionDescription) -> Result<()> {
        let is_answer = desc.sdp_type == RTCSdpType::Answer;
        debug!(
            sdp_type = %desc.sdp_type,
            sdp_bytes = desc.sdp.len(),
            "set_remote_description: applying remote SDP"
        );
        self.pc
            .set_remote_description(desc)
            .await
            .map_err(|e| Error::Transport(format!("set_remote_description: {e}")))?;
        if is_answer {
            self.drain_receiver_rtcp().await;
        }
        Ok(())
    }

    /// Receiver-side sender reports use a separate SRTCP stream from the
    /// feedback drained by `attach_track`. Start as soon as SDP negotiates an
    /// inbound track: a quiet track can receive reports before its first RTP
    /// packet, so waiting for `on_track` can leave the queue unread.
    async fn drain_receiver_rtcp(&self) {
        for transceiver in self.pc.get_transceivers().await {
            if !transceiver.current_direction().has_recv() {
                continue;
            }
            let receiver = transceiver.receiver().await;
            let id = Arc::as_ptr(&receiver) as usize;
            let mut drains = self.rtcp_receivers.lock();
            drains.retain(|_, task| !task.is_finished());
            drains.entry(id).or_insert_with(|| {
                tokio::spawn(async move {
                    // Match the SRTCP session's receive buffer so a compound
                    // report can be read in one operation by the interceptors.
                    let mut buf = vec![0; 8192];
                    // webrtc-rs marks the receiver Started before it binds
                    // the track's RTCP reader. Allow that setup to complete.
                    let mut startup_retries = 40;
                    loop {
                        match receiver.read(&mut buf).await {
                            Ok(_) => startup_retries = 0,
                            Err(
                                webrtc::Error::ErrExistingTrack
                                | webrtc::Error::ErrInterceptorNotBind,
                            ) if startup_retries > 0 => {
                                startup_retries -= 1;
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                            Err(_) => break,
                        }
                    }
                })
                .abort_handle()
            });
        }
    }

    /// Current local SDP populated with the candidates already gathered by
    /// the ICE agent. Replaying this does not change the ICE generation.
    pub(crate) async fn local_sdp(&self, kind: RTCSdpType) -> Option<String> {
        self.pc
            .local_description()
            .await
            .filter(|desc| desc.sdp_type == kind)
            .map(|desc| desc.sdp)
    }

    /// Resend the answer to an already applied offer and accept any ICE
    /// candidates that were gathered after the first transmission.
    pub(crate) async fn answer_replayed_offer(
        &self,
        sdp: &str,
        max_candidates: usize,
    ) -> Option<String> {
        let answer = self.local_sdp(RTCSdpType::Answer).await?;
        let remote = self.pc.remote_description().await?;
        let active_ufrags = sdp_ice_ufrags(&remote.sdp);
        if remote.sdp_type != RTCSdpType::Offer
            || sdp_fingerprint(sdp) != sdp_fingerprint(&remote.sdp)
            || sdp_ice_ufrags(sdp) != active_ufrags
        {
            return None;
        }
        for candidate in sdp
            .lines()
            .map(str::trim)
            .filter_map(|line| line.strip_prefix("a=candidate:"))
            .take(max_candidates)
        {
            let candidate = LocalIceCandidate {
                candidate: candidate.to_string(),
                sdp_mid: None,
                sdp_mline_index: None,
                username_fragment: None,
            };
            if candidate_matches_ufrags(&candidate, &active_ufrags) {
                if let Err(error) = self.add_ice_candidate(candidate).await {
                    debug!(%error, "candidate on replayed offer could not be applied");
                }
            }
        }
        Some(answer)
    }

    /// DTLS fingerprint of the currently-applied remote description, if any.
    /// A *restart* offer keeps this fingerprint (same peer connection, new ICE
    /// ufrag); a *rebuild* offer carries a new one (the peer tore its PC down
    /// and built fresh). The answerer compares the incoming offer's fingerprint
    /// to this to decide between renegotiating in place and dropping for a
    /// clean rebuild — applying a rebuild offer onto the stale PC deadlocks
    /// (it lands on a corpse and no candidates ever flow). `None` before any
    /// remote description is set.
    pub async fn remote_fingerprint(&self) -> Option<String> {
        sdp_fingerprint(&self.pc.remote_description().await?.sdp)
    }

    /// A new ICE ufrag alone is an in-place restart. Only a change between
    /// two known DTLS fingerprints signals a new remote peer connection.
    pub(crate) async fn remote_rebuilt(&self, sdp: &str) -> bool {
        self.remote_fingerprint()
            .await
            .zip(sdp_fingerprint(sdp))
            .is_some_and(|(previous, incoming)| previous != incoming)
    }

    pub async fn remote_ice_ufrags(&self) -> Vec<String> {
        self.pc
            .remote_description()
            .await
            .map(|desc| sdp_ice_ufrags(&desc.sdp))
            .unwrap_or_default()
    }

    /// DTLS fingerprint of our *local* description — the fingerprint of the
    /// certificate THIS side presents on the DTLS channel. WebRTC verifies a
    /// peer's presented certificate against the `a=fingerprint:` in the SDP it
    /// received, so on an un-intercepted channel a peer's
    /// [`Self::remote_fingerprint`] equals its counterpart's
    /// `local_fingerprint`. The auth handshake folds this value into the signed
    /// ed25519 payload (see [`crate::signing::handshake_payload`]) so a
    /// signaling-path man-in-the-middle — which must present its own
    /// certificate on each leg it terminates — is detected: the victim's
    /// observed remote fingerprint no longer matches the one the real peer
    /// signed. `None` before the local description is set.
    pub async fn local_fingerprint(&self) -> Option<String> {
        sdp_fingerprint(&self.pc.local_description().await?.sdp)
    }

    /// True when the peer connection is awaiting a remote Answer — i.e. we
    /// have a local offer outstanding (`have-local-offer`). An Answer that
    /// arrives in any other state is stale (a duplicate from relay redundancy,
    /// or the answer to an offer we've since superseded); applying it throws
    /// webrtc-rs's "invalid proposed signaling state transition from stable"
    /// error and wedges the negotiation, so the engine drops it instead.
    pub fn awaiting_answer(&self) -> bool {
        self.pc.signaling_state() == RTCSignalingState::HaveLocalOffer
    }

    /// Build an answer SDP. Answerer-only; call after
    /// [`Self::set_remote_description`]. Stage-logged like create_offer —
    /// same inline-on-the-driver machinery, same invisible-freeze potential.
    pub async fn create_answer(&self) -> Result<RTCSessionDescription> {
        debug!("create_answer: building SDP (pc.create_answer)");
        let answer = self
            .pc
            .create_answer(None)
            .await
            .map_err(|e| Error::Transport(format!("create_answer: {e}")))?;
        debug!(
            sdp_bytes = answer.sdp.len(),
            "create_answer: applying local description (starts ICE gathering)"
        );
        self.pc
            .set_local_description(answer.clone())
            .await
            .map_err(|e| Error::Transport(format!("set_local_description (answer): {e}")))?;
        self.remember_local_generation(&answer.sdp);
        self.drain_receiver_rtcp().await;
        debug!("create_answer: local description applied");
        Ok(answer)
    }

    /// Add an ICE candidate the peer sent us. The peer's nominal
    /// `null` (gathering complete) is also acceptable.
    pub async fn add_ice_candidate(&self, cand: LocalIceCandidate) -> Result<()> {
        self.pc
            .add_ice_candidate(cand.into_init())
            .await
            .map_err(|e| Error::Transport(format!("add_ice_candidate: {e}")))
    }

    /// Send bytes on the data channel. Returns the number of bytes
    /// queued for transmission (matches webrtc-rs's contract).
    pub async fn send(&self, payload: Bytes) -> Result<usize> {
        let Some(hybrid) = self.hybrid.get() else {
            return self.send_bootstrap(payload).await;
        };
        if payload.len() > super::hybrid::MAX_FRAME {
            return Err(Error::FrameTooLarge {
                size: payload.len(),
                limit: super::hybrid::MAX_FRAME,
            });
        }
        if payload.is_empty() {
            return Err(Error::Transport("empty hybrid data frame".into()));
        }
        let mut slot = hybrid.lock().await;
        if slot
            .as_ref()
            .is_some_and(super::hybrid::HybridChannel::is_handshaking)
        {
            return Err(Error::Transport(
                "hybrid handshake still in progress".into(),
            ));
        }
        let mut write = PendingTlsWrite::start(&self.events_tx, &mut slot)?;
        let packet = write.channel.as_mut().unwrap().seal(&payload)?;
        let n = self.send_records(packet).await?;
        write.commit();
        Ok(n)
    }

    async fn send_records(&self, wire: Bytes) -> Result<usize> {
        // The TLS lock spans all fragments so concurrent writers cannot interleave.
        let mut sent = 0;
        for packet in super::hybrid::packets(wire) {
            sent += self.send_bootstrap(packet).await?;
        }
        Ok(sent)
    }

    pub(crate) async fn begin_hybrid(
        &self,
        signing_key: &ed25519_dalek::SigningKey,
        peer: &str,
    ) -> Result<()> {
        let channel = super::hybrid::HybridChannel::new(
            signing_key,
            peer,
            matches!(self.role, Role::Offerer),
        )?;
        let slot = self.hybrid.get_or_init(|| Mutex::new(Some(channel)));
        let mut slot = slot.lock().await;
        let mut channel = slot
            .take()
            .ok_or_else(|| Error::Transport("hybrid channel closed".into()))?;
        if let Some(flight) = channel.flush()? {
            self.send_records(flight).await?;
        }
        *slot = Some(channel);
        Ok(())
    }

    pub(crate) async fn receive_hybrid(&self, records: &[u8]) -> Result<(bool, Option<Bytes>)> {
        let hybrid = self
            .hybrid
            .get()
            .ok_or_else(|| Error::Transport("unexpected hybrid records".into()))?;
        let mut slot = hybrid.lock().await;
        let mut channel = slot
            .take()
            .ok_or_else(|| Error::Transport("hybrid channel closed".into()))?;
        let received = channel.receive(records)?;
        if let Some(reply) = received.reply {
            self.send_records(reply).await?;
        }
        *slot = Some(channel);
        Ok((received.completed, received.payload))
    }

    pub(crate) async fn send_bootstrap(&self, payload: Bytes) -> Result<usize> {
        if payload.len() > super::hybrid::MAX_PACKET {
            return Err(Error::FrameTooLarge {
                size: payload.len(),
                limit: super::hybrid::MAX_PACKET,
            });
        }
        let dc = self.data_channel.lock().await;
        let dc = dc
            .as_ref()
            .ok_or_else(|| Error::Transport("data channel not open".into()))?;
        dc.send(&payload)
            .await
            .map_err(|e| Error::Transport(format!("data channel send: {e}")))
    }

    /// Write one encoded H.264 access unit (Annex-B) onto `lane` of this
    /// peer's video pool. `duration` paces the RTP timestamp advance
    /// (1/fps). Before the lane's negotiation completes, webrtc-rs treats
    /// the write as a no-op (the track has no bound sender yet) — callers
    /// can simply start writing once the peer is up. A lane past the pool
    /// (or one a pre-pool peer never negotiated) errors rather than writing
    /// to the wrong stream.
    pub async fn send_video(
        &self,
        lane: u8,
        data: Bytes,
        duration: std::time::Duration,
    ) -> Result<()> {
        let track = self.ensure_lane(LaneKind::Video, lane).await?;
        track
            .write_sample(&Sample {
                data,
                duration,
                ..Default::default()
            })
            .await
            .map_err(|e| Error::Transport(format!("video write_sample (lane {lane}): {e}")))
    }

    /// Write one encoded Opus frame onto `lane` of this peer's audio pool.
    /// `duration` paces the RTP timestamp advance (the frame length —
    /// 20 ms for the canonical Opus frame). Same pre-negotiation no-op and
    /// out-of-range semantics as [`Self::send_video`].
    pub async fn send_audio(
        &self,
        lane: u8,
        data: Bytes,
        duration: std::time::Duration,
    ) -> Result<()> {
        let track = self.ensure_lane(LaneKind::Audio, lane).await?;
        track
            .write_sample(&Sample {
                data,
                duration,
                ..Default::default()
            })
            .await
            .map_err(|e| Error::Transport(format!("audio write_sample (lane {lane}): {e}")))
    }

    fn pool(&self, kind: LaneKind) -> &std::sync::Mutex<Vec<Option<LaneSlot>>> {
        match kind {
            LaneKind::Video => &self.video_tracks,
            LaneKind::Audio => &self.audio_tracks,
        }
    }

    /// The lane's track, opening it on demand: the first write to a
    /// lane that doesn't exist yet creates the track, attaches it, and
    /// flags a renegotiation — writes are no-ops until the new m-line
    /// negotiates, exactly the semantics callers already tolerate at
    /// stream start. A *draining* lane revives in place: the track
    /// never left the SDP, so the write flows immediately and nothing
    /// is renegotiated — this is the settings stop→start fast path. A
    /// lane at or past the device ceiling errors.
    async fn ensure_lane(&self, kind: LaneKind, lane: u8) -> Result<Arc<TrackLocalStaticSample>> {
        if lane as usize >= self.max_lanes {
            let k = if kind == LaneKind::Video {
                "video"
            } else {
                "audio"
            };
            return Err(Error::Transport(format!("no {k} lane {lane}")));
        }
        {
            let mut pool = self.pool(kind).lock().expect("lane pool");
            match &pool[lane as usize] {
                Some(LaneSlot::Open(track)) => return Ok(track.clone()),
                Some(LaneSlot::Draining { track, .. }) => {
                    let track = track.clone();
                    pool[lane as usize] = Some(LaneSlot::Open(track.clone()));
                    return Ok(track);
                }
                None => {}
            }
        }
        let track = make_media_track(kind, lane);
        attach_track(&self.pc, &track).await?;
        // First writer wins if two racers opened the same lane; the
        // loser's track was attached too, but the slot's track is the
        // one everyone writes — the duplicate is harmless and gone on
        // the next renegotiation sweep. (In practice lane opens are
        // serialized by the engine driver.)
        let stored = {
            let mut pool = self.pool(kind).lock().expect("lane pool");
            match &pool[lane as usize] {
                None => {
                    pool[lane as usize] = Some(LaneSlot::Open(track.clone()));
                    track
                }
                Some(LaneSlot::Open(winner)) => winner.clone(),
                Some(LaneSlot::Draining { track: winner, .. }) => {
                    let winner = winner.clone();
                    pool[lane as usize] = Some(LaneSlot::Open(winner.clone()));
                    winner
                }
            }
        };
        let _ = self.events_tx.send(TransportEvent::RenegotiationNeeded);
        Ok(stored)
    }

    /// Open a lane of `kind`, returning its id. The explicit twin of
    /// the write-time auto-open, for callers that want to reserve a
    /// lane before producing media. Prefers reviving a draining lane
    /// (its track is still negotiated — the open costs zero SDP work)
    /// over claiming a fresh slot (one in-place renegotiation); errors
    /// only when every slot is genuinely open.
    pub async fn open_media_lane(&self, kind: LaneKind) -> Result<u8> {
        let target = {
            let pool = self.pool(kind).lock().expect("lane pool");
            pool.iter()
                .position(|slot| matches!(slot, Some(LaneSlot::Draining { .. })))
                .or_else(|| pool.iter().position(|slot| slot.is_none()))
        };
        let Some(lane) = target else {
            return Err(Error::Transport(format!(
                "all {} media lanes are open (device ceiling)",
                self.max_lanes
            )));
        };
        self.ensure_lane(kind, lane as u8).await?;
        Ok(lane as u8)
    }

    /// Close an open lane — as a **drain**: the slot is marked closed
    /// but the track stays attached through [`LANE_DRAIN_GRACE`], so a
    /// quick reopen (a settings change's stop→start, a stream restart)
    /// revives it with zero SDP work and the feed never freezes behind
    /// a renegotiation. Nothing is signaled here — a close is instant
    /// and free; only the reaper ([`Self::reap_drained_lanes`])
    /// finalizes teardowns, for drains that outlived the grace.
    /// Closing a lane that isn't open (or is already draining) is a
    /// no-op — idempotent by design, so teardown paths can't
    /// double-fault.
    pub async fn close_media_lane(&self, kind: LaneKind, lane: u8) -> Result<()> {
        if lane as usize >= self.max_lanes {
            return Ok(());
        }
        let mut pool = self.pool(kind).lock().expect("lane pool");
        if let Some(LaneSlot::Open(track)) = &pool[lane as usize] {
            pool[lane as usize] = Some(LaneSlot::Draining {
                track: track.clone(),
                since: Instant::now(),
            });
        }
        Ok(())
    }

    /// Whether any drained lane has outlived `grace` and owes the
    /// connection a teardown. Cheap sync scan — the engine's tick uses
    /// it to decide whether this peer needs a renegotiation pass at
    /// all.
    pub fn has_reapable_lanes(&self, grace: Duration) -> bool {
        let pinned = PRE_PROVISIONED_LANES.min(self.max_lanes);
        [LaneKind::Video, LaneKind::Audio].iter().any(|kind| {
            self.pool(*kind)
                .lock()
                .expect("lane pool")
                .iter()
                .enumerate()
                .any(|(idx, slot)| {
                    idx >= pinned
                        && matches!(slot, Some(LaneSlot::Draining { since, .. }) if since.elapsed() >= grace)
                })
        })
    }

    /// Finalize every drain that outlived `grace`: free the slots and
    /// remove their tracks from the connection, so the caller's next
    /// offer drops the m-lines' send side. Returns how many lanes were
    /// reaped. Slots free first, under the lock, then the webrtc-rs
    /// `remove_track` calls run outside it — a concurrent revive can't
    /// resurrect a slot the reaper already committed to tearing down.
    pub async fn reap_drained_lanes(&self, grace: Duration) -> usize {
        let pinned = PRE_PROVISIONED_LANES.min(self.max_lanes);
        let mut victims: Vec<Arc<TrackLocalStaticSample>> = Vec::new();
        for kind in [LaneKind::Video, LaneKind::Audio] {
            let mut pool = self.pool(kind).lock().expect("lane pool");
            for (idx, slot) in pool.iter_mut().enumerate() {
                // The pre-provisioned lane is pinned: it drains silent but
                // never loses its track, so a re-open always hits the
                // zero-SDP free-revive path instead of a recycled-m-line
                // renegotiation (which doesn't reliably re-`ontrack` on the
                // viewer — the CEC console re-open hang). Only transient
                // lanes (1+) are reaped once past the grace.
                if idx < pinned {
                    continue;
                }
                let due = matches!(slot, Some(LaneSlot::Draining { since, .. }) if since.elapsed() >= grace);
                if due {
                    if let Some(LaneSlot::Draining { track, .. }) = slot.take() {
                        victims.push(track);
                    }
                }
            }
        }
        if victims.is_empty() {
            return 0;
        }
        let victim_ids: Vec<String> = victims.iter().map(|t| t.id().to_string()).collect();
        for sender in self.pc.get_senders().await {
            let matches = match sender.track().await {
                Some(t) => victim_ids.iter().any(|id| *id == t.id()),
                None => false,
            };
            if matches {
                if let Err(e) = self.pc.remove_track(&sender).await {
                    // The slot is already free; a failed removal just
                    // leaves a mute m-line until the next rebuild.
                    warn!("reap: remove_track failed: {e}");
                }
            }
        }
        victims.len()
    }

    /// The peer connection's signaling state. The media-renegotiation
    /// pass gates its in-place offers on `Stable` so it never stacks
    /// an offer onto a negotiation that's still settling (glare).
    pub fn signaling_state(&self) -> RTCSignalingState {
        self.pc.signaling_state()
    }

    /// How many lanes of `kind` are currently occupied — surfaced in
    /// status so an operator can see media capacity in use. Draining
    /// lanes count: they still hold their m-line until reaped.
    pub fn open_lane_count(&self, kind: LaneKind) -> usize {
        self.pool(kind)
            .lock()
            .expect("lane pool")
            .iter()
            .filter(|slot| slot.is_some())
            .count()
    }

    /// Force ICE restart. Used by the engine's Tier 2.5 / Tier 3
    /// recovery path.
    pub async fn restart_ice(&self) -> Result<()> {
        self.pc
            .restart_ice()
            .await
            .map_err(|e| Error::Transport(format!("restart_ice: {e}")))
    }

    /// Read the peer connection's current ICE state. Useful for
    /// the ICE watchdog without subscribing to every transition.
    pub fn ice_connection_state(&self) -> RTCIceConnectionState {
        self.pc.ice_connection_state()
    }

    /// Read the overall connection state (DTLS + ICE composite).
    pub fn connection_state(&self) -> RTCPeerConnectionState {
        self.pc.connection_state()
    }

    /// Ask the underlying ICE agent which candidate pair it actually
    /// selected for sending packets. This is the authoritative
    /// answer to "is this a LAN link or going through STUN/TURN" —
    /// gathered candidate counts only tell us what was tried, not
    /// what's in use. Returns `None` until ICE has settled
    /// (Connected / Completed) and the agent has nominated a pair.
    ///
    /// Implementation note: webrtc-rs's `get_selected_candidate_pair`
    /// returns a struct with private fields and no accessors (as of
    /// 0.13), so we go through the stats API instead — the candidate-
    /// pair stats expose `nominated` plus ids that resolve to local /
    /// remote candidate stats with public `candidate_type` fields.
    pub async fn selected_candidate_pair(&self) -> Option<super::diag::SelectedCandidatePair> {
        use webrtc::ice::candidate::{CandidatePairState, CandidateType};
        use webrtc::stats::StatsReportType;
        let report = self.pc.get_stats().await;
        // Find the nominated pair. There can be several pair entries
        // (one per checklist combination); only the nominated one is
        // currently carrying packets.
        //
        // Fallback: webrtc-rs doesn't always flip `nominated=true` on
        // the controlling (Offerer) side — the field can stay false
        // even after ICE is solidly Connected and bytes are flowing.
        // When no pair is marked nominated, fall back to the
        // Succeeded pair with the most bytes_received (the one
        // actually carrying traffic); if multiple have zero bytes,
        // any Succeeded pair classifies the same way for our
        // purposes (LAN / STUN / TURN). Without this fallback the
        // Offerer side stays unclassified on a healthy LAN pair —
        // packets flow, GUI never paints the link type.
        let (local_id, remote_id) = {
            let nominated = report.reports.values().find_map(|r| match r {
                StatsReportType::CandidatePair(p) if p.nominated => {
                    Some((p.local_candidate_id.clone(), p.remote_candidate_id.clone()))
                }
                _ => None,
            });
            match nominated {
                Some(ids) => ids,
                None => report
                    .reports
                    .values()
                    .filter_map(|r| match r {
                        StatsReportType::CandidatePair(p)
                            if p.state == CandidatePairState::Succeeded =>
                        {
                            Some(p)
                        }
                        _ => None,
                    })
                    .max_by_key(|p| p.bytes_received)
                    .map(|p| (p.local_candidate_id.clone(), p.remote_candidate_id.clone()))?,
            }
        };
        // Classify from the candidate's actual address first, falling
        // back to the ICE type. A *working* pair whose endpoint is a
        // private/RFC1918 address is, by definition, a direct
        // local-network link: those ranges aren't routable across the
        // internet, so if packets are flowing the two devices share a
        // LAN. We report it as `Host` even when ICE labelled the
        // candidate `prflx` (peer-reflexive) — which happens routinely
        // when the remote's host candidate arrived a beat before its
        // SDP and was learned from a STUN binding rather than the
        // candidate list, the exact reason a genuinely-local peer was
        // mis-painted as "STUN / over the internet". `Relay` always
        // wins (a TURN relay is a relay even on a private address).
        fn classify(t: CandidateType, ip: &str) -> super::diag::IceCandidateKind {
            use super::diag::IceCandidateKind;
            match t {
                CandidateType::Relay => IceCandidateKind::Relay,
                _ if is_private_lan_ip(ip) => IceCandidateKind::Host,
                CandidateType::Host => IceCandidateKind::Host,
                CandidateType::ServerReflexive => IceCandidateKind::ServerReflexive,
                CandidateType::PeerReflexive => IceCandidateKind::PeerReflexive,
                CandidateType::Unspecified => IceCandidateKind::Unknown,
            }
        }
        let local = report.reports.values().find_map(|r| match r {
            StatsReportType::LocalCandidate(c) if c.id == local_id => {
                Some(classify(c.candidate_type, &c.ip))
            }
            _ => None,
        })?;
        let remote = report.reports.values().find_map(|r| match r {
            StatsReportType::RemoteCandidate(c) if c.id == remote_id => {
                Some(classify(c.candidate_type, &c.ip))
            }
            _ => None,
        })?;
        Some(super::diag::SelectedCandidatePair { local, remote })
    }

    /// Capture a full connectivity-check snapshot from the ICE agent's
    /// stats. Where [`Self::selected_candidate_pair`] only reports the
    /// *winning* pair once ICE is Connected, this returns **every**
    /// candidate pair and its live STUN check counters at any point in
    /// the lifecycle — the data you need to answer "why is this peer
    /// stuck in Checking / why did it go Failed". The engine logs it on
    /// ICE failure and periodically while a peer is still checking.
    pub async fn ice_check_snapshot(&self) -> super::diag::IceCheckSnapshot {
        use std::collections::HashMap;
        use webrtc::stats::StatsReportType;

        let report = self.pc.get_stats().await;

        // First pass: build candidate-id → "kind net addr:port" so the
        // pairs below can render real addresses instead of opaque ids,
        // and collect the flat local/remote candidate lists.
        let mut by_id: HashMap<String, String> = HashMap::new();
        let mut local_candidates = Vec::new();
        let mut remote_candidates = Vec::new();
        for r in report.reports.values() {
            match r {
                StatsReportType::LocalCandidate(c) => {
                    let s = fmt_candidate(c.candidate_type, c.network_type, &c.ip, c.port);
                    by_id.insert(c.id.clone(), s.clone());
                    local_candidates.push(s);
                }
                StatsReportType::RemoteCandidate(c) => {
                    let s = fmt_candidate(c.candidate_type, c.network_type, &c.ip, c.port);
                    by_id.insert(c.id.clone(), s.clone());
                    remote_candidates.push(s);
                }
                _ => {}
            }
        }

        // Second pass: the candidate pairs and their check counters.
        let mut pairs = Vec::new();
        for r in report.reports.values() {
            if let StatsReportType::CandidatePair(p) = r {
                let resolve = |id: &str| by_id.get(id).cloned().unwrap_or_else(|| id.to_string());
                pairs.push(super::diag::IcePairSnapshot {
                    local: resolve(&p.local_candidate_id),
                    remote: resolve(&p.remote_candidate_id),
                    state: pair_state_str(p.state),
                    nominated: p.nominated,
                });
            }
        }

        // Stable ordering so successive snapshots diff cleanly in the log
        // and a capped dump shows the pairs that matter: nominated first,
        // then succeeded, then everything else. (We can't rank by check
        // activity — webrtc-ice 0.13 never populates the per-pair STUN
        // counters, so they're all zero; see `diag::IcePairSnapshot`.)
        let rank = |p: &super::diag::IcePairSnapshot| -> u8 {
            match (p.nominated, p.state.as_str()) {
                (true, _) => 0,
                (_, "succeeded") => 1,
                (_, "in-progress") => 2,
                (_, "waiting") => 3,
                _ => 4,
            }
        };
        pairs.sort_by_key(rank);
        local_candidates.sort();
        remote_candidates.sort();
        super::diag::IceCheckSnapshot {
            local_candidates,
            remote_candidates,
            pairs,
        }
    }

    /// Close the connection. Idempotent — subsequent close calls
    /// no-op, and dropping the session calls close implicitly via
    /// `RTCPeerConnection::drop`.
    pub async fn close(&self) -> Result<()> {
        debug!("closing peer connection");
        for (_, drain) in self.rtcp_receivers.lock().drain() {
            drain.abort();
        }
        let closed = self.pc.close().await;
        self.turn_streams.stop();
        closed.map_err(|e| Error::Transport(format!("close: {e}")))?;
        // Signal upstream so any pending engine select! finishes.
        let _ = self.events_tx.send(TransportEvent::DataChannelClosed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_tls_write_closes_only_the_affected_session() {
        let (events, mut rx) = mpsc::unbounded_channel();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let peer = data_encoding::BASE32_NOPAD.encode(key.verifying_key().as_bytes());
        let mut slot = Some(super::super::hybrid::HybridChannel::new(&key, &peer, true).unwrap());
        PendingTlsWrite::start(&events, &mut slot).unwrap().commit();
        assert!(slot.is_some() && rx.try_recv().is_err());

        let interrupted = async {
            let write = PendingTlsWrite::start(&events, &mut slot).unwrap();
            std::future::pending::<()>().await;
            write.commit();
        };
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), interrupted)
                .await
                .is_err()
        );
        assert!(slot.is_none());
        assert!(matches!(
            rx.try_recv(),
            Ok(TransportEvent::DataChannelClosed)
        ));
        assert!(PendingTlsWrite::start(&events, &mut slot).is_err());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn nack_window_covers_the_shaped_game_burst_before_feedback() {
        // Keep this contract in sync with AllMyStuff's route pacer. At its
        // non-Studio ceiling, the receive history must retain the initial
        // burst and everything that can arrive during one worst-case NACK
        // interval. Otherwise an early packet loss in a high-motion frame can
        // age out before the receiver ever asks for it again.
        const ALLMYSTUFF_BURST_BYTES: usize = 96 * 1024;
        const ALLMYSTUFF_GAME_CEILING_BPS: usize = 256_000_000;

        let bytes_during_feedback_interval =
            ALLMYSTUFF_GAME_CEILING_BPS * NACK_INTERVAL.as_millis() as usize / 8 / 1_000;
        let recovery_capacity = NACK_GENERATOR_PACKETS * RTP_OUTBOUND_PACKET_BYTES;

        assert!(
            recovery_capacity >= ALLMYSTUFF_BURST_BYTES + bytes_during_feedback_interval,
            "the first lost packet can age out before the first NACK"
        );
        let responder_packets = 1usize << usize::from(NACK_RESPONDER_LOG2_SIZE);
        assert!(
            NACK_GENERATOR_PACKETS < responder_packets,
            "receiver history must stay below the sender's bounded cache"
        );
        let attempts_within_grace = RETRANSMIT_GRACE.as_millis() / NACK_INTERVAL.as_millis();
        assert!(
            attempts_within_grace > 3,
            "the assembler should permit several feedback attempts"
        );
        assert!((NACK_REORDER_TAIL_PACKETS as usize) < NACK_GENERATOR_PACKETS);
    }

    fn skip_live_socket_test_on_windows() -> bool {
        #[cfg(windows)]
        {
            if std::env::var("MYOWNMESH_RUN_LAN_TESTS").as_deref() != Ok("1") {
                eprintln!(
                    "SKIP WebRTC socket test on Windows: set MYOWNMESH_RUN_LAN_TESTS=1 to permit the live listener/firewall test"
                );
                return true;
            }
        }
        false
    }

    #[test]
    fn sdp_fingerprint_extracts_and_normalises() {
        let sdp = "v=0\r\n\
                   o=- 1 2 IN IP4 127.0.0.1\r\n\
                   a=group:BUNDLE 0\r\n\
                   a=fingerprint:sha-256 AA:BB:CC:DD\r\n\
                   m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n";
        assert_eq!(
            sdp_fingerprint(sdp).as_deref(),
            Some("sha-256 aa:bb:cc:dd"),
            "the fingerprint is extracted and lowercased for stable comparison"
        );

        // A rebuild carries a different fingerprint; a restart keeps it.
        let restart = sdp.replace("a=ice-ufrag:x", "a=ice-ufrag:y");
        assert_eq!(
            sdp_fingerprint(&restart),
            sdp_fingerprint(sdp),
            "same PC (restart) → same fingerprint"
        );
        let rebuilt = sdp.replace("AA:BB:CC:DD", "11:22:33:44");
        assert_ne!(
            sdp_fingerprint(&rebuilt),
            sdp_fingerprint(sdp),
            "fresh PC (rebuild) → different fingerprint"
        );

        // No fingerprint line → None (glare / not-yet-applied).
        assert_eq!(sdp_fingerprint("v=0\r\nm=application 9\r\n"), None);
    }

    #[test]
    fn ice_ufrag_matching_handles_structured_and_candidate_line_forms() {
        let active = sdp_ice_ufrags(
            "v=0\r\na=ice-ufrag:old\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nA=ICE-UFRAG:new\r\n",
        );
        assert_eq!(active, vec!["old", "new"]);

        let candidate = |structured: Option<&str>, line: &str| LocalIceCandidate {
            candidate: line.to_string(),
            sdp_mid: Some("0".into()),
            sdp_mline_index: Some(0),
            username_fragment: structured.map(str::to_string),
        };
        assert!(candidate_matches_ufrags(
            &candidate(Some("new"), "candidate:1 1 udp 1 10.0.0.1 9 typ host"),
            &active
        ));
        assert!(candidate_matches_ufrags(
            &candidate(
                None,
                "candidate:1 1 udp 1 10.0.0.1 9 typ host generation 0 ufrag old"
            ),
            &active
        ));
        assert!(!candidate_matches_ufrags(
            &candidate(Some("stale"), "candidate:1 1 udp 1 10.0.0.1 9 typ host"),
            &active
        ));
        assert!(
            candidate_matches_ufrags(
                &candidate(None, "candidate:1 1 udp 1 10.0.0.1 9 typ host"),
                &active
            ),
            "legacy candidates without a generation marker remain compatible"
        );
    }

    #[test]
    fn track_id_carries_its_lane() {
        // The id a lane's track advertises round-trips to its index…
        assert_eq!(lane_of_track_id("video-0"), 0);
        assert_eq!(lane_of_track_id("video-3"), 3);
        assert_eq!(lane_of_track_id("audio-7"), 7);
        // …a bare id from a pre-pool peer is lane 0…
        assert_eq!(lane_of_track_id("video"), 0);
        assert_eq!(lane_of_track_id("audio"), 0);
        // …and anything out of range or unparseable falls back to 0 rather
        // than indexing a lane that doesn't exist.
        assert_eq!(lane_of_track_id(&format!("video-{MEDIA_LANES}")), 0);
        assert_eq!(lane_of_track_id("video-x"), 0);
        assert_eq!(lane_of_track_id("weird"), 0);
    }

    // ---- ICE interface filter -----------------------------------------

    #[test]
    fn virtual_interfaces_are_excluded_real_ones_kept() {
        // Docker / container / overlay interfaces — the dead-candidate
        // sources we trim. `br-…` and `veth…` carry hashed suffixes.
        for name in [
            "docker0",
            "DOCKER0",
            "br-1a2b3c4d5e6f",
            "veth9f2a1b",
            "virbr0",
            "vmnet8",
            "cni0",
            "flannel.1",
            "cali1234abcd",
            "kube-bridge",
            "vEthernet (WSL (Hyper-V firewall))",
            "vEthernet (Default Switch)",
            "vSwitch (Internal)",
            "Hyper-V Virtual Ethernet Adapter",
        ] {
            assert!(
                is_virtual_interface(name),
                "{name} should be excluded from ICE gathering"
            );
        }

        // Real interfaces — physical NICs, Wi-Fi, and the Tailscale tunnel
        // (a legitimate peer path the user asked us to keep).
        for name in [
            "eth0",
            "enp3s0",
            "eno1",
            "wlan0",
            "wlp2s0",
            "en0",
            "tailscale0",
            "utun3",
            "wg0",
            "wgd5f8a1",
            "Ethernet 2",
            "Wi-Fi",
            "lo",
        ] {
            assert!(
                !is_virtual_interface(name),
                "{name} should keep gathering ICE candidates"
            );
        }
    }

    #[test]
    fn link_local_ips_are_filtered_routable_ones_kept() {
        use std::net::IpAddr;
        // Link-local — the unbindable addresses we drop from gathering.
        for s in ["fe80::1", "fe80::ce81:b1c:bd2c:69e", "169.254.10.20"] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_link_local_ip(&ip), "{s} should be filtered");
        }
        // Kept: RFC-1918, CGNAT, ULA, and globals all make usable host
        // candidates. ULA (`fdb8::`/`fd…`) in particular must survive —
        // it's bindable and routes on the local network.
        for s in [
            "192.168.88.15",
            "10.0.0.5",
            "172.20.10.2",
            "100.64.0.7",
            "fdb8:7b28:9cfa:0:1c5f:1ecb:63c0:1a03",
            "2600:382:2187:2bf1::1",
            "127.0.0.1",
            "::1",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_link_local_ip(&ip), "{s} should be kept");
        }
    }

    // ---- the H.264 access-unit assembler ------------------------------

    fn rtp_pkt(seq: u16, ts: u32, marker: bool, payload: &[u8]) -> webrtc::rtp::packet::Packet {
        webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: seq,
                timestamp: ts,
                marker,
                ..Default::default()
            },
            payload: Bytes::copy_from_slice(payload),
        }
    }

    /// A single-NAL IDR payload (type 5) — emits as one whole unit.
    const IDR_NAL: &[u8] = &[0x65, 0xAA, 0xBB];
    /// The same IDR as three FU-A fragments (start / middle / end).
    const FU_S: &[u8] = &[0x7C, 0x85, 0x11];
    const FU_M: &[u8] = &[0x7C, 0x05, 0x22];
    const FU_E: &[u8] = &[0x7C, 0x45, 0x33];

    #[tokio::test(start_paused = true)]
    async fn motion_burst_hole_is_nacked_and_repaired_before_assembly_deadline() {
        use async_trait::async_trait;
        use webrtc::interceptor::stream_info::{RTCPFeedback, StreamInfo};
        use webrtc::interceptor::{Attributes, InterceptorBuilder, RTCPWriter, RTPReader};
        use webrtc::rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack;
        type RtcpPacket = Box<dyn webrtc::rtcp::packet::Packet + Send + Sync>;
        struct Input(parking_lot::Mutex<std::collections::VecDeque<webrtc::rtp::packet::Packet>>);
        #[async_trait]
        impl RTPReader for Input {
            async fn read(
                &self,
                _: &mut [u8],
                attributes: &Attributes,
            ) -> std::result::Result<
                (webrtc::rtp::packet::Packet, Attributes),
                webrtc::interceptor::Error,
            > {
                Ok((self.0.lock().pop_front().unwrap(), attributes.clone()))
            }
        }
        struct Feedback(mpsc::UnboundedSender<Vec<u16>>);
        #[async_trait]
        impl RTCPWriter for Feedback {
            async fn write(
                &self,
                packets: &[RtcpPacket],
                _: &Attributes,
            ) -> std::result::Result<usize, webrtc::interceptor::Error> {
                for packet in packets {
                    if let Some(nack) = packet.as_any().downcast_ref::<TransportLayerNack>() {
                        self.0
                            .send(
                                nack.nacks
                                    .iter()
                                    .flat_map(|pair| pair.into_iter())
                                    .collect(),
                            )
                            .unwrap();
                    }
                }
                Ok(0)
            }
        }
        for start in [1000u16, 65_500] {
            for (size, repaired) in [(3, false), (NACK_GENERATOR_LOG2_SIZE_MINUS_6, true)] {
                // ~627 KiB: within the current 96 KiB + 256 Mbps/20ms
                // burst envelope and the large AUs observed on the sender.
                let mut packets =
                    std::collections::VecDeque::from([rtp_pkt(start, 50, true, IDR_NAL)]);
                let mut missing = None;
                for index in 1..=540u16 {
                    let mut payload = vec![0x11; 1188];
                    payload[0] = 0x7c;
                    payload[1] = if index == 1 {
                        0x85
                    } else if index == 540 {
                        0x45
                    } else {
                        0x05
                    };
                    let packet = rtp_pkt(start.wrapping_add(index), 100, index == 540, &payload);
                    if index == 2 {
                        missing = Some(packet);
                    } else {
                        packets.push_back(packet);
                    }
                }
                packets.push_back(rtp_pkt(start.wrapping_add(541), 200, true, IDR_NAL));
                let count = packets.len();
                let input = Arc::new(Input(parking_lot::Mutex::new(packets)));
                let info = StreamInfo {
                    ssrc: 7,
                    rtcp_feedback: vec![RTCPFeedback {
                        typ: "nack".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                };
                let generator = Generator::builder()
                    .with_log2_size_minus_6(size)
                    .with_skip_last_n(NACK_REORDER_TAIL_PACKETS)
                    .with_max_nacks_per_tick(NACK_MAX_REQUESTS_PER_TICK)
                    .with_interval(NACK_INTERVAL)
                    .build("motion-repair")
                    .unwrap();
                let reader = generator.bind_remote_stream(&info, input.clone()).await;
                let mut asm = H264AuAssembler::default();
                let at = Instant::now();
                for index in 0..count {
                    let (packet, _) = reader
                        .read(&mut [0; 1500], &Attributes::new())
                        .await
                        .unwrap();
                    let events = asm.push_at(&packet, at).unwrap();
                    assert_eq!(
                        events.len(),
                        usize::from(index == 0),
                        "wait for the actual hole"
                    );
                }
                let (tx, mut feedback) = mpsc::unbounded_channel();
                generator.bind_rtcp_writer(Arc::new(Feedback(tx))).await;
                let nack = tokio::time::timeout(NACK_INTERVAL * 2, feedback.recv()).await;
                if repaired {
                    assert_eq!(
                        nack.unwrap().unwrap(),
                        vec![start.wrapping_add(2)],
                        "the early hole must not be forgotten before the first NACK"
                    );
                    input.0.lock().push_back(missing.unwrap());
                    let (repair, _) = reader
                        .read(&mut [0; 1500], &Attributes::new())
                        .await
                        .unwrap();
                    let events = asm.push_at(&repair, at + NACK_INTERVAL * 2).unwrap();
                    assert!(
                        matches!(events.as_slice(), [H264AssemblyEvent::Sample(first), H264AssemblyEvent::Sample(next)] if first.key && first.rtp_timestamp == 100 && next.rtp_timestamp == 200)
                    );
                } else {
                    assert!(nack.is_err(), "old history silently forgets the hole");
                    assert!(matches!(
                        asm.collect_ready(at + RETRANSMIT_GRACE).unwrap().first(),
                        Some(H264AssemblyEvent::Discontinuity { .. })
                    ));
                }
                generator.unbind_remote_stream(&info).await;
                generator.close().await.unwrap();
            }
        }
    }

    #[test]
    fn encrypted_video_repair_reaches_assembler_after_packet_advance() {
        use webrtc::srtp::{
            context::Context, option::srtp_replay_protection, protection_profile::ProtectionProfile,
        };
        use webrtc::util::marshal::{Marshal, Unmarshal};

        for profile in [
            ProtectionProfile::Aes128CmHmacSha1_80,
            ProtectionProfile::AeadAes128Gcm,
        ] {
            for first in [1000u16, 65_500] {
                for window in [64, SRTP_REPLAY_WINDOW_PACKETS] {
                    let key = vec![0x42; profile.key_len()];
                    let salt = vec![0x24; profile.salt_len()];
                    let mut sender = Context::new(&key, &salt, profile, None, None).unwrap();
                    let mut receiver = Context::new(
                        &key,
                        &salt,
                        profile,
                        Some(srtp_replay_protection(window)),
                        None,
                    )
                    .unwrap();
                    let mut asm = H264AuAssembler::default();
                    let mut replay =
                        super::super::rtp_replay::ReplayWindow::new(SRTP_REPLAY_WINDOW_PACKETS);
                    let now = Instant::now();
                    let mut missing = None;
                    let mut newest = None;
                    for offset in 0..=201u16 {
                        let payload = match offset {
                            0 => FU_S,
                            201 => FU_E,
                            _ => FU_M,
                        };
                        let packet =
                            rtp_pkt(first.wrapping_add(offset), 90_000, offset == 201, payload);
                        let encrypted = sender.encrypt_rtp(&packet.marshal().unwrap()).unwrap();
                        if offset == 1 {
                            missing = Some(encrypted);
                            continue;
                        }
                        let plaintext = receiver.decrypt_rtp(&encrypted).unwrap();
                        let packet =
                            webrtc::rtp::packet::Packet::unmarshal(&mut plaintext.as_ref())
                                .unwrap();
                        assert!(replay.accept(packet.header.sequence_number));
                        assert!(asm
                            .push_at(&packet, now + Duration::from_millis(20))
                            .unwrap()
                            .is_empty());
                        newest = Some(encrypted);
                    }
                    let repair = receiver.decrypt_rtp(missing.as_ref().unwrap());
                    if window == 64 {
                        assert!(matches!(
                            repair,
                            Err(webrtc::srtp::Error::SrtpSsrcDuplicated(_, _))
                        ));
                    } else {
                        let plaintext =
                            repair.expect("an unseen requested repair must survive SRTP");
                        let packet =
                            webrtc::rtp::packet::Packet::unmarshal(&mut plaintext.as_ref())
                                .unwrap();
                        assert!(replay.accept(packet.header.sequence_number));
                        let events = asm
                            .push_at(&packet, now + Duration::from_millis(55))
                            .unwrap();
                        assert_eq!(events.len(), 1);
                        assert!(
                            matches!(&events[0], H264AssemblyEvent::Sample(sample) if sample.key)
                        );
                        if let Ok(plaintext) = receiver.decrypt_rtp(missing.as_ref().unwrap()) {
                            let duplicate =
                                webrtc::rtp::packet::Packet::unmarshal(&mut plaintext.as_ref())
                                    .unwrap();
                            assert!(
                                !replay.accept(duplicate.header.sequence_number),
                                "the authenticated fence rejects pre-wrap repair duplicates"
                            );
                        }
                    }
                    assert!(
                        receiver.decrypt_rtp(newest.as_ref().unwrap()).is_err(),
                        "duplicate protection must remain enabled"
                    );
                }
            }
        }
    }

    #[test]
    fn single_packet_units_emit_in_order() {
        let mut asm = H264AuAssembler::default();
        let s1 = asm.push(&rtp_pkt(1, 100, true, IDR_NAL)).unwrap().unwrap();
        assert!(s1.key, "type-5 NAL is a key unit");
        assert_eq!(&s1.data[..], &[0, 0, 0, 1, 0x65, 0xAA, 0xBB]);
        let s2 = asm.push(&rtp_pkt(2, 200, true, IDR_NAL)).unwrap();
        assert!(s2.is_some(), "the anchored next unit emits too");
    }

    #[test]
    fn paced_samples_can_share_a_timestamp_without_reviving_stale_packets() {
        let mut asm = H264AuAssembler::default();
        let first = asm
            .push(&rtp_pkt(10, 100, true, IDR_NAL))
            .unwrap()
            .expect("first same-timestamp sample");
        assert!(first.key);

        assert!(asm.push(&rtp_pkt(11, 100, false, FU_S)).unwrap().is_none());
        let second = asm
            .push(&rtp_pkt(12, 100, true, FU_E))
            .unwrap()
            .expect("later same-timestamp sample");
        assert_eq!(second.rtp_timestamp, 100);
        assert_eq!(&second.data[..], &[0, 0, 0, 1, 0x65, 0x11, 0x33]);

        assert!(
            asm.push(&rtp_pkt(10, 100, true, IDR_NAL))
                .unwrap()
                .is_none(),
            "late replay from the first sample stays stale"
        );
        assert!(
            asm.push(&rtp_pkt(13, 200, true, IDR_NAL))
                .unwrap()
                .is_some(),
            "the next timestamp remains anchored"
        );
    }

    #[test]
    fn retransmit_preserves_marker_boundaries_between_same_timestamp_samples() {
        let mut asm = H264AuAssembler::default();
        asm.push(&rtp_pkt(9, 50, true, IDR_NAL))
            .unwrap()
            .expect("anchor sample");

        // AllMyStuff's paced-video contract writes several TrackLocal samples
        // for one encoded frame with duration zero, so they intentionally share
        // one RTP timestamp. Lose one packet in the first sample long enough
        // for the next marker-delimited sample to arrive, then repair it by
        // NACK. The assembler must return the two original samples separately;
        // merging them makes AllMyStuff's fragment-count marker report damage
        // even though every byte was recovered.
        assert!(asm.push(&rtp_pkt(10, 100, false, FU_S)).unwrap().is_none());
        assert!(asm.push(&rtp_pkt(12, 100, true, FU_E)).unwrap().is_none());
        assert!(asm
            .push(&rtp_pkt(13, 100, true, IDR_NAL))
            .unwrap()
            .is_none());

        let events = asm.push_events(&rtp_pkt(11, 100, false, FU_M)).unwrap();
        assert!(matches!(
            events.as_slice(),
            [
                H264AssemblyEvent::Sample(first),
                H264AssemblyEvent::Sample(second)
            ] if first.rtp_timestamp == 100
                && second.rtp_timestamp == 100
                && first.key
                && second.key
        ));
    }

    #[test]
    fn paced_repair_admits_late_sample_after_same_picture_marker() {
        for base in [100u32, u32::MAX - 50] {
            for marker_first in [false, true] {
                let mut asm = H264AuAssembler::default();
                let now = Instant::now();
                asm.push_at(&rtp_pkt(9, base.wrapping_sub(100), true, IDR_NAL), now)
                    .unwrap();
                // Sample A has a hole. All of sample B is delayed, while
                // sample C from the next picture overtakes it. A and B share
                // the timestamp used by AMS's paced-slice protocol.
                asm.push_at(&rtp_pkt(10, base, false, FU_S), now).unwrap();
                asm.push_at(&rtp_pkt(12, base, true, FU_E), now).unwrap();
                asm.push_at(&rtp_pkt(15, base.wrapping_add(100), true, IDR_NAL), now)
                    .unwrap();
                let repair_at = now + Duration::from_millis(55);
                let packets = if marker_first {
                    [(14, true, FU_E), (13, false, FU_S)]
                } else {
                    [(13, false, FU_S), (14, true, FU_E)]
                };
                for (seq, marker, payload) in packets {
                    assert!(asm
                        .push_at(&rtp_pkt(seq, base, marker, payload), repair_at)
                        .unwrap()
                        .is_empty());
                }
                let events = asm
                    .push_at(&rtp_pkt(11, base, false, FU_M), repair_at)
                    .unwrap();
                assert!(
                    matches!(events.as_slice(), [
                    H264AssemblyEvent::Sample(a),
                    H264AssemblyEvent::Sample(b),
                    H264AssemblyEvent::Sample(c),
                ] if a.rtp_timestamp == base && b.rtp_timestamp == base
                    && c.rtp_timestamp == base.wrapping_add(100)
                    && a.data.as_ref() == [0, 0, 0, 1, 0x65, 0x11, 0x22, 0x33]
                    && b.data.as_ref() == [0, 0, 0, 1, 0x65, 0x11, 0x33]),
                    "every packet repaired before the deadline must release A, B, C"
                );
                assert!(asm.pending.is_empty());
            }
        }
    }

    #[test]
    fn paced_repair_preserves_samples_under_bounded_reordering() {
        use rand::{seq::SliceRandom, SeedableRng};

        for seed in 0..64 {
            let mut asm = H264AuAssembler::default();
            let now = Instant::now();
            let start = 65520u16;
            asm.push_at(&rtp_pkt(start.wrapping_sub(1), 50, true, IDR_NAL), now)
                .unwrap();
            let mut packets = Vec::new();
            let mut expected = Vec::new();
            for picture in 0..4u32 {
                for sample in 0..4u16 {
                    let seq = start.wrapping_add(picture as u16 * 12 + sample * 3);
                    let timestamp = 100 + picture * 3000;
                    packets.push(rtp_pkt(seq, timestamp, false, FU_S));
                    packets.push(rtp_pkt(seq.wrapping_add(1), timestamp, false, FU_M));
                    packets.push(rtp_pkt(seq.wrapping_add(2), timestamp, true, FU_E));
                    expected.push(timestamp);
                }
            }
            packets.shuffle(&mut rand::rngs::StdRng::seed_from_u64(seed));
            let mut received = Vec::new();
            for packet in &packets {
                for event in asm
                    .push_at(packet, now + Duration::from_millis(55))
                    .unwrap()
                {
                    match event {
                        H264AssemblyEvent::Sample(sample) => {
                            assert_eq!(
                                sample.data.as_ref(),
                                [0, 0, 0, 1, 0x65, 0x11, 0x22, 0x33],
                                "seed {seed}"
                            );
                            received.push(sample.rtp_timestamp);
                        }
                        H264AssemblyEvent::Discontinuity { .. } => {
                            panic!("premature loss for seed {seed}")
                        }
                    }
                }
            }
            assert_eq!(
                received, expected,
                "seed {seed}; every packet arrived before the recovery deadline"
            );
        }
    }

    #[test]
    fn paced_repair_late_marker_does_not_restart_visible_hole_deadline() {
        let mut asm = H264AuAssembler::default();
        let now = Instant::now();
        asm.push_at(&rtp_pkt(9, 50, true, IDR_NAL), now).unwrap();
        asm.push_at(&rtp_pkt(10, 100, false, FU_S), now).unwrap();
        asm.push_at(&rtp_pkt(11, 100, false, FU_M), now).unwrap();
        // A's marker (12) and B's start (13) are missing. B's marker
        // exposes both holes now, even though we cannot split A/B yet.
        asm.push_at(&rtp_pkt(14, 100, true, FU_E), now).unwrap();
        let events = asm
            .push_at(
                &rtp_pkt(12, 100, true, FU_E),
                now + RETRANSMIT_GRACE - Duration::from_millis(1),
            )
            .unwrap();
        assert!(matches!(events.as_slice(), [H264AssemblyEvent::Sample(_)]));
        let events = asm.collect_ready(now + RETRANSMIT_GRACE).unwrap();
        assert!(
            matches!(events.as_slice(), [H264AssemblyEvent::Discontinuity { diagnostic, .. }]
            if diagnostic.reason == "retransmit_deadline" && diagnostic.blocked_ms == 150),
            "learning an earlier marker must not give an existing hole another 150 ms"
        );
        assert!(asm.pending.is_empty());
    }

    #[test]
    fn reordered_marker_splits_same_timestamp_samples_before_retransmit() {
        let mut asm = H264AuAssembler::default();
        asm.push(&rtp_pkt(9, 50, true, IDR_NAL))
            .unwrap()
            .expect("anchor sample");

        // The next sample's one-packet marker overtakes the first sample's
        // marker. When the earlier marker arrives, it must split the packets
        // already collected after that boundary and retain both markers.
        assert!(asm.push(&rtp_pkt(10, 100, false, FU_S)).unwrap().is_none());
        assert!(asm
            .push(&rtp_pkt(13, 100, true, IDR_NAL))
            .unwrap()
            .is_none());
        assert!(asm.push(&rtp_pkt(12, 100, true, FU_E)).unwrap().is_none());

        let events = asm.push_events(&rtp_pkt(11, 100, false, FU_M)).unwrap();
        assert!(matches!(
            events.as_slice(),
            [
                H264AssemblyEvent::Sample(first),
                H264AssemblyEvent::Sample(second)
            ] if first.rtp_timestamp == 100
                && second.rtp_timestamp == 100
                && first.key
                && second.key
        ));
    }

    #[test]
    fn fragments_reassemble_even_when_reordered() {
        let mut asm = H264AuAssembler::default();
        // Anchor with a complete first unit.
        asm.push(&rtp_pkt(9, 100, true, IDR_NAL)).unwrap().unwrap();
        // Fragments arrive start, END (marker), middle — out of order.
        assert!(asm.push(&rtp_pkt(10, 200, false, FU_S)).unwrap().is_none());
        assert!(asm.push(&rtp_pkt(12, 200, true, FU_E)).unwrap().is_none());
        let s = asm
            .push(&rtp_pkt(11, 200, false, FU_M))
            .unwrap()
            .expect("contiguous after the late middle arrives");
        // Reconstructed: start code + NAL header (idc|type) + fragments.
        assert_eq!(&s.data[..], &[0, 0, 0, 1, 0x65, 0x11, 0x22, 0x33]);
        assert!(s.key);
    }

    #[test]
    fn a_hole_mid_unit_drops_that_unit_never_a_torn_one() {
        let mut asm = H264AuAssembler::default();
        let now = Instant::now();
        asm.push_at(&rtp_pkt(20, 100, true, IDR_NAL), now).unwrap();
        // Unit 2 loses its middle fragment for good.
        assert!(asm
            .push_at(&rtp_pkt(21, 200, false, FU_S), now)
            .unwrap()
            .is_empty());
        assert!(asm
            .push_at(&rtp_pkt(23, 200, true, FU_E), now)
            .unwrap()
            .is_empty());
        // A newer IDR waits during the bounded NACK window.
        assert!(asm
            .push_at(&rtp_pkt(24, 300, true, IDR_NAL), now)
            .unwrap()
            .is_empty());
        // Once the window really expires, the torn unit never emits: one gap
        // is surfaced and the buffered IDR becomes the clean re-entry point.
        let events = asm
            .push_at(&rtp_pkt(25, 400, true, IDR_NAL), now + RETRANSMIT_GRACE)
            .unwrap();
        assert!(matches!(
            events.as_slice(),
            [
                H264AssemblyEvent::Discontinuity { rtp_timestamp: 200, .. },
                H264AssemblyEvent::Sample(first),
                H264AssemblyEvent::Sample(second)
            ] if first.rtp_timestamp == 300 && first.key
                && second.rtp_timestamp == 400 && second.key
        ));
    }

    #[test]
    fn an_anchored_hole_waits_for_the_retransmit() {
        let mut asm = H264AuAssembler::default();
        asm.push(&rtp_pkt(29, 100, true, IDR_NAL)).unwrap().unwrap();
        // The unit's *first* packet is missing; the marker alone must not
        // emit a headless tail.
        assert!(asm.push(&rtp_pkt(31, 200, false, FU_M)).unwrap().is_none());
        assert!(asm.push(&rtp_pkt(32, 200, true, FU_E)).unwrap().is_none());
        // The NACK retransmit fills the hole late — the unit completes.
        let s = asm
            .push(&rtp_pkt(30, 200, false, FU_S))
            .unwrap()
            .expect("retransmit completes the chain");
        assert_eq!(&s.data[..], &[0, 0, 0, 1, 0x65, 0x11, 0x22, 0x33]);
    }

    #[test]
    fn an_anchored_hole_survives_newer_timestamps_until_the_retransmit() {
        let mut asm = H264AuAssembler::default();
        asm.push(&rtp_pkt(40, 100, true, IDR_NAL)).unwrap().unwrap();

        // At 60 fps the next timestamp arrives in about 17 ms. The live KVM
        // path has a 55 ms RTT, so its NACK retransmit necessarily arrives
        // after one or more newer access units. Seeing a newer timestamp is
        // therefore not evidence that this hole is hopeless.
        assert!(asm.push(&rtp_pkt(41, 200, false, FU_S)).unwrap().is_none());
        assert!(asm.push(&rtp_pkt(43, 200, true, FU_E)).unwrap().is_none());
        assert!(
            asm.push(&rtp_pkt(44, 300, true, IDR_NAL))
                .unwrap()
                .is_none(),
            "newer access units wait behind a still-recoverable reference"
        );

        let repaired = asm
            .push(&rtp_pkt(42, 200, false, FU_M))
            .unwrap()
            .expect("the late NACK retransmit still repairs the older unit");
        assert_eq!(repaired.rtp_timestamp, 200);
        assert_eq!(&repaired.data[..], &[0, 0, 0, 1, 0x65, 0x11, 0x22, 0x33]);
    }

    #[test]
    fn entirely_reordered_picture_is_repaired_before_newer_picture() {
        for base in [100u32, u32::MAX - 150] {
            let mut asm = H264AuAssembler::default();
            let now = Instant::now();
            asm.push_at(&rtp_pkt(30, base, true, IDR_NAL), now).unwrap();
            // All packets of one picture are late, not just an interior
            // fragment. The newer picture makes that sequence hole visible.
            assert!(asm
                .push_at(&rtp_pkt(34, base.wrapping_add(200), true, IDR_NAL), now)
                .unwrap()
                .is_empty());
            let repaired_at = now + Duration::from_millis(55);
            for (seq, marker, payload) in [(33, true, FU_E), (31, false, FU_S)] {
                assert!(asm
                    .push_at(
                        &rtp_pkt(seq, base.wrapping_add(100), marker, payload),
                        repaired_at
                    )
                    .unwrap()
                    .is_empty());
            }
            let events = asm
                .push_at(
                    &rtp_pkt(32, base.wrapping_add(100), false, FU_M),
                    repaired_at,
                )
                .unwrap();
            assert!(
                matches!(events.as_slice(), [H264AssemblyEvent::Sample(first), H264AssemblyEvent::Sample(second)]
                if first.rtp_timestamp == base.wrapping_add(100) && second.rtp_timestamp == base.wrapping_add(200))
            );
            assert!(
                asm.push_at(
                    &rtp_pkt(31, base.wrapping_add(100), false, FU_S),
                    repaired_at
                )
                .unwrap()
                .is_empty(),
                "retired packets stay stale"
            );
        }
    }

    #[test]
    fn entirely_reordered_picture_does_not_restart_repair_grace() {
        let mut asm = H264AuAssembler::default();
        let now = Instant::now();
        asm.push_at(&rtp_pkt(30, 100, true, IDR_NAL), now).unwrap();
        asm.push_at(&rtp_pkt(34, 300, true, IDR_NAL), now).unwrap();
        // Only the older picture's tail is repaired just before expiry.
        assert!(asm
            .push_at(
                &rtp_pkt(33, 200, true, FU_E),
                now + RETRANSMIT_GRACE - Duration::from_millis(1)
            )
            .unwrap()
            .is_empty());
        let events = asm
            .push_at(&rtp_pkt(35, 400, true, IDR_NAL), now + RETRANSMIT_GRACE)
            .unwrap();
        assert!(
            matches!(events.as_slice(), [H264AssemblyEvent::Discontinuity { rtp_timestamp: 200, diagnostic }, H264AssemblyEvent::Sample(first), H264AssemblyEvent::Sample(second)]
            if diagnostic.reason == "retransmit_deadline" && diagnostic.blocked_ms == 150 && first.rtp_timestamp == 300 && second.rtp_timestamp == 400)
        );
        assert!(asm
            .push_at(&rtp_pkt(31, 200, false, FU_S), now + RETRANSMIT_GRACE)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn entirely_reordered_picture_cannot_cross_observed_sequence_boundaries() {
        let mut asm = H264AuAssembler::default();
        let now = Instant::now();
        asm.push_at(&rtp_pkt(30, 100, true, IDR_NAL), now).unwrap();
        asm.push_at(&rtp_pkt(34, 300, true, IDR_NAL), now).unwrap();
        for seq in [30, 34, 35] {
            assert!(asm
                .push_at(&rtp_pkt(seq, 200, true, IDR_NAL), now)
                .unwrap()
                .is_empty());
            assert_eq!(asm.pending.len(), 1, "outside the known sequence hole");
        }
    }

    #[tokio::test]
    async fn paced_recovery_keeps_fragment_count_out_of_the_frame_budget() {
        let mut asm = H264AuAssembler::default();
        let now = Instant::now();
        asm.push_at(&rtp_pkt(1, 50, true, IDR_NAL), now).unwrap();
        asm.push_at(&rtp_pkt(2, 100, false, FU_S), now).unwrap();
        asm.push_at(&rtp_pkt(4, 100, true, FU_E), now).unwrap();

        // Three encoded pictures can contain many paced marker-delimited
        // samples. A packet repaired after 55 ms is still inside the existing
        // 150 ms recovery grace, even when >15 slice groups arrived meanwhile.
        for n in 0..24u16 {
            let ts = 100 + u32::from(n / 8) * 100;
            let events = asm
                .push_at(
                    &rtp_pkt(5 + n, ts, true, IDR_NAL),
                    now + Duration::from_millis(u64::from(n) * 2),
                )
                .unwrap();
            assert!(events.is_empty(), "premature loss at paced sample {n}");
        }
        let events = asm
            .push_at(
                &rtp_pkt(3, 100, false, FU_M),
                now + Duration::from_millis(55),
            )
            .unwrap();
        assert_eq!(events.len(), 25);
        for (index, event) in events.iter().enumerate() {
            let H264AssemblyEvent::Sample(sample) = event else {
                panic!("repaired reference chain must not contain a discontinuity");
            };
            if index == 0 {
                assert_eq!(&sample.data[..], &[0, 0, 0, 1, 0x65, 0x11, 0x22, 0x33]);
            } else {
                assert_eq!(sample.rtp_timestamp, 100 + ((index - 1) / 8) as u32 * 100);
                assert_eq!(&sample.data[..], &[0, 0, 0, 1, 0x65, 0xAA, 0xBB]);
            }
        }
        assert!(asm.pending.is_empty());

        // Exercise the actual engine broadcast too: the repaired release is
        // larger than its shallow queue, but a ready subscriber loses nothing.
        let state = crate::engine::build_test_state("paced-repair-fanout");
        let mut rx = state.subscribe_video();
        let expected: Vec<_> = events
            .iter()
            .map(|event| match event {
                H264AssemblyEvent::Sample(sample) => (sample.rtp_timestamp, sample.data.clone()),
                _ => unreachable!(),
            })
            .collect();
        let consumer = tokio::spawn(async move {
            let mut received = Vec::new();
            for sequence in 1..=25 {
                let inbound = rx.recv().await.expect("ready fanout must not lag");
                assert_eq!(inbound.sample.sequence, sequence);
                received.push((inbound.sample.rtp_timestamp, inbound.sample.data));
            }
            received
        });
        for (index, event) in events.into_iter().enumerate() {
            if let H264AssemblyEvent::Sample(mut sample) = event {
                sample.sequence = index as u64 + 1;
                state.dispatch_video_cooperative("sender", sample).await;
            }
        }
        let received = tokio::time::timeout(Duration::from_secs(1), consumer)
            .await
            .expect("fanout must make progress")
            .unwrap();
        assert_eq!(received, expected);
    }

    #[test]
    fn paced_recovery_keeps_the_existing_deadline_for_unrepaired_loss() {
        let mut asm = H264AuAssembler::default();
        let now = Instant::now();
        asm.push_at(&rtp_pkt(1, 50, true, IDR_NAL), now).unwrap();
        asm.push_at(&rtp_pkt(2, 100, false, FU_S), now).unwrap();
        asm.push_at(&rtp_pkt(4, 100, true, FU_E), now).unwrap();
        for n in 0..24 {
            assert!(asm
                .push_at(&rtp_pkt(5 + n, 100, true, IDR_NAL), now)
                .unwrap()
                .is_empty());
        }
        assert!(asm
            .collect_ready(now + RETRANSMIT_GRACE - Duration::from_millis(1))
            .unwrap()
            .is_empty());
        let events = asm.collect_ready(now + RETRANSMIT_GRACE).unwrap();
        assert_eq!(events.len(), 25);
        assert!(
            matches!(&events[0], H264AssemblyEvent::Discontinuity { diagnostic, .. }
            if diagnostic.reason == "retransmit_deadline"
                && diagnostic.blocked_ms == 150
                && diagnostic.pending_samples == 25
                && diagnostic.pending_frames == 1)
        );
        assert!(events[1..]
            .iter()
            .all(|event| matches!(event, H264AssemblyEvent::Sample(_))));
        assert!(asm.pending.is_empty());
    }

    #[test]
    fn paced_recovery_does_not_restart_the_deadline_for_each_damaged_sample() {
        let mut asm = H264AuAssembler::default();
        let now = Instant::now();
        asm.push_at(&rtp_pkt(1, 50, true, IDR_NAL), now).unwrap();
        // Both holes are observable now, not when they reach the queue head.
        for (seq, marker, payload) in [
            (2, false, FU_S),
            (4, true, FU_E),
            (5, false, FU_S),
            (7, true, FU_E),
            (8, true, IDR_NAL),
        ] {
            assert!(asm
                .push_at(&rtp_pkt(seq, 100, marker, payload), now)
                .unwrap()
                .is_empty());
        }
        let events = asm.collect_ready(now + RETRANSMIT_GRACE).unwrap();
        assert!(matches!(events.as_slice(), [
            H264AssemblyEvent::Discontinuity { diagnostic, .. },
            H264AssemblyEvent::Sample(sample),
        ] if diagnostic.reason == "retransmit_deadline" && sample.key));
        assert!(
            asm.pending.is_empty(),
            "do not charge another 150 ms for an already-expired hole"
        );
    }

    #[test]
    fn paced_recovery_keeps_the_packet_memory_guard_for_one_timestamp() {
        let mut asm = H264AuAssembler::default();
        let now = Instant::now();
        asm.push_at(&rtp_pkt(1, 50, true, IDR_NAL), now).unwrap();
        asm.push_at(&rtp_pkt(2, 100, false, FU_S), now).unwrap();
        asm.push_at(&rtp_pkt(4, 100, true, FU_E), now).unwrap();
        let mut gaps = 0;
        for n in 0..MAX_PENDING_PARTS {
            let events = asm
                .push_at(&rtp_pkt(5 + n as u16, 100, true, IDR_NAL), now)
                .unwrap();
            for event in events {
                if let H264AssemblyEvent::Discontinuity { diagnostic, .. } = event {
                    assert_eq!(diagnostic.reason, "pending_packet_limit");
                    assert_eq!(diagnostic.pending_frames, 1);
                    assert_eq!(diagnostic.pending_packets, MAX_PENDING_PARTS + 1);
                    gaps += 1;
                }
            }
            assert!(
                asm.pending.iter().map(|au| au.parts.len()).sum::<usize>() <= MAX_PENDING_PARTS
            );
        }
        assert_eq!(gaps, 1);
        assert!(asm.pending.is_empty());
    }

    #[test]
    fn pending_window_still_bounds_distinct_frames() {
        let mut asm = H264AuAssembler::default();
        let now = Instant::now();
        asm.push_at(&rtp_pkt(1, 100, true, IDR_NAL), now).unwrap();
        // One torn front unit, then enough complete IDRs to hit the cap before
        // the wall-clock grace expires.
        asm.push_at(&rtp_pkt(2, 200, false, FU_S), now).unwrap();
        asm.push_at(&rtp_pkt(4, 200, true, FU_E), now).unwrap();
        let mut released = Vec::new();
        for offset in 0..MAX_PENDING_FRAMES {
            released = asm
                .push_at(
                    &rtp_pkt(5 + offset as u16, 300 + offset as u32 * 100, true, IDR_NAL),
                    now,
                )
                .unwrap();
        }
        assert_eq!(released.len(), 1 + MAX_PENDING_FRAMES);
        assert!(matches!(
            released.first(),
            Some(H264AssemblyEvent::Discontinuity { rtp_timestamp: 200, diagnostic })
                if diagnostic.reason == "pending_frame_limit"
        ));
        assert!(released[1..]
            .iter()
            .all(|event| matches!(event, H264AssemblyEvent::Sample(sample) if sample.key)));
        assert!(asm.pending.is_empty());
    }

    #[test]
    fn malformed_complete_unit_is_consumed_once_and_recovers_on_key() {
        let mut asm = H264AuAssembler::default();
        asm.push(&rtp_pkt(1, 100, true, IDR_NAL)).unwrap();

        // Anchored and sequence-complete, but an invalid one-byte FU-A packet.
        // It must become one gap rather than being retried forever.
        let events = asm.push_events(&rtp_pkt(2, 200, true, &[0x7c])).unwrap();
        assert!(matches!(
            events.as_slice(),
            [H264AssemblyEvent::Discontinuity { rtp_timestamp: 200, diagnostic }]
                if diagnostic.reason == "invalid_payload"
        ));
        let recovered = asm
            .push(&rtp_pkt(3, 300, true, IDR_NAL))
            .unwrap()
            .expect("next IDR recovers after malformed AU");
        assert_eq!(recovered.rtp_timestamp, 300);
        assert!(recovered.key);
    }

    #[test]
    fn late_retransmit_of_an_abandoned_unit_cannot_clobber_the_live_one() {
        let mut asm = H264AuAssembler::default();
        let now = Instant::now();
        // Unit at ts 100 never completes (tail lost)…
        assert!(asm
            .push_at(&rtp_pkt(40, 100, false, FU_S), now)
            .unwrap()
            .is_empty());
        // …the next unit begins…
        assert!(asm
            .push_at(&rtp_pkt(42, 200, false, FU_S), now)
            .unwrap()
            .is_empty());
        // …and completes only after the older unit's recovery window expires.
        let events = asm
            .push_at(&rtp_pkt(43, 200, true, FU_E), now + RETRANSMIT_GRACE)
            .unwrap();
        assert!(matches!(
            events.as_slice(),
            [
                H264AssemblyEvent::Discontinuity { rtp_timestamp: 100, .. },
                H264AssemblyEvent::Sample(sample)
            ] if sample.rtp_timestamp == 200 && sample.key
        ));
        // A stale retransmit for the abandoned timestamp is ignored rather
        // than creating a second gap or clobbering the live timestamp.
        assert!(asm
            .push_at(&rtp_pkt(41, 100, true, FU_E), now + RETRANSMIT_GRACE,)
            .unwrap()
            .is_empty());
        let s = asm
            .push(&rtp_pkt(44, 300, true, IDR_NAL))
            .unwrap()
            .expect("live stream remains anchored after the stale retransmit");
        assert_eq!(s.rtp_timestamp, 300);
    }

    #[test]
    fn a_headless_tail_never_emits_without_an_anchor() {
        let mut asm = H264AuAssembler::default();
        // Fresh stream joined mid-unit: middle + end fragments only.
        assert!(asm.push(&rtp_pkt(50, 100, false, FU_M)).unwrap().is_none());
        assert!(
            asm.push(&rtp_pkt(51, 100, true, FU_E)).unwrap().is_none(),
            "a contiguous-looking run that doesn't *start* a unit stays dropped"
        );
    }

    #[test]
    fn sequence_wraparound_is_transparent() {
        let mut asm = H264AuAssembler::default();
        asm.push(&rtp_pkt(65534, 100, true, IDR_NAL))
            .unwrap()
            .unwrap();
        assert!(asm
            .push(&rtp_pkt(65535, 200, false, FU_S))
            .unwrap()
            .is_none());
        assert!(asm.push(&rtp_pkt(0, 200, false, FU_M)).unwrap().is_none());
        let s = asm
            .push(&rtp_pkt(1, 200, true, FU_E))
            .unwrap()
            .expect("the chain is contiguous across the wrap");
        assert_eq!(&s.data[..], &[0, 0, 0, 1, 0x65, 0x11, 0x22, 0x33]);
    }

    #[test]
    fn au_start_detection_matches_rtp_payload_shapes() {
        assert!(payload_starts_au(&Bytes::from_static(IDR_NAL)));
        assert!(payload_starts_au(&Bytes::from_static(FU_S)));
        assert!(!payload_starts_au(&Bytes::from_static(FU_M)));
        assert!(!payload_starts_au(&Bytes::from_static(FU_E)));
        // STAP-A aggregates start units too.
        assert!(payload_starts_au(&Bytes::from_static(&[0x78, 0x00, 0x01])));
    }

    #[test]
    fn private_lan_ips_recognised_public_ones_not() {
        // RFC1918 + link-local → LAN.
        assert!(is_private_lan_ip("192.168.1.50"));
        assert!(is_private_lan_ip("10.0.0.3"));
        assert!(is_private_lan_ip("172.16.4.9"));
        assert!(is_private_lan_ip("169.254.10.20"));
        assert!(is_private_lan_ip("fe80::1"));
        assert!(is_private_lan_ip("fd12:3456::1"));
        // Public, CGNAT, and junk → not LAN.
        assert!(!is_private_lan_ip("1.2.3.4"));
        assert!(!is_private_lan_ip("100.64.0.1")); // carrier-grade NAT, not a LAN
        assert!(!is_private_lan_ip("2606:4700::1111"));
        assert!(!is_private_lan_ip("not-an-ip"));
    }

    #[tokio::test]
    async fn loopback_handshake_opens_data_channel() {
        if skip_live_socket_test_on_windows() {
            return;
        }
        // Bring up two peer sessions on the same in-process
        // Transport. No STUN / TURN — they exchange host
        // candidates over the same loopback interface. Verifies
        // the entire offer/answer/candidate cycle plus the
        // data-channel handshake without external dependencies.
        let transport = Transport::new().expect("transport");
        let cfg = RTCConfiguration::default();

        let (offerer, mut off_rx) = transport
            .open_peer_with_config(Role::Offerer, cfg.clone())
            .await
            .expect("offerer");
        let (answerer, mut ans_rx) = transport
            .open_peer_with_config(Role::Answerer, cfg)
            .await
            .expect("answerer");

        let offer = offerer.create_offer().await.expect("create_offer");
        answerer
            .set_remote_description(offer)
            .await
            .expect("answerer.set_remote");
        let answer = answerer.create_answer().await.expect("create_answer");
        offerer
            .set_remote_description(answer)
            .await
            .expect("offerer.set_remote");

        // Pump ICE candidates between the two sides for up to 10s.
        // Either order is fine — we just need both to see the
        // DataChannelOpen event before the deadline.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        let mut off_open = false;
        let mut ans_open = false;

        while (!off_open || !ans_open) && tokio::time::Instant::now() < deadline {
            tokio::select! {
                Some(ev) = off_rx.recv() => {
                    if let TransportEvent::LocalIceCandidate(Some(c)) = &ev {
                        answerer
                            .add_ice_candidate(c.clone())
                            .await
                            .expect("add ice to answerer");
                    }
                    if matches!(ev, TransportEvent::DataChannelOpen) { off_open = true; }
                }
                Some(ev) = ans_rx.recv() => {
                    if let TransportEvent::LocalIceCandidate(Some(c)) = &ev {
                        offerer
                            .add_ice_candidate(c.clone())
                            .await
                            .expect("add ice to offerer");
                    }
                    if matches!(ev, TransportEvent::DataChannelOpen) { ans_open = true; }
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
            }
        }

        assert!(off_open, "offerer never saw DataChannelOpen");
        assert!(ans_open, "answerer never saw DataChannelOpen");

        // A negotiated media track may be idle. No RTP has been sent and
        // on_track has not fired, but its RTCP sender reports must still be
        // read and handed to the receiver's interceptors.
        let sender = offerer.pc.get_senders().await.remove(0);
        let ssrc = sender.get_parameters().await.encodings[0].ssrc;
        let report: Box<dyn webrtc::rtcp::packet::Packet + Send + Sync> =
            Box::new(webrtc::rtcp::sender_report::SenderReport {
                ssrc,
                packet_count: 337,
                octet_count: 791,
                ..Default::default()
            });
        offerer.pc.write_rtcp(&[report]).await.expect("send RTCP");
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let stats = answerer.pc.get_stats().await;
                if stats.reports.values().any(|entry| {
                    matches!(entry, webrtc::stats::StatsReportType::RemoteOutboundRTP(report)
                        if report.ssrc == ssrc && report.reports_sent > 0 && report.packets_sent == 337)
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }).await.expect("idle track's RTCP sender report never reached the receiver");

        offerer
            .send(Bytes::from_static(b"hello"))
            .await
            .expect("send");
        // Drain answerer events for the message.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut got = false;
        while tokio::time::Instant::now() < deadline {
            tokio::select! {
                Some(ev) = ans_rx.recv() => {
                    if let TransportEvent::Message(b) = ev {
                        assert_eq!(b.as_ref(), b"hello");
                        got = true;
                        break;
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
            }
        }
        assert!(got, "answerer never received the app frame");

        offerer.close().await.expect("close offerer");
        answerer.close().await.expect("close answerer");
    }

    #[test]
    fn annexb_nal_scan_finds_types_across_both_start_codes() {
        // 4-byte start code SPS (7), 3-byte start code PPS (8), then IDR (5).
        let au = [
            0, 0, 0, 1, 0x67, 0xAA, // SPS
            0, 0, 1, 0x68, 0xBB, // PPS
            0, 0, 0, 1, 0x65, 0x11, 0x22, // IDR slice
        ];
        let types: Vec<u8> = annexb_nal_types(&au).collect();
        assert_eq!(types, vec![7, 8, 5]);
        assert!(au_has_idr(&au));

        // A delta slice (type 1) alone is not a key.
        let p = [0, 0, 0, 1, 0x41, 0x99];
        assert!(!au_has_idr(&p));

        // Degenerate inputs scan to nothing without panicking.
        assert_eq!(annexb_nal_types(&[]).count(), 0);
        assert_eq!(annexb_nal_types(&[0, 0, 1]).count(), 0);
    }

    #[test]
    fn au_assembler_groups_by_timestamp_and_drops_torn_units() {
        let mut asm = H264AuAssembler::default();
        let now = Instant::now();
        // Two single-NAL packets of one frame; marker closes it.
        assert!(asm
            .push(&rtp_pkt(1, 1000, false, &[0x41, 1, 1, 1]))
            .unwrap()
            .is_none());
        let s = asm
            .push(&rtp_pkt(2, 1000, true, &[0x65, 2, 2, 2]))
            .unwrap()
            .expect("marker completes the unit");
        assert!(s.key, "an IDR NAL anywhere in the unit marks it key");
        assert_eq!(s.rtp_timestamp, 1000);
        // Depacketized single NALs come back with start codes attached.
        assert_eq!(
            s.data.as_ref(),
            &[0, 0, 0, 1, 0x41, 1, 1, 1, 0, 0, 0, 1, 0x65, 2, 2, 2]
        );

        // A unit whose marker never arrives holds newer units only for the
        // bounded retransmit window. Transport reports the gap, then preserves
        // complete AUs; the consumer owns reset-vs-gradual recovery policy.
        assert!(asm
            .push_at(&rtp_pkt(3, 2000, false, &[0x41, 7, 7, 7]), now)
            .unwrap()
            .is_empty());
        assert!(asm
            .push_at(&rtp_pkt(4, 3000, true, &[0x41, 9, 9, 9]), now)
            .unwrap()
            .is_empty());
        let events = asm
            .push_at(&rtp_pkt(5, 4000, true, IDR_NAL), now + RETRANSMIT_GRACE)
            .unwrap();
        assert!(matches!(
            events.as_slice(),
            [
                H264AssemblyEvent::Discontinuity { rtp_timestamp: 2000, .. },
                H264AssemblyEvent::Sample(delta),
                H264AssemblyEvent::Sample(key)
            ] if delta.rtp_timestamp == 3000 && !delta.key
                && key.rtp_timestamp == 4000 && key.key
        ));
    }

    #[tokio::test]
    async fn loopback_video_lane_carries_h264_samples() {
        if skip_live_socket_test_on_windows() {
            return;
        }
        // Same loopback bring-up as the data-channel test, but the
        // assertion is on the provisioned video lane: an Annex-B access
        // unit written on the offerer's track arrives at the answerer as
        // one assembled VideoSample, byte-equal and key-flagged. This is
        // the negotiation-without-renegotiation property end to end:
        // m-line in the one offer/answer, RTP, depacketize, reassembly.
        let transport = Transport::new().expect("transport");
        let cfg = RTCConfiguration::default();

        let (offerer, mut off_rx) = transport
            .open_peer_with_config(Role::Offerer, cfg.clone())
            .await
            .expect("offerer");
        let (answerer, mut ans_rx) = transport
            .open_peer_with_config(Role::Answerer, cfg)
            .await
            .expect("answerer");

        // Lifecycle era: lane 3 doesn't exist until someone asks for
        // it. Prime it with one pre-negotiation write — the write
        // no-ops, but the auto-open attaches the track so the initial
        // offer negotiates it (the engine-driven path renegotiates
        // in place instead; transport tests have no engine).
        offerer
            .send_video(
                3,
                Bytes::from_static(b"\x00"),
                std::time::Duration::from_millis(33),
            )
            .await
            .expect("prime video lane 3");

        let offer = offerer.create_offer().await.expect("create_offer");
        answerer
            .set_remote_description(offer)
            .await
            .expect("answerer.set_remote");
        let answer = answerer.create_answer().await.expect("create_answer");
        offerer
            .set_remote_description(answer)
            .await
            .expect("offerer.set_remote");

        // One synthetic IDR access unit. The H264 payloader parses
        // Annex-B, so the bytes must be a plausible NAL stream.
        let au: Vec<u8> = {
            let mut v = vec![0u8, 0, 0, 1, 0x65];
            v.extend((0..400u32).map(|i| (i % 251) as u8));
            v
        };

        // The track binds only once negotiation + ICE complete, and
        // writes before that are silent no-ops — so keep (re)sending
        // the unit at frame cadence until the far side reports it.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut received: Option<VideoSample> = None;
        let mut send_tick = tokio::time::interval(std::time::Duration::from_millis(50));
        while received.is_none() && tokio::time::Instant::now() < deadline {
            tokio::select! {
                _ = send_tick.tick() => {
                    // A non-zero lane proves the whole pool negotiates and the
                    // far side recovers the lane from the track id (not just
                    // lane 0): write on lane 3, expect it back tagged lane 3.
                    let _ = offerer
                        .send_video(3, Bytes::from(au.clone()), std::time::Duration::from_millis(33))
                        .await;
                }
                Some(ev) = off_rx.recv() => {
                    if let TransportEvent::LocalIceCandidate(Some(c)) = &ev {
                        answerer.add_ice_candidate(c.clone()).await.expect("ice → answerer");
                    }
                }
                Some(ev) = ans_rx.recv() => {
                    match ev {
                        TransportEvent::LocalIceCandidate(Some(c)) => {
                            offerer.add_ice_candidate(c.clone()).await.expect("ice → offerer");
                        }
                        TransportEvent::VideoSample(s) => received = Some(s),
                        _ => {}
                    }
                }
            }
        }

        let sample = received.expect("answerer never received a video sample");
        assert_eq!(sample.data.as_ref(), &au[..], "AU survives byte-exact");
        assert!(sample.key, "IDR unit arrives key-flagged");
        assert_eq!(sample.lane, 3, "the lane survives the round-trip");

        offerer.close().await.expect("close offerer");
        answerer.close().await.expect("close answerer");
    }

    #[tokio::test]
    async fn loopback_audio_lane_carries_opus_frames() {
        if skip_live_socket_test_on_windows() {
            return;
        }
        // The audio twin of the video lane test: an Opus frame written
        // on the offerer's audio track arrives at the answerer as one
        // AudioSample, byte-equal — the same single offer/answer
        // negotiates both lanes, and no reassembly exists to get wrong
        // (one frame per RTP packet, RFC 7587).
        let transport = Transport::new().expect("transport");
        let cfg = RTCConfiguration::default();

        let (offerer, mut off_rx) = transport
            .open_peer_with_config(Role::Offerer, cfg.clone())
            .await
            .expect("offerer");
        let (answerer, mut ans_rx) = transport
            .open_peer_with_config(Role::Answerer, cfg)
            .await
            .expect("answerer");

        // Lifecycle era: lane 5 doesn't exist until someone asks for
        // it. Prime it with one pre-negotiation write — the write
        // no-ops, but the auto-open attaches the track so the initial
        // offer negotiates it (the engine-driven path renegotiates
        // in place instead; transport tests have no engine).
        offerer
            .send_audio(
                5,
                Bytes::from_static(b"\x00"),
                std::time::Duration::from_millis(20),
            )
            .await
            .expect("prime audio lane 5");

        let offer = offerer.create_offer().await.expect("create_offer");
        answerer
            .set_remote_description(offer)
            .await
            .expect("answerer.set_remote");
        let answer = answerer.create_answer().await.expect("create_answer");
        offerer
            .set_remote_description(answer)
            .await
            .expect("offerer.set_remote");

        // One synthetic Opus frame: a valid TOC byte then arbitrary
        // payload — the lane ships bytes, it never parses them.
        let frame: Vec<u8> = {
            let mut v = vec![0x78u8];
            v.extend((0..160u32).map(|i| (i % 251) as u8));
            v
        };

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut received: Option<AudioSample> = None;
        let mut send_tick = tokio::time::interval(std::time::Duration::from_millis(20));
        while received.is_none() && tokio::time::Instant::now() < deadline {
            tokio::select! {
                _ = send_tick.tick() => {
                    // A different non-zero lane (audio pool is independent):
                    // write on lane 5, expect it back tagged lane 5.
                    let _ = offerer
                        .send_audio(5, Bytes::from(frame.clone()), std::time::Duration::from_millis(20))
                        .await;
                }
                Some(ev) = off_rx.recv() => {
                    if let TransportEvent::LocalIceCandidate(Some(c)) = &ev {
                        answerer.add_ice_candidate(c.clone()).await.expect("ice → answerer");
                    }
                }
                Some(ev) = ans_rx.recv() => {
                    match ev {
                        TransportEvent::LocalIceCandidate(Some(c)) => {
                            offerer.add_ice_candidate(c.clone()).await.expect("ice → offerer");
                        }
                        TransportEvent::AudioSample(s) => received = Some(s),
                        _ => {}
                    }
                }
            }
        }

        let sample = received.expect("answerer never received an audio sample");
        assert_eq!(
            sample.data.as_ref(),
            &frame[..],
            "frame survives byte-exact"
        );
        assert_eq!(sample.lane, 5, "the lane survives the round-trip");

        offerer.close().await.expect("close offerer");
        answerer.close().await.expect("close answerer");
    }

    #[tokio::test]
    async fn lanes_are_lifecycle_managed_not_pre_pooled() {
        if skip_live_socket_test_on_windows() {
            return;
        }
        let transport = Transport::new().expect("transport");
        let (session, mut events) = transport
            .open_peer(Role::Offerer, &[], &[])
            .await
            .expect("open");

        // Setup provisions lane 0 only — no 8-lane SDP tax.
        assert_eq!(
            session.open_lane_count(LaneKind::Video),
            PRE_PROVISIONED_LANES
        );
        assert_eq!(
            session.open_lane_count(LaneKind::Audio),
            PRE_PROVISIONED_LANES
        );

        // First write to a closed lane opens it transparently and flags
        // a renegotiation; the write itself is a pre-negotiation no-op.
        session
            .send_video(
                3,
                Bytes::from_static(b"x"),
                std::time::Duration::from_millis(33),
            )
            .await
            .expect("auto-open write");
        assert_eq!(session.open_lane_count(LaneKind::Video), 2);
        let mut saw_reneg = false;
        while let Ok(ev) = events.try_recv() {
            if matches!(ev, TransportEvent::RenegotiationNeeded) {
                saw_reneg = true;
            }
        }
        assert!(saw_reneg, "lane open must flag a renegotiation");

        // A second write to the same lane is quiet — no new flag.
        session
            .send_video(
                3,
                Bytes::from_static(b"y"),
                std::time::Duration::from_millis(33),
            )
            .await
            .expect("write on open lane");
        assert!(
            events.try_recv().is_err(),
            "an already-open lane never re-flags"
        );

        // Explicit open takes the lowest free slot (1: 0 is pre-opened,
        // 3 is auto-opened) — a fresh slot, so it flags a renegotiation.
        // Drain the flag so the close/revive checks below observe
        // silence.
        let lane = session
            .open_media_lane(LaneKind::Video)
            .await
            .expect("explicit open");
        assert_eq!(lane, 1);
        let mut saw_reneg = false;
        while let Ok(ev) = events.try_recv() {
            if matches!(ev, TransportEvent::RenegotiationNeeded) {
                saw_reneg = true;
            }
        }
        assert!(saw_reneg, "a fresh explicit open flags a renegotiation");

        // Close is a *drain*: the slot keeps its m-line, nothing is
        // signaled, and it's idempotent.
        session
            .close_media_lane(LaneKind::Video, 3)
            .await
            .expect("close");
        assert_eq!(
            session.open_lane_count(LaneKind::Video),
            3,
            "a draining lane still holds its m-line"
        );
        assert!(
            events.try_recv().is_err(),
            "a drain is silent — no renegotiation on close"
        );
        session
            .close_media_lane(LaneKind::Video, 3)
            .await
            .expect("double close is a no-op");

        // Reopen within the grace revives the drained lane — same id,
        // zero SDP work. This is the settings stop→start fast path.
        let lane = session
            .open_media_lane(LaneKind::Video)
            .await
            .expect("reopen");
        assert_eq!(lane, 3, "reopen revives the draining lane");
        assert!(
            events.try_recv().is_err(),
            "a revival is free — no renegotiation"
        );

        // A drain past the grace is reaped: slot freed, track removed.
        // The reaper's caller carries the removal in its own offer, so
        // no event fires here either.
        session
            .close_media_lane(LaneKind::Video, 3)
            .await
            .expect("re-close");
        assert!(session.has_reapable_lanes(Duration::ZERO));
        assert!(
            !session.has_reapable_lanes(Duration::from_secs(3600)),
            "a fresh drain is not yet due"
        );
        assert_eq!(session.reap_drained_lanes(Duration::ZERO).await, 1);
        assert_eq!(session.open_lane_count(LaneKind::Video), 2);
        assert!(!session.has_reapable_lanes(Duration::ZERO));

        // With nothing draining, an explicit open claims the lowest
        // free slot again.
        let lane = session
            .open_media_lane(LaneKind::Video)
            .await
            .expect("fresh open after reap");
        assert_eq!(lane, 2, "explicit open takes the lowest free slot");

        // The device ceiling still errors rather than mis-routing.
        let err = session
            .send_video(
                MEDIA_LANES as u8,
                Bytes::from_static(b"z"),
                std::time::Duration::from_millis(33),
            )
            .await
            .expect_err("past-ceiling lane must error");
        assert!(err.to_string().contains("no video lane"));

        session.close().await.expect("close");
    }

    #[tokio::test]
    async fn pinned_lane_drains_but_is_never_reaped() {
        if skip_live_socket_test_on_windows() {
            return;
        }
        let transport = Transport::new().expect("transport");
        let (session, mut events) = transport
            .open_peer(Role::Offerer, &[], &[])
            .await
            .expect("open");

        // Lane 0 is pre-provisioned. Closing it drains the lane (keeps its
        // track) but — being pinned — it is never eligible for reaping, no
        // matter how far past the grace. A re-open therefore always revives
        // the same negotiated track (zero SDP) instead of recycling an
        // m-line, which is the reliable path. This is the CEC console
        // stop→start fast path made durable rather than time-boxed.
        session
            .close_media_lane(LaneKind::Video, 0)
            .await
            .expect("close lane 0");
        assert!(
            events.try_recv().is_err(),
            "a drain is silent — no renegotiation on close"
        );

        // Even at zero grace (maximally eager reaping) the pinned lane is
        // neither counted nor reaped, and it keeps its m-line.
        assert!(
            !session.has_reapable_lanes(Duration::ZERO),
            "the pinned lane never counts as reapable"
        );
        assert_eq!(
            session.reap_drained_lanes(Duration::ZERO).await,
            0,
            "the pinned lane is never reaped"
        );
        assert_eq!(
            session.open_lane_count(LaneKind::Video),
            PRE_PROVISIONED_LANES,
            "the pinned lane keeps its m-line through the drain"
        );

        // Re-open revives the same lane in place, free.
        let lane = session
            .open_media_lane(LaneKind::Video)
            .await
            .expect("reopen pinned lane");
        assert_eq!(lane, 0, "reopen revives the pinned lane in place");
        assert!(
            events.try_recv().is_err(),
            "reviving the pinned lane is free — no renegotiation"
        );

        // Contrast: a transient lane (1+) still reaps past its grace, so the
        // pin is narrowly scoped to the pre-provisioned lane.
        session
            .send_video(
                1,
                Bytes::from_static(b"x"),
                std::time::Duration::from_millis(33),
            )
            .await
            .expect("auto-open transient lane 1");
        while events.try_recv().is_ok() {}
        session
            .close_media_lane(LaneKind::Video, 1)
            .await
            .expect("close lane 1");
        assert!(
            session.has_reapable_lanes(Duration::ZERO),
            "a transient lane past grace is reapable"
        );
        assert_eq!(
            session.reap_drained_lanes(Duration::ZERO).await,
            1,
            "the transient lane is reaped"
        );

        session.close().await.expect("close");
    }
}
