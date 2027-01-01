# Connection engine

The mesh's resilience comes from a layered connection engine whose
recovery is driven by **reliable transport signals** — the data channel
and inbound traffic — not by webrtc-rs's ICE connection state, which lies
in both directions (it reports `Failed` / `Disconnected` on links that are
carrying traffic, and `Connected` with a "nominated, succeeded" pair on
links whose data channel never opened). The design began as a port of
MyOwnLLM's `src/mesh-client.svelte.ts`, but has since **diverged through
field testing** on a Mac / Windows / Linux rig: the old re-handshake
(Tier 4) and room-rejoin (Tier 5) loops are gone — re-handshaking over a
dead channel can't work — replaced by an in-place ICE restart *confirmed
by inbound traffic*, with a clean rebuild as the fallback. This file is
the spec the engine — under `crates/myownmesh-core/src/engine/` — must
hit. The constants are load-bearing edge-case handling; don't relax one
without understanding why it's there.

> **Debugging connection-state reliability?** See
> [`docs/DEBUGGING-CONNECTIONS.md`](docs/DEBUGGING-CONNECTIONS.md) for
> the connection tracer (`myownmesh ctl trace`), the cross-machine
> timeline merger, and the reproduction scenarios — the measure-first
> tooling for finding where the several liveness signals disagree.

## The four layers

The engine runs four independent state machines that compose:

1. **Signaling (Nostr).** Manages the relay socket pool. Tracks
   active REQ subscriptions and replays them on reconnect (see
   [`upstream` item 1][upstream]). Emits "discovered peer" events
   when a peer's announce shows up.

2. **WebRTC + ICE.** Per-peer `RTCPeerConnection`-equivalent. Owns
   ICE candidate gathering, the DTLS handshake, and the data
   channel. Watches `iceConnectionState`; treats `disconnected` as
   transient (see [`upstream` item 2][upstream]).

3. **Cryptographic handshake.** Ed25519 mutual auth via the
   `hello` → `auth_response` exchange, with the 6-char verification
   code as the user-facing anchor. Hello frames retry on a
   schedule (see [Tunables](#tunables)). When both devices support
   hybrid TLS, the signed exchange is followed by mutual TLS 1.3 on
   the ordered data channel. The watchdog covers both exchanges
   until authentication completes.

4. **App protocol.** Frames after the connection becomes ACTIVE:
   `ping`/`pong` heartbeats, `shelve`/`unshelve` topology
   negotiation, `capabilities_update`, generic RPC, and embedder-
   defined typed channels.

### Hybrid data-channel protection

Upgraded peers advertise `hybrid_tls_v1` in Hello and attach a second
Ed25519 signature to AuthResponse. That proof binds the capability to
the same fresh challenge, device IDs and DTLS certificate fingerprint.
Legacy peers accept the original signature and ignore the added field.
A missing proof for an advertised upgrade, an invalid proof, or a
failed hybrid handshake closes the connection. The signed proof can
arrive before Hello. TLS starts after the proof is verified and the
local AuthResponse is queued.

Both ends pin the TLS raw public key to the verified Ed25519 device
identity. The TLS provider offers only X25519MLKEM768, with session
resumption and early data disabled. Approval, control, and application
data use the encrypted channel as soon as the handshake finishes.
The negotiated state is visible in the peer details and
`myownmesh ctl peers <network>`. Native audio and video on RTP still
use classical DTLS-SRTP, and Ed25519 still authenticates device identity.

Compatibility is the default. To accept only hybrid data links, enable
**Require hybrid TLS for data** for the local network (`require_hybrid`).
Changing the setting restarts that network so all links renegotiate.
An older client can still join a compatible network using classical
DTLS. A failed upgrade never retries as classical on the same link.
TURN forwards the encrypted connection intact. When a mesh node forwards
ordinary messages between peers, protection applies separately to each link.
[Private channels](#private-channels) also protect data between the endpoints.

Each TLS application message starts with a four-byte big-endian length.
The sender splits the encrypted stream into ordered data-channel messages
of at most 65,535 bytes including the record prefix. Hybrid links accept
serialized mesh frames up to 16 MiB. Classical links retain the single
data-channel message limit. Oversize sends fail before writing. Traffic
counters on both sides measure serialized mesh bytes before encryption.

The existing handshake watchdog covers both proof exchange and TLS.
Approval and application traffic wait for the selected protection.
Eviction stops application access immediately, even while the signed
denial drains. A cancelled encrypted write retires that session through
the existing transport-close path. Reliable traffic can replay after
reconnection. Failed verification ends the handshake without replay.

To verify a relay path, start the test daemon with
`MYOWNMESH_ICE_RELAY_ONLY=1` and a working TURN configuration. Check that
the selected ICE pair has a relay candidate and that the peer reports
`hybrid_tls`. For a direct LAN check, use a LAN-only network with empty
STUN and TURN lists and check that both selected candidates are hosts.

Each layer fires events upward; the next-higher layer decides
whether the event is a normal transition or a fault to recover from.

## Queue pressure and session lifetime

Run `myownmesh ctl networks list` and look under each network's `traffic`.
The existing `reliable_pending` count includes frames waiting for a link
and frames waiting for acknowledgement. Compare `reliable_pending_bytes`
with `reliable_byte_limit` to see how much of the shared network budget
is occupied. Each entry counts its encoded JSON channel and payload.
This measures backlog, excluding allocator and transport overhead.

The limit is 16 MiB on 32-bit targets and 32 MiB on 64-bit targets.
The existing per-peer limit of 256 entries still applies. When either
limit is reached, a new send fails immediately and increments
`reliable_refused`. Existing entries keep their place and original
deadline across reconnects. `reliable_expired` counts missed delivery
deadlines. Both counters start at zero on network join.

`rpc_pending` counts outgoing RPCs and streams on the network. A call
belongs to its original peer. Losing that connection ends the call and
cancels its inbound handlers. Interrupted streams return an error before
EOF. Callers decide whether a new call is safe.
A dropped stream receiver is reclaimed on the existing state-watch tick.

## The recovery ladder

Ordered cheapest → most disruptive. On per-peer trouble the engine tries
to recover the link **in place**; only when that fails to restore traffic
does it rebuild. ICE-state changes drive *recovery actions* — never
teardown (see [Teardown authority](#teardown-authority)). The tier names
survive on `ConnectionTier` for the GUI; `Rehandshake` / `RoomRejoin` are
retained as wire/UI variants but the engine no longer produces them.

| Tier | Trigger | Action | Notes |
|------|---------|--------|-------|
| **1. Steady** | Inbound frame arrives | Reset `last_recv_at`; if the peer was recovering, promote it back (`tier → Steady`). | Inbound traffic is the one signal that *confirms* a link is really carrying frames. |
| **2. Wake probe** | Wake event (OS or tick gap > `WAKE_DETECTION_THRESHOLD_MS`) | Ping all peers; any that don't answer within `WAKE_PROBE_DELAY_MS` (1.5 s) are **rebuilt**. | Catches resume-from-sleep where heartbeats were paused. |
| **2.5. ICE watchdog** | ICE reports `Disconnected` or `Failed` | The state watch checks disconnected peers after `ICE_DISCONNECTED_RESTART_MS` (1 s). Recent inbound traffic defers a failure until the path has been quiet for `HEARTBEAT_TIMEOUT_MS`. | Recheck the live ICE state on each pass. A failed link may never send another state change. An in-flight restart keeps its own confirmation deadline. |
| **3. ICE restart + traffic-confirm** | Network change (primary IP moved) or ICE failed | `renegotiate_ice` per peer, forced past the stale `Connected` a just-moved interface reports. When ICE reconnects, fire a confirm-ping and wait for **inbound traffic** to prove the path carries frames — `Connected` alone doesn't. Traffic → `Steady`. | Recovers a Wi-Fi↔cellular handoff in place, in seconds. Only the deterministic offerer emits the offer (no glare); single-flighted so the watchdog + network-watch don't flood signaling. |
| **4. Rebuild** | The data channel closed, the peer replaced its connection, or the session failed to establish or prove liveness. | Drop the affected session and authenticate a fresh peer connection through the usual offer and answer exchange. | A restart has 30 s to restore connectivity. Once ICE connects, wait up to 10 s for inbound traffic. A repeated disconnect cannot extend either deadline. |
| **6. Stop + Start** | Signaling / STUN / TURN config edit | Reconcile teardown + fresh start, immediately. | Triggered only by user action — never automatic recovery. |

### Manual reconnect (the refresh button)

A user-facing "refresh / reconnect" control should drive **tier 3 in place**,
not a leave-then-rejoin. `NetworkState::reconnect(peer)` (control:
`NetworkReconnect { network, peer }`, CLI: `ctl networks reconnect`) runs the
*same* redial-signaling-then-renegotiate-ICE path the network-change watcher
uses (`network_watch::reconnect_all_in_place` / `reconnect_peer_in_place`),
with no `Leave` and no teardown. `peer` omitted reconnects every peer on the
network; `peer` set reconnects one (a per-node refresh).

This matters because a leave-then-rejoin is **tier 6 aimed at the wrong
problem**: it announces a departure (peers drop the session, per [Teardown
authority](#teardown-authority)) and, in an embedder that caches per-peer
app-state keyed off presence, throws that cache away — so a refresh on *one*
side strands the *other* on a stale session until it, too, refreshes. The
in-place reconnect keeps every session and all app-level state, so a refresh
nudges a quiet link back without taking the peer down with it.

## Teardown authority

The ladder *recovers* a link; what decides a link is **dead** is
deliberately narrow and keyed only off reliable signals — never
webrtc-rs's ICE connection state, which has been observed reporting
`Failed` / `Disconnected` on links carrying traffic and `Connected` (with
a "nominated, succeeded" pair) on links whose data channel never opened. A
peer can require a rebuild for the following reasons.

1. **Connect-timeout** — a session whose **data channel never opened**
   within `DATA_CHANNEL_OPEN_TIMEOUT_MS` of creation. The data-channel
   `open` event (DTLS + SCTP genuinely up) is the one unambiguous
   "we connected" milestone, so this is the single clock for a
   *connecting* peer. It replaced the old ICE-`Checking` timeout and its
   succeeded-but-not-nominated grace window.
2. **Data-channel close** — a `DataChannelClosed` / PC-`Closed` event, the
   authoritative transport-dead signal for an *open* peer.
3. **Inbound silence** — no frame received past the heartbeat grace or
   the restart verification deadline. Once the disconnect watchdog starts a
   restart, it stops issuing offers or nudges for that same disconnect.
4. **A new remote connection** — a changed DTLS fingerprint on a fresh
   offer or a correlated answer. A fresh offer also replaces a connection
   still stuck opening its data channel after the negotiation grace.

Everything else — ICE `Disconnected` / `Failed`, a stale nominated pair —
only ever *schedules an in-place restart* (`renegotiate_ice`); it never
tears a peer down on its own.

## Discovery and recovery

The first sighting of a peer prompts a presence reply. Further sightings
refresh the peer's discovery timestamp silently, including announcements
reflected by older clients. A silent network still discovers peers without
dialing them. A listen-only observer never advertises itself.

A Nostr departure can come from either the peer or the relay on socket
loss. Like a lost mDNS sighting, it rearms discovery while preserving a
working transport. An explicit `PeerLeft` still ends the session. When a
departure was missed, a gap of two normal announcement periods also
rearms a reply on the next sighting. Discovery timestamps never count
as authenticated transport traffic.

Discovery replies share the existing one-second broadcast floor with
recovery. If another peer arrives during that window, one pending reply
covers the burst on the next eligible state-watch pass. Any intervening
reactive broadcast satisfies it. Wake, handoff and ICE recovery can still
prompt a broadcast independently. Every refresh continues through pending
offer replay, liveness checks, topology selection and pinned redial.

Discovery history belongs to the network. Closing a transport leaves the
last sighting intact. The existing state-watch pass expires idle records
after two announcement periods once both the retry intent and any
unanswered cooldown have ended.
No extra timer or discovery-only connection is needed.

An initial offer can be replayed with the same ID and gathered candidates
while an answer is outstanding. If the channel times out with neither
an answer nor remote candidates, new attempts back off for 2, 8, 30, 60,
then 120 seconds. A refresh neither cancels that delay nor triggers a
room-wide reply. Directed retries to a recently seen unanswered peer
also skip the broadcast. The retry supervisor keeps its original grace
deadline. Expiring an intent stops scheduled retries while the remaining
cooldown still applies to discovery-driven dials.

A return after a departure or a long gap, an explicit dial, wake or a
local path change can expedite recovery. Reconnecting the signaling socket
alone preserves the delay. Applying remote SDP clears the unanswered
streak. Incoming offers can still be answered during a cooldown.

On Silent networks the deliberate caller or pin holder owns recovery.
A parked pin that sees the peer during cooldown gets one deferred attempt
on the existing supervisor pass. Losing discovery cancels that deferred
attempt. If two initial offers cross, the lower device ID keeps its offer
and the higher ID answers. This rule excludes working connections, media
renegotiation and in-place ICE restarts.

### Venue failures

A Venue is a signaling surface at a connection point. Two Nostr paths
on the same host are two Venues. Each owns its subscription, admission
and retry state. Mesh membership owns the authenticated peer transport.
STUN and TURN help ICE find a usable path, independently of discovery.

The native driver and browser use the policy in
[recovery.rs](crates/myownmesh-protocol/src/recovery.rs). An initial
offer reuses its ID and gathered candidates every eight seconds within
the original 30-second opening budget. A matching answerer can resend
its answer only for that transport generation. A different fingerprint,
ICE credential or media identifier invalidates that replay.

When public fallback is allowed, the primary set must be unavailable
for 20 seconds before the supervisor can start public Nostr Venues.
The browser uses a shorter grace for transient lookups. An upgrade
alone proves nothing. A primary must acknowledge the room and remain
admitted continuously for ten seconds before fallback retires. The
native supervisor samples on its existing three-second tick.

If only one peer loses the primary, the other might never enter
fallback. To cover this case, configure a common active Venue reachable
by both, within the redundancy and denylist limits. Prefer a trusted
second endpoint. A public relay can read signaling metadata, including
identifiers and ICE addresses. It cannot supply TURN if your only
TURN server is down. A new custom network submitted via `network_add`
defaults public fallback off when omitted. Existing saved configurations
retain their defaults. Send `signaling.public_fallback` explicitly when
creating a network for a specific deployment.

### Private channels

Choose the same directed channel on both native endpoints. Ordinary channels,
RPC, broadcasts and media retain their current delivery and trust model.

```rust
let notes = network.private_channel::<String>("notes");
let mut incoming = notes.subscribe();
notes.send_to(&recipient, &"project ready".to_owned()).await?;
```

The daemon can select the same channel by its reserved wire name
`__mom.private.v1/notes`. Private broadcast is disabled. A direct link uses
its negotiated protection, including the network's existing hybrid policy.
Acknowledged sends still require a direct link. Use `send_to` for routing.

For a routed send both endpoints must know each other through the local roster
or signed membership. The carrier forwards opaque flights on the ordinary relay
wire. The existing mutually pinned hybrid TLS implementation binds a distinct
protocol, app and network to the session. No new keys are published. The receiving
engine checks current membership before consuming a flight. The authenticated
receipt confirms dispatch to the channel router. It does not confirm application
processing. The receipt can be lost after delivery, so retry only idempotent work.

Each network keeps at most 32 incoming and 32 outgoing endpoint streams, one
in-flight message and eight queued messages per destination. Routed JSON,
including its private channel name, is limited to 40 KiB. This leaves room for
encoding and handshake data on older hops. Larger sends fail. The existing
reliable-send tick reclaims idle streams after five minutes and outstanding
flights at the handshake deadline. The next send opens a fresh stream.
This does not affect offline membership or open new physical connections.
An older forwarder may carry the envelopes. An unsupported routed destination,
failed handshake or dropped receipt returns an error without a plaintext retry.

### Reproduce a failure

Run these from the repository root. They need no public relay.

```sh
cargo test --locked -p myownmesh-protocol --features nostr --test venue_failures
cargo test --locked -p myownmesh-signaling --lib asymmetric_outage
cargo test --locked -p myownmesh-core --lib replayed_offer_recovers
cargo test --locked -p myownmesh-core --test pinned_support
cargo test --locked -p myownmesh-core --test topology_recovery -- --ignored --test-threads=1
```

The simulator drives 512 independent recovery policies through 72
virtual hours, then tests signed offer and answer loss separately.
The socket and WebRTC tests exercise real transports. Virtual time
does not establish long-running resource usage or relay capacity.

### Reading the counters

Each network's `traffic.recovery` snapshot reports `discoveries` (first
sightings and returns within `announces_rx`), `initial_offers`,
`recovery_offers`, `replayed_offers`, `restart_offers`, and `media_offers`.
Each queued offer goes into one bucket before driver fan-out.
`unanswered_timeouts` counts reclaimed offers with no answer or remote
candidates. `activations` counts transitions to mutually approved Active
on this endpoint, including incoming connections. These counters stay
local. See [relay counters](docs/SERVICES.md#3-verify-traffic-is-actually-arriving) for publications observed
by the server.

Compare `starts` to `opens` for channel establishment, then `activations`
for authentication and mutual approval. Attempts in progress count as
starts. `open_p50_ms` and `open_p95_ms` are histogram upper bounds from
session creation to channel open. Missing values mean no samples or a
percentile beyond 30 seconds. `direct_opens` and `turn_opens` exclude
unknown pairs. `recovery_opens` requires a pending reconnect intent.
`replayed_answers` counts answers requeued for the same offer.
`fallback_admissions` and `fallback_negotiations` count admitted fallback
subscriptions and first accepted copies of directed messages on them
during the current driver lifetime. An accepted message alone cannot
establish that fallback caused a successful connection.

## Tunables

Live in `crates/myownmesh-core/src/engine/scheduler.rs` as `pub const`s.

```
HANDSHAKE_TIMEOUT_MS                = 30_000              // tear-down if no auth_response in 30s
HANDSHAKE_HELLO_RETRY_SCHEDULE_MS   = [5_000, 7_000, 10_000]

HEARTBEAT_INTERVAL_MS               = 30_000              // ping cadence on active connections
HEARTBEAT_TIMEOUT_MS                = 30_000              // silence past TIMEOUT + WAKE_DETECTION → rebuild
WAKE_DETECTION_THRESHOLD_MS         = HEARTBEAT_INTERVAL_MS * 2  // 60s tick gap = "we slept"
WAKE_COALESCE_MS                    = 2_000               // dedupe wake events fired close together
WAKE_PROBE_DELAY_MS                 = 1_500               // tier-2 probe wait (also the announce-driven probe's confirm window)
ANNOUNCE_LIVENESS_IDLE_MS           = HEARTBEAT_INTERVAL_MS + WAKE_PROBE_DELAY_MS
LIVENESS_PROBE_MIN_INTERVAL_MS      = 5_000               // single-flight floor for the announce-driven liveness probe

ICE_DISCONNECTED_RESTART_MS         = 1_000               // tier-2.5 watchdog: how long Disconnected before restart
STATE_WATCH_INTERVAL_MS             = 2_000               // shared state watch, including ICE and reconnect work
NETWORK_CHANGE_RESTART_COOLDOWN_MS  = 5_000               // coalesce the IP-flip burst of one handoff (offline edges exempt)

DATA_CHANNEL_OPEN_TIMEOUT_MS        = 30_000              // connecting peer: rebuild if the data channel never opens
RESTART_TRAFFIC_GRACE_MS           = 10_000              // after ICE reconnects: rebuild if no inbound traffic confirms
RELAY_RESCUE_MIN_INTERVAL_MS        = 30_000              // throttle for the "0 remote candidates" forced relay redial
STALE_INBOUND_MS                    = (signaling crate)   // inbound-silence threshold for zombie clearing on a fresh offer
RECONNECTING_GRACE_MS               = 90_000              // reconnect grace and default reliable message lifetime

SIGNALING_DIAG_HEARTBEAT_MS         = 5 * 60 * 1000       // periodic "all relays OK" diag emit
NETWORK_WATCH_POLL_MS               = 3_000               // network-change watcher poll cadence
DEFAULT_SIGNALING_REDUNDANCY        = 5                   // selection target, limited by the configured relay list

DEFAULT_RING_N_PREFERRED            = 3                   // 2 neighbors + 1 shortcut (TopologyMode assoc const, config.rs)

DIAG_MAX                            = 80                  // diag ring buffer cap
```

## Edge cases handled

Field-discovered behaviors the engine implements — many pinned down on
the Mac / Windows / Linux rig with the connection tracer. The comments in
the source files carry the rationale; this section is the index.

- **A process restart changes the DTLS fingerprint.** A fresh offer or
  a matching answer with a different fingerprint means the other endpoint
  has replaced its peer connection. Rebuild locally and authenticate again.
  A change of ICE credentials alone keeps the existing session. Untagged
  legacy answers cannot trigger a rebuild on a fingerprint change.

- **Reliable delivery has a fixed deadline.** By default, a message can
  wait one reconnect window (90 seconds) from enqueue. A caller-supplied
  lifetime takes precedence. Disconnecting and replaying the message
  leave the deadline unchanged.

- **Traffic confirms recovery, not ICE.** When an in-place ICE restart
  reaches `Connected`, the engine does *not* declare the peer recovered —
  webrtc-rs reports `Connected` on dead TURN paths that carry no frames.
  It fires a confirm-ping and waits for inbound traffic; only a received
  frame promotes the peer back to `Steady`. No traffic within the grace →
  rebuild. (`handle_ice_state_change` / `handle_inbound_frame` /
  `ice_watchdog`.)

- **Silence rebuilds; it never re-handshakes.** A live channel keeps
  `last_recv_at` fresh via the heartbeat pong, so silence past the window
  means the *transport* is dead — re-sending `hello` over it can't work.
  The heartbeat and wake-probe paths drop + rebuild instead.

- **A re-announce confirms the link with traffic, not with ICE.** A peer
  that restarted, crashed, or lost power re-announces but can't always send a
  `Leave`, and the session it left on our end may have ICE still (falsely)
  reporting `Connected` — invisible to the re-offer (Sighted-only), the
  in-place renegotiate (fires on ICE *not* connected), and the zombie clear
  (bails on `Connected`). So an announce from a peer we hold Active/Shelved
  whose inbound has gone silent past `STALE_INBOUND_MS` fires a confirm-ping
  and, after `WAKE_PROBE_DELAY_MS`, rebuilds if still silent — the wake probe,
  driven by presence instead of an OS resume. The rebuild is `HeartbeatTimeout`
  (recoverable), so the offerer re-offers and the answerer takes a fresh offer
  and both realign without a `Leave`. Single-flighted
  (`LIVENESS_PROBE_MIN_INTERVAL_MS`) and gated on inbound-silence so a
  steady-state announce cadence never churns a healthy peer
  (`confirm_active_session_on_announce`). This also covers a restart
  when the relay couldn't distinguish a deliberate exit from a lost
  signaling socket.

- **Stuck answerer rebuilds on a fresh offer.** The offerer creates the
  data channel, so an answerer whose data channel never opened can't fix
  itself by renegotiating onto the stuck PC (it just re-resets ICE — a
  mutual-re-offer deadlock that pins the peer at Sighted over TURN). A
  fresh offer for a connecting peer past the grace drops the stuck PC and
  builds a clean one to answer, aligning generations.

- **Offline edges are never coalesced.** The network-watch restart
  cooldown folds the IP-flip *burst* of one handoff into a single restart
  — but going offline, and especially the interface *returning*, always
  run the full handler (force relay redial + ICE restart + clear the
  offline latch). Coalescing the return was a bug that left the engine
  deaf and forced the slow rebuild path.

- **Outbound signaling buffered across a relay reconnect.** A network
  change forces the relay to redial at the same instant it publishes the
  ICE-restart offers; without buffering they're dropped into the
  reconnecting socket and the peer never hears them. The next relay up
  replays them (bounded + TTL'd). Dual of inbound subscription-replay.

- **Link-local addresses filtered from ICE gathering.** `fe80::/10` and
  `169.254/16` can't be bound without a scope id, so the agent failed one
  bind at a time — a dozen per gather. An `ip_filter` drops them up front
  (ULAs, RFC-1918, and globals are kept).

- **Subscription replay on Nostr reconnect.** Without this, a
  network swap (wifi → hotspot) silently stalls re-handshake for
  ~90 s because the new socket has no relay-side REQ state.
  Implemented natively in
  `crates/myownmesh-signaling/src/nostr/relay.rs::SubscriptionReplay`;
  see `crates/myownmesh-signaling/src/upstream.rs` item 1.

- **ICE-disconnected is transient.** Treating `connectionState ==
  disconnected` as `live` would block re-handshake on the side
  that didn't itself swap networks for 15-30 s. Engine considers
  it transient and starts the 7.5 s grace immediately.

- **Inbound-recency zombie clearing.** Even with the above, ICE
  consent freshness can take longer than the heartbeat
  cadence to detect a dead path. The engine tracks
  last-inbound-message-per-peer; gaps > 25 s mark the prior
  connection a zombie regardless of `connectionState` and let
  the next announce drive a fresh handshake.

- **Offer-pool flush on peer drop.** Pre-warmed WebRTC offers
  carry the gathered ICE candidates from when they were created;
  after a local network change they're unanswerable. On any peer
  drop, the engine drains the pool (throttled to once / 10 s) so
  the next checkout produces a fresh offer with current
  candidates.

- **State-transition logging.** Trystero defaults to one log per
  announce per relay (≈ 1 log / s / peer). Engine logs only on
  lifecycle transitions (`fresh → offering → connected → ...`)
  plus stuck-thresholds at 15 / 30 / 60 s of waiting for an
  answer. Per-event logs are suppressed by default.

- **Hello retry schedule.** Three hellos at 5 / 7 / 10 s — not
  exponential; we want the second attempt fast (5 s, before the
  user gets impatient) but back off after that to avoid filling
  the data channel with retries when the other side is genuinely
  not coming back.

- **Verification-code regen on each hello.** Codes are
  per-handshake, not per-peer. Replaying an old hello with a
  reused code is rejected by the engine on second sight to
  defeat a slow attacker who recorded one user-approval.

- **Tier 2.5 fires before the consent-freshness timeout.** The ICE
  watchdog at 1 s beats webrtc-rs's ~5 s consent-freshness reconnect
  attempt; the engine repairs in place rather than destroying the data
  channel.

## Invariants the engine maintains

1. **No coordinator.** Every topology decision is local and
   deterministic. Two peers running the same algorithm over the
   same sorted input agree on shelving without a round trip.

2. **Authenticate first, approve second.** The ed25519 signature
   check happens before any user-facing prompt; the user only
   ever sees an approval request for a peer who's already proven
   they own the keypair they claim.

3. **Roster is the only persistent trust.** Verification codes
   are ephemeral. Long-term "I know this peer" lives entirely in
   `~/.myownmesh/mesh/rosters/{network_id}.json`.

4. **Per-network isolation.** Rosters, approvals, and topology
   selectors are per-`network_id`. Switching networks atomically
   swaps to the new roster — no cross-contamination.

5. **Forward-compatible frames.** Receivers silently drop
   unknown `kind` values rather than failing the stream. New
   message kinds gate at the [`features`][features] matrix.

## Anti-patterns

Do not:

- **Add a global retry budget.** Per-peer, per-tier budgets are
  what keep one bad peer from preventing recovery of healthy
  peers.

- **Coalesce diag logs at the engine layer.** Embedders may want
  every transition for an Activity log; let them filter.

- **Mix sleeping and tokio timers.** Use `tokio::time::interval`
  / `tokio::time::sleep` exclusively so the wake detector
  triggers correctly on `Instant` discontinuities.

- **Bypass the topology selector.** Adding "but just for this
  one peer" logic that doesn't go through `select_preferred`
  breaks the symmetry property and produces orphaned shelves.

[upstream]: ./crates/myownmesh-signaling/src/upstream.rs
[features]: ./crates/myownmesh-protocol/src/protocol/features.rs
