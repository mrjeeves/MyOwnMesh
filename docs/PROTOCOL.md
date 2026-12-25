# Wire protocol

Mesh control messages use JSON with a `kind` discriminator. See the
[wire types](../crates/myownmesh-protocol/src/protocol/) and
[protocol constants](../crates/myownmesh-protocol/src/lib.rs).

```
PROTOCOL_VERSION  = 1
SIGN_DOMAIN_TAG   = "myownmesh-mesh-auth-v1:"
TRYSTERO_APP_ID   = "myownmesh-cloud-mesh-v1"
```

A receiver that sees an unknown `kind` silently drops the frame. New
optional message kinds are gated per-peer via the `features` matrix
on the `hello` frame so a sender doesn't waste cycles on a peer that
doesn't speak them.

## Frame envelope

```jsonc
{
  "kind": "<discriminator>",
  // ...kind-specific fields
}
```

Each variant below lists its discriminator and the fields it carries.
All field names are snake_case.

---

## Handshake

### `hello`
First frame on a fresh data channel from each side.

| Field | Type | Notes |
|---|---|---|
| `protocol` | u32 | Wire-protocol version. v1 today. |
| `device_id` | string | Bare-pubkey Device ID (base32-lowercase, 52 chars). |
| `label` | string | Self-reported human label. Cosmetic. |
| `nonce` | string | Random 32-byte challenge, base32-lowercase. |
| `verification_code` | string | 6-char `[a-z0-9]`. Read aloud over voice. |
| `capabilities` | object? | `CapabilityAdvert` — see below. Optional. |
| `max_connections` | u32? | Hint to the topology selector. |
| `features` | string[] | Capability ids the sender claims. |
| `app_version` | string? | Cosmetic. |

The other side signs
`SIGN_DOMAIN_TAG || nonce || my_device_id || their_device_id`
with their ed25519 secret key and returns the signature in
`auth_response`.

### `auth_response`
Proves possession of the secret key matching `hello.device_id`.

| Field | Type | Notes |
|---|---|---|
| `signature` | string | Base32-lowercase ed25519 signature of the domain-tagged payload. |

### `approve`
Sent once the local side has cleared the peer (either auto-approved
from the roster, or the user clicked "approve"). Empty payload. Both
sides must observe each other's `approve` before the connection
transitions to ACTIVE.

### `deny`
Sent when the local side rejects the peer. Carries an optional reason
string. The peer should not reconnect until the user approves again.

| Field | Type | Notes |
|---|---|---|
| `reason` | string? | Optional human-readable explanation. |

---

## Keepalive

### `ping` / `pong`
| Field | Type | Notes |
|---|---|---|
| `t` | i64 | Sender's monotonic timestamp (ms). Echoed back unchanged so the sender can compute RTT against its own clock. |

The [liveness policy](../crates/myownmesh-protocol/src/liveness.rs) sets a
30-second heartbeat interval. The silence threshold is 90 seconds including
the wake allowance. Transport failures can trigger [recovery](../CONNECTION-ENGINE.md)
sooner.

---

## Topology

The signed topology selects preferred connections. Local recovery can
retain extra direct links without changing the signed policy. Only
authenticated, open channels count as working replacements.

- Full mesh keeps every pair connected.
- Ring forwards clockwise toward the destination. After a missing
  neighbor persists for an offer replay interval, devices try progressively
  more distant neighbors.
- A spoke missing a preferred hub tries other configured hubs first. If
  no hub is available for a channel-open timeout, it tries direct peers
  in batches. Spokes never gain forwarding authority.

The recovery pass reuses discovery, admission, eviction and retry rules.
Extra links lose their preference once the usual paths are stable for
an offer replay interval. Pruning requires both endpoints to shelve the link.

### `shelve`
"I'm not going to send you application traffic for now — keep the
data channel open as a heartbeat path."

| Field | Type | Notes |
|---|---|---|
| `reason` | string? | Surfaced in the Activity log. Optional. |

### `unshelve`
Reverses `shelve`. Empty payload. The receiving side may now expect
app traffic again.

Each side tracks `local_shelved` (we sent shelve) and `remote_shelved`
(they sent it) independently. A connection is effectively shelved
when either flag is set.

---

## Capabilities

### `capabilities_update`
Push an updated `CapabilityAdvert` to peers. Receivers replace their
cached copy wholesale.

| Field | Type | Notes |
|---|---|---|
| `capabilities` | `CapabilityAdvert` | New advertisement. |

### `CapabilityAdvert` shape
| Field | Type | Notes |
|---|---|---|
| `tags` | string[] | Embedder-defined capability tags. |
| `app_version` | string? | |
| `max_connections` | u32? | |
| `extra` | json | Embedder-defined structured advertisement. |

---

## RPC

### `rpc_request`
| Field | Type | Notes |
|---|---|---|
| `request_id` | string | Caller-generated, unique within in-flight map. |
| `method` | string | Embedder-defined dispatch key. |
| `payload` | json | Opaque to the mesh. |
| `streaming` | bool | When true, expect `rpc_stream_chunk`+`rpc_stream_end` rather than `rpc_response`. |

### `rpc_response`
| Field | Type | Notes |
|---|---|---|
| `request_id` | string | Echoes the request id. |
| `ok` | json? | Result payload on success. Mutually exclusive with `error`. |
| `error` | string? | Error message on failure. |

### `rpc_stream_chunk`
| Field | Type | Notes |
|---|---|---|
| `request_id` | string | |
| `seq` | u64 | Monotonic sequence number. WebRTC preserves order, so this is informational. |
| `payload` | json | One chunk of the streamed response. |

### `rpc_stream_end`
| Field | Type | Notes |
|---|---|---|
| `request_id` | string | |
| `error` | string? | Set when the stream terminated abnormally. |

---

## Application channels

### `channel`
Carries embedder payloads on a named typed channel. The mesh treats
the payload opaquely; embedders define their own serialization via
`Channel<T>`.

| Field | Type | Notes |
|---|---|---|
| `channel` | string | The channel name; same on both sides. |
| `payload` | json | The serialized application body. |

---

## Handshake sequence

```
Side A                                              Side B
  │                                                  │
  ├── hello {device_id, nonce, code, ...} ─────────▶ │
  │ ◀───────── hello {device_id, nonce, code, ...} ─┤
  │                                                  │
  │ verifies B's claimed device_id against pubkey ─▶ │
  │ ◀────────── auth_response {signature(payload)} ─┤
  ├── auth_response {signature(payload)} ─────────▶ │
  │                                                  │
  │   each side either:                              │
  │     a) finds peer in roster → auto-approve       │
  │     b) prompts user with verification_code       │
  │                                                  │
  ├── approve ───────────────────────────────────▶  │
  │ ◀──────────────────────────────────── approve ──┤
  │                                                  │
  │            ACTIVE — app traffic flows            │
  │ ◀──── ping / pong / channel / rpc_* / shelve ──▶│
```

The exact byte-shape of the domain-tagged payload that both sides
sign:

```
SIGN_DOMAIN_TAG + nonce + "|" + my_device_id + "|" + their_device_id
```

— see `crate::signing::handshake_payload`. The `|` separators ensure
no `nonce` value can be reinterpreted as part of a device id when the
concatenation is parsed back. Both `device_id` fields are the
canonical base32-lowercase pubkey portion (display suffixes stripped).

---

## Forward-compatibility rules

1. **Unknown `kind`**: receiver silently drops the frame. New
   message kinds added in future revisions don't break older peers.

2. **Unknown fields**: serde deserialization ignores extra fields by
   default. Embedders can add fields to `CapabilityAdvert.extra` without
   protocol-level coordination.

3. **Optional fields with sensible defaults**: a v1 receiver missing
   an optional field treats it as the default (`None`, empty list,
   etc.).

4. **`features` gate optional message kinds**: senders consult the
   peer's advertised `features` list before sending an optional frame.
   Older peers that don't advertise a feature don't receive it.

5. **Bump `PROTOCOL_VERSION` only when an existing message's shape
   changes incompatibly.** Additive changes don't bump.

---

## Signaling envelope (Nostr)

Out-of-band signaling splits across two Nostr event kinds by message
class:

- **Presence / announce** travels as a NIP-01 *stored* regular event,
  **kind `1077`** (stored range 1000–9999). Stored so a late joiner's
  `REQ since=now-300s` is replayed by the relay with everyone's recent
  announces — without that, discovery degenerates into a star around
  whichever existing peer happens to re-announce inside the new
  joiner's window.
- **Connection negotiation** — offer / answer / ICE candidate / leave —
  travels as an *ephemeral* event, **kind `21077`** (ephemeral range
  20000–29999), which relays forward live but never persist. Negotiation
  is point-in-time and must not be replayed onto a future session, so it
  is deliberately ephemeral.

The driver subscribes to both kinds, and the receive path enforces the
split: an announce is honoured only on `1077`, an
offer/answer/candidate/leave only on `21077` (so a stale directed
message replayed from history is dropped). Constants
`SIGNALING_EVENT_KIND = 1077` and `SIGNALING_EPHEMERAL_KIND = 21077`
live in `crates/myownmesh-signaling/src/nostr/event.rs`.

The event content is a JSON envelope:

```jsonc
{
  "from": "<sender device_id>",
  "to":   "<recipient device_id, or null for broadcast>",
  "kind": "offer" | "answer" | "candidate" | "leave" | "announce",
  ...kind-specific fields
}
```

Room tag: `["r", "<room_handle>"]` where the handle is
`SHA-256(app_id || ":" || network_id)` — deterministic across
runtimes so two peers using the same `(app_id, network_id)` land in
the same Nostr room.

Periodic announce cadence: one publish on startup, one safety-net
re-publish at +30 s, then every 2 min (`ANNOUNCE_BACKOFF_MS` +
`ANNOUNCE_STEADY_MS` in `crates/myownmesh-signaling/src/upstream.rs`).
Discovery doesn't rely on the periodic cadence — it relies on the
relay's storage of our last announce plus engine-side reactive
reflection on every inbound announce (`engine::handle_signaling_inbound`).
The periodic publish is only there to refresh storage inside the
relay's retention window.

Full Nostr-driver behavior — relay selection, subscription replay
on reconnect, transition-only logging — is documented in
`crates/myownmesh-signaling/src/upstream.rs`.

### Nearby discovery and endpoint selection

When a subscriber explicitly requests a room, the MyOwnMesh venue returns
current announcements from likely nearby peers first. Other live peers
follow, then recent history within the existing replay limit. The venue
compares the source addresses of live WebSocket connections. It uses the
same address handling as connection accounting, including the supported
loopback reverse proxy. It sends neither observed address to the other peer.

| Observation | Delivery hint | Outgoing WebRTC addresses |
| --- | --- | --- |
| Same public IPv4 or same public IPv6 /64 | `nearby` | Ordinary ICE, including LAN paths |
| Different public addresses or prefixes in the same family | `remote` | Public host, server-reflexive and TURN paths |
| Local or mixed-family sources, historical events, or plain Nostr | Absent | Ordinary ICE when no recent observation applies |

The optional `mom_scope` field sits on the delivered event object, outside
the signed NIP-01 fields. It is computed for each receiving subscription.
The relay discards publisher-supplied hints. A client verifies the signed
event, room, message type and recipient before considering a hint. Multiple
venues can supply observations for the same event without triggering a
second negotiation. Each room keeps at most 512 observations in memory for
150 seconds, long enough for a jittered presence interval.

The native driver and browser `myownmesh_protocol::venue::Venue` apply
the rule **before signing**. For remote peers they omit private and mDNS
trickle candidates, remove private address lines from offers and answers
including retries, and mask private related addresses. A compatible venue
also checks the room and destination of tagged private trickle candidates
that race ahead of a hint. It never rewrites signed SDP.

These are routing hints. Carrier NAT, VPNs and multiple internet exits
can make them inaccurate. ICE still tests connectivity. The identity
handshake, approval and membership rules apply to every connection.
This is not an address confidentiality guarantee. Legacy clients, direct
dials before an observation and unextended venues can still send ordinary
ICE details. Keep using trusted signaling infrastructure for sensitive rooms.

Browser hosts should pass the complete event object to `Venue::receive`,
keep one codec per room, and skip the send if `Venue::publish` returns
`None`. No additional browser API, lookup service or specific domain is
required. A self-hosted venue supports the extension. A plain Nostr
relay can still introduce peers using standard signaling. Native mDNS
remains independent. Two fresh browsers still need a shared reachable
venue or an out-of-band exchange of WebRTC offers and answers.
