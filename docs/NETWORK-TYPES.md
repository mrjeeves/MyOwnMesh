# Network types: open, closed, and silent

Choose a network kind based on who can admit new devices and how members
learn about one another. [Topology](../ARCHITECTURE.md#topology) is a separate
choice that controls which connections they maintain.

<a name="two-kinds"></a>

## Network kinds

| Kind | Who can add a member | How the roster travels |
| --- | --- | --- |
| `open` (default) | Any member | Peers exchange changes and merge entries. |
| `closed` | Owners and managers. Members can propose changes. | Receivers verify signed governance and membership logs. |
| `silent` | Each device approves its own peers. | Devices keep their rosters local. |

## Why

Use an open network to let your peers invite others. Choose a closed network
if only administrators should admit devices. Choose silent for one-to-one
relationships where sharing the list of members would reveal who else uses
the network.

## Enforcement is at the network layer

The desktop exposes these controls in **Governance**. Each receiving engine
checks the authority behind a change, including signatures and the quorum
required for the operation. On a closed network, unsigned roster gossip cannot
grant access. The [two signed logs](#closed-networks-a-two-log-cert-chain)
record governance and membership separately.

## Three roles in a closed network

| Role | Authority |
|---|---|
| **owner**      | Add/remove owners, controllers, members. Approve network-kind transitions. |
| **controller** | Add/remove members. Cannot grant `controller` or `owner`. |
| **member**     | No roster authority. May *propose* additions for an owner/controller to approve. |

Roles live as a tag on each roster entry, not as separate files. The
existing `~/.myownmesh/mesh/rosters/{network_id}.json` carries every
peer with their role; closed networks add a sibling
`~/.myownmesh/mesh/states/{network_id}.json` for the kind + signed
transition log.

In an `open` network the role tag is always `member` and is unused
by the engine — it's there so a future open→closed transition
doesn't need to migrate the file shape.

## Open networks

Roster gossip on every connection: each peer carries a Merkle root
over its sorted-by-pubkey roster, and exchanges a `roster_summary`
frame on ACTIVE transition (root, count, last-edit timestamp). When
the roots disagree, a diff walk fetches the entries that differ —
see [Wire protocol](#wire-protocol).

Deletes are tombstones (entry with `tombstoned_at` timestamp,
expires after `TOMBSTONE_TTL`). Without tombstones, a peer who
didn't see your delete would re-add the entry on the next gossip
round and the delete would never converge.

## Silent networks

**Status: implemented.** A `silent` network is governance-identical to
`open` — permissionless, auto-accept, no signed cert chain — but changes two
*connection* behaviours so that **nothing connects until a deliberate dial**,
true at the transport layer. It's the shape a remote-support ("AnyDesk-style")
product needs on a shared open mesh: a customer runs the app and becomes
discoverable, reads their Support ID (derived from their device pubkey) to a
technician, and only then does the technician dial that one peer.

1. **No auto-dial on presence.** On `open`/`closed`/`silent` alike, a peer
   announcing on signaling is *discovered*. On `open`/`closed` the engine then
   opens a WebRTC session automatically. On `silent` it does **not** — the peer
   is recorded as `Sighted` (visible in the `MeshEvent::Peer(Sighted)` stream
   and in `JoinedNetwork::peers()`, status `Sighted`, no session) but no
   ICE/DTLS/handshake runs. A connection is opened only by an explicit
   [`JoinedNetwork::connect_peer(device_id)`](../crates/myownmesh-core/src/handle.rs)
   or by answering a peer's inbound offer — so being co-present on the mesh
   connects you to no one.
2. **No roster gossip.** A silent network never broadcasts the `roster_summary`
   / `roster_entries` anti-entropy (`gossip_roster_enabled()` is false). Every
   connection is deliberate, so there is nothing to converge. Presence
   (`Sighted`) and the per-peer approval handshake are unaffected.

`connect_peer` always dials as the **offerer**, so a silent peer — which never
auto-dials — is reached by the offer and answers over its (ungated) inbound-offer
path. It is idempotent (a no-op if a live session already exists) and upgrades a
discovery-only `Sighted` placeholder to a real session in place.

**Daemon clients** (embedders that talk to a running `myownmesh` daemon over its
control socket rather than linking the library) reach the same primitive through
the `network_connect_peer` control op — `{ "op": "network_connect_peer",
"network": "<id>", "peer": "<device_id>" }` — or the CLI wrapper
`myownmesh ctl networks connect <network> <peer>`. The daemon resolves the joined
network and calls `JoinedNetwork::connect_peer`; it's a single-shot op (the dial
is queued on the engine, the outcome rides the event stream).

Silent is a **creation-time** kind: set `NetworkConfig.kind = NetworkKind::Silent`
(wire form `"kind": "silent"`, `#[serde(default)]` so old configs are untouched).
It is not reached by a governance `kind_change` — there is no signed cert chain
to transition into. Everything else about a silent network is exactly an open
one: roles are cosmetic `member`, membership is permissionless, approval is the
same bilateral verification-code handshake.

The behaviour is exercised end-to-end in
[`tests/silent_network.rs`](../crates/myownmesh-core/tests/silent_network.rs):
two co-present silent peers reach `Sighted` but never authenticate on their own,
then both reach `Approved` after a single `connect_peer`.

### Listen-only (lurk) joins

A network's signaling can additionally be joined **listen-only**
(`SignalingConfig::listen_only`, wire form `"signaling": { …, "listen_only":
true }`): the member subscribes to the room and receives every announce /
offer / leave, but never advertises itself — no join announce, no periodic
announce, no `Leave` on exit. To the room, a listen-only member simply isn't
there. This is the *watcher* shape a Silent room enables: a help-desk queue
room whose ordinary members are the queue, read by watchers who must not
appear in it themselves. Directed signaling still flows both ways, so a
listen-only member can deliberately `connect_peer` a peer it observed — the
dial is what reveals it, to that one peer. While set, the mDNS driver is not
attached (mDNS-SD's browse/advertise handshake cannot lurk). Exercised
end-to-end in
[`tests/listen_only.rs`](../crates/myownmesh-core/tests/listen_only.rs).

## Closed networks: a two-log cert chain

A closed network's membership is **entirely signed** — it does NOT
trust unsigned roster gossip, not even from a controller/owner. The
`entries` in a `roster_entries` frame are ignored on a closed network;
membership is re-derived from two signed logs that together form a
certificate chain rooted at the founder:

| Section | What it holds | Who signs | Convergence |
|---|---|---|---|
| **governance log** (`transitions`) | Network policy, owners, managers and splits | An owner for owner changes, a manager or owner for manager changes | Verify the shared founder and replay compatible branches of role changes |
| **member log** (`member_log`) | Ordinary member admissions and removals | A manager or owner | Merge verified decisions. A concurrent removal wins over an admission that did not observe it |

**What happens after a disconnect?** Devices compare a digest of their
histories as well as the roster and counts. A matching count alone cannot
detect two owners making different changes offline. Peers check both
histories independently and replay compatible role changes in a deterministic
order. They refuse a different founding history, incompatible policy changes
or removals that cannot be verified together. An explicit re-admission can
restore access once its author has seen the removal.

**What happens when a manager steps down?** Upgraded writers add a signed
`witness` to role changes. It binds the network, action, timestamp and
signer's grant of authority. A demotion or eviction also confirms the exact
member decisions by that manager that the deciding authority has verified.
These decisions survive the change in authority. A former manager cannot
authorize a new action by supplying an earlier clock time. An action unseen
by the deciding authority may need a current owner to confirm it again.

**Upgrading.** Membership entries must have the right shape, an authorized
signature and a timestamp no more than five minutes ahead of the local
clock. Startup checks saved entries too. The original action signatures
are retained for older readers. Older builds cannot enforce the additional
checks and may discard the witness when forwarding history. Legacy-only
records lack signed ordering information and retain the existing
equal-second admission rule. Review prior removals after upgrading, especially
if the manager was already demoted. Reissue uncertain decisions from a
current owner. Upgrade all writers before relying on removal precedence.

**For Rust integrators.** The optional wire fields have Serde defaults.
Update struct literals for `Transition`, `Proposal`, the proposal and
acknowledgment messages (`witness`), and `NetworkStateBroadcast`
(`history_root`). Use `merge_governance` with the trusted local history and
then `project_members` with both member logs. Persist the resulting verified
state. The low-level `merge_member_logs` helper only deduplicates records.
Use `witness_role_change` for new decisions. When keys stay in an external
keystore, prepare the evidence with `role_witness`, sign the bytes from
`RoleWitness::payload`, and supply the returned signature alongside
the ordinary action signature.

Membership has no expiration in this version. A disconnected verifier
cannot enforce a removal until it receives the signed evidence.

Members that can't write to the roster can still **propose** an addition
and surface it as an Approval-tab entry on every controller/owner; the
addition lands when an authorised role signs it into the member log.

### Role bootstrapping

A node creating a closed network self-elects `owner` and lists
itself as the sole roster entry. The network's `network_state.json`
carries the kind (`closed`) and the initial owner list, both signed
under `SIGN_DOMAIN_TAG_STATE = "myownmesh-network-state-v1:"` by
the founder.

One current owner can appoint another owner. A manager or owner can
appoint another manager or admit a member. A role removal requires the
corresponding authority. Evicting a manager also removes ordinary network
access. Demotion alone leaves the person a member.

For recovery, keep a second owner on an independently secured device.
An owner has full authority over network membership.

## Network-kind transitions

A network's kind can change at runtime. The transition is itself a
signed state-update appended to the per-network state log.

| From | To | Authority |
|---|---|---|
| `open`   | `closed` | founder self-election — `signers.first()` becomes owner (≥ 1 signer; co-signing allowed) |
| `closed` | `open`   | ≥ 1 owner |

Founding a closed network is a **founder self-election**: `signers.first()`
becomes the owner, and everyone already present in the open network becomes
a plain `member` of the closed one (ownership is then distributed via
peer-authority owner grants, so the network never depends on the founder
staying online). It is *not* a consent vote — the founder needs no one
else's signature.

Genesis is **multi-signer capable**: because a peer mesh can't assume a
single always-online founder, a close may be co-signed, and `verify_log`
accepts any non-empty signer set (electing the first). What it does *not*
do is try to prove "unanimous consent" — a converging peer replays from an
empty member set and can't reconstruct who else was present, so genesis
authority rests on the elected founder alone, not on a headcount. This is
what keeps the whole log verifiable by anyone who later pulls it.

Each transition appends to `network_state.json`'s transition log:

```jsonc
{
  "version": 2,
  "kind": "closed",
  // Governance log (root + manager tiers): kind changes, owner and
  // manager grants/revokes/evicts, splits. Strict-prefix-extend.
  "transitions": [
    {
      "variant": { "kind": "kind_change", "to": "closed" },
      "at": 1718000000,
      "signers":    ["<founder_pubkey>"],
      "signatures": ["<base32 sig>"]
    }
  ],
  // Member log (leaf tier): per-member admits/removes, each signed by a
  // single owner/manager. Union-merged across peers, so two managers'
  // concurrent offline admits both survive.
  "member_log": [
    {
      "variant": { "kind": "role_grant", "target": "<member_pubkey>", "role": "member" },
      "at": 1718000100,
      "signers":    ["<manager_pubkey>"],
      "signatures": ["<base32 sig>"]
    }
  ]
}
```

Verification: a peer accepts a `network_state` from another peer
only when the chain of transitions back to the founder is fully
signed by the right authorities at each step.

### Founding is immediate — there is no stalled close

Because founding needs no co-signers, a close never stalls. The founder
publishes `network_state_propose { transition: { to: "closed" } }`,
self-signs, and it ratifies **at once** on the founder and converges to
every other peer via gossip — each adopts the genesis (electing
`signers.first()`) without being asked to co-sign. A closed network's
identity is its
`network_id` (at the app layer, derived from a shared key) plus the
members on its signed roster — never its display label. Two unrelated
closed networks may carry the same human name; they never collide,
because convergence is on the key-derived id and the roster, not the
name. There is no consent round, no pending
Approvals card for a close, and therefore no "some members are still
silent" state to resolve. (A *deny* still applies to a proposal the
proposer can't authorize alone — e.g. a **member** proposing an admission
for an owner/manager to co-sign — just not to founding, which the founder
signs by itself.)

> **Legacy note (split fallback).** Earlier revisions required *unanimous
> member consent* to close, with a timeout-driven **split** fallback for
> when signatures stalled: after `STATE_PROPOSAL_TIMEOUT_S` the would-be
> owner published `network_state_split` to spawn a derived closed network
> from the signers gathered so far. Single-signer founding removes the
> stall that fallback existed for, so **the close path no longer triggers
> a split.** The split primitive still lives in the codebase (its wire
> type `network_state_split` and the deterministic id derivation below are
> unchanged) but is no longer reached via close; removing or repurposing
> it is a follow-up, not a behaviour this path relies on.

### Split id derivation (retained)

A split spawns a **new** network rather than mutating the original. Its
id is derived deterministically from the original's id and the signer set:

```
new_network_id = base32_lowercase(SHA-256(
    "myownmesh-split-v1:" ||
    original_network_id   ||
    "|" || sorted_signer_pubkeys_joined("|")
))
```

The closer becomes the new network's founder-owner; the original
network is untouched. Members who didn't sign stay where they are,
in the original network, under its existing rules — they're not
ejected, demoted, or otherwise harmed. They simply aren't members
of the new closed network.

The new network shares signaling discovery with the original (same
Trystero app id; the derived `new_network_id` lands in a sibling
Nostr room), so members who join both see both in their network
list. Peer connections established under the original network keep
working — see [Forks](#forks-governance-not-connectivity).

## Forks: governance, not connectivity

A fork is what happens when not everyone agrees on the rules. It
is **only a matter of controlling power dispute** — never a
suggestion to members about whether they should drop the private
connections that the network's signaling layer originally brought
them together over.

Concretely:

- The roster, the kind, the transition log, and the role
  assignments are **per-network** state. A fork means two networks
  exist with overlapping membership but distinct state.
- Peer-to-peer data channels, RPCs, and typed channels live at the
  **peer layer**, below the network layer. Two peers that are both
  in network *A* and that have an active connection don't lose it
  because one of them later joins network *A-split* and the other
  doesn't.

So the practical model after a split:

- Alice closes-via-split with Bob + Carol. They're now members of
  the new closed network *N'*.
- Dave was offline. He comes back to find the original network *N*
  unchanged in his roster, and a new network *N'* in his
  "available to join" list (advertised by Alice in *N*'s gossip).
- Dave, Alice, Bob, Carol can all still talk to each other over
  any channel established in *N* — those connections are theirs,
  not the network's.
- If Dave wants the closed-network governance, he asks an owner
  of *N'* to add him.

### What does that mean for "potential threats"?

Visibility, not isolation. The Activity log surfaces every
split-spawn (`network *N'* spawned from *N* by Alice with [Bob,
Carol] — you are not a member`) and Dave's *N* view shows Alice's
row carrying a small chip indicating "also runs *N'*". Dave can
choose to drop his connections to Alice or remove her from *N*'s
roster (under *N*'s open rules he has authority to do so for
himself) — but the engine doesn't do it for him. A split is not
an attack; it's a choice the engine surfaces honestly.

The only case the engine *does* refuse outright is an unsigned
`network_state` claim — i.e. someone publishing a transition log
that doesn't verify against the chain of authorities. Those frames
are dropped silently at the protocol layer and logged as
`malformed network_state from <peer> — signature chain broken`.
That's not a fork; that's just a bad frame.

## UX requirements

- **Approve dialog.** When the local node has authority to grant a
  role (always in open networks; `owner`/`controller` in closed
  networks), the approve UI surfaces three radio options —
  **Member** / **Controller** / **Owner** — with the levels above
  the local node's authority disabled and a one-line "why disabled"
  hint.
- **Network row badge.** Every place a network name renders
  (sidebar, settings overlay, GUI graph header) carries a tiny icon
  next to the name: `open` = open-padlock outline, `closed` =
  filled-padlock. Hover reveals the local node's role within that
  network.
- **Pending state-transition banner.** When a `network_state`
  proposal is in flight (e.g. an open→closed close awaiting your
  signature), the network row shows an amber dot and the Approvals
  tab gets a "Network kind change requested by X" card with the
  proposed state diff inline. Approve / Deny live there.
- **Split spawned card.** When a `network_state_split` arrives for
  a network you're in but didn't sign, the Approvals tab gets a
  "*N'* spawned from *N* by X (without your signature)" card. It's
  informational; the call-to-action is "Join *N'*" (asks an owner
  to add you) or "Dismiss". The original network is unaffected.
- **"Also runs *N'*" peer chip.** In the original network's
  Connections tab, peers who joined a split spawned from this
  network carry a small chip noting the derived network's short
  id. Hover reveals the full id and the signer list. Visibility,
  not isolation.
- **Role chip on Connections row.** Every peer row in a closed
  network carries an `owner` / `controller` / `member` chip so the
  local user can see at a glance who can do what.

## Wire protocol

Net-new message kinds, all gated by the `network_state_v1` feature
flag so old peers (and bare-MyOwnLLM peers on the pre-closed-network
build) silently ignore them.

| Kind | Direction | Purpose |
|---|---|---|
| `network_state` | broadcast on ACTIVE | "This is what I think the network looks like." Carries `kind`, the governance-log length, the **member-log length**, and the roster Merkle root — a receiver behind on *either* log (or on membership) pulls. |
| `network_state_propose` | targeted | "I propose this transition" — closed-network kind change or role grant. Signed by the proposer. |
| `network_state_ack` | targeted | "I sign / deny your proposal." Co-signature by another authorised role; the `decision` field is `"sign"` or `"deny"`. |
| `network_state_split` | targeted | "Stuck close — I'm spawning a derived closed network from the signers I have." Signed by the proposer + every signer who's opted in. Receivers verify, then add the new network to their available-to-join list. |
| `roster_summary` | broadcast on ACTIVE | Merkle root + count + last-edit-ts of the sender's current roster view. |
| `roster_request` | targeted | "Send me the entries under hash X." Merkle-tree diff walk. |
| `roster_entries` | targeted | The roster entries **plus both signed logs** (governance + member). On an `open` network the receiver merges the entries; on a `closed` network the entries are ignored and membership is re-derived from the logs — governance strict-prefix-extend, member union-merge. |

Domain-separation tag for state signatures:
`SIGN_DOMAIN_TAG_STATE = "myownmesh-network-state-v1:"`, distinct
from the per-peer auth tag `myownmesh-mesh-auth-v1:` so a handshake
signature cannot be replayed as a state-transition signature or
vice-versa.

## Decisions

The four foundational choices, settled:

1. **Roster sync algorithm — Merkle-root + tombstones.** Simpler
   than OR-Set CRDT, matches the existing append-mostly roster
   file shape, and the partition risk in the deployments this
   targets (friend-mesh / office-mesh) is low.
2. **Founding a closed network — founder self-election.**
   `signers.first()` signs `to: "closed"` and becomes owner; peers
   already present become plain members, and ownership spreads from
   there via peer-authority grants so the mesh never leans on the
   founder being online. Genesis is multi-signer capable (a close may
   be co-signed), but authority rests on the elected founder, not on a
   consent headcount — so a close never stalls and needs no consent
   round. *(Superseded design: founding once required
   unanimous member consent with a would-be-owner-initiated
   **split** fallback after `STATE_PROPOSAL_TIMEOUT_S` when
   signatures stalled. That stall can't happen under single-signer
   founding, so the split fallback is no longer on the close path —
   the `network_state_split` primitive remains in the code pending a
   follow-up cleanup.)*
3. **Forks are governance scope, not connectivity scope.** A
   fork's existence does not break the peer connections that the
   original network's signaling brought together. Two peers in
   network *N* who end up on opposite sides of an *N → N'* split
   keep their data channels, their channels, and their RPCs.
   "Threats" are surfaced (Activity log, peer chip noting "also
   runs *N'*"), not enforced (no auto-disconnect, no
   hard-partition).
4. **Wire shape — net-new message kinds.** Discriminated-kind
   matches the existing protocol shape; a generic signed-event
   envelope is worth doing only once a second feature wants the
   same plumbing.

## Out of scope for this design

- **Role-level capability matrix** (e.g. "owners can edit signaling
  relays, controllers cannot"). v1 ties `owner` to "can manage
  roster + transitions"; finer ACL lives in a follow-up.
- **Cross-network role transfer.** Each network's role state is
  independent; an `owner` in one network is a `member` in another
  unless granted there too.
- **Out-of-band invitation links** (signed deep-links that bootstrap
  a roster addition without an existing member online). Worth doing
  but layers above this design.
- **Membership expiry / time-bounded grants.** Roster entries are
  permanent until explicitly removed.
- **Founder recovery.** If the sole owner of a closed network loses
  their identity file, the network is unrecoverable without an
  out-of-band reset. A "recovery key" mechanism is a follow-up.

## Implementation map

| Responsibility | Source |
| --- | --- |
| Roles, signed transitions and split IDs | [Network state](../crates/myownmesh-protocol/src/network_state.rs) |
| Wire messages and feature gates | [Protocol](../crates/myownmesh-protocol/src/protocol/) |
| Persistent membership and state locations | [Roster](../crates/myownmesh-core/src/roster.rs) · [Directories](../crates/myownmesh-core/src/dirs.rs) |
| Proposals, signatures, denials and splits | [JoinedNetwork](../crates/myownmesh-core/src/handle.rs) · [Governance engine](../crates/myownmesh-core/src/engine/governance.rs) |
| End-to-end approval and rejection tests | [Closed network governance](../crates/myownmesh-core/tests/closed_network_governance.rs) |
