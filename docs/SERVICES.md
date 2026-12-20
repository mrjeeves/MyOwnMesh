# Hosted services

A MyOwnMesh device can host infrastructure for the rest of the mesh:
relay routing, a signaling server, a STUN server, and a TURN server.
Turning these on lets a device advertise itself as a router, an
ingress / egress point, or a STUN / TURN handler — which is what makes a
**fully internet-isolated network** practical. No Google STUN, no
Cloudflare TURN, no public Nostr relay required: one always-on device
(or a few) can supply every piece of plumbing a closed fleet needs.

A device is **any combination** of a mesh node and these hosted
services — so a dedicated box can be pure infrastructure (signaling +
STUN + TURN, not itself a member). The hosted services are **off by
default** and configured device-wide (not per network); a hosted service
serves every network the device participates in, plus any external client
that points at it. The `node` role is **on by default** (a fresh device
is a normal member).

## The services

| Service | What it does | Default | Needs |
|---|---|---|---|
| **Node** | Participate as a regular mesh member (join configured networks). On by default; off = pure-infra box. | on | nothing |
| **Relay** | Forwards traffic between roster members so peers that can each reach this device, but not each other, can still talk. | off | node on |
| **Signaling** | An *intelligent* Nostr relay (NIP-01 / WebSocket) peers use in place of public Nostr — live presence, instant departure, flood limits. | off · :4848 | nothing |
| **STUN** | Answers RFC 5389 binding requests so peers learn their reflexive address. | off · :3478 | nothing |
| **TURN** | Relays media / data for peers behind symmetric NAT. UDP is primary; TCP and TLS are production fallbacks. | off · UDP/TCP :3478 | public IPv4 + credentials |

### Node

Whether this device participates as a regular mesh member — joining its
configured networks and acting as a peer. It's on by default. Turn it off
to run a **pure-infrastructure box**: the daemon hosts signaling / STUN /
TURN (advertising itself purely as an edge / ingress-egress point) and
joins no networks itself. Because the relay forwards traffic *within* a
network, it needs node participation and goes idle when node is off.

Toggling `node` live joins or leaves every configured network in place —
no restart needed.

### Relay

When enabled, the device forwards typed-channel frames between roster
members on a reserved channel. A spoke sends a `RelayEnvelope`
(`{ dst, payload }`) to the relay; the relay rewrites the authenticated
origin into `src` and forwards it — to one destination (directed) or to
every other reachable member (broadcast, `dst` empty).

Forwarding is **roster-gated on both ends**: a frame is only relayed when
its sender is an approved peer of the relay device, and a directed frame
only reaches its destination when that destination is also approved. The
relay never forwards for or to strangers.

This is application-layer routing built on the existing channel API — it
does not change the WebRTC data path. Transparent relay *fallback* (a
peer automatically routing through a relay when a direct ICE path can't
be found) is a planned follow-up; today a relay node is an explicit
message hub for the roster.

### Signaling

A self-hosted [Nostr](https://github.com/nostr-protocol/nips) relay
speaking the slice of NIP-01 the mesh needs (`REQ` / `EVENT` / `EOSE` /
`CLOSE`, with `kinds` / `since` / `#tag` filters). The win is that the
built-in signaling driver **already speaks NIP-01 to public relays**, so
a peer adopts your relay with zero client changes — just add
`ws://your-host:4848` to that network's signaling servers (see
*Pointing peers at your services* below).

Presence events (kind `1077`) are retained for ~15 minutes so a late
joiner discovers everyone already in the room; negotiation events
(ephemeral kind `21077`) are forwarded live and never stored, so a stale
offer can't bind a fresh connection. The relay does not verify event
signatures — it's a forwarder, and the mesh runs its own ed25519 mutual
auth over the resulting WebRTC channel, so a forged Nostr event buys an
attacker nothing but a failed handshake.

#### Intelligent coordination

A self-hosted relay is *stateful*, the way a normal WebRTC signaling
server is — it does more than blindly forward, which makes connections
come up faster and recover quicker. All of it stays plain NIP-01 on the
wire and **degrades gracefully**: against a public relay (or an older
peer) you simply get the dumb-forwarder baseline.

- **Live presence.** The relay learns `(connection → device, room)` from
  the announces a peer publishes, so it knows who's actually connected
  *now*. A peer subscribing gets the live member set replayed instantly —
  near-instant discovery, even if a member's last announce is old.
- **Instant departure.** When a member's socket closes, the relay emits a
  `leave` to the room. The engine already understands "peer left" and
  tears the connection down immediately, instead of waiting out the
  ~75 s heartbeat timeout. (This is a brand-new `SignalingMessage::Leave`
  the smart relay synthesizes; public relays never send it, so a peer
  that doesn't get one just falls back to timeout detection.)

These accelerate the engine's existing reconnection ladder rather than
replacing it — the relay is an **optional accelerator, never a
coordinator the mesh depends on**. If it goes away, peers fall back to
the public-Nostr behaviour and the mesh keeps working.

#### Flood limits

Because this is meant to be safe to stand up publicly, every connection
is rate-limited and the relay sheds abuse. All limits are tunable
(`services.signaling.limits`), and `0` means "no limit":

| Limit | Default | Guards against |
|---|---|---|
| `max_event_rate` | 50 / s / conn | publish floods |
| `max_req_rate` | 20 / s / conn | subscription churn |
| `max_subscriptions` | 64 / conn | subscription hoarding |
| `max_filters_per_req` | 16 | oversized `REQ`s |
| `max_message_bytes` | 65536 | giant frames |
| `max_connections_per_ip` | 64 | connection storms |

Subscriptions have one second of burst credit. To absorb ICE candidates
from simultaneous peer negotiations, event publishers have one second plus
three more seconds at up to 50 events/s (200 events at the default rate).
The refill rate stays at the configured value. A connection that keeps
violating limits accrues strikes and is disconnected with a `NOTICE`.
When the relay is reached through the supported loopback reverse proxy,
`max_connections_per_ip` uses the right-most valid `X-Forwarded-For`
address supplied by that proxy. Forwarded headers are ignored on direct,
non-loopback connections so a public client cannot spoof its way around the
cap. This keeps the per-client limit per-client instead of accidentally
turning it into one global limit for every connection passing through Caddy.

#### Sharing a signaling socket

Updated clients can use one socket for up to eight meshes of the same
device at the same relay URL. Each mesh still owns its signing identity,
filters and retry state. A client requests a scoped subscription with a
unique ID beginning with `mom/`. The relay appends
`"mom-room-v1"` to that subscription's EOSE if it supports
scoped departure and has room for the subscription budget. A plain EOSE
keeps rooms on separate sockets. Older clients receive their original
two-element EOSE. Closing the last scoped subscription for a room removes
only that room's presence on this socket.

The signaling activity in `myownmesh ctl services status` includes
cumulative counts for refused connections (`admissions_refused`),
dropped event publishes (`events_throttled`) and quota closures
(`limit_disconnects`). Compare changes over the same interval to
distinguish a crowded address from a burst on one socket.

### STUN

A standalone STUN server: it answers binding requests with the source's
XOR-mapped address and does nothing else. Pure reflexion — no auth, no
allocations. Peers add `stun:your-host:3478` to a network's STUN servers.

### TURN

A full TURN server for peers behind symmetric NAT, where a direct path
can't be punched. It accepts the normal UDP control transport and can
also accept RFC 8656 stream framing over TCP and native TURN over TLS.
The three transports share the same allocation engine, authentication,
permissions and bandwidth limits. Existing clients keep their UDP, TCP
and TLS URLs. TLS is opt-in so an upgrade leaves existing proxy listeners
alone.

TURN needs three things that STUN/signaling don't:

- **A public IP** (`public_ip`) — the routable address the server hands
  out in relay allocations. It can't guess this; if the bind address is a
  wildcard (`0.0.0.0`) you *must* set it, or TURN refuses to start.
- **At least one credential** — a username / password pair. Mirror the
  same pair into each peer's TURN config. Enabled without credentials,
  TURN shows as *enabled, not running*.
- **Open every control and relay port—the one that bites people.** `:3478` is only the
  *control* channel; every relayed allocation flows through a *separate*
  UDP port. By default the server draws those from the **OS ephemeral
  range** (so the relay is never artificially capped) — on Linux that's
  `sysctl net.ipv4.ip_local_port_range`, e.g. Ubuntu's `32768–60999`.
  For UDP-only TURN, open `udp 3478` **and that whole range**:

      sudo ufw allow 3478/udp
      sudo ufw allow 32768:60999/udp     # your sysctl range

  **All of it must be open at the host firewall AND your cloud/provider
  security group** — a host firewall being inactive (`ufw status` →
  `inactive`) does **not** mean the provider lets them in. The classic
  failure is opening only 443 for the signaling proxy and then seeing
  `0 srflx · 0 relay` candidates on every client. To shrink the firewall
  surface, pin a fixed window via `relay_port_min` / `relay_port_max`
  (e.g. `49152`–`65535`) and open only that. When `tcp_enabled` is true,
  also open TCP 3478. For TURN TLS, open TCP 5349 by default.
  `myownmesh ctl services enable turn` prints the right checklist either
  way.

The TCP/TLS path protects connectivity on networks that suppress UDP.
Relay allocations still use UDP ports from the configured relay window,
even when the client reaches the TURN control server over TCP or TLS.

A TURN server also answers STUN binding requests, so enabling TURN gives
you STUN for free on the same port — you rarely need both the STUN and
TURN services on one host. (So `stun:` and `turn:` URLs can point at the
same host:3478.)

**Capacity and ownership.** A listener admits up to 1,024 live TURN
allocations across UDP, TCP and TLS. With multiple usernames, each
username can hold up to 512. A single shared credential can use the full
listener capacity. A smaller configured relay port range can fill sooner.
At quota the server returns TURN error 486 on new allocations. Existing
allocations can still refresh or close. Refresh, permission and channel
binding requests must authenticate as the allocation creator. A different
valid username receives TURN error 441.

TCP and TLS share a ceiling of 1,024 concurrent connections, including
handshakes. A client has 30 seconds after transport setup to establish
an allocation. Authenticated allocations follow their negotiated lifetime
and can refresh as usual. Disconnecting retires the allocation. Deleting
or expiring an allocation releases the connection. UDP remains available
when stream slots fill.

For a busy public relay, budget one file descriptor per accepted stream
and one per allocation, plus signaling and other service sockets. Check
the daemon's open-file limit before increasing traffic. A soft limit of
4,096 leaves room for both pools and signaling on a dedicated Linux relay.
If accepting a connection temporarily fails, the listener retries while
existing connections continue to run.

**Bandwidth cap (QoS).** `max_bps_per_connection` shapes each
allocation's relayed throughput to a byte/sec ceiling, applied
independently in each direction (`0` = unlimited). It's a global knob —
every allocation gets the same cap, there's no per-user override yet — so
one client can't saturate the relay. It's enforced by a token bucket on
each allocation's relay socket; because the data is UDP, exceeding the
cap creates backpressure and drops rather than unbounded buffering, which
is the honest QoS behaviour for a relay.

## Configuration

Services live under `services` in `~/.myownmesh/config.json`:

```json
{
  "version": 1,
  "services": {
    "node":      { "enabled": true },
    "relay":     { "enabled": true, "max_fanout": 0 },
    "signaling": {
      "enabled": true,
      "bind": "0.0.0.0",
      "port": 4848,
      "limits": {
        "max_event_rate": 50,
        "max_req_rate": 20,
        "max_subscriptions": 64,
        "max_filters_per_req": 16,
        "max_message_bytes": 65536,
        "max_connections_per_ip": 64
      }
    },
    "stun":      { "enabled": true, "bind": "0.0.0.0", "port": 3478 },
    "turn": {
      "enabled": true,
      "tcp_enabled": true,
      "bind": "0.0.0.0",
      "port": 3478,
      "public_ip": "203.0.113.7",
      "realm": "myownmesh",
      "credentials": [ { "username": "alice", "password": "s3cret" } ],
      "max_bps_per_connection": 0,
      "relay_port_min": 49152,
      "relay_port_max": 65535
    }
  },
  "networks": []
}
```

> `node` is on by default and `services.signaling.limits` fills in safe
> defaults, so neither needs to appear in a hand-written config — they're
> shown here for completeness.

> Because TURN also serves STUN, the example above would try to bind both
> on `3478` and the second would fail. Run one of them on `3478`, or give
> the standalone STUN service a different port.

Changes are picked up three ways, all equivalent:

### GUI

**Settings → Services.** Each service has a toggle and its fields; TURN
adds credential management. A live status pill shows whether each
listener is actually running (a service can be *enabled* but fail to
start — e.g. a port already in use, or TURN with no credentials). Edits
are staged; **Apply changes** persists them and reconciles the running
services.

### CLI

```sh
# Show what's hosted and where it's listening.
myownmesh ctl services status

# Toggle a service: node | relay | signaling | stun | turn.
myownmesh ctl services enable signaling
myownmesh ctl services disable stun

# Turn this box into pure infrastructure (no mesh membership):
myownmesh ctl services disable node
```

`enable` / `disable` flip just the one flag and persist. TURN credentials
+ public IP and the signaling flood limits / TURN bandwidth cap can't be
set from the CLI toggle — edit `config.json` (or use the GUI) for those;
an enabled-but-unconfigured TURN shows as *not running* in
`services status`.

### Editing config.json directly

Edit the `services` block and restart the daemon (`myownmesh serve`), or
re-apply live via the GUI / CLI.

## Discovery: advertising and adopting services

When a device hosts a service it advertises a **service role** to peers
via the capability matrix — stable tags (`service:relay`,
`service:signaling`, `service:stun`, `service:turn`) that ride in the
`hello` handshake every peer already exchanges. A peer can therefore see
"this device is a TURN handler" with no wire-format change.

When the device also knows its own reachable address (it uses the TURN
`public_ip` as the host hint), it additionally advertises concrete
endpoint URLs in a structured `services` blob inside its capability
`extra`:

```json
{ "services": {
    "signaling_url": "ws://203.0.113.7:4848",
    "stun_url": "stun:203.0.113.7:3478",
    "turn_url": "turn:203.0.113.7:3478",
    "relay": true
} }
```

A peer reads this with `ServiceAdvert::from_extra(...)` and can drop the
URLs straight into its own network config.

### Pointing peers at your services

On each peer, edit the network's transport config to use your host
instead of (or alongside) the public defaults:

- **Signaling** → set the network's `signaling.servers` to
  `["ws://your-host:4848"]`. A non-empty list takes full precedence over
  the built-in public-relay pool, so this is how you cut a network off
  from public Nostr entirely.
- **STUN** → add `{ "urls": ["stun:your-host:3478"] }` to
  `stun_servers` (write an explicit `[]` first if you want *only* your
  STUN).
- **TURN** → add
  `{ "urls": ["turn:turn.your-host:3478", "turn:turn.your-host:3478?transport=tcp", "turns:turn.your-host:5349?transport=tcp"], "username": "alice", "credential": "s3cret" }`
  to `turn_servers`.

In the GUI these live under a network's gear icon → **Settings**
(signaling relays / STUN / TURN editors). Once every member points at one
self-hosted device for signaling + TURN, the network needs nothing
outside its own walls.

## Running a public relay

The signaling relay is built to be safe to stand up publicly (that's what
the flood limits are for). Three deployment realities to get right:

### 1. It serves plain `ws://` — terminate TLS in front of it

The relay speaks plain WebSocket; it has **no built-in TLS**. The built-in
default relay list uses `wss://`, and port 443 also sails through
restrictive firewalls that block oddball ports — so a public endpoint
wants a TLS-terminating reverse proxy on **443** that forwards the
WebSocket upgrade to the relay on loopback.

The installer uses stock Caddy for WSS and certificate renewal. MyOwnMesh
terminates TURN TLS directly. Run the command with the same configuration
and control socket as the daemon. For an existing Layer 4 setup,
[read the migration steps first](#migrating-a-relay-that-uses-caddy-layer-4).

```sh
sudo myownmesh install caddy relay.example.com \
  --turn-domain turn.example.com \
  --public-ip 203.0.113.7
```

`--turn-domain` defaults to `turn.<signaling-domain>`. `--public-ip` may
be omitted after that TURN hostname has a working IPv4 A record. The
installer updates only fenced managed blocks, preserves custom relay
ranges and backs up the Caddyfile before changing it. It enables signaling
and all three TURN transports, sets an unbounded relay range to
49152–65535, configures active UFW or firewalld rules, validates the
complete Caddyfile and reloads the service.

It generates a Caddy site that proxies **only** WebSocket upgrades to the
relay and answers everything else (browsers, scanners, health checks)
with a plain 200, so stray hits don't pile up as 502s in the log:

```
relay.example.com {
    @ws {
        header Connection *Upgrade*
        header Upgrade websocket
    }
    handle @ws {
        reverse_proxy 127.0.0.1:4848
    }
    handle {
        respond "MyOwnMesh signaling relay — connect over wss://" 200
    }
}
```

Doing it by hand with nginx instead:

```
location / {
    proxy_pass http://127.0.0.1:4848;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

Peers then point at `wss://relay.example.com` (no port — 443). Open **80
and 443** at the firewall (Caddy needs 80 for the ACME challenge) and keep
the relay's own port (4848) on loopback — `install caddy` sets
`services.signaling.bind` to `127.0.0.1` for you, so the only public door
is the TLS one.

For the complete public deployment, both the host firewall **and any
provider/cloud firewall** must allow this exact ingress plan:

| Protocol | Port(s) | Purpose |
|---|---:|---|
| TCP | 80 | ACME HTTP challenge / HTTPS redirect |
| TCP | 443 | signaling over WSS and TURN hostname certificate management |
| UDP | 3478 | STUN and preferred TURN control transport |
| TCP | 3478 | TURN-over-TCP fallback |
| TCP | 5349 | Native TURN over TLS served by MyOwnMesh |
| UDP | 49152–65535 | relayed peer traffic (or your custom bounded range) |

For UFW, the installer converges these rules when UFW is active:

```sh
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 3478/udp
sudo ufw allow 3478/tcp
sudo ufw allow 5349/tcp
sudo ufw allow 49152:65535/udp
```

If neither UFW nor firewalld is active, the installer prints the exact
rules but cannot modify an external cloud security group. Configure the
same ports in the provider console. Do not open UDP 5349; TURN TLS is a
TCP transport. Do not omit the UDP relay range; a successful allocation
on 3478 followed by no media is the characteristic symptom of that
mistake.

**IONOS note.** IONOS places servers behind an external hardware
firewall even when UFW and iptables are open. In **Menu → Server & Cloud
→ Network → Firewall Policies**, edit the policy assigned to the server
and add the TCP and UDP rows from the table above; IONOS accepts a range
such as `49152-65535` in the Ports field. Only one policy can be active
per IP, so confirm the edited policy is assigned to the relay. See the
[IONOS firewall policy instructions](https://www.ionos.com/help/server-cloud-infrastructure/firewall-policies/editing-a-firewall-policy/).

#### Migrating a relay that uses Caddy Layer 4

**Upgrade the daemon first.** Installing the new MyOwnMesh binary by itself
leaves the existing proxy in charge of 5349. Client URLs, credentials and
the UDP relay range stay the same. Older clients can keep using `turn:`
and `turns:` with the same DNS name and ports.

1. Start the updated daemon with its existing data directory. Run
   `myownmesh ctl services status` as the daemon account and check for
   `status.turn_tls`. Keep the current Caddy build and its config available
   until you verify the handoff.
2. Re-run the install command above against **that same daemon**. If using
   sudo, ensure it resolves the same `MYOWNMESH_HOME` and control socket.
   The daemon reads the TURN certificate and key before the installer
   removes the fenced `myownmesh-turn-layer4` route. An older or unreachable
   daemon, unreadable key or edited route stops the migration. The installer
   checks that MyOwnMesh binds the TLS port after the Caddy reload. On
   failure it attempts to restore both the previous services and Caddyfile.
   Schedule a quiet window for the handoff. Existing proxied sessions may
   need to reconnect.
3. Verify `status.turn_tls.running` and test the endpoint from another host.
   Check that the reported certificate matches the TURN hostname.

   ```sh
   openssl s_client -connect turn.example.com:5349 -servername turn.example.com \
     -verify_hostname turn.example.com -verify_return_error </dev/null
   ```

4. Validate the resulting Caddyfile with the **stock** binary before
   switching packages. For a [Debian/Ubuntu custom build](https://caddyserver.com/docs/build)
   with a diversion, use `/usr/bin/caddy.default validate --config /etc/caddy/Caddyfile`
   and select `/usr/bin/caddy.default` with `sudo update-alternatives --config caddy`.
   Restart Caddy and recheck WSS and TURN TLS. The installer leaves package
   selection, diversions and any unrelated plugins under operator control.
   For a downgrade, restore the plugin-capable Caddy binary and the saved
   Caddyfile, and disable the native listener before Caddy reclaims 5349.

##### Certificate access and renewal

Caddy serves both HTTPS hostnames and renews their certificates. On a
standard Linux systemd installation MyOwnMesh looks under
`/var/lib/caddy/.local/share/caddy/certificates/<issuer>/<turn-domain>/`.
Use `--caddy-storage /absolute/path/to/data` to select a different
[Caddy data directory](https://caddyserver.com/docs/conventions#data-directory).
The daemon account needs read access to the TURN chain and key, including
after renewal. Keep keys private. For separate service accounts, use a
restricted certificate deployment hook and point the daemon at the
dedicated PEM files instead of granting access to every Caddy key.

To use external certificates, put this object in `services.turn.tls`.
Use either the two file paths or `caddy_storage`. Omit `tls` to keep
TLS termination external.

```json
{
  "domain": "turn.example.com",
  "port": 5349,
  "cert_file": "/etc/myownmesh/turn/fullchain.pem",
  "key_file": "/etc/myownmesh/turn/privkey.pem"
}
```

On first issuance the listener waits for a valid pair and retries
automatically. The running daemon checks for renewal every minute.
A partially replaced pair leaves the previous valid pair in use.
Check `status.turn_tls.certificate_ready`, `status.turn_tls.running`
and the daemon log to distinguish missing certificates from a busy
port. The Services screen shows this separately from ordinary TURN.

### 2. Give it its own hostname

If a name is a static site (GitHub Pages, etc.) its DNS points at the
static host, not your relay box — `wss://that-name` hits the site, not the
relay. Run the relay on a server you control and point a **dedicated
subdomain** (e.g. `relay.example.com`) at it.

> Point peers at the **relay's** host, not a static site. The project's
> own site `myownmesh.net` is GitHub Pages — it can't host a WebSocket
> server, so `wss://myownmesh.net` would hit the site, not a relay.
> `myownmesh.com` is the relay (a server running the Caddy proxy above).
> Give your own relay a host or subdomain that resolves to the box it
> runs on.

### 3. Verify traffic is actually arriving

Run `myownmesh ctl services status` and look under `signaling.activity`.
The relay also logs a summary at `info` every five minutes. A typical
response includes these fields.

```
{
  "connections": 2, "connections_total": 5, "rooms": 1, "events_relayed": 42,
  "event_counts": {
    "announces": 32, "offers": 1, "answers": 1,
    "candidates": 8, "leaves": 0, "other": 0
  },
  "offer_counts": { "first_seen": 1, "repeats": 0, "unidentified": 0 }
}
```

The six counters add up to `events_relayed`. Each accepted publication
counts once regardless of subscribers. Subscription replays, rejected events and leaves
generated by the server on disconnect are excluded. Types reflect the
sender's signaling envelope. Generic publications and unrecognized shapes
go in `other`. The heartbeat uses the same names with `other_events` for
`other`. Older servers provide only the total.

The three `offer_counts` fields partition `event_counts.offers`. The heartbeat
names them `offers_first_seen`, `offers_repeated` and `offers_unidentified`.
The relay compares the signing key, room, recipient and offer ID using
only the last 4,096 distinct process-local fingerprints. An evicted offer
counts as first seen again. Offers without a usable key go in
`unidentified`. This accounting never filters or modifies delivery.

A client can republish the same offer while waiting for an answer. A
relay cannot tell whether a session opened. Check the [local recovery
counters](../CONNECTION-ENGINE.md#reading-the-counters) for that endpoint's
unanswered timeouts and successful activations.

Compare consecutive readings from the same relay run to measure activity.
Counters restart with the relay. The gauges `connections` and `rooms` show
current activity. One connection can carry several rooms. Client network
statistics count engine messages once before driver fan-out. The relay
also sees driver-generated startup and periodic announcements.

If `connections` stays at zero while clients are trying to connect, check
DNS resolution, TLS, WebSocket proxy upgrades and firewall rules. Individual
connection and disconnection logs are available at `debug`.

## Where it lives in the code

| Piece | Location |
|---|---|
| Service config schema | `crates/myownmesh-core/src/config.rs` (`ServicesConfig`, `NodeServiceConfig`) |
| Roles, advert, relay runtime | `crates/myownmesh-core/src/services/` |
| STUN / TURN servers (+ bandwidth throttle) | `crates/myownmesh-services/` |
| Intelligent signaling relay (presence / leave / limits) | `crates/myownmesh-signaling/src/server.rs` |
| `Leave` signal + driver `PeerLeft` | `crates/myownmesh-signaling/src/{lib.rs,nostr/driver.rs}` |
| Daemon lifecycle + node toggle | `crates/myownmesh/src/services.rs` (`ServiceManager`) |
| Control ops | `crates/myownmesh/src/control.rs` (`ServicesStatus` / `ServicesSet`) |
| CLI | `crates/myownmesh/src/cli/ctl.rs` (`services` subcommand) |
| GUI | `gui/src/ui/settings/ServicesSection.svelte` |
