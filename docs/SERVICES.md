# Hosted services

Use an always-on device to host discovery and connectivity for other devices.
Service settings apply to the whole device. A dedicated server can run
signaling, STUN and TURN without joining any network.

[Configure services](#configuration) · [Point clients at your server](#pointing-peers-at-your-services) · [Set up public TLS](#running-a-public-relay) · [Read the counters](#3-verify-traffic-is-actually-arriving)

## The services

| Service | Purpose | Default | Requires |
| --- | --- | --- | --- |
| [Node](#node) | Join configured networks | On | A network to join |
| [Relay](#relay) | Forward application messages between approved members | Off | Node enabled |
| [Signaling](#signaling) | Introduce devices and exchange connection details | Off, port 4848 | WebSocket access |
| [STUN](#stun) | Tell devices their public address | Off, port 3478 | Reachable listener |
| [TURN](#turn) | Carry traffic when a direct path fails | Off, UDP/TCP port 3478 | Public IPv4 and credentials |

### Node

Turning off `node` leaves every joined network and disables member-to-member
forwarding. Turning it back on rejoins the configured networks. Neither change
requires a restart.

### Relay

The application relay forwards typed messages between roster members.
It records the authenticated sender in `RelayEnvelope.src` and checks
approval at each end. A destination selects one recipient. An empty
destination broadcasts to reachable members.

This service handles explicit relay messages. For automatic forwarding
through hubs or around a ring, see [topology](../ARCHITECTURE.md#topology).
Use [TURN](#turn) for a WebRTC transport relay.

### Signaling

The built-in [Nostr](https://github.com/nostr-protocol/nips) server handles
`REQ`, `EVENT`, `EOSE` and `CLOSE` with kind, time and tag filters. It checks
the event ID and signature before accepting a publication. Peers authenticate
each other separately over the WebRTC channel.

#### Intelligent coordination

- **Presence** (kind `1077`) can be replayed for up to 15 minutes so a new
  subscriber can find existing peers.
- **Offers, answers, candidates and departures** (kind `21077`) travel live.
  The relay never stores them for later sessions.
- **Socket loss** can trigger a relay-generated departure. The client prepares
  to rediscover the peer while a healthy data channel keeps running. See
  [connection recovery](../CONNECTION-ENGINE.md).

#### Flood limits

Set limits in `services.signaling.limits`. A value of `0` disables that limit.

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

This example runs a dedicated server with [Caddy](#running-a-public-relay)
in front of signaling. Replace the example IP and credential with your own
before starting. TURN handles STUN on port 3478. Leave standalone STUN off
unless you assign it a different port.

```json
{
  "version": 3,
  "services": {
    "node": { "enabled": false },
    "signaling": { "enabled": true, "bind": "127.0.0.1", "port": 4848 },
    "turn": {
      "enabled": true,
      "tcp_enabled": true,
      "bind": "0.0.0.0",
      "port": 3478,
      "public_ip": "203.0.113.7",
      "realm": "myownmesh",
      "credentials": [ { "username": "alice", "password": "REPLACE_WITH_A_SECRET" } ],
      "relay_port_min": 49152,
      "relay_port_max": 65535
    }
  }
}
```

For an existing installation, edit only the relevant fields in
`~/.myownmesh/config.json`. The [default signaling limits](#flood-limits)
apply unless you override them.

### GUI

Under **Settings → Services**, edit the fields and choose **Apply changes**.
Check the running status after saving. A port conflict or missing TURN credentials
can prevent an enabled service from starting.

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

The CLI saves the enabled flag. Use the GUI or configuration file for
credentials, addresses and limits.

### Editing config.json directly

Run `myownmesh config path` to find the active file. Edit its `services` block,
then restart the daemon and check `myownmesh ctl services status`.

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

Run `myownmesh ctl services status` and inspect `status.signaling.activity`.
The relay also logs `signaling: relay activity` every five minutes. For the
public venue, [view the dashboard](https://myownmesh.net/status/) and choose
**Offers** to compare sends, repeats and answers over time.

| Reading | Interpretation |
| --- | --- |
| `connections`, `rooms` | Current sockets and active rooms. One socket can serve several rooms. |
| `events_relayed` | Accepted publications since restart. Each counts once regardless of subscribers. Replays, rejected messages and server-generated departures are excluded. |
| `event_counts` | `announces`, `offers`, `answers`, `candidates`, `leaves` and `other` sum to `events_relayed`. The log calls the last field `other_events`. |
| `offer_counts` | `first_seen`, `repeats` and `unidentified` sum to `event_counts.offers`. The log uses `offers_first_seen`, `offers_repeated` and `offers_unidentified`. |

Compare two readings from the same run. Divide the increase in `announces` by
the increase in `events_relayed` for presence share. Divide new offers,
including retries, by new answers for offers per answer. Leave the ratio blank
if there were no answers. Older versions may lack the breakdown.

The relay remembers 4,096 distinct fingerprints of signer, room, recipient and
offer ID. A repeat after eviction counts as first seen. An incomplete key
counts as unidentified. This classification has no effect on delivery.

Retries can recover a lost answer. An answer alone cannot tell you if the
session opened. Check [endpoint counters](../CONNECTION-ENGINE.md#reading-the-counters)
for timeouts and successful activations. The engine counts signals before
driver fan-out, while the relay also sees driver-generated announcements.

If `connections` stays at zero, check DNS, TLS, WebSocket upgrades and
firewall rules. Use `debug` logs to trace individual connections.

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
