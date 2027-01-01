<script lang="ts">


  import { deviceKey } from "../../workspace";
  import { meshClient } from "../../mesh-client.svelte";
  import { governance } from "../../network-governance.svelte";
  import type { NetworkSummary, PeerInfo, Role } from "../../types";
  import { canGrant, networkDisplayName } from "../../types";
  import NetworkKindBadge from "../network/NetworkKindBadge.svelte";

  type PendingRow = { network: NetworkSummary; peer: PeerInfo };

  let { focus }: { focus?: PendingRow } = $props();

  /** Our own display suffix, derived from the daemon-reported
   *  `device_id`. Identity display IDs are `{pubkey}-{5-char hex}`
   *  (see `Identity::display_id` on the Rust side); we split on the
   *  last `-` and take the tail. Surfaced during approval so the
   *  user can read all four values back symmetrically — both
   *  suffixes and both codes — matching what the peer sees on their
   *  screen. */
  const ourSuffix = $derived.by(() => {
    const id = meshClient.identity?.device_id ?? "";
    const dash = id.lastIndexOf("-");
    if (dash === -1) return "";
    const tail = id.slice(dash + 1);
    if (tail.length === 5 && /^[0-9A-F]+$/.test(tail)) return tail;
    return "";
  });

  /** Flatten pending approvals across every joined network. We sort
   *  by network display name then label so a steady stream of
   *  requests stays visually anchored — new requests slot in where
   *  the eye expects them, not at the bottom in arrival order. */
  const pending = $derived<PendingRow[]>(
    focus ? [focus] : meshClient.networks.flatMap((n) => {
      const peers = meshClient.peersByNetwork[n.config_id] ?? [];
      return peers
        .filter((p) => p.status === "pending_approval")
        .map((p) => ({ network: n, peer: p }));
    }),
  );

  let busyPeer = $state<string | null>(null);
  let actionError = $state<string | null>(null);

  /** Per-row role selection. Default is `member`; the user picks
   *  `controller` or `owner` on the row before approving when the
   *  network is `closed`. For `open` networks the role tag is
   *  cosmetic (the engine doesn't gate on it yet), but we still
   *  let the user pick so the affordance is consistent and the
   *  governance store has a record of intent. */
  let pendingRoleByPeer = $state<Record<string, Role>>({});

  function rowId(row: PendingRow) { return JSON.stringify([row.network.config_id, row.peer.device_id]); }
  function roleFor(deviceId: string): Role {
    return pendingRoleByPeer[deviceId] ?? "member";
  }

  function pickRole(deviceId: string, role: Role) {
    pendingRoleByPeer = { ...pendingRoleByPeer, [deviceId]: role };
  }


  async function approve(row: PendingRow) {
    const role = roleFor(rowId(row));
    busyPeer = rowId(row);
    actionError = null;
    try {
      await meshClient.rosterApprove(
        row.network.config_id,
        row.peer.device_id,
        row.peer.label,
      );
      const selfPubkey = meshClient.identity?.pubkey ?? null;
      if (role !== "member" && selfPubkey) {
        const peerPub = deviceKey(row.peer.device_id);
        const result = await governance.setPeerRole(
          row.network.config_id,
          selfPubkey,
          peerPub,
          role,
        );
        if (!result.ok) actionError = result.reason ?? "Approved, but the role could not be applied.";
      }
    } catch (e) {
      actionError = String(e);
    } finally {
      busyPeer = null;
    }
  }

  async function deny(row: PendingRow) {
    busyPeer = rowId(row);
    actionError = null;
    try {
      // Roster-remove on a pending peer drops the in-flight session
      // and refuses re-approval until the user explicitly approves
      // again. Same flow as the Remove action on already-approved
      // peers, but spelled "Deny" here so the affordance matches the
      // user's mental model of "I'm refusing this request."
      await meshClient.rosterRemove(row.network.config_id, row.peer.device_id);
    } catch (e) {
      actionError = String(e);
    } finally {
      busyPeer = null;
    }
  }

  function shortPubkey(id: string): string {
    if (id.length <= 14) return id;
    return `${id.slice(0, 10)}…${id.slice(-4)}`;
  }

  /** Bilateral-approval state per row. The engine keeps both halves
   *  (`local_approve_sent`, `remote_approve_seen`) and only flips
   *  status to Active when both are true — so a peer in
   *  pending_approval can be in three distinct sub-states the UI
   *  needs to render differently:
   *
   *   - fresh: neither side has approved yet. Show the full
   *     bilateral confirmation grid + Approve/Deny.
   *   - waiting-peer: we've approved, peer hasn't. Show "waiting
   *     for peer …" with a Revoke escape hatch (drops them from
   *     the roster and tears down).
   *   - confirm-needed: peer approved first, we haven't. Stronger
   *     callout ("peer authorised you — confirm to finish") plus
   *     the same confirmation tiles and Approve/Deny.
   *
   *   Inspired by MyOwnLLM's `approver_role` flag, which collapses
   *   the same two booleans into one. */
  function approvalState(p: PeerInfo): "fresh" | "waiting-peer" | "confirm-needed" {
    if (p.local_approve_sent && !p.remote_approve_seen) return "waiting-peer";
    if (!p.local_approve_sent && p.remote_approve_seen) return "confirm-needed";
    return "fresh";
  }
</script>

<div class="content" class:focused={!!focus}>
  {#if actionError}
    <div class="err">⚠ {actionError}</div>
  {/if}

  {#if pending.length === 0}
    <div class="empty-state">
      <strong>No pending approvals</strong>
      <p>Join the same network on another device to start a request.</p>
    </div>
  {:else}
    <div class="hint">Compare both suffixes and codes with the other person over a trusted channel. Approve on both devices only if all four match.</div>
    <div class="list">
      {#each pending as row (row.peer.device_id + ":" + row.network.config_id)}
        {@const busy = busyPeer === rowId(row)}
        {@const state = approvalState(row.peer)}
        <div class="row" data-state={state}>
          <div class="row-head">
            <div class="label-line">
              <span class="peer-label">{row.peer.label || "Unnamed device"}</span>
              {#if row.peer.device_suffix}
                <span class="peer-suffix-inline">-{row.peer.device_suffix}</span>
              {/if}
              <span class="net-chip" title="Network this request is on">
                on <strong>{networkDisplayName(row.network)}</strong>
              </span>
              {#if state === "waiting-peer"}
                <span class="state-pill waiting" title="You approved this peer. The connection becomes live once they approve on their side.">
                  Waiting for peer
                </span>
              {:else if state === "confirm-needed"}
                <span class="state-pill confirm" title="The peer authorised the join from their side. Approve here to complete the handshake.">
                  Ready to confirm
                </span>
              {/if}
            </div>
            <code class="pubkey" title={row.peer.device_id}>
              {shortPubkey(row.peer.device_id)}
            </code>
          </div>

          <!-- Bilateral confirmation grid: each side shows the same
               four values. The "ours" column is what THIS device
               reads to the peer; the "theirs" column is what the
               peer reads to us. Match all four out-of-band before
               approving. Blue tiles = stable per-device identity
               (suffix). Amber tiles = per-session freshness (code). -->
          <div class="confirm-grid">
            <div class="confirm-col">
              <div class="confirm-side-label">this device</div>
              <div class="confirm-pair">
                {#if ourSuffix}
                  <div
                    class="confirm-tile suffix-tile"
                    title="OUR stable display tag — derived from this device's pubkey. Read this aloud to the peer; they should see the same value in the 'peer' column on their screen."
                  >
                    <span class="confirm-label">suffix</span>
                    <span class="confirm-value">{ourSuffix}</span>
                  </div>
                {/if}
                {#if row.peer.verification_code_sent}
                  <div
                    class="confirm-tile code-tile"
                    title="OUR per-session verification code — generated freshly when this handshake started. Read this aloud to the peer; they should see the same value in their 'peer' column."
                  >
                    <span class="confirm-label">code</span>
                    <span class="confirm-value">{row.peer.verification_code_sent}</span>
                  </div>
                {/if}
              </div>
            </div>

            <div class="confirm-divider" aria-hidden="true">↔</div>

            <div class="confirm-col">
              <div class="confirm-side-label">peer</div>
              <div class="confirm-pair">
                {#if row.peer.device_suffix}
                  <div
                    class="confirm-tile suffix-tile"
                    title="PEER'S stable display tag — derived from their pubkey. Should match what they read aloud to you (in their 'this device' column)."
                  >
                    <span class="confirm-label">suffix</span>
                    <span class="confirm-value">{row.peer.device_suffix}</span>
                  </div>
                {/if}
                {#if row.peer.verification_code_received}
                  <div
                    class="confirm-tile code-tile"
                    title="PEER'S per-session verification code — generated when they started this handshake. Should match what they read aloud to you."
                  >
                    <span class="confirm-label">code</span>
                    <span class="confirm-value">{row.peer.verification_code_received}</span>
                  </div>
                {/if}
              </div>
            </div>
          </div>

          {#if state !== "waiting-peer"}
            {@const netState = governance.stateFor(row.network.config_id)}
            {@const selfPubkey = meshClient.identity?.pubkey ?? null}
            {@const myRole = governance.localRole(row.network.config_id, selfPubkey)}
            {@const chosen = roleFor(rowId(row))}
            <!-- Role selector is only meaningful on closed networks
                 where the engine gates roster authority. On open
                 networks it'd be a noisy cosmetic — every peer is
                 a member and that's load-bearing — so we hide it. -->
            {#if netState.kind === "closed"}
              <div class="role-picker">
                <div class="role-label">
                  <NetworkKindBadge kind={netState.kind} size={11} />
                  <span>Approve as</span>
                </div>
                <div class="role-radios">
                  {#each ["member", "controller", "owner"] as r}
                    {@const role = r as Role}
                    {@const disabled = busy || !canGrant(myRole, role)}
                    <button
                      class="role-radio"
                      class:active={chosen === role}
                      {disabled}
                      aria-pressed={chosen === role}
                      title={disabled
                        ? `Your role (${myRole}) can't grant ${role} in a closed network.`
                        : `Grant the ${role} role on approval.`}
                      onclick={() => pickRole(rowId(row), role)}
                    >
                      {role}
                    </button>
                  {/each}
                </div>
              </div>
            {/if}
          {/if}

          <div class="actions">
            {#if state === "waiting-peer"}
              <!-- We've already approved; the only useful action
                   left is to back out. Calling deny on an
                   already-approved peer revokes via the same
                   roster_remove path. -->
              <button class="btn ghost" disabled={busy} onclick={() => deny(row)}
                title="Revoke this approval and tear down the half-handshaken session.">
                Revoke
              </button>
            {:else}
              <button class="btn primary" disabled={busy} onclick={() => approve(row)}>
                {busy
                  ? "Approving…"
                  : state === "confirm-needed"
                    ? "Confirm"
                    : "Approve"}
              </button>
              <button class="btn ghost" disabled={busy} onclick={() => deny(row)}>
                Deny
              </button>
            {/if}
          </div>
        </div>
      {/each}
    </div>
  {/if}
</div>

<style>
  .content { display:grid; gap:12px; }
  .focused .hint { padding:0; border:0; background:none; }
  .focused .row[data-state] { padding:0; background:none; border:none; }
  .focused .role-radios { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); }
  .focused .role-radios button { font-size:11px; letter-spacing:0; text-transform:capitalize; }
  .focused .state-pill { font-size:10px; }
  .focused .role-radio { padding-inline:6px; }
  .focused .confirm-grid { gap:4px; }
  .err {
    background: #3a1717;
    color: var(--red);
    border: 1px solid #5a2424;
    border-radius: 5px;
    padding: 0.45rem 0.6rem;
    font-size: 13px;
    margin-bottom: 0.75rem;
  }
  .empty-state {
    background: var(--surface);
    border: 1px dashed var(--line);
    border-radius: 8px;
    padding: 0.95rem 1.1rem;
    color: var(--muted);
    font-size: 0.82rem;
    line-height: 1.6;
    max-width: 42rem;
  }
  .empty-state p { margin-top:6px; }
  .hint {
    color: var(--muted);
    background: var(--raised);
    border: 1px solid var(--line);
    border-radius: 6px;
    padding: 0.55rem 0.75rem;
    font-size: 13px;
    line-height: 1.55;
    margin:0;
  }

  .list {
    display: flex;
    flex-direction: column;
    gap: 0.55rem;
  }
  .row { overflow-wrap:anywhere;
    background: var(--surface);
    border: 1px solid #2a2a40;
    border-radius: 8px;
    padding: 0.75rem 0.9rem;
    display: flex;
    flex-direction: column;
    gap: 0.6rem;
  }
  /* Already-approved-by-us: dim the row + green border so it
     visually settles into the background while the user waits on
     the peer. "confirm-needed" gets a louder amber border — the
     user needs to act, this should pull the eye. */
  .row[data-state="waiting-peer"] {
    border-color: #1c4a30;
    background: #0f1812;
  }
  .row[data-state="confirm-needed"] {
    border-color: #4a3a18;
    background: #1a1610;
  }
  .state-pill {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    padding: 0.1rem 0.45rem;
    border-radius: 999px;
    font-family: ui-monospace, SFMono-Regular, monospace;
  }
  .state-pill.waiting {
    color: var(--mint);
    background: #112a1c;
    border: 1px solid #1c4a30;
  }
  .state-pill.confirm {
    color: #ffd166;
    background: #2a2210;
    border: 1px solid #4a3a18;
  }
  .row-head {
    display: flex;
    flex-direction: column;
    gap: 0.2rem;
  }
  .label-line {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    flex-wrap: wrap;
  }
  .peer-label {
    font-size: 0.92rem;
    font-weight: 600;
    color: var(--ink);
  }
  .peer-suffix-inline {
    font-family: ui-monospace, SFMono-Regular, monospace;
    font-size: 0.82rem;
    font-weight: 700;
    color: #b9c9ee;
    letter-spacing: 0.06em;
    user-select: all;
  }
  .net-chip {
    font-size: 13px;
    color: var(--muted);
  }
  .net-chip strong {
    color: var(--cyan);
    font-weight: 600;
  }
  .pubkey {
    font-family: ui-monospace, SFMono-Regular, monospace;
    font-size: 11px;
    color: var(--muted);
    user-select: all;
  }
  /* Bilateral confirmation grid: two columns ("this device" and
     "peer"), each with a suffix + code tile pair, separated by a
     horizontal arrow to communicate "these should match across".
     Both peers see the same four values; that symmetry is the
     guarantee both sides are talking to the right device. */
  .confirm-grid {
    display: grid;
    grid-template-columns: 1fr auto 1fr;
    gap: 0.6rem;
    align-items: center;
    background: var(--bg);
    border: 1px solid var(--line);
    border-radius: 7px;
    padding: 0.6rem 0.7rem;
  }
  .confirm-col {
    display: flex;
    flex-direction: column;
    gap: 0.35rem;
    min-width: 0;
  }
  .confirm-side-label {
    font-size: 11px;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.08em;
    text-align: center;
  }
  .confirm-pair {
    display: flex;
    gap: 0.45rem;
    flex-wrap: wrap;
    justify-content: center;
  }
  .confirm-divider {
    color: var(--muted);
    font-size: 1.05rem;
    user-select: none;
    align-self: end;
    padding-bottom: 0.45rem;
  }
  /* Two tiles intentionally styled differently: suffix is the
     stable identity claim (blue), code is the per-session freshness
     proof (amber). The colour split helps users keep them straight
     when reading both aloud. */
  .confirm-tile {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    border-radius: 6px;
    padding: 0.32rem 0.8rem;
    min-width: 5.5rem;
  }
  .confirm-tile.suffix-tile {
    background: var(--raised);
    border: 1px solid #2a3a55;
  }
  .confirm-tile.code-tile {
    background: #2a2210;
    border: 1px solid #4a3a18;
  }
  .confirm-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.09em;

  }
  .confirm-tile.suffix-tile .confirm-label {
    color: var(--blue);
  }
  .confirm-tile.code-tile .confirm-label {
    color: var(--amber);
  }
  .confirm-value {
    font-family: ui-monospace, SFMono-Regular, monospace;
    font-size: 1.05rem;
    font-weight: 700;
    letter-spacing: 0.08em;
    user-select: all;
  }
  .confirm-tile.suffix-tile .confirm-value {
    color: #b9c9ee;
  }
  .confirm-tile.code-tile .confirm-value {
    color: #ffd166;
  }
  .role-picker {
    display: flex;
    flex-direction: column;
    gap: 0.35rem;
    margin-top: 0.45rem;
    padding: 0.45rem 0.6rem;
    background: var(--bg);
    border: 1px solid var(--line);
    border-radius: 6px;
  }
  .role-label {
    display: flex;
    align-items: center;
    gap: 0.35rem;
    font-size: 13px;
    color: #c7d0e1;
  }
  .role-radios { flex-wrap:wrap;
    display: flex;
    gap: 0.3rem;
  }
  .role-radio {
    flex: 1;
    background: var(--raised);
    border: 1px solid var(--line);
    color: var(--muted);
    font: inherit;
    font-size: 13px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    padding: 0.3rem 0.5rem;
    border-radius: 6px;
    cursor: pointer;
  }
  .role-radio.active {
    background: #1b343d;
    border-color: var(--cyan);
    color: var(--cyan);
  }
  .role-radio:hover:not(:disabled):not(.active) {
    border-color: #466172;
    color: #c7d0e1;
  }
  .role-radio:disabled {
    opacity: 0.3;
    cursor: not-allowed;
  }
  .actions {
    display: flex;
    gap: 0.45rem;
  }
  .btn {
    font: inherit;
    font-size: 0.82rem;
    padding: 0.4rem 0.95rem;
    border-radius: 5px;
    cursor: pointer;
    border: 1px solid transparent;
  }
  .btn.ghost {
    background: transparent;
    color: #c0b6e0;
    border-color: #3a2a55;
  }
  .btn.ghost:hover:not(:disabled) {
    background: #1b343d;
    color: #fff;
  }
  .btn:disabled {
    opacity: 0.55;
    cursor: default;
  }
</style>
