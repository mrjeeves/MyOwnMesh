<script lang="ts">
  import { meshClient } from "../mesh-client.svelte";
  import { networkDisplayName } from "../types";
  import { displayPhase, type DevicePage, type NetworkTab } from "../workspace";
  import { governance, type OrphanNetwork } from "../network-governance.svelte";
  import Icon from "./Icon.svelte";

  let { selectedId, page, add, openNetwork, openPage }: {
    selectedId?: string;
    page: DevicePage | null;
    add: () => void;
    openNetwork: (id: string, section?: NetworkTab) => void;
    openPage: (next: DevicePage) => void;
  } = $props();

  const tools = [
    ["approvals", "Approvals"], ["services", "Services"],
    ["diagnostics", "Activity"], ["updates", "Updates"],
  ] as const;
  const pending = $derived(meshClient.networks.reduce((sum, n) => sum +
    (meshClient.peersByNetwork[n.config_id] ?? []).filter(p => p.status === "pending_approval").length, 0));
  const live = $derived(meshClient.connected === "live");

  $effect(() => {
    governance.reconcileOrphans(
      new Set(meshClient.networks.map((n) => n.network_id)),
    );
  });

  let busyOrphan = $state<string | null>(null);
  let orphanError = $state<string | null>(null);

  async function retryOrphan(o: OrphanNetwork) {
    busyOrphan = o.network_id;
    orphanError = null;
    try {
      // The original config carries the same wire-level
      // `network_id` but may have an outdated internal `id`
      // (especially if the user has since added other networks).
      // Mint a fresh internal id so we don't collide with an
      // unrelated record the daemon already holds.
      const cfg = { ...o.config, id: `net_retry_${Date.now().toString(36)}` };
      await meshClient.networkAdd(cfg);
      governance.discardOrphan(o.network_id);
    } catch (e) {
      orphanError = `Retry failed for "${o.network_id}": ${String(e)}`;
    } finally {
      busyOrphan = null;
    }
  }

  function discardOrphan(o: OrphanNetwork) {
    governance.discardOrphan(o.network_id);
  }
</script>

<aside>
  <div class="brand">
    <svg width="31" height="31" viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <path d="M16 3 29 10.5V23l-13 7-13-7V10.5zM3 10.5 16 18l13-7.5M16 18v12" stroke="#64cbd7" stroke-width="2" stroke-linejoin="round"/>
      <path d="m3 23 13-20 13 20H3Z" stroke="#84f5de" stroke-width="1.6" stroke-linejoin="round"/>
      <g fill="#acefe7"><circle cx="16" cy="3.4" r="3"/><circle cx="3.5" cy="23" r="3"/><circle cx="28.5" cy="23" r="3"/></g>
    </svg>
    MyOwnMesh
  </div>
  <div class="label">Networks
    <button class="icon" title="Add a network" aria-label="Add a network" onclick={add}><Icon name="plus" size={19} /></button>
  </div>
  <div class="networks">
    {#each meshClient.networks as net (net.config_id)}
      {@const gov = governance.stateFor(net.config_id)}
      {@const kind = meshClient.governanceByNetwork[net.config_id] ? gov.kind : net.kind ?? "open"}
      {@const name = networkDisplayName(net)}
      <div class="network" class:current={selectedId === net.config_id}>
        <button class="network-link" onclick={() => openNetwork(net.config_id)}
          aria-current={selectedId === net.config_id ? "page" : undefined}
          title={name + " · " + kind + " · " + net.network_id}>
          <Icon name={kind === "closed" ? "lock" : kind === "silent" ? "silent" : "globe"} size={18} />
          <span class="network-text"><strong>{name}</strong>
            <small><i class="light" data-phase={live ? net.phase : ""}></i>{live ? displayPhase(net.phase) : "Unavailable"}</small>
          </span>
        </button>
        {#if gov.pending.length}
          <button class="count-badge" title="Pending proposals" onclick={() => openNetwork(net.config_id, "governance")}>{gov.pending.length}</button>
        {/if}
        <button class="icon configure" aria-label={"Settings for " + name} title="Network settings"
          onclick={() => openNetwork(net.config_id, "settings")}><Icon name="settings" size={15} /></button>
      </div>
    {:else}
      <button class="action" onclick={add}><Icon name="plus" /> Add a network</button>
    {/each}
    {#if governance.orphans.length > 0}
      <div class="orphan-section">
        <div class="orphan-head">
          <svg viewBox="0 0 24 24" width="11" height="11" aria-hidden="true">
            <path
              fill="currentColor"
              d="M12 2 1 21h22L12 2zm0 5 7.5 13h-15L12 7zm-1 4v4h2v-4h-2zm0 5v2h2v-2h-2z"
            />
          </svg>
          <span>Failed saves</span>
        </div>
        {#if orphanError}
          <div class="orphan-err">{orphanError}</div>
        {/if}
        {#each governance.orphans as o (o.network_id)}
          {@const busy = busyOrphan === o.network_id}
          <div class="orphan">
            <div class="orphan-row">
              <span class="orphan-name" title={o.reason}>
                {o.label || o.network_id}
              </span>
              <span class="orphan-tag">failed</span>
            </div>
            <div class="orphan-meta" title={o.reason}>
              <code class="mono">{o.network_id}</code>
            </div>
            <div class="orphan-actions">
              <button
                class="orphan-btn"
                disabled={busy}
                onclick={() => retryOrphan(o)}
                title="Re-apply the snapshot saved before the failed edit."
              >
                {busy ? "Retrying…" : "Retry"}
              </button>
              <button
                class="orphan-btn danger"
                disabled={busy}
                onclick={() => discardOrphan(o)}
                title="Forget this failed-save record. The network won't reappear unless you add it again from scratch."
              >
                Discard
              </button>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </div>
  <nav aria-label="This device">
    <div class="label">This device</div>
    {#each tools as [id, label]}
      <button class="tool" class:current={page === id} aria-current={page === id ? "page" : undefined} onclick={() => openPage(id)}>
        <Icon name={id} />{label}
        {#if id === "approvals" && pending}<span class="count-badge">{pending}</span>{/if}
      </button>
    {/each}
  </nav>
  <button class="device" class:current={page === "identity"} onclick={() => openPage("identity")} title="Device identity">
    <span class="device-icon"><Icon name="identity" size={19}/></span>
    <span class="network-text">
      <strong>{meshClient.identity?.label || "Device identity"}</strong>
      <small><i class="light" data-phase={live ? "active" : "stopped"}></i>
        {live ? "Daemon connected" : meshClient.connected === "connecting" ? "Connecting…" : "Disconnected"}
      </small>
    </span>
    <Icon name="next" size={14} />
  </button>
</aside>

<style>
  aside { background:#101219; height:100%; display:flex; flex-direction:column; border-right:1px solid var(--line); overflow:auto; }
  .brand { display:flex; align-items:center; gap:10px; font-weight:680; letter-spacing:-.55px; padding:17px 19px; font-size:18px; }
  .label { display:flex; align-items:center; justify-content:space-between; text-transform:uppercase; font-weight:650; font-size:10.5px; letter-spacing:1.45px; color:var(--muted); padding:9px 14px 8px 20px; }
  .label .icon { background:var(--raised); border:1px solid var(--line); color:var(--ink); width:25px; height:25px; }
  .networks { flex:1 0 72px; min-height:72px; overflow:auto; padding:0 10px; }
  .network, .tool, .device { display:flex; align-items:center; border-radius:9px; color:#bcc3d4; background:none; border:1px solid transparent; }
  .network { margin-bottom:4px; position:relative; padding-right:6px; gap:4px; }
  .network-link { display:flex; align-items:center; gap:12px; flex:1; min-width:0; padding:11px 0 11px 11px; text-align:left; color:inherit; background:none; border:0; }
  .network-text { display:grid; min-width:0; gap:4px; }
  .network-text strong { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; font-size:13.5px; font-weight:600; }
  small { display:flex; gap:6px; align-items:center; color:var(--muted); font-size:11.5px; }
  .configure { width:24px; opacity:0; }
  .network:hover .configure, .network:focus-within .configure, .current .configure { opacity:1; }
  nav { border-top:1px solid var(--line); padding:8px 10px 14px; }
  nav .label { padding-left:10px; }
  .tool { width:100%; gap:12px; padding:9px 11px; font-weight:500; }
  .device { text-align:left; gap:10px; padding:15px 14px; border-top:1px solid var(--line); border-radius:0; }
  .device .network-text { flex:1; }
  .device-icon { background:#202735; border:1px solid #333f53; border-radius:9px; padding:8px; display:flex; }
  .network:hover, .tool:hover, .device:hover { background:var(--raised); color:var(--ink); }
  aside .current { color:var(--cyan); background:linear-gradient(110deg,#183036,#18222d); border-color:#27505a; }
  .current strong { color:#ecfdff; }
   .orphan-section {
    margin-top: 0.85rem;
    padding-top: 0.5rem;
    border-top: 1px solid #2a1818;
  }
  .orphan-head {
    display: flex;
    align-items: center;
    gap: 0.35rem;
    padding: 0.25rem 0.85rem 0.35rem;
    color: #fb923c;
    font-size: 0.65rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
  }
  .orphan-err {
    color: #fca5a5;
    background: #2a1414;
    border: 1px solid #4a2222;
    border-radius: 4px;
    padding: 0.35rem 0.5rem;
    margin: 0 0.85rem 0.5rem;
    font-size: 0.7rem;
    line-height: 1.35;
  }
  .orphan {
    margin: 0 0.5rem 0.4rem;
    padding: 0.4rem 0.55rem;
    background: #1d1614;
    border: 1px solid #3a2018;
    border-radius: 5px;
    display: flex;
    flex-direction: column;
    gap: 0.3rem;
  }
  .orphan-row {
    display: flex;
    align-items: center;
    gap: 0.4rem;
  }
  .orphan-name {
    flex: 1;
    color: #f5d0a0;
    font-size: 0.8rem;
    font-weight: 500;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .orphan-tag {
    font-size: 0.58rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #fb923c;
    background: #2a1a0c;
    border: 1px solid #4a3214;
    padding: 0.05rem 0.35rem;
    border-radius: 999px;
    line-height: 1;
  }
  .orphan-meta {
    color: #88736b;
    font-size: 0.66rem;
  }
  .orphan-meta .mono {
    font-family: ui-monospace, SFMono-Regular, monospace;
    word-break: break-all;
  }
  .orphan-actions {
    display: flex;
    gap: 0.3rem;
  }
  .orphan-btn {
    flex: 1;
    background: #1a1a22;
    border: 1px solid #3a2a1a;
    color: #f5d0a0;
    font: inherit;
    font-size: 0.7rem;
    padding: 0.25rem 0.5rem;
    border-radius: 4px;
    cursor: pointer;
  }
  .orphan-btn:hover:not(:disabled) {
    border-color: #6a4a2a;
    background: #2a1a14;
  }
  .orphan-btn.danger {
    color: #fca5a5;
    border-color: #4a2222;
  }
  .orphan-btn.danger:hover:not(:disabled) {
    background: #2a1414;
  }
  .orphan-btn:disabled {
    opacity: 0.5;
    cursor: default;
  }
</style>
