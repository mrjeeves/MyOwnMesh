<script lang="ts">
  import { meshClient } from "../../mesh-client.svelte";
  import { governance } from "../../network-governance.svelte";
  import { networkDisplayName, type NetworkSummary } from "../../types";
  import { devicesFor, displayPhase, isLinked, networkTabs, type DevicePage, type NetworkTab } from "../../workspace";
  import Icon from "../Icon.svelte";
  import NodeMap from "../NodeMap.svelte";
  import Connections from "../network/Connections.svelte";
  import NetworkStatusPanel from "../network/NetworkStatusPanel.svelte";
  import NetworkSettingsPanel from "../network/NetworkSettingsPanel.svelte";
  import NetworkRosterPanel from "../network/NetworkRosterPanel.svelte";
  import NetworkGovernancePanel from "../network/NetworkGovernancePanel.svelte";

  let { network, tab = $bindable(), openPage }: {
    network: NetworkSummary;
    tab: NetworkTab;
    openPage: (next: DevicePage) => void;
  } = $props();

  let selectedId = $state<string | null>(null);
  let invite: HTMLDialogElement;
  let copied = $state("");
  const tabs = Object.keys(networkTabs) as NetworkTab[];
  const id = $derived(network.config_id);
  const live = $derived(meshClient.connected === "live");
  const gov = $derived(governance.stateFor(id));
  const kind = $derived(meshClient.governanceByNetwork[id] ? gov.kind : network.kind ?? "open");
  const devices = $derived(devicesFor(meshClient.peersByNetwork[id] ?? [],
    meshClient.rostersByNetwork[id] ?? [], meshClient.identity?.pubkey ?? ""));
  const connected = $derived(devices.filter(isLinked));
  const role = $derived(gov.roles[meshClient.identity?.pubkey ?? ""]);
  const pending = $derived(devices.filter(p => p.status === "pending_approval").length);
  const hybrid = $derived(connected.filter(p => p.data_protection === "hybrid_tls").length);

  $effect(() => {
    if (selectedId && !devices.some(p => p.device_id === selectedId)) selectedId = null;
  });

  function navigate(next: NetworkTab, peer: string | null = null) {
    selectedId = peer;
    tab = next;
  }

  async function copyId() {
    try {
      await navigator.clipboard.writeText(network.network_id);
      copied = "Copied";
    } catch {
      copied = "Select and copy the ID";
    }
  }
</script>

<header class="network-head">
  <div class="title">
    <h1 title={network.network_id}>{networkDisplayName(network)}</h1>
    <span class="kind" title={kind === "closed" ? "Your role · " + (role ?? "Unconfirmed") : undefined}><Icon name={kind === "closed" ? "lock" : kind === "silent" ? "silent" : "globe"} size={13} />{kind}</span>
    {#if live}
      <span class="phase" data-phase={network.phase}><i class="light"></i>{displayPhase(network.phase)}</span>
    {/if}
    <button class="action primary" onclick={() => { copied = ""; invite.showModal(); }}>
      <Icon name="plus" size={16} /> Connect device
    </button>
  </div>
  <nav aria-label="Network">
    {#each tabs as key}
      <button class:active={tab === key} aria-current={tab === key ? "page" : undefined} onclick={() => navigate(key)}>
        <Icon name={key} size={16} /> {networkTabs[key]}
        {#if key === "governance" && gov.pending.length}
          <span class="count-badge">{gov.pending.length}</span>
        {/if}
      </button>
    {/each}
  </nav>
</header>

{#if tab === "map"}
  <div class="summary">
    <button onclick={() => navigate("connections")}><Icon name="connections" size={16} /><b>{connected.length}</b> connected</button>
    <button onclick={() => navigate("shield")}><Icon name="shield" size={16} /><b>{hybrid}/{connected.length}</b> hybrid</button>
    <button class:attention={pending > 0} onclick={() => openPage("approvals")}><Icon name="approvals" size={16} /><b>{pending}</b> pending</button>
    <button class="topology" onclick={() => navigate("settings")}><Icon name="map" size={15}/>{(gov.topology ?? network.topology).kind.replace("_", " ")}</button>
  </div>
  <NodeMap {network} {devices} {selectedId} onSelectPeer={id => selectedId = id}
    onConnect={() => { copied = ""; invite.showModal(); }} onIdentity={() => openPage("identity")} />
{:else}
  {#key tab}
    <div class="scroll">
      <div class="sheet">
        {#if tab === "connections"}
          <Connections {devices} {gov} inspect={peer => navigate("map", peer)} />
        {:else if tab === "shield"}
          <NetworkStatusPanel {network} {navigate} />
        {:else if tab === "settings"}
          <NetworkSettingsPanel {network} />
        {:else if tab === "roster"}
          <NetworkRosterPanel {network} />
        {:else}
          <NetworkGovernancePanel {network} />
        {/if}
      </div>
    </div>
  {/key}
{/if}

<dialog bind:this={invite} aria-label="Connect a device">
  <div class="title">
    <Icon name="connections" size={21} /><h2>Connect a device</h2>
    <button class="icon" aria-label="Close" onclick={() => invite.close()}><Icon name="close" /></button>
  </div>
  <p>On the other device, open <strong>Add a network</strong> and enter this ID.</p>
  <div class="id-box">
    <code>{network.network_id}</code>
    <button class="action" onclick={copyId}><Icon name={copied === "Copied" ? "check" : "copy"} size={15} />{copied || "Copy ID"}</button>
  </div>
  <p>Use the same signaling settings. Compare both device suffixes and codes before approving on both devices.</p>
  <div class="links">
    <button class="action" onclick={() => { invite.close(); navigate("settings"); }}>Network settings</button>
    <button class="action primary" onclick={() => { invite.close(); openPage("approvals"); }}>View approvals <Icon name="next" size={14}/></button>
  </div>
</dialog>

<style>
  .network-head { padding:20px var(--space) 0; background:#11131b; border-bottom:1px solid var(--line); }
  .title, .phase, .kind, nav, nav button, .summary, .summary button, .links, .id-box { display:flex; align-items:center; }
  .title { gap:12px; }
  h1 { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; min-width:0; }
  .kind, .phase { gap:6px; font-size:12px; text-transform:capitalize; }
  .kind { background:#202532; border-radius:6px; padding:3px 8px; color:#bec9db; }
  .title button { margin-left:auto; flex-shrink:0; }
  nav { flex-wrap:wrap; gap:0 clamp(8px,2vw,28px); padding-top:10px; }
  nav button, .summary button { background:none; border:none; font-size:13px; font-weight:500; gap:7px; color:var(--muted); }
  nav button { padding:10px 1px 12px; border-bottom:2px solid transparent; margin-bottom:-1px; }
  nav button:hover, .summary button:hover { color:var(--ink); }
  nav button.active { border-color:var(--cyan); color:var(--cyan); }
  .summary { padding:0 var(--space); flex-wrap:wrap; gap:0 22px; border-bottom:1px solid #252a38; background:var(--surface); }
  .summary button { font-size:12px; padding:12px 0; gap:6px; }
  .summary b { color:var(--ink); font-size:13px; font-weight:600; }
  .summary button:first-child :global(svg) { color:var(--mint); }
  .summary button:nth-child(2) :global(svg) { color:var(--cyan); }
  .summary .attention, .attention b { color:var(--amber); }
  .summary .topology { margin-left:auto; text-transform:capitalize; }
  dialog { width:min(440px,94vw); padding:21px; }
  h2 { font-size:18px; }
  dialog p { color:#b4bed3; margin:16px 0; line-height:1.6; }
  .id-box { gap:12px; border:1px solid var(--line); padding:10px 12px; background:var(--bg); border-radius:9px; justify-content:space-between; }
  .id-box code { user-select:all; color:var(--cyan); }
  .id-box button { flex:none; }
  .links { justify-content:flex-end; flex-wrap:wrap; gap:10px; }
  @media(max-width:990px) {
    nav { gap:0 14px; }
    nav button :global(svg) { display:none; }
    .network-head { padding-top:12px; }
    .summary { column-gap:15px; }
    .summary button { padding:8px 0; }
  }
</style>
