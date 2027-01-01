<script lang="ts">
  import { onMount, onDestroy } from "svelte";
  import { getVersion } from "@tauri-apps/api/app";
  import { getCurrentWindow } from "@tauri-apps/api/window";
  import { meshClient } from "../mesh-client.svelte";
  import type { DevicePage, NetworkTab } from "../workspace";
  import "./theme.css";
  import Icon from "./Icon.svelte";
  import Sidebar from "./Sidebar.svelte";
  import NetworksSection from "./settings/NetworksSection.svelte";
  import AddNetworkModal from "./settings/AddNetworkModal.svelte";
  import ApprovalsSection from "./settings/ApprovalsSection.svelte";
  import IdentitySection from "./settings/IdentitySection.svelte";
  import DiagnosticsSection from "./settings/DiagnosticsSection.svelte";
  import ServicesSection from "./settings/ServicesSection.svelte";
  import UpdatesSection from "./settings/UpdatesSection.svelte";

  let page = $state<DevicePage | null>(null);
  let focus = $state<string | null>(null);
  let tab = $state<NetworkTab>("map");
  let adding = $state(false);
  let drawer: HTMLDialogElement;
  let menuOpen = $state(false);
  const network = $derived(meshClient.networks.find(n => n.config_id === focus) ?? meshClient.networks[0]);
  const live = $derived(meshClient.connected === "live");
  const pages = {
    approvals: ["Approvals", ApprovalsSection],
    identity: ["Device identity", IdentitySection],
    services: ["Services", ServicesSection],
    updates: ["Updates", UpdatesSection],
    diagnostics: ["Activity", DiagnosticsSection],
  } as const;

  $effect(() => {
    if (focus && !meshClient.networks.some(net => net.config_id === focus)) {
      focus = null;
      tab = "map";
    }
  });

  function openNetwork(id: string | null, section: NetworkTab = "map") {
    page = null;
    focus = id;
    tab = section;
    drawer.close();
  }

  function openPage(next: DevicePage) {
    page = next;
    drawer.close();
  }

  function add() {
    drawer.close();
    adding = true;
  }

  onMount(() => {
    getVersion().then(v => getCurrentWindow().setTitle(`MyOwnMesh ${v}`)).catch(() => {});
    meshClient.init().catch(e => console.error("mesh client init failed:", e));
  });
  onDestroy(() => meshClient.dispose());
</script>

{#snippet navigation()}
  <Sidebar selectedId={page ? undefined : network?.config_id} {page} {add} {openNetwork} {openPage} />
{/snippet}

<div class="app">
  <div class="rail">{@render navigation()}</div>
  <dialog class="drawer" bind:this={drawer} onclose={() => menuOpen = false} aria-label="Navigation">
    <button class="icon drawer-close" aria-label="Close navigation" onclick={() => drawer.close()}><Icon name="close" /></button>
    {#if menuOpen}{@render navigation()}{/if}
  </dialog>
  <main>
    <div class="compact">
      <button class="icon" aria-label="Open navigation" onclick={() => { menuOpen = true; drawer.showModal(); }}><Icon name="menu" /></button>
      <strong>MyOwnMesh</strong>
      <button class="icon" aria-label="Add a network" onclick={add}><Icon name="plus" /></button>
    </div>
    {#if !live && (network || page) && page !== "diagnostics"}
      <button class="outage" onclick={() => openPage("diagnostics")}>
        {meshClient.connected === "connecting" ? "Connecting to the daemon…" : "Daemon disconnected · Showing last known state"} <span>Activity ↗</span>
      </button>
    {/if}
    {#if page}
      {@const [title, Section] = pages[page]}
      <header class="page-title">
        <Icon name={page} size={22} /><h1>{title}</h1>
        <button class="action" onclick={() => openNetwork(network?.config_id ?? null)}>
          <Icon name="map" /> {network ? "Back to map" : "Networks"}
        </button>
      </header>
      {#key page}
        <div class="scroll"><div class="sheet"><Section /></div></div>
      {/key}
    {:else if network}
      {#key network.config_id}
        <NetworksSection {network} bind:tab {openPage} />
      {/key}
    {:else}
      <div class="welcome dotted">
        <div class="empty-panel">
          <div class="emblem"><Icon name="map" size={35} /></div>
          {#if live}
            <h1>Connect your devices</h1>
            <p>Start a network or use the same network ID on both devices.</p>
            <button class="action primary" onclick={add}><Icon name="plus" /> Add a network</button>
          {:else if meshClient.connected === "connecting"}
            <h1>Connecting to the daemon…</h1>
          {:else}
            <h1>Daemon unavailable</h1>
            <p>Start <code>myownmesh serve</code> on this device. MyOwnMesh reconnects automatically.</p>
            <button class="action" onclick={() => openPage("diagnostics")}>View activity <Icon name="next" /></button>
          {/if}
        </div>
      </div>
    {/if}
  </main>
</div>
{#if adding}
  <AddNetworkModal onClose={() => adding = false} onAdded={id => { adding = false; openNetwork(id); }} />
{/if}

<style>
  .app { height:100vh; display:flex; }
  main { flex:1; display:flex; flex-direction:column; min-width:0; }
  .rail { width:clamp(208px,20vw,264px); }
  .drawer { margin:0; width:260px; height:100%; max-height:100%; border:none; border-radius:0; }
  .drawer-close { position:absolute; right:12px; top:16px; }
  .compact { display:none; }
  .outage { border:0; border-bottom:1px solid #593f29; background:#261f17; color:var(--amber); padding:8px 16px; display:flex; justify-content:space-between; }
  .page-title { display:flex; align-items:center; gap:12px; padding:18px var(--space); color:var(--cyan); border-bottom:1px solid var(--line); }
  .page-title .action { margin-left:auto; }
  .welcome { flex:1; display:grid; place-items:center; overflow:auto; }
  @media (max-width:800px) {
    .rail { display:none; }
    .compact { display:flex; align-items:center; justify-content:space-between; background:var(--surface); padding:5px 12px; border-bottom:1px solid var(--line); }
  }
</style>
