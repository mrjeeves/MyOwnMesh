<script lang="ts">
  import { deviceKey, isLinked, linkStatus, pathLabel, shortId } from "../../workspace";
  import RoleChip from "./RoleChip.svelte";
  import type { PeerInfo, NetworkStateView } from "../../types";
  import Icon from "../Icon.svelte";
  let { devices, gov, inspect }: { devices: PeerInfo[]; gov: NetworkStateView; inspect: (id: string) => void } = $props();
  let search = $state("");
  const matches = $derived(devices.filter(p => (p.label + " " + p.device_id).toLowerCase().includes(search.trim().toLowerCase())));
</script>

<section>
  <header>
    <strong>Devices · {devices.length}</strong>
    <label><Icon name="search" size={16} /><input type="search" placeholder="Find a device" aria-label="Find a device" bind:value={search} /></label>
  </header>
  {#if matches.length}
    <div class="row labels"><span>Device</span><span>Status</span><span>Path</span><span>Round trip</span><span>Identity</span></div>
    {#each matches as p (p.device_id)}
      {@const key = deviceKey(p.device_id)}
      {@const role = gov.kind === "closed" ? gov.roles[key] : null}
      <button class="row" onclick={() => inspect(p.device_id)} title="Inspect on map">
        <span title={p.device_id}><b>{p.label || shortId(p.device_id)}</b>
          {#if role}<RoleChip {role} size="sm" />{/if}
          {#each gov.splits.filter(split => split.members.includes(key)) as split}
            <small title={split.new_network_id}>Also on {shortId(split.new_network_id)}</small>
          {/each}
          <code>{shortId(p.device_id)}</code></span>
        <span class:warn={p.status === "pending_approval" || p.needs_turn} class:good={isLinked(p) && !p.needs_turn}>
          {linkStatus(p)}
          {#if p.local_shelved || p.remote_shelved}
            <small>{p.local_shelved && p.remote_shelved ? "Both devices" : p.local_shelved ? "By us" : "By peer"}</small>
          {/if}
        </span>
        <span>{pathLabel(p) || "—"}</span>
        <span>{p.rtt_ms != null && isLinked(p) ? p.rtt_ms + " ms" : "—"}</span>
        <span>{p.authenticated ? "Verified" : "—"}</span>
        <Icon name="next" size={15}/>
      </button>
    {/each}
  {:else}
    <p>{search ? "No matching devices" : "No other devices on this network yet."}</p>
  {/if}
</section>

<style>
  section { background:var(--surface); border:1px solid var(--line); border-radius:12px; overflow:hidden; }
  header, label { display:flex; align-items:center; gap:8px; }
  header { padding:14px 16px; justify-content:space-between; background:linear-gradient(100deg,#1d3039,transparent 65%); }
  label { padding:0; color:var(--muted); }
  input { background:none; color:var(--ink); border:0; font-size:13px; }
  .row { display:grid; grid-template-columns:minmax(100px,2fr) 1.4fr 1fr 1fr 1fr 16px; align-items:center; gap:10px; background:none; color:#c6cfe0; width:100%; text-align:left; padding:14px; font-size:13px; border:0; border-top:1px solid var(--line); }
  .labels { font-size:12px; padding-block:9px; color:var(--muted); }
  .row span { overflow-wrap:anywhere; }
  code, small { display:block; font-size:11px; color:var(--muted); margin-top:3px; }
  b { margin-right:7px; color:var(--ink); font-size:14px; font-weight:600; }
  button:hover { background:var(--raised); }
  button:focus-visible { outline-offset:-3px; }
  span.good { color:var(--mint); }
  span.warn { color:var(--amber); }
  p { text-align:center; padding:40px; color:var(--muted); }
</style>
