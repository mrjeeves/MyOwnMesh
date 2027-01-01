<script lang="ts">
  import type { TopologyKind } from "../../types";

  let { current, choose, includeHubs = false, disabled = false }: {
    current: TopologyKind;
    choose: (kind: TopologyKind) => void;
    includeHubs?: boolean;
    disabled?: boolean;
  } = $props();

  const ring = [[18,4],[31,14],[26,29],[10,29],[5,14]];
  const options = {
    ring: { label:"Ring", caption:"Devices connect to neighbors around a ring.", points:ring, lines:"M18 4 31 14 26 29 10 29 5 14Z" },
    full_mesh: { label:"Full mesh", caption:"Each device connects to every other device.", points:ring, lines:"M18 4 31 14 26 29 10 29 5 14Z M18 4 26 29 5 14 31 14 10 29Z" },
    star: { label:"Star", caption:"One central device connects the others.", points:[...ring,[18,17]], lines:"M18 4V17L5 14 M31 14 18 17 26 29 M18 17 10 29" },
    hubs: { label:"Hubs", caption:"Several hubs share traffic for the other devices.", points:[[4,5],[32,5],[4,29],[32,29],[11,17],[25,17]], lines:"M4 5 11 17 4 29 M32 5 25 17 32 29 M11 17H25" },
  };
  const keys = Object.keys(options) as TopologyKind[];
</script>

<div class="choices" role="group" aria-label="Topology">
  {#each keys as key}
    {#if key !== "hubs" || includeHubs}
      {@const option = options[key]}
      <button {disabled} aria-pressed={current === key} onclick={() => choose(key)} title={option.caption}>
        <svg width="32" height="32" viewBox="0 0 36 34" aria-hidden="true">
          <path d={option.lines} fill="none" stroke="currentColor" stroke-width="1.5" opacity=".7"/>
          {#each option.points as [cx, cy]}
            <circle {cx} {cy} r="2.9" fill="currentColor" />
          {/each}
        </svg>
        {option.label}
      </button>
    {/if}
  {/each}
</div>
<p>{options[current].caption}</p>

<style>
  .choices { display:flex; gap:7px; }
  button { flex:1; display:flex; gap:9px; justify-content:center; align-items:center; border-radius:8px; background:var(--bg); border:1px solid var(--line); padding:10px 4px; font-size:13px; color:#bac3d6; }
  button:hover:enabled { border-color:#4d657a; }
  button[aria-pressed=true] { border-color:#5bb9c2; color:var(--cyan); background:#183038; }
  p { color:var(--muted); font-size:13px; margin-top:7px; }
  @media(max-width:900px) { button { flex-direction:column; gap:3px; } }
</style>
