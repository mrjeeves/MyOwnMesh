<script lang="ts">
  import { meshClient } from "../mesh-client.svelte";
  import { governance } from "../network-governance.svelte";
  import { topologyHubSet, type NetworkSummary, type PeerInfo } from "../types";
  import { isLinked, linkStatus, pathLabel, shortId } from "../workspace";
  import Icon from "./Icon.svelte";
  import ApprovalsSection from "./settings/ApprovalsSection.svelte";

  let { network, devices, selectedId, onSelectPeer, onConnect, onIdentity }: {
    network: NetworkSummary;
    devices: PeerInfo[];
    selectedId: string | null;
    onSelectPeer: (id: string | null) => void;
    onConnect: () => void;
    onIdentity: () => void;
  } = $props();

  const selectedPeer = $derived(devices.find(p => p.device_id === selectedId));
  const hubs = $derived(new Set(topologyHubSet(governance.stateFor(network.config_id).topology ?? network.topology)));
  const change = $derived(meshClient.networkChangeTsByNetwork[network.config_id]);
  let changed = $state(false);
  $effect(() => {
    const left = (change ?? 0) + 4000 - Date.now();
    changed = left > 0;
    if (left > 0) {
      const timer = setTimeout(() => changed = false, left);
      return () => clearTimeout(timer);
    }
  });

  let width = $state(800);
  let height = $state(480);
  let canvas = $state<HTMLDivElement>();
  let panX = $state(0);
  let panY = $state(0);
  let zoom = $state(1);
  let userTransformed = $state(false);
  let dragging = $state(false);
  let dragStart = $state<{ x: number; y: number; panX: number; panY: number } | null>(null);

  const rows = $derived(Math.ceil(devices.length / 2));
  const compact = $derived(width < 760 || height < 345 || rows * 100 > height + 80);
  const span = $derived(compact ? Math.max(182, Math.min(310, width * .35)) : Math.max(256, Math.min(380, width * .35)));
  const step = $derived(Math.max(compact ? 62 : 106, Math.min(148, (height - (compact ? 70 : 96)) / Math.max(1, rows - 1))));
  const fit = $derived(Math.max(.06, Math.min(1.12, (width - 30) / (span * 2 + (compact ? 152 : 202)),
    (height - (compact ? 10 : 26)) / (Math.max(0, rows - 1) * step + (compact ? 52 : 86)))));
  const MIN_ZOOM = $derived(Math.min(.3, fit));
  const MAX_ZOOM = 4;

  // A local view. Draw measured connections, never inferred links between
  // remote devices. Stable positions keep a reconnect from reshuffling peers.
  const nodes = $derived(devices.map((p, index) => {
    const side = index % 2 ? 1 : -1;
    const count = side < 0 ? rows : Math.floor(devices.length / 2);
    const x = devices.length === 1 ? span / 1.65 : side * span;
    const y = (Math.floor(index / 2) - (count - 1) / 2) * step;
    const color = tone(p);
    const line = isLinked(p) || (p.status !== "offline" && p.status !== "error");
    const from = devices.length === 1 ? -x : 0;
    const center = (x + from) / 2;
    return { p, x, y, color, line, path: `M${from} 0 C${center} 0 ${center} ${y} ${x} ${y}` };
  }));

  function tone(p: PeerInfo) {
    if (p.needs_turn || p.status === "error") return "var(--red)";
    if (p.status === "pending_approval" || linkStatus(p) === "Shelved") return "var(--amber)";
    if (!isLinked(p)) return "var(--muted)";
    const path = pathLabel(p);
    if (path === "Relay") return "#c0a6ff";
    if (path === "Local") return "var(--mint)";
    return path === "Direct" ? "var(--blue)" : "var(--cyan)";
  }

  function applyFit() {
    panX = width / 2;
    panY = height / 2;
    zoom = fit;
    userTransformed = false;
  }

  $effect(() => {
    if (!userTransformed) applyFit();
  });

  function scale(next: number, cx = width / 2, cy = height / 2) {
    next = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, next));
    const ratio = next / zoom;
    panX = cx - (cx - panX) * ratio;
    panY = cy - (cy - panY) * ratio;
    zoom = next;
    userTransformed = true;
  }

  function onWheel(e: WheelEvent) {
    e.preventDefault();
    if (!canvas) return;
    const r = canvas.getBoundingClientRect();
    scale(zoom * Math.exp(-e.deltaY * .0015), e.clientX - r.left, e.clientY - r.top);
  }

  function onPointerDown(e: PointerEvent) {
    if (e.button !== 0) return;
    // Capture only the background so node clicks reach their buttons.
    const target = e.target as Element | null;
    if (target?.closest?.(".node")) return;
    dragging = true;
    dragStart = { x: e.clientX, y: e.clientY, panX, panY };
    (e.currentTarget as Element).setPointerCapture?.(e.pointerId);
  }

  function onPointerMove(e: PointerEvent) {
    if (!dragging || !dragStart) return;
    panX = dragStart.panX + (e.clientX - dragStart.x);
    panY = dragStart.panY + (e.clientY - dragStart.y);
    userTransformed = true;
  }


  function onPointerUp(e: PointerEvent) {
    if (dragStart && Math.hypot(e.clientX - dragStart.x, e.clientY - dragStart.y) < 4) onSelectPeer(null);
    dragging = false;
    dragStart = null;
  }
</script>

<svelte:window onkeydown={e => {
  if (e.key === "Escape" && !document.querySelector("dialog[open]")) onSelectPeer(null);
}}/>

<div class="map dotted">
  {#if devices.length === 0}
    <div class="empty-panel">
      <span class="emblem"><Icon name="identity" size={32} /></span>
      <h2>{meshClient.identity?.label || "This device"}</h2>
      <p>No other devices to show yet.</p>
      <button class="action" onclick={onConnect}>Connect another device <Icon name="next" size={15} /></button>
    </div>
  {:else}
    <div bind:this={canvas} bind:clientWidth={width} bind:clientHeight={height}
      class="canvas" class:dragging role="group" aria-label="Connections from this device"
      onwheel={onWheel} onpointerdown={onPointerDown} onpointermove={onPointerMove}
      onpointerup={onPointerUp} onpointercancel={() => { dragging = false; dragStart = null; }}>
      <div class="scene" class:compact style:transform={"translate(" + panX + "px," + panY + "px) scale(" + zoom + ")"}>
        <svg width="1" height="1" class="edges" aria-hidden="true" fill="none">
          {#each nodes as { p, color, line, path } (p.device_id)}
            {#if line}
              <path d={path} stroke={color} stroke-width={selectedId === p.device_id ? 2.6 : 1.6}
                stroke-opacity={selectedId && selectedId !== p.device_id ? .3 : .76}
                stroke-dasharray={isLinked(p) && linkStatus(p) !== "Shelved" ? "none" : "5 5"}/>
            {/if}
          {/each}
        </svg>
        <button class="node self" style:left={(devices.length === 1 ? -span / 1.65 : 0) + "px"}
          onclick={onIdentity} title="Device identity">
          <span class="symbol"><Icon name="identity" size={21} /></span>
          <span class="name"><strong>{meshClient.identity?.label || "My device"}</strong>
            <small>This device{hubs.has(meshClient.identity?.pubkey ?? "") ? " · Hub" : ""}</small>
          </span>
        </button>
        {#each nodes as { p, x, y, color } (p.device_id)}
          {@const path = pathLabel(p)}
          {@const hub = hubs.has(p.device_id)}
          <button class="node" class:selected={p.device_id === selectedId} class:offline={p.status === "offline"}
            class:pending={p.status === "pending_approval"}
            style:left={x + "px"} style:top={y + "px"} style:--tone={color}
            aria-pressed={p.device_id === selectedId}
            title={(p.label || p.device_id) + " · " + linkStatus(p) + (p.authenticated ? " · Verified" : "")}
            onclick={() => onSelectPeer(selectedId === p.device_id ? null : p.device_id)}>
            <span class="symbol">
              <Icon name={hub ? "services" : p.status === "pending_approval" ? "approvals" : "identity"} size={19} />
              <i class="light"></i>
            </span>
            <span class="name">
              <strong>{p.label || shortId(p.device_id)}</strong>
              <small>{hub ? "Hub · " : ""}{linkStatus(p) === "Connected" && path ? path : p.needs_turn ? "Needs TURN" : linkStatus(p)}
                {#if isLinked(p) && p.rtt_ms != null} · {p.rtt_ms} ms{/if}
              </small>
            </span>
            {#if p.authenticated}
              <span class="verified" title="Verified device"><Icon name="approvals" size={14} /></span>
            {/if}
          </button>
        {/each}
      </div>
    </div>
    <footer>
      <div class="legend">
        <span style="--tone:var(--mint)">Local</span>
        <span style="--tone:var(--blue)">Direct</span>
        <span style="--tone:#c0a6ff">Relay</span>
      </div>
      <div class="zoom" role="group" aria-label="Zoom">
        <button class="icon" aria-label="Zoom out" onclick={() => scale(zoom / 1.25)}>−</button>
        <button class="icon fit" aria-label="Fit to window" title="Fit to window" onclick={applyFit}>
          <Icon name="fit" size={14} />{userTransformed ? Math.round(zoom * 100) + "%" : "Fit"}
        </button>
        <button class="icon" aria-label="Zoom in" onclick={() => scale(zoom * 1.25)}>+</button>
      </div>
    </footer>
  {/if}
  {#if changed}<span class="change" role="status">Network change detected</span>{/if}
  {#if selectedPeer}
    {#key selectedPeer.device_id}
    <aside class="detail" class:left={nodes.some(n => n.p.device_id === selectedId && panX + n.x * zoom > width / 2)} aria-label="Device details">
      <header>
        <Icon name="identity" size={18} />
        <strong>{selectedPeer.status === "pending_approval" ? "Review connection" : selectedPeer.label || shortId(selectedPeer.device_id)}</strong>
        {#if selectedPeer.status !== "pending_approval" && selectedPeer.device_suffix}<code>-{selectedPeer.device_suffix}</code>{/if}
        <button class="icon" aria-label="Close detail" onclick={() => onSelectPeer(null)}><Icon name="close" /></button>
      </header>
      {#if selectedPeer.status === "pending_approval"}
        <ApprovalsSection focus={{ network, peer: selectedPeer }} />
      {:else}
        <code class="key">{selectedPeer.device_id}</code>
      {/if}
      {#if selectedPeer.status !== "offline"}
      <dl class="detail-grid">
        <dt>Status</dt>
        <dd>{linkStatus(selectedPeer)}</dd>
        <dt>Path</dt><dd>{pathLabel(selectedPeer) || "—"}</dd>
        <dt>Recovery</dt>
        <dd>
          {typeof selectedPeer.tier === "string"
            ? selectedPeer.tier
            : Object.keys(selectedPeer.tier)[0]}
        </dd>
        <dt>Identity</dt>
        <dd>{selectedPeer.authenticated ? "verified" : "—"}</dd>
        {#if selectedPeer.data_protection || selectedPeer.authenticated}
          <dt>Data on this link</dt>
          <dd>
            {#if selectedPeer.data_protection === "hybrid_tls"}
              Hybrid TLS · X25519 + ML-KEM-768
            {:else if selectedPeer.data_protection === "negotiating_hybrid"}
              Negotiating hybrid TLS
            {:else if selectedPeer.data_protection === "classical_dtls"}
              Classical DTLS
            {:else}
              Unreported
            {/if}
          </dd>
          <dt>Signing</dt>
          <dd>Ed25519</dd>
          <dt>RTP media</dt>
          <dd>Classical DTLS-SRTP</dd>
        {/if}
        <dt>Round trip</dt>
        <dd>{selectedPeer.rtt_ms == null ? "—" : selectedPeer.rtt_ms + " ms"}</dd>
        <dt>shelved</dt>
        <dd>
          {selectedPeer.local_shelved && selectedPeer.remote_shelved
            ? "both"
            : selectedPeer.local_shelved
              ? "by us"
              : selectedPeer.remote_shelved
                ? "by peer"
                : "—"}
        </dd>
        {#if selectedPeer.capabilities?.app_version}
          <dt>version</dt>
          <dd>{selectedPeer.capabilities.app_version}</dd>
        {/if}
        {#if selectedPeer.capabilities?.tags?.length}
          <dt>tags</dt>
          <dd>{selectedPeer.capabilities.tags.join(", ")}</dd>
        {/if}
      </dl>
      {:else}
        <p>Offline</p>
      {/if}
    </aside>
    {/key}
  {/if}
</div>

<style>
  .map { flex:1; min-height:0; display:flex; flex-direction:column; position:relative; overflow:hidden; }
  @media(min-width:1040px) {
    .map:has(.detail) { display:grid; grid-template-columns:minmax(0,1fr) clamp(352px,33vw,410px); grid-template-rows:minmax(0,1fr) auto; }
    .map .detail { position:static; grid-column:2; grid-row:1/3; width:auto; max-height:100%; border-radius:0; border-width:0 0 0 1px; box-shadow:none; padding:16px 14px; }
    .map:has(.detail) footer { padding-inline:12px; }
    .map:has(.detail) .legend { gap:12px; }
  }
  .empty-panel { margin:auto; overflow:auto; }
  .canvas { flex:1; min-height:0; position:relative; cursor:grab; overflow:hidden; user-select:none; touch-action:none; }
  .canvas.dragging { cursor:grabbing; }
  .scene { width:0; height:0; transform-origin:0 0; }
  .edges { position:absolute; overflow:visible; pointer-events:none; }
  .node {
    position:absolute; top:0; transform:translate(-50%,-50%); display:flex; align-items:center;
    gap:11px; text-align:left; border:1px solid #383f53; border-radius:12px;
    width:200px; padding:14px 12px; color:var(--ink); background:linear-gradient(115deg,#1e2331,#171b26);
    box-shadow:0 6px 14px #03060c33;
  }
  .compact .node { width:152px; gap:7px; padding:6px 8px; border-radius:9px; }
  .compact .node .symbol { padding:4px; }
  .compact .node .name { gap:0; }
  .compact .node strong { font-size:13px; }
  .compact .node .verified { display:none; }
  .node.self { --tone:var(--cyan); border-color:#51afb8; background:linear-gradient(115deg,#1b4048,#142530); box-shadow:0 0 0 5px #7ee9e90a,0 0 44px #5ce6f317; }
  .node.offline { background:#141720; border-style:dashed; color:#b4bace; }
  .node.pending { border-color:#8b6636; background:linear-gradient(115deg,#302720,#1d1d28); }
  .node:hover, .node.selected { border-color:var(--tone); box-shadow:0 0 0 4px #89edf110; }
  .symbol { position:relative; color:var(--tone); background:#0e1320; border:1px solid #ffffff13; padding:8px; display:flex; border-radius:10px; }
  .self .symbol { background:#17303b; }
  .symbol i { width:10px; height:10px; border:2px solid #151824; position:absolute; bottom:-2px; right:-2px; }
  .name { display:grid; min-width:0; gap:3px; flex:1; }
  .name > * { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  strong { font-size:14px; font-weight:620; }
  small { color:var(--tone); font-size:11.5px; }
  .verified { color:var(--mint); align-self:flex-start; }
  footer, .legend, .legend span, .zoom, header { display:flex; align-items:center; }
  footer { justify-content:space-between; padding:5px var(--space) 16px; }
  .legend { gap:18px; font-size:12px; color:#b8c2d6; }
  .legend span { gap:6px; }
  .legend span::before { content:""; background:var(--tone); width:16px; height:2px; border-radius:2px; }
  .zoom { background:var(--surface); border:1px solid var(--line); border-radius:9px; padding:3px; }
  .zoom button { color:var(--ink); font-size:17px; }
  .zoom .fit { font-size:12px; width:68px; color:var(--muted); }
  .change { position:absolute; left:16px; top:10px; color:var(--cyan); background:var(--bg); }
  .detail { position:absolute; right:14px; top:12px; width:min(410px,calc(100% - 28px)); max-height:calc(100% - 24px); overflow:auto;
    background:var(--surface); border:1px solid #415269; padding:16px; box-shadow:0 16px 55px #0009; border-radius:14px; }
  .detail.left { left:14px; right:auto; }
  header { gap:10px; margin-bottom:12px; }
  header strong { overflow-wrap:anywhere; }
  header button { margin-left:auto; flex:none; }
  .key { margin-bottom:8px; display:block; font-size:12px; padding:10px; border-radius:7px; background:var(--bg); color:#b8c4d9; user-select:all; }
  dl { font-size:13px; display:grid; grid-template-columns:110px 1fr; margin-top:14px; }
  dt, dd { padding:7px 0; border-top:1px solid var(--line); overflow-wrap:anywhere; }
  dt { color:var(--muted); }
  dt::first-letter { text-transform:uppercase; }
</style>
