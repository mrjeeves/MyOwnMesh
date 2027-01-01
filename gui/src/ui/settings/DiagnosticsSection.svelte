<script lang="ts">
  /** Activity tab — ring-buffered diagnostic log streamed from the
   *  daemon. Mirrors MyOwnLLM's CloudMeshActivity: every state
   *  transition the engine considers user-relevant lands here as it
   *  happens, newest at the top, capped to a reasonable backlog.
   *
   *  The quiet toggle suppresses info-level chatter (steady-state
   *  peer events, phase transitions); warn and error always land
   *  so genuine problems never get hidden. */

  import { meshClient } from "../../mesh-client.svelte";

  let quiet = $state(false);
  let query = $state("");

  const visible = $derived(
    meshClient.diags.filter(d => (!quiet || d.level === "warn" || d.level === "error") &&
      [d.category, d.message, d.network_id].join(" ").toLowerCase().includes(query.trim().toLowerCase())),
  );

  function diagTime(ts: number): string {
    if (!ts) return "";
    const d = new Date(ts);
    const pad = (n: number) => String(n).padStart(2, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }
</script>

<div class="content">
  <div class="head">
    <input type="search" placeholder="Filter activity" aria-label="Filter activity" bind:value={query} />
    <label
      class="quiet-toggle"
      title="Suppress info-level chatter (steady-state peer events, phase transitions). Warnings and errors always land."
    >
      <input type="checkbox" bind:checked={quiet} />
      Warnings and errors only
    </label>
  </div>

  {#if meshClient.connected !== "live"}
    <div class="banner">
      <div>
        Event stream is <strong>{meshClient.connected}</strong>. Diagnostics will
        populate once the daemon is reachable.
      </div>
      {#if meshClient.lastError}
        <div class="banner-err">{meshClient.lastError}</div>
        {#if meshClient.lastError.includes("couldn't find") || meshClient.lastError.includes("daemon auto-spawn failed")}
          <div class="banner-hint">
            Try: <code>cargo build -p myownmesh</code> from the repo root, or
            set the <code>MYOWNMESH_BIN</code> env var to the daemon binary
            path before launching the GUI.
          </div>
        {/if}
      {/if}
    </div>
  {/if}

  {#if visible.length === 0}
    <div class="empty-state">
      {meshClient.diags.length ? "No matching events" : "No events yet"}
    </div>
  {:else}
    <div class="diag-log" role="log" aria-live="polite">
      {#each visible as d, i (d.ts + ":" + i)}
        <div class="diag-row" data-level={d.level}>
          <span class="diag-time">{diagTime(d.ts)}</span>
          <span class="diag-level">{d.level}</span>
          <span class="diag-cat">{d.category}</span>
          <span class="diag-msg">{d.message}</span>
        </div>
      {/each}
    </div>
    <div class="diag-hint">
      Newest at top. Up to 200 entries — older events roll off as
      new ones arrive.
    </div>
  {/if}
</div>

<style>
  .content {
    flex: 1;
    display: flex;
    flex-direction: column;
    min-height: 0;

  }
  .head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 0.75rem;
    flex-shrink: 0;
    gap: 0.55rem;
  }
  input[type="search"] { padding:8px 10px; border:1px solid var(--line); background:var(--surface); border-radius:8px; width:48%; }
  .quiet-toggle {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    font-size: 13px;
    color: var(--muted);
    text-transform: lowercase;
    letter-spacing: 0.04em;
    cursor: pointer;
  }
  .quiet-toggle input[type="checkbox"] {
    accent-color: var(--cyan);
    margin: 0;
  }
  .banner {
    background: #2a200c;
    border: 1px solid #4a3a14;
    color: var(--amber);
    border-radius: 6px;
    padding: 0.5rem 0.7rem;
    font-size: 13px;
    margin-bottom: 0.75rem;
    display: flex;
    flex-direction: column;
    gap: 0.35rem;
  }
  .banner-err {
    color: var(--red);
    background: #3a1717;
    border: 1px solid #5a2424;
    padding: 0.35rem 0.55rem;
    border-radius: 6px;
    font-family: ui-monospace, SFMono-Regular, monospace;
    font-size: 13px;
    word-break: break-all;
  }
  .banner-hint {
    color: #c7d0e1;
    font-size: 13px;
    line-height: 1.45;
  }
  .empty-state {
    padding: 0.85rem 1rem;
    border-radius: 7px;
    background: var(--surface);
    border: 1px dashed var(--line);
    color: var(--muted);
    font-size: 13px;
    line-height: 1.55;
    max-width: 40rem;
  }
  .diag-log {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    background: var(--bg);
    border: 1px solid var(--line);
    border-radius: 6px;
    padding: 0.3rem 0.4rem;
    display: flex;
    flex-direction: column;
    gap: 0.05rem;
  }
  .diag-row {
    display: grid;
    grid-template-columns: 4.5rem 3rem 5rem 1fr;
    gap: 0.5rem;
    align-items: baseline;
    font-family: ui-monospace, SFMono-Regular, monospace;
    font-size: 13px;
    color: #c7d0e1;
    padding: 8px; border-bottom:1px solid var(--line);
    border-radius: 3px;
  }
  .diag-row:hover {
    background: #15151c;
  }
  .diag-row[data-level="warn"] {
    color: var(--amber);
  }
  .diag-row[data-level="error"] {
    color: var(--red);
  }
  .diag-time {
    color: var(--muted);
  }
  .diag-level {
    text-transform: uppercase;
    font-size: 11px;
    color: var(--muted);
    letter-spacing: 0.05em;
  }
  .diag-row[data-level="warn"] .diag-level {
    color:var(--amber);
  }
  .diag-row[data-level="error"] .diag-level {
    color:var(--red);
  }
  .diag-cat {
    overflow-wrap:anywhere;
    color:var(--cyan);
    font-size: 11px;
  }
  .diag-msg {
    word-break: break-word;
  }
  .diag-hint {
    font-size: 13px;
    color: var(--muted);
    margin-top: 0.35rem;
    font-style: italic;
  }
</style>
