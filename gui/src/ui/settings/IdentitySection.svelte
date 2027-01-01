<script lang="ts">
  import { save as saveDialog } from "@tauri-apps/plugin-dialog";
  import { meshClient } from "../../mesh-client.svelte";
  import {
    buildIdentityExport,
    suggestedFilename,
    writePortableFile,
  } from "../../identity-portable";

  /** Inline edit state for the label. Starts in "view" mode; the
   *  user clicks "Edit" to swap to the input, then "Save" persists
   *  through the daemon and "Cancel" reverts. */
  let editing = $state(false);
  let draft = $state("");
  let saving = $state(false);
  let saveError = $state<string | null>(null);

  function startEditing() {
    draft = meshClient.identity?.label ?? "";
    saveError = null;
    editing = true;
  }

  function cancelEditing() {
    editing = false;
    saveError = null;
  }

  async function save() {
    if (saving) return;
    saving = true;
    saveError = null;
    try {
      // Trim whitespace before persisting — labels are user-facing
      // strings and trailing spaces look like file-system grime.
      // Empty after trim clears the label (the daemon accepts "").
      await meshClient.identitySetLabel(draft.trim());
      editing = false;
    } catch (e) {
      saveError = String(e);
    } finally {
      saving = false;
    }
  }

  function onKeydown(e: KeyboardEvent) {
    if (e.key === "Enter") {
      e.preventDefault();
      void save();
    } else if (e.key === "Escape") {
      e.preventDefault();
      cancelEditing();
    }
  }

  /** Svelte action: focuses the bound element when it mounts.
   *  Lets the inline edit input grab focus on open without using
   *  the static `autofocus` attribute (which Svelte's a11y rules
   *  flag — `autofocus` on initial render disorients screen-reader
   *  users; firing focus from a user-triggered swap is fine). */
  function focusOnMount(node: HTMLInputElement) {
    node.focus();
    node.select();
  }

  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text);
    } catch (e) {
      console.warn("clipboard write failed:", e);
    }
  }

  let exporting = $state(false);
  let exportError = $state<string | null>(null);

  /** Export this device's identity as a shareable `.identity.json`
   *  file. The receiving side imports it via *Network → Roster →
   *  Import identity* to pre-authorise this device without an
   *  out-of-band verification-code exchange — when the local
   *  identity later actually joins, the receiver's daemon
   *  auto-approves from its roster.
   *
   *  Only public material is written (pubkey, display id, label).
   *  The secret key never leaves `~/.myownmesh/.secrets/`. */
  async function exportIdentity() {
    if (!meshClient.identity || exporting) return;
    exporting = true;
    exportError = null;
    try {
      const envelope = buildIdentityExport({
        pubkey: meshClient.identity.pubkey,
        deviceId: meshClient.identity.device_id,
        label: meshClient.identity.label,
      });
      const path = await saveDialog({
        defaultPath: suggestedFilename(envelope),
        filters: [{ name: "MyOwnMesh identity", extensions: ["json"] }],
      });
      if (!path) return;
      await writePortableFile(path, envelope);
    } catch (e) {
      exportError = String(e);
    } finally {
      exporting = false;
    }
  }
</script>

<div class="content">


  {#if meshClient.identity}
    <div class="card">
      <dl class="grid">
        <dt>Label</dt>
        <dd>
          {#if editing}
            <input
              class="label-input"
              type="text"
              maxlength="128"
              placeholder="e.g. laptop, kitchen-pi"
              bind:value={draft}
              onkeydown={onKeydown}
              disabled={saving}
              use:focusOnMount
            />
            <button class="copy" onclick={save} disabled={saving}>
              {saving ? "Saving…" : "Save"}
            </button>
            <button class="copy" onclick={cancelEditing} disabled={saving}>
              Cancel
            </button>
          {:else}
            <span class="label-view">{meshClient.identity.label || "—"}</span>
            <button class="copy" onclick={startEditing}>Edit</button>
          {/if}
        </dd>
        {#if saveError}
          <dt></dt>
          <dd class="err">{saveError}</dd>
        {/if}
        <dt>Device ID</dt>
        <dd class="mono break">
          {meshClient.identity.device_id}
          <button class="copy" onclick={() => copy(meshClient.identity!.device_id)}>
            Copy
          </button>
        </dd>
        <dt>Public key</dt>
        <dd class="mono break">
          {meshClient.identity.pubkey}
          <button class="copy" onclick={() => copy(meshClient.identity!.pubkey)}>
            Copy
          </button>
        </dd>
      </dl>
      <div class="export-row">
        <button
          class="export-btn"
          disabled={exporting}
          onclick={exportIdentity}
        >
          {exporting ? "Exporting…" : "Export identity…"}
        </button>
        <span class="export-hint">
          Only the public key and label are exported. Import this file in another device’s roster to pre-approve this device.
        </span>
      </div>
      {#if exportError}
        <div class="err">{exportError}</div>
      {/if}
    </div>

    <h3 class="sub">Daemon</h3>
    {#if meshClient.status}
      <div class="card">
        <dl class="grid">
          <dt>Version</dt>
          <dd class="mono">{meshClient.status.version}</dd>
          <dt>Joined networks</dt>
          <dd>{meshClient.status.joined_networks.length}</dd>
        </dl>
      </div>
    {:else}
      <div class="hint">Daemon status unavailable.</div>
    {/if}

    <p class="hint">
      Keep <code>~/.myownmesh/.secrets/identity.json</code> private. It contains your signing key.
    </p>
  {:else}
    <div class="hint">No identity loaded yet.</div>
  {/if}
</div>

<style>
  .content { display:grid; gap:14px; }
  h3 {
    margin: 0 0 0.6rem 0;
    font-size: 0.92rem;
    font-weight: 600;
    color: var(--ink);
  }
  h3.sub {
    margin-top: .35rem;
  }

  .grid {
    display: grid;
    grid-template-columns: 9rem 1fr;
    gap: 0.55rem 0.85rem;
    font-size: 0.84rem;
  }
  .grid dt {
    color: var(--muted);
  }
  .grid dd {
    color: var(--ink);
    display: flex;
    align-items: center;
    gap: 0.5rem;
  }
  .mono {
    font-family: ui-monospace, SFMono-Regular, monospace;
    font-size: 13px;
  }
  .break {
    word-break: break-all;
  }
  .copy {
    background: var(--raised);
    border: 1px solid var(--line);
    border-radius: 6px;
    color: var(--muted);
    cursor: pointer;
    font: inherit;
    font-size: 13px;
    padding: 0.15rem 0.5rem;
    flex-shrink: 0;
  }
  .copy:hover {
    border-color: #466172;
    color: var(--ink);
  }
  .copy:disabled {
    opacity: 0.5;
    cursor: default;
  }
  .label-view {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .label-input {
    flex: 1;
    min-width: 0;
    background: var(--bg);
    border: 1px solid var(--line);
    border-radius: 6px;
    color: var(--ink);
    font: inherit;
    font-size: 0.82rem;
    padding: 0.25rem 0.45rem;
  }
  .label-input:focus {
    outline: none;
    border-color: var(--cyan);
  }
  .err {
    color: var(--red);
    font-size: 13px;
    font-family: ui-monospace, SFMono-Regular, monospace;
  }
  .hint {
    color: var(--muted);
    font-size: 13px;
    line-height: 1.6;
    margin-top: 1rem;
    max-width: 36rem;
  }
  .export-row {
    display: flex;
    align-items: flex-start;
    gap: 0.6rem;
    margin-top: 0.85rem;
    padding-top: 0.7rem;
    border-top: 1px solid var(--line);
  }
  .export-btn {
    flex-shrink: 0;
    padding: 0.35rem 0.85rem;
    background: var(--raised);
    border: 1px solid var(--line);
    border-radius: 5px;
    color: #c7d0e1;
    cursor: pointer;
    font: inherit;
    font-size: 13px;
  }
  .export-btn:hover:not(:disabled) {
    border-color: #28555d;
    color: var(--cyan);
  }
  .export-btn:disabled {
    opacity: 0.5;
    cursor: default;
  }
  .export-hint {
    color: var(--muted);
    font-size: 13px;
    line-height: 1.45;
  }
</style>
