<script lang="ts">
  import type { NetworkKind, NetworkSecurity, PeerInfo } from "../../types";

  let { view, peers, kind, navigate }: {
    view: NetworkSecurity;
    peers: PeerInfo[];
    kind: NetworkKind;
    navigate: (tab: "settings" | "roster") => void;
  } = $props();

  const closed = $derived(kind === "closed");
  const links = $derived(new Map(peers.filter(p =>
    p.authenticated && (p.status === "active" || p.status === "shelved")
  ).map(p => [p.device_id, p])));
  const hybrid = $derived([...links.values()].filter(p => p.data_protection === "hybrid_tls").length);
  const devices = $derived(Object.entries(view.peers)
    .sort(([a], [b]) => Number(links.has(b)) - Number(links.has(a)) || a.localeCompare(b)));
  const backup = $derived(view.recovery_owners >= 2);
  const older = $derived(devices.filter(([,p]) => p.membership_v2 === false).length);

  function age(at: number) {
    const minutes = Math.floor((Date.now() / 1000 - at) / 60);
    if (minutes < 1) return "Just now";
    if (minutes < 60) return `${minutes}m ago`;
    if (minutes < 1440) return `${Math.floor(minutes / 60)}h ago`;
    return new Date(at * 1000).toLocaleDateString();
  }
</script>

<section aria-label="Security" class="security">
  <header>
    <svg width="18" height="19" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path d="M12 2L21 6v5c0 5-4 9-9 11-5-2-9-6-9-11V6Z" stroke="currentColor" stroke-width="1.7"/>
      <path d="M8 12h8M12 8v8" stroke="currentColor" stroke-linecap="round" stroke-width="1.7"/>
    </svg>
    <strong>Security</strong>
    <button class="settings" onclick={() => navigate("settings")}>Settings <span>↗</span></button>
  </header>
  <div class="metrics">
    <div title="Hybrid TLS on active data links. Media uses DTLS-SRTP.">
      <small>Hybrid links</small>
      <b class:good={links.size > 0 && hybrid === links.size} class:warn={hybrid < links.size}>
        {#if links.size}{hybrid} <i>/ {links.size}</i>{:else}Offline{/if}
      </b>
      <div class="meter" aria-hidden="true"><span style:width={links.size ? hybrid / links.size * 100 + "%" : "0%"}></span></div>
    </div>
    {#if closed}
      <div title="A separate owner key protects changes to owners and approval rules.">
        <small>Owner approval</small>
        <b class:good={view.owner_approval}>{view.owner_approval ? "Enabled" : "Off"}</b>
      </div>
      <button class="recovery" onclick={() => navigate("roster")}
        title={view.owner_approval ? "Only owners with enrolled keys count. Keep a second key on an independent device." : "Choose a second owner on an independent device."}>
        <small>Recovery <span>↗</span></small>
        <b class:good={backup} class:warn={!backup}>
          {view.recovery_owners} {view.owner_approval ? "enrolled" : view.recovery_owners === 1 ? "owner" : "owners"}
        </b>
      </button>
    {/if}
    <div title="Public fallback relays can see identifiers and connection addresses during an outage.">
      <small>Public fallback</small>
      <b>{view.public_fallback ? "Allowed" : "Off"}</b>
    </div>
  </div>

  {#if closed && !backup}
    <div class="notice">
      <span aria-hidden="true">!</span>
      {view.owner_approval ? "Enroll a second owner key for recovery." : "Keep a second owner for recovery."}
      <button onclick={() => navigate("roster")}>Roster →</button>
    </div>
  {/if}

  {#if devices.length}
    <details>
      <summary>Device protection <span>{devices.length}</span>
        {#if closed && older}<em>{older} unconfirmed</em>{/if}
      </summary>
      <div class="scroll">
        <table>
          <thead><tr>
            <th>Device</th><th>Data link</th>
            {#if closed}<th title="Reports support for signed history, owner approvals and Limited roles">Membership</th>{/if}
            <th title="Endpoint support for private routed channels">Private routes</th>
            {#if kind !== "silent"}<th title="Most recent matching roster report since joining on this device">Last match</th>{/if}
          </tr></thead>
          <tbody>
            {#each devices as [id, p] (id)}
              {@const link = links.get(id)}
              {@const tls = link?.data_protection}
              <tr>
                <td title={id}><strong>{p.label || id.slice(0, 10)}</strong>
                  {#if p.approval_key}<span title="Enrolled owner" class="key">Key</span>{/if}
                </td>
                <td class:good={tls === "hybrid_tls"} class:warn={tls === "classical_dtls"}
                  title={p.hybrid_capable ? "Advertises hybrid TLS" : "Hybrid capability unconfirmed"}>
                  <small>Data link</small>{!link ? "Offline" : tls === "hybrid_tls" ? "Hybrid" : tls === "classical_dtls" ? "Classical" : "—"}
                </td>
                {#if closed}
                  <td class:warn={p.membership_v2 === false}><small>Membership</small>{p.membership_v2 ? "Reported" : p.membership_v2 === false ? "Check" : "—"}</td>
                {/if}
                <td><small>Private routes</small>{p.private_routes ? "Supported" : p.private_routes === false ? "Unconfirmed" : "—"}</td>
                {#if kind !== "silent"}
                  <td title={p.last_match ? new Date(p.last_match * 1000).toLocaleString() : "No matching report this run"}>
                    <small>Last match</small>{p.last_match ? age(p.last_match) : "—"}
                    {#if p.last_match && !p.last_report_matched}<span class="warn" title="Latest report differs"> ≠</span>{/if}
                  </td>
                {/if}
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </details>
  {/if}
</section>

<style>
  .security {
    --green: #60dfbc;
    --amber: #ffca7b;
    color: #ebedf5;
    border: 1px solid #2b303e;
    border-radius: 10px;
    background: radial-gradient(ellipse at 5% 0%, #1b2a32, transparent 48%), #14151d;
    container-type: inline-size;
    min-width: 0;
  }
  header, .notice { display: flex; align-items: center; gap: 8px; font-size: .88rem; }
  header { padding: 12px 15px 10px; }
  svg { color: #8edee3; }
  button { background: none; border: 0; cursor: pointer; font: inherit; color: inherit; padding: 0; text-align: left; }
  .settings, .notice button { margin-left: auto; color: #bfcde6; font-size: .75rem; }
  .settings:hover, .notice button:hover, summary:hover { color: white; }
  .metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(110px,100%),1fr)); gap: 1px; background: #282b35; border-block: 1px solid #282b35; }
  .metrics > * { position: relative; background: #12131b; padding: 11px 14px 13px; }
  .recovery:hover { background: #1c1f2b; }
  small { color: #aeb3c6; display:block; font-size: .72rem; white-space: nowrap; }
  b { display: block; margin-top: 4px; font-size: .9rem; font-weight: 620; }
  i { color: #a9b9c8; font-style: normal; font-weight: 400; font-size: .8rem; }
  .good { color: var(--green); }
  .warn, em { color: var(--amber); }
  .meter { position:absolute; bottom: 5px; height: 2px; left: 14px; right: 14px; background: #282c37; border-radius: 4px; }
  .meter span { display:block; background: var(--green); height:100%; border-radius: inherit; }
  .notice { color: var(--amber); font-size: .76rem; padding: 9px 14px; background: #f4b14c08; }
  .notice span { display:grid; place-items:center; border:1px solid; width:14px; height:14px; border-radius:50%; font-weight:700; flex:none; }
  .notice button { white-space:nowrap; }
  summary { font-size: .78rem; color:#ced4e5; cursor:pointer; padding: 11px 14px; }
  summary span, .key { background:#282b39; font-size: .69rem; padding: 1px 6px; border-radius: 6px; margin-left:4px; }
  em { float:right; font-style:normal; }
  .scroll { overflow:auto; max-height: 245px; }
  table { width:100%; border-collapse:collapse; font-size:.74rem; text-align:left; white-space: nowrap; }
  td,th { padding:8px 10px; border-top:1px solid #252732; font-weight: 450; }
  th { color:#aeb3c6; background:#181a24; position:sticky; top:0; }
  td { color:#c4cad7; }
  td strong { display:inline-block; vertical-align:bottom; overflow:hidden; max-width:125px; text-overflow:ellipsis; color:#e0e5ed; }
  td small { display:none; }
  @container(max-width: 555px) {
    .metrics { grid-template-columns:repeat(2,minmax(0,1fr)); }
    .metrics > * { padding-inline:10px; }
    thead { display:none; }
    table,tbody { display:block; }
    tr { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); border-top:1px solid #252732; padding:7px 4px; }
    td { display:flex; flex-direction:column; gap:2px; border:none; padding:4px 8px; }
    td:first-child { display:block; grid-column:1/-1; }
    td small { display:block; font-size:.69rem; }
    td strong { max-width:80%; }
  }
</style>
