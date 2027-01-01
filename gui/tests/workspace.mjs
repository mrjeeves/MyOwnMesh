// Build a real Svelte app in memory with only the Tauri boundary replaced.
// No HTTP server, WebRTC, localhost listener, saved identity or daemon.
import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { chromium } from "playwright-core";
import { build } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";

const entry = resolve("src/main.ts");
const tauri = `
  export const getVersion = async () => "0.4.14";
  export const getCurrentWindow = () => ({setTitle: async () => {}});
  export const save = async () => null;
  export const invoke = (name, args) => window.fixture.invoke(name, args);
  export const listen = async (event, fn) => {
    window.fixture.handlers[event] = fn;
    return () => delete window.fixture.handlers[event];
  };
`;

const [bundle] = await build({
  configFile: false,
  resolve: { conditions: ["browser", "module", "production"] },
  plugins: [svelte(), {
    name: "mock-tauri",
    enforce: "pre",
    resolveId(id) { if (id.startsWith("@tauri-apps/")) return "\0fixture"; },
    load(id) { if (id === "\0fixture") return tauri; },
  }],
  logLevel: "error",
  build: { write: false, lib: { entry, name: "app", formats: ["iife"] } },
});

function setup(mode) {
  const now = Date.now();
  const networks = mode === "empty" || mode === "disconnected" ? [] : [
    { config_id:"studio", label:"Studio network", network_id:"studio-copper-731", phase:"active", kind:"closed", topology:{ kind:"full_mesh" } },
    { config_id:"travel", label:"Travel", network_id:"travel-rail-236", phase:"alone", kind:"open", topology:{ kind:"ring", n_preferred:2 } },
    { config_id:"lab", label:"Workshop", network_id:"workshop-183", phase:"discovering", kind:"silent", topology:{ kind:"star", hub:"pc" } },
  ];
  const identity = { label:"Studio PC", device_id:"pc-04BA6", pubkey:"pc" };
  const peer = (device_id, label, local, rtt_ms, status = "active") => ({
    device_id, label, status, tier:"Steady", authenticated:status === "active", rtt_ms,
    data_protection:device_id === "nas" ? "classical_dtls" : "hybrid_tls",
    selected_pair:local ? { local, remote:"host" } : null,
    local_shelved:false, remote_shelved:false, needs_turn:false,
  });
  const peers = [
    peer("laptop","Laptop","host",3), peer("desk","Edit suite","server_reflexive",24),
    peer("nas","File Server","host",2), peer("office","Office PC","relay",48),
    { ...peer("new","New workstation",null,null,"pending_approval"), device_suffix:"9CD23",
      verification_code_sent:"239804", verification_code_received:"457090", remote_approve_seen:true },
  ];
  const roster = [...peers.slice(0,4), { device_id:"tablet", label:"Tablet" }]
    .map(({device_id, label}) => ({ device_id, label, approved_at:Math.round(now/1000)-600 }));
  const off = { enabled:false, running:false };
  const services = {
    config:{ node:{ enabled:true }, relay:{ ...off, max_fanout:16 }, signaling:{ ...off, limits:{} },
      stun:off, turn:{ ...off, credentials:[] } },
    status:{ node:{ enabled:true, joined:3 }, relay:off, signaling:off, stun:off, turn:off },
  };
  window.fixture = {
    handlers:{}, calls:[], networks, peers, roster,
    async invoke(cmd, args = {}) {
      this.calls.push({ cmd, args });
      const here = args.network === "studio";
      switch (cmd) {
        case "mesh_subscription_state": return { status:mode === "disconnected" ? "disconnected" : "live" };
        case "mesh_status": return { version:"0.4.14", joined_networks:networks.map(n => n.config_id) };
        case "mesh_networks": return { networks:[...networks] };
        case "mesh_identity": return identity;
        case "mesh_identity_set_label": return { ...identity, label:args.label };
        case "mesh_peers": return { peers:here ? [...peers] : [] };
        case "mesh_roster_list": return { roster:here ? [...roster] : [] };
        case "mesh_services_status": return services;
        case "mesh_config_show": return { config:{ networks:networks.map(n => ({
          ...n, id:n.config_id, signaling:{strategy:"websocket",servers:["wss://relay.example"], public_fallback:false},
          stun_servers:[{urls:["stun:stun.example:3478"]}], turn_servers:[],
        })) } };
        case "mesh_governance_mfa_status": return { enrolled:false };
        case "mesh_governance_state": return {
          state:{
            kind:networks.find(n => n.config_id === args.network)?.kind ?? "open",
            roles:{ pc:"owner", desk:"controller", laptop:"owner", nas:"member", office:"member", tablet:"member" },
            pending:[], splits:[], transitions:here ? [{ at:now-1800000, variant:{kind:"role_grant",target:"desk",to:"controller"}, signers:["pc"] }] : [],
          },
          security:here ? {
            owner_approval:true, public_fallback:false, recovery_owners:2,
            peers:Object.fromEntries(roster.map(({device_id:id, label}) => [id, {
              label, approval_key:id === "laptop", private_routes:id === "tablet" ? null : id !== "nas",
              membership_v2:id === "tablet" ? null : id !== "nas", hybrid_capable:id !== "nas",
              last_match:id === "tablet" ? null : Math.round(now/1000)-35, last_report_matched:true,
            }])),
          } : undefined,
        };
        case "update_status": return { current_version:"0.4.14", enabled:true, install_kind:"raw",
          channel:"stable", auto_apply:"patch", check_interval_hours:6, last_check_at:Math.floor(now/1000)-240,
          staged_version:null, release_url:"https://example.org/releases/latest", release_url_overridden:false };
        case "mesh_network_id_generate": return { network_id:"generated-test-id" };
        case "mesh_network_id_normalize": return { network_id:args.input };
        case "mesh_network_update": return {};
        case "mesh_network_add":
          networks.push({ ...args.config, config_id:args.config.id, phase:"joining" });
          return {};
        case "mesh_roster_approve":
        case "mesh_roster_remove":
          peers.splice(peers.findIndex(p => p.device_id === args.deviceId), 1);
          return {};
        default: throw Error("Unexpected command " + cmd);
      }
    },
  };
}

const output = process.env.MOM_SCREENSHOTS;
if (output) await mkdir(output, { recursive:true });
const browser = await chromium.launch({
  ...(process.env.CHROME_PATH ? { executablePath:process.env.CHROME_PATH } : {channel:"chrome"}),
  args:["--disable-background-networking", "--disable-sync"],
});
const errors = [];
async function open(mode = "default") {
  const page = await browser.newPage({ offline:true, viewport:{width:1100,height:720} });
  page.setDefaultTimeout(3000);
  page.on("pageerror", e => { errors.push(e); console.error(e.message); });
  await page.setContent('<meta charset="utf-8"><div id="app"></div>');
  await page.evaluate(setup, mode);
  for (const asset of bundle.output) {
    if (asset.type === "asset" && asset.fileName.endsWith(".css")) await page.addStyleTag({ content:asset.source });
  }
  await page.addScriptTag({ content:bundle.output.find(o => o.type === "chunk").code });
  return page;
}

try {
  const page = await open();
  const button = name => page.getByRole("button", { name, exact:true });
  const snap = async name => {
    await page.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(() => done()))));
    if (output) await page.screenshot({ path:resolve(output, name + ".png") });
    const overflow = await page.evaluate(() => [...document.querySelectorAll("main,.scroll,.sheet,.sheet .card,dialog[open],.detail,.network-head")].filter(el => el.scrollWidth > el.clientWidth + 2).map(el => el.className));
    assert.deepEqual(overflow, [], name + " must fit horizontally");
  };
  await page.locator(".node.self").waitFor();
  await snap("Map");
  assert.equal(await page.locator(".node").count(), 7);
  assert.equal(await page.locator(".edges path").count(), 5);
  const mapFits = async () => {
    const { nodes, frame } = await page.evaluate(() => ({
      nodes:[...document.querySelectorAll(".node")].map(el => el.getBoundingClientRect().toJSON()),
      frame:document.querySelector(".canvas").getBoundingClientRect().toJSON(),
    }));
    for (const [idx, a] of nodes.entries()) {
      assert.ok(a.left >= frame.left && a.right <= frame.right && a.top >= frame.top && a.bottom <= frame.bottom);
      for (const b of nodes.slice(idx+1)) {
        assert.ok(a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top);
      }
    }
  };
  await mapFits();
  await button("Zoom in").click();
  assert.match(await button("Fit to window").textContent(), /%/);
  await button("Fit to window").click();
  await page.locator(".node").filter({hasText:"Laptop"}).click();
  await snap("Link");
  await mapFits();
  assert.match(await page.locator(".detail").innerText(), /Hybrid TLS/);
  await page.keyboard.press("Escape");
  await page.locator(".node.pending").click();
  await snap("Review");
  await mapFits();
  for (const tile of ["04BA6","239804","9CD23","457090"]) {
    assert.match(await page.locator(".detail").innerText(), new RegExp(tile));
  }
  await button("Close detail").click();
  for (const tab of ["Connections", "Roster", "Security", "Governance", "Settings"]) {
    await button(tab).click();
    if (tab === "Security") await page.locator(".security summary").click();
    if (tab === "Settings") {
      await page.locator("label").filter({hasText:"Require hybrid TLS"}).locator("input").check();
    }
    await snap(tab);
    if (tab === "Connections") {
      await page.getByRole("searchbox").fill("file");
      assert.equal(await page.locator("button.row").count(), 1);
      await page.locator("button.row").click();
      assert.match(await page.locator(".detail").innerText(), /Classical DTLS/);
    }
    if (tab === "Roster") {
      await page.locator(".role-cell summary").first().click();
      assert.equal(await page.locator(".role-cell[open] .role-opt").count(), 3);
      await button("Remove").first().click();
      await button("Cancel").click();
      assert.equal(await page.evaluate(() => window.fixture.calls.some(c => c.cmd === "mesh_roster_remove")), false);
    }
    if (tab === "Security") {
      await page.locator(".recovery").click();
      await page.locator(".peers").waitFor();
    }
    if (tab === "Settings") {
      await button("Save changes").click();
      const config = await page.evaluate(() => window.fixture.calls.find(c => c.cmd === "mesh_network_update")?.args.config);
      assert.equal(config.id, "studio");
      assert.equal(config.require_hybrid, true);
      assert.equal(config.signaling.public_fallback, false);
      assert.equal(config.signaling.strategy, "websocket");
      assert.equal(config.auto_approve, false);
    }
  }
  for (const tool of ["Approvals","Services","Activity","Updates","Device identity"]) {
    await (tool === "Device identity" ? page.locator(".rail .device") : page.locator(".rail .tool").filter({hasText:tool})).click();
    if (tool === "Activity") {
      await page.evaluate(() => {
        for (const [category, message, level] of [["link","Local path selected","info"],["discovery","Reconnecting to Workshop","warn"]]) {
          window.fixture.handlers["mesh://event"]({payload:{kind:"event", event:{event_kind:"diag",ts:Date.now(), level, category, message}}});
        }
      });
      await page.getByRole("checkbox").check();
      assert.equal(await page.locator(".diag-row").count(), 1);
      await page.getByRole("checkbox").uncheck();
    }
    if (tool === "Services") {
      const relay = page.locator("label").filter({hasText:"Relay"}).first().locator("input");
      await relay.check();
      assert.equal(await button("Apply changes").isEnabled(), true);
      await button("Reset").click();
      assert.equal(await relay.isChecked(), false);
    }
    if (tool === "Updates") {
      await page.locator(".danger summary").click();
      await button("Factory reset").click();
      await button("Cancel").click();
      await page.locator(".danger summary").click();
      assert.equal(await page.evaluate(() => window.fixture.calls.some(c => c.cmd.includes("reset"))), false);
    }
    await snap(tool.replace(" ", "-"));
  }
  await button("Back to map").click();
  await button("Connect device").click();
  await snap("Connect");
  await page.keyboard.press("Escape");
  await button("Add a network").click();
  await snap("Add");
  await page.keyboard.press("Escape");
  await page.setViewportSize({width:560,height:420});
  await snap("Compact");
  await mapFits();
  for (const tab of ["Connections","Roster","Security","Governance","Settings"]) {
    await button(tab).click();
    await snap("Compact-" + tab);
  }
  await page.locator("details.advanced summary").click();
  await snap("Compact-advanced");
  await button("Open navigation").click();
  await page.locator("dialog .network-link").filter({hasText:"Travel"}).click();
  await page.getByText("No other devices to show yet.").waitFor();
  await button("Security").click();
  assert.equal(await page.getByText("Security details unavailable").count(), 1);
  await button("Open navigation").click();
  await page.locator("dialog .network-link").filter({hasText:"Studio network"}).click();
  await page.locator(".node.pending").click();
  await button("Confirm").click();
  assert.deepEqual(await page.evaluate(() => window.fixture.calls.filter(c => c.cmd === "mesh_roster_approve").map(c => c.args)),
    [{network:"studio", deviceId:"new", label:"New workstation"}]);
  await page.evaluate(() => window.fixture.handlers["mesh://subscription"]({payload:{status:"disconnected"}}));
  await page.locator(".outage").waitFor();
  await page.evaluate(() => window.fixture.handlers["mesh://subscription"]({payload:{status:"live"}}));
  await page.locator(".outage").waitFor({state:"detached"});

  const start = await open("empty");
  await start.locator(".welcome button").click();
  await start.getByRole("button", {name:"Generate",exact:true}).click();
  await start.getByRole("button", {name:"Full mesh",exact:true}).click();
  await start.getByRole("button", {name:"Add network",exact:true}).click();
  await start.locator("h1").filter({hasText:"generated-test-id"}).waitFor();
  assert.equal(await start.evaluate(() => window.fixture.networks[0].topology.kind), "full_mesh");
  const unavailable = await open("disconnected");
  await unavailable.getByText("Daemon unavailable").waitFor();
  await unavailable.getByText("View activity").click();
  await unavailable.locator(".banner").waitFor();
  // A known peer can disappear from the engine while its roster entry remains.
  // A display ID and its canonical key must still represent just one device.
  await page.evaluate(() => {
    const { handlers, peers, roster } = window.fixture;
    roster.push({device_id:"laptop-A1234",label:"Alias"});
    peers[0] = { ...peers[0], selected_pair:null, local_candidates:{relay:1} };
    peers[1] = { ...peers[1], status:"offline", authenticated:false };
    handlers["mesh://event"]({payload:{kind:"lagged"}});
  });
  await page.locator(".node.offline").filter({hasText:"Edit suite"}).waitFor();
  assert.equal(await page.locator(".node").count(), 6);
  assert.doesNotMatch(await page.locator(".node").filter({hasText:"Laptop"}).innerText(), /Relay/);
  assert.equal(await page.locator(".edges path").count(), 3);
  assert.deepEqual(errors, []);
  console.log("Workspace checks passed");
} finally {
  await browser.close();
}
