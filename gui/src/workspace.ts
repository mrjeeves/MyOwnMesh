import type { AuthorizedPeer, NetworkSummary, PeerInfo } from "./types";

export type DevicePage = "identity" | "approvals" | "services" | "updates" | "diagnostics";
export const networkTabs = {
  map: "Map",
  connections: "Connections",
  roster: "Roster",
  shield: "Security",
  governance: "Governance",
  settings: "Settings",
};
export type NetworkTab = keyof typeof networkTabs;

export function displayPhase(phase: NetworkSummary["phase"]) {
  return { active: "Active", alone: "Just you", discovering: "Discovering",
    joining: "Joining", stopped: "Stopped", degraded: "Degraded" }[phase] ?? phase;
}

export function shortId(id: string) {
  return id.length > 16 ? id.slice(0, 8) + "…" + id.slice(-5) : id;
}

export function isLinked(p: PeerInfo) {
  return p.authenticated && (p.status === "active" || p.status === "shelved");
}

export function linkStatus(p: PeerInfo) {
  if (p.status === "shelved" || (p.status === "active" && (p.local_shelved || p.remote_shelved))) return "Shelved";
  if (p.status === "active") return p.authenticated ? "Connected" : "Verifying";
  return { pending_approval: "Approval pending", sighted: "Discovered", handshaking: "Connecting",
    reconnecting: "Reconnecting", offline: "Offline", error: "Error" }[p.status] ?? p.status;
}

// Candidates alone don't indicate which route WebRTC actually selected.
export function pathLabel(p: PeerInfo) {
  if (p.needs_turn) return "Needs TURN";
  if (!isLinked(p) || !p.selected_pair) return "";
  const { local, remote } = p.selected_pair;
  if (local === "relay" || remote === "relay") return "Relay";
  if (local === "unknown" || remote === "unknown") return "";
  return local === "host" && remote === "host" ? "Local" : "Direct";
}

export const deviceKey = (id: string) => id.replace(/-[A-F0-9]{5}$/, "");

// One device per row across the map and list. Keep roster-only devices
// reachable without inventing an active link or a latency measurement.
export function devicesFor(peers: PeerInfo[], roster: AuthorizedPeer[], self: string) {
  const devices = new Map<string, PeerInfo>();
  for (const p of peers) {
    if (deviceKey(p.device_id) !== deviceKey(self)) devices.set(deviceKey(p.device_id), p);
  }
  const empty = { host: 0, server_reflexive: 0, peer_reflexive: 0, relay: 0, unknown: 0 };
  for (const r of roster) {
    const id = deviceKey(r.device_id);
    if (id === deviceKey(self) || devices.has(id)) continue;
    devices.set(id, {
      device_id: r.device_id, label: r.label || "", status: "offline", authenticated: false,
      tier: "Steady", rtt_ms: null, capabilities: null, local_shelved: false,
      remote_shelved: false, device_suffix: "", verification_code_sent: null,
      verification_code_received: null, local_approve_sent: false, remote_approve_seen: false,
      needs_turn: false, local_candidates: empty, remote_candidates: empty, selected_pair: null,
    });
  }
  return [...devices.values()];
}
