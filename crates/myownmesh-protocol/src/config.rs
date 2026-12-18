use crate::identity::DeviceId;
use serde::{Deserialize, Serialize};

/// Topology selector for a single network. Wire-form matches the
/// JSON-tagged shape; embedders construct these directly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum TopologyMode {
    /// A *shaped* auto-healing ring with `n_preferred` neighbors (2
    /// immediate + (n-2) shortcuts; missing/null defaults to 3): each
    /// node dials only the union of the two sides' preferred sets,
    /// both-sides-shelved non-edges are closed, and broadcasts flood
    /// hop-by-hop with per-node dedup (see
    /// [`crate::topology::Topology::edge`]). This shapes the
    /// signaling/control fabric only — a media session dials its pair
    /// directly, on demand, regardless of mode.
    Ring {
        #[serde(default)]
        n_preferred: Option<u32>,
    },
    /// All spokes connect to a single, config-named hub — and only the
    /// hub. Spoke↔spoke frames route through it.
    Star { hub: DeviceId },
    /// A hub *tier*: the named hubs hold a full mesh among themselves,
    /// and every other member (spoke) connects to `spoke_redundancy`
    /// of them, assigned by rendezvous hashing so the mapping is
    /// deterministic on every node and stable as hubs come and go.
    /// Spoke↔spoke frames route spoke → hub (→ hub) → spoke. This is
    /// the hierarchical hub-and-spoke shape: per-spoke connection
    /// count is O(redundancy), per-hub O(spokes/hubs + hubs), and
    /// nobody pays N².
    Hubs {
        hubs: Vec<DeviceId>,
        /// How many hubs each spoke maintains a connection to
        /// (default [`TopologyMode::DEFAULT_SPOKE_REDUNDANCY`],
        /// clamped to the hub count). 1 is minimal; 2 keeps every
        /// spoke reachable through a single hub restart.
        #[serde(default)]
        spoke_redundancy: Option<u32>,
    },
    /// Full mesh — every pair connects and stays connected. The
    /// default, and the truthful name for what every pre-0.2.34
    /// network ran (the old "ring" only shelved app frames; it never
    /// shaped connections). N² cost — fine for small fleets; pick
    /// [`TopologyMode::Ring`] or [`TopologyMode::Hubs`] deliberately
    /// when a network outgrows it.
    FullMesh,
}

// `FullMesh` carries no data, so Default is derivable — but keeping it
// explicit documents that the default is a *decision* (the truthful
// name for pre-0.2.34 behavior), not an accident of variant order.
#[allow(clippy::derivable_impls)]
impl Default for TopologyMode {
    fn default() -> Self {
        TopologyMode::FullMesh
    }
}

impl TopologyMode {
    /// The default `n_preferred` for ring topology (2 immediate +
    /// 1 shortcut). Used when a Ring config omits the field.
    pub const DEFAULT_RING_N_PREFERRED: u32 = 3;

    /// Default hub count each spoke connects to under
    /// [`TopologyMode::Hubs`] — two, so one hub restarting doesn't
    /// strand its spokes.
    pub const DEFAULT_SPOKE_REDUNDANCY: u32 = 2;

    /// Resolve the effective `n_preferred` for a Ring topology,
    /// substituting the default when the field is None. Other
    /// topology modes return 0 — they don't use this value.
    pub fn effective_n_preferred(&self) -> u32 {
        match self {
            TopologyMode::Ring { n_preferred } => {
                n_preferred.unwrap_or(Self::DEFAULT_RING_N_PREFERRED)
            }
            _ => 0,
        }
    }
}
