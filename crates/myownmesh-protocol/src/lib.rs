//! Platform-independent MyOwnMesh. Hosts provide persistence, clocks,
//! random challenges, signaling sockets and WebRTC data channels.
#![forbid(unsafe_code)]
pub mod config;
pub mod error;
#[cfg(feature = "nostr")]
pub mod event;
pub mod exchange;
#[cfg(any(feature = "native-tls", feature = "browser-tls"))]
pub mod hybrid;
pub mod identity;
pub mod liveness;
#[cfg(feature = "nostr")]
pub mod locality;
pub mod network_state;
pub mod protocol;
pub mod recovery;
pub mod room;
pub mod roster;
pub mod signaling;
pub mod signing;
pub mod topology;
#[cfg(feature = "nostr")]
pub mod venue;

pub use network_state::{NetworkState, Role, Transition, SIGN_DOMAIN_TAG_STATE};

/// Domain-separation tag prefixed to every signed handshake payload.
/// A signature obtained for one protocol step cannot be replayed in
/// another (e.g. a different version of MyOwnMesh, or any other product
/// that signs ed25519 challenges).
pub const SIGN_DOMAIN_TAG: &str = "myownmesh-mesh-auth-v1:";

/// App-id used to derive the Trystero room handle. Two MyOwnMesh peers
/// with the same `network_id` and the same app-id meet in the same
/// signaling room; peers with mismatching app-ids never see each
/// other. Overridable via the `MYOWNMESH_TRYSTERO_APP_ID` env var so
/// downstream forks can isolate their fleet.
pub const TRYSTERO_APP_ID: &str = "myownmesh-cloud-mesh-v1";

/// Wire-protocol version. Stays at 1 across additive changes (new
/// optional fields, new message kinds); a v1 receiver getting an
/// unknown message kind silently drops it. Bump only when an existing
/// message's wire shape changes incompatibly — finer-grained
/// capability negotiation happens in [`protocol::features`].
pub const PROTOCOL_VERSION: u32 = 1;
