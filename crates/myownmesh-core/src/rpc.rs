//! Generic request/response RPC over the mesh data channels.
//!
//! Embedders register a handler by `method` name; callers invoke
//! it on a peer via [`Rpc::call`]. Single-shot responses use a
//! `oneshot` round-trip; streaming responses use
//! `tokio::sync::mpsc` plus the
//! [`crate::protocol::rpc::RpcStreamChunkMessage`] /
//! [`crate::protocol::rpc::RpcStreamEndMessage`] frames so a
//! single request can yield many ordered chunks.
//!
//! In-flight requests are tracked per-network in a `DashMap`
//! keyed by the caller-generated request id. Each entry holds the
//! sender side of a `oneshot` (or `mpsc` for streams) so the
//! receive path can route the matching response directly without
//! a global mutex.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use dashmap::DashMap;
use parking_lot::Mutex;
use tokio::sync::{mpsc, oneshot};

use crate::engine::state::NetworkState;
use crate::identity::DeviceId;
use crate::protocol::CapabilityAdvert;

#[derive(thiserror::Error, Debug)]
pub enum RpcError {
    #[error("network down")]
    NetworkDown,
    #[error("peer {0} not in active set")]
    PeerNotFound(String),
    #[error("timeout")]
    Timeout,
    #[error("handler returned error: {0}")]
    Remote(String),
    #[error("no handler registered for method '{0}'")]
    NoHandler(String),
    #[error("serialize: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("transport: {0}")]
    Transport(String),
}

/// A single inbound RPC the local handler receives.
#[derive(Debug, Clone)]
pub struct RpcCall {
    pub from: DeviceId,
    pub request_id: String,
    pub method: String,
    pub payload: serde_json::Value,
    pub streaming: bool,
}

/// Response a handler emits for a single-shot RPC. Streaming
/// handlers use [`Rpc::serve_stream`] and emit chunks on the
/// returned sender directly.
#[derive(Debug, Clone)]
pub struct RpcResponse {
    pub body: serde_json::Value,
}

impl RpcResponse {
    pub fn from_value(body: serde_json::Value) -> Self {
        Self { body }
    }

    pub fn from_serialize<T: serde::Serialize>(body: &T) -> Result<Self, serde_json::Error> {
        Ok(Self {
            body: serde_json::to_value(body)?,
        })
    }
}

/// Boxed future returned by an RPC handler.
pub type RpcHandlerFuture =
    Pin<Box<dyn Future<Output = Result<RpcResponse, String>> + Send + 'static>>;

pub type RpcHandler = Arc<dyn Fn(RpcCall) -> RpcHandlerFuture + Send + Sync + 'static>;

/// Streaming-handler signature. Returns a stream of chunk
/// payloads; the engine wraps each into an
/// [`crate::protocol::rpc::RpcStreamChunkMessage`] and ships an
/// [`crate::protocol::rpc::RpcStreamEndMessage`] when the stream
/// closes.
pub type RpcStreamHandlerFuture = Pin<
    Box<dyn Future<Output = Result<mpsc::Receiver<serde_json::Value>, String>> + Send + 'static>,
>;

pub type RpcStreamHandler = Arc<dyn Fn(RpcCall) -> RpcStreamHandlerFuture + Send + Sync + 'static>;

/// RPC dispatcher. One per joined network; cheap to clone.
#[derive(Clone)]
pub struct Rpc {
    pub(crate) inner: Arc<RpcInner>,
}

/// Internal RPC state shared between the [`Rpc`] facade and the
/// engine's frame-dispatch path. Public so `NetworkState` can
/// stash it; embedders never construct these directly.
pub struct RpcInner {
    pub(crate) network: Arc<NetworkState>,
    pub(crate) handlers: DashMap<String, HandlerEntry>,
    pub(crate) pending: DashMap<String, PendingCall>,
    pub(crate) capability: Mutex<CapabilityAdvert>,
}

#[allow(clippy::large_enum_variant)]
pub enum HandlerEntry {
    Single(RpcHandler),
    Stream(RpcStreamHandler),
}

pub enum PendingEntry {
    Single(oneshot::Sender<Result<RpcResponse, String>>),
    Stream(mpsc::UnboundedSender<Result<serde_json::Value, String>>),
}

pub(crate) struct PendingCall {
    pub peer: String,
    pub entry: PendingEntry,
}

// The caller can be cancelled at either await, including while the engine
// is still accepting its request. A stream transfers ownership to its
// receiver only after the send succeeds.
struct Registration<'a> {
    rpc: &'a RpcInner,
    id: Option<String>,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.rpc.pending.remove(&id);
        }
    }
}

impl RpcInner {
    fn register(&self, peer: &str, id: &str, entry: PendingEntry) -> Registration<'_> {
        self.pending.insert(
            id.to_owned(),
            PendingCall {
                peer: peer.to_owned(),
                entry,
            },
        );
        Registration {
            rpc: self,
            id: Some(id.to_owned()),
        }
    }

    /// End a peer's outstanding calls, or all calls at network shutdown.
    /// Closing a oneshot signals NetworkDown. For streams bare EOF means
    /// success, so the receiver must see an error before its sender drops.
    pub(crate) fn interrupt(&self, peer: Option<&str>) {
        self.pending.retain(|_, call| {
            if peer.is_some_and(|id| id != call.peer) {
                return true;
            }
            if let PendingEntry::Stream(tx) = &call.entry {
                let _ = tx.send(Err("RPC stream interrupted by disconnect".into()));
            }
            false
        });
    }

    pub(crate) fn reap_closed(&self) {
        if !self.pending.is_empty() {
            self.pending.retain(|_, call| match &call.entry {
                PendingEntry::Single(tx) => !tx.is_closed(),
                PendingEntry::Stream(tx) => !tx.is_closed(),
            });
        }
    }
}

impl Rpc {
    pub(crate) fn new(network: Arc<NetworkState>) -> Self {
        Self {
            inner: Arc::new(RpcInner {
                network,
                handlers: DashMap::new(),
                pending: DashMap::new(),
                capability: Mutex::new(CapabilityAdvert::default()),
            }),
        }
    }

    /// Attach (or look up) the RPC dispatcher for a network. Use
    /// this when you've spun up the engine directly via
    /// [`crate::engine::spawn_network`] and want to register
    /// handlers or make calls. The [`crate::JoinedNetwork`] facade
    /// attaches automatically — this is the lower-level
    /// equivalent.
    ///
    /// Idempotent: subsequent calls return a fresh `Rpc` handle
    /// over the same underlying state, so previously-registered
    /// handlers remain in effect.
    pub fn attach(network: &Arc<NetworkState>) -> Self {
        if let Some(existing) = network.rpc.read().clone() {
            return Self { inner: existing };
        }
        let rpc = Self::new(network.clone());
        *network.rpc.write() = Some(rpc.inner.clone());
        rpc
    }

    /// Register a single-shot handler under `method`. Replaces any
    /// previous handler for the same name.
    pub fn serve<F, Fut>(&self, method: &str, handler: F)
    where
        F: Fn(RpcCall) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<RpcResponse, String>> + Send + 'static,
    {
        let h: RpcHandler = Arc::new(move |call| {
            let fut = handler(call);
            Box::pin(fut)
        });
        self.inner
            .handlers
            .insert(method.to_string(), HandlerEntry::Single(h));
    }

    /// Register a streaming handler under `method`. The handler
    /// returns an `mpsc::Receiver<Value>`; each value becomes one
    /// `rpc_stream_chunk` on the wire and a final
    /// `rpc_stream_end` is sent when the receiver closes.
    pub fn serve_stream<F, Fut>(&self, method: &str, handler: F)
    where
        F: Fn(RpcCall) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<mpsc::Receiver<serde_json::Value>, String>> + Send + 'static,
    {
        let h: RpcStreamHandler = Arc::new(move |call| {
            let fut = handler(call);
            Box::pin(fut)
        });
        self.inner
            .handlers
            .insert(method.to_string(), HandlerEntry::Stream(h));
    }

    /// Drop the handler registered under `method`. Idempotent —
    /// no-op if nothing was registered.
    pub fn forget(&self, method: &str) {
        self.inner.handlers.remove(method);
    }

    /// Single-shot RPC call.
    pub async fn call(
        &self,
        peer: &str,
        method: &str,
        payload: serde_json::Value,
    ) -> Result<RpcResponse, RpcError> {
        let request_id = new_request_id();
        let (tx, rx) = oneshot::channel();
        let _registration = self
            .inner
            .register(peer, &request_id, PendingEntry::Single(tx));
        let frame = crate::protocol::RpcRequestMessage {
            request_id,
            method: method.to_string(),
            payload,
            streaming: false,
        };
        self.inner
            .network
            .send_rpc_request(peer, frame)
            .await
            .map_err(map_engine_err)?;
        match rx.await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(msg)) => Err(RpcError::Remote(msg)),
            Err(_) => Err(RpcError::NetworkDown),
        }
    }

    /// Streaming RPC call. The returned receiver yields each chunk
    /// as it arrives; a `None` signals end-of-stream.
    pub async fn call_stream(
        &self,
        peer: &str,
        method: &str,
        payload: serde_json::Value,
    ) -> Result<mpsc::UnboundedReceiver<Result<serde_json::Value, String>>, RpcError> {
        let request_id = new_request_id();
        let (tx, rx) = mpsc::unbounded_channel();
        let mut registration = self
            .inner
            .register(peer, &request_id, PendingEntry::Stream(tx));
        let frame = crate::protocol::RpcRequestMessage {
            request_id,
            method: method.to_string(),
            payload,
            streaming: true,
        };
        self.inner
            .network
            .send_rpc_request(peer, frame)
            .await
            .map_err(map_engine_err)?;
        registration.id = None;
        Ok(rx)
    }

    /// Advertise capabilities to the mesh. Sent in every outgoing
    /// `hello` and re-broadcast via
    /// [`crate::protocol::CapabilitiesUpdateMessage`] on change.
    pub fn advertise(&self, caps: CapabilityAdvert) {
        *self.inner.capability.lock() = caps.clone();
        // Fire and forget — the engine's broadcast picks up the
        // update on its next tick.
        let net = self.inner.network.clone();
        tokio::spawn(async move {
            let _ = net.broadcast_capabilities(caps).await;
        });
    }

    /// Snapshot of the currently-advertised capabilities.
    pub fn capabilities(&self) -> CapabilityAdvert {
        self.inner.capability.lock().clone()
    }

    #[allow(dead_code)]
    pub(crate) fn handler_entries(&self) -> &DashMap<String, HandlerEntry> {
        &self.inner.handlers
    }

    /// Track which handlers are currently registered. Used by the
    /// engine to surface "this peer doesn't speak method X" without
    /// shipping a full advertisement on every call.
    pub fn registered_methods(&self) -> Vec<String> {
        self.inner
            .handlers
            .iter()
            .map(|e| e.key().clone())
            .collect()
    }
}

fn new_request_id() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let bytes: [u8; 12] = rng.gen();
    data_encoding::BASE32_NOPAD.encode(&bytes).to_lowercase()
}

fn map_engine_err(e: crate::error::Error) -> RpcError {
    use crate::error::Error as E;
    match e {
        E::Network(msg) if msg.contains("not found") => RpcError::PeerNotFound(msg),
        E::Transport(msg) => RpcError::Transport(msg),
        other => RpcError::Transport(other.to_string()),
    }
}

/// Build a flat snapshot of currently-registered method names —
/// used by the engine to populate hello.capabilities.
pub fn methods_snapshot(rpc: &Rpc) -> HashMap<String, ()> {
    rpc.inner
        .handlers
        .iter()
        .map(|e| (e.key().clone(), ()))
        .collect()
}

#[cfg(test)]
mod lifetime_tests {
    use super::*;
    use crate::engine::build_test_state;

    #[tokio::test]
    async fn disconnect_ends_only_affected_stream_with_error_before_eof() {
        let state = build_test_state("rpc-stream-interruption");
        let rpc = Rpc::attach(&state);
        let (a, mut first) = mpsc::unbounded_channel();
        let (b, mut second) = mpsc::unbounded_channel();
        a.send(Ok(42.into())).unwrap();
        let _a = rpc.inner.register("a", "first", PendingEntry::Stream(a));
        let _b = rpc.inner.register("b", "second", PendingEntry::Stream(b));
        rpc.inner.interrupt(Some("a"));
        assert_eq!(first.try_recv().unwrap().unwrap(), 42);
        assert!(first.try_recv().unwrap().is_err());
        assert!(first.is_closed());
        assert!(!second.is_closed());
        state.shutdown().await;
        assert!(second.try_recv().unwrap().is_err());
        assert!(second.is_closed());
    }

    #[tokio::test]
    async fn cancellation_stream_drop_and_shutdown_release_registrations() {
        let state = build_test_state("rpc-lifetime");
        let rpc = Rpc::attach(&state);
        let (tx, rx) = oneshot::channel();
        let guard = rpc.inner.register("a", "single", PendingEntry::Single(tx));
        assert_eq!(state.traffic_snapshot().rpc_pending, 1);
        drop(guard);
        assert!(rx.await.is_err());
        assert_eq!(state.traffic_snapshot().rpc_pending, 0);

        let (tx, rx) = mpsc::unbounded_channel();
        let mut stream = rpc.inner.register("b", "stream", PendingEntry::Stream(tx));
        stream.id = None;
        rpc.inner.reap_closed();
        assert_eq!(state.traffic_snapshot().rpc_pending, 1);
        drop(rx);
        rpc.inner.reap_closed();
        assert_eq!(state.traffic_snapshot().rpc_pending, 0);

        let (tx, rx) = oneshot::channel();
        let _guard = rpc
            .inner
            .register("b", "shutdown", PendingEntry::Single(tx));
        state.shutdown().await;
        assert!(rx.await.is_err());
        assert!(state.rpc.read().is_none());
    }
}
