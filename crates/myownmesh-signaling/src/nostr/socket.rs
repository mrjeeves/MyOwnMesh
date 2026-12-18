//! A socket is shared only after the relay acknowledges scoped departures.
//! The driver above this layer still owns admission, fallback, replay, room
//! signatures and reconnect backoff. A lost transport ends its subscriptions.
use super::driver::OUTBOUND_REPLAY_TTL_MS;
use futures::{SinkExt, StreamExt};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Weak,
};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{timeout, Instant};
use tokio_tungstenite::tungstenite::Message;

const MAX_ROOMS: usize = 8;
const HANDSHAKE: Duration = Duration::from_secs(10);
static SOCKETS: Mutex<Vec<Weak<Socket>>> = Mutex::new(Vec::new());
static NEXT: AtomicU64 = AtomicU64::new(1);

struct Socket {
    runtime: tokio::runtime::Id,
    url: String,
    device: String,
    rooms: Mutex<HashSet<String>>,
    retired: AtomicBool,
    // None while the first subscription awaits its EOSE.
    scoped: watch::Receiver<Option<bool>>,
    tx: mpsc::Sender<Command>,
}

type Inbox = mpsc::Sender<String>;
enum Command {
    Join(String, Inbox, oneshot::Sender<()>),
    // Only EVENT publications consume the relay's event budget.
    Frame(String, String, Option<Instant>),
    Close(String),
}

pub(super) struct Subscription {
    socket: Arc<Socket>,
    room: String,
    pub id: String,
    pub rx: mpsc::Receiver<String>,
}

impl Subscription {
    pub async fn open(url: &str, device: &str, room: &str) -> Result<Self, String> {
        let (socket, leader) = reserve(url, device, room, true);
        let mut sub = Self::attach(socket, room).await?;
        if !leader {
            let mut scoped = sub.socket.scoped.clone();
            let supports = timeout(HANDSHAKE, scoped.wait_for(Option::is_some))
                .await
                .map_err(|_| "timed out waiting for room capability")?
                .map_err(|_| "relay closed before subscription")?
                .unwrap_or(false);
            if !supports {
                // Old relays synthesize leave only on TCP close.
                drop(sub);
                sub = Self::attach(reserve(url, device, room, false).0, room).await?;
            }
        }
        Ok(sub)
    }

    async fn attach(socket: Arc<Socket>, room: &str) -> Result<Self, String> {
        let id = format!("mom/{}", NEXT.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = mpsc::channel(512);
        let sub = Self {
            socket,
            room: room.into(),
            id: id.clone(),
            rx,
        };
        let (ready, wait) = oneshot::channel();
        sub.socket
            .tx
            .send(Command::Join(id, tx, ready))
            .await
            .map_err(|_| "connection closed")?;
        wait.await.map_err(|_| "relay handshake failed")?;
        Ok(sub)
    }

    pub async fn request(&self, text: String) -> Result<(), &'static str> {
        self.send(text, None).await
    }

    pub async fn publish(&self, text: String) -> Result<(), &'static str> {
        self.send(text, Some(Instant::now())).await
    }

    async fn send(&self, text: String, publication: Option<Instant>) -> Result<(), &'static str> {
        self.socket
            .tx
            .send(Command::Frame(self.id.clone(), text, publication))
            .await
            .map_err(|_| "relay writer stopped")
    }

    pub fn retire(&self) {
        // A network handoff must obtain a new transport. Siblings that
        // didn't request a redial keep working until they too move.
        self.socket.retired.store(true, Ordering::Release);
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.socket.rooms.lock().remove(&self.room);
        if let Err(mpsc::error::TrySendError::Full(close)) =
            self.socket.tx.try_send(Command::Close(self.id.clone()))
        {
            let tx = self.socket.tx.clone();
            tokio::spawn(async move {
                let _ = tx.send(close).await;
            });
        }
    }
}

fn reserve(url: &str, device: &str, room: &str, shared: bool) -> (Arc<Socket>, bool) {
    let runtime = tokio::runtime::Handle::current().id();
    let mut sockets = SOCKETS.lock();
    sockets.retain(|s| s.strong_count() > 0);
    if shared {
        for socket in sockets.iter().filter_map(Weak::upgrade) {
            if socket.runtime != runtime
                || socket.url != url
                || socket.device != device
                || socket.tx.is_closed()
                || socket.retired.load(Ordering::Acquire)
                || *socket.scoped.borrow() == Some(false)
            {
                continue;
            }
            let mut rooms = socket.rooms.lock();
            if rooms.len() < MAX_ROOMS && rooms.insert(room.to_owned()) {
                drop(rooms);
                return (socket, false);
            }
        }
    }
    let (tx, rx) = mpsc::channel(256);
    let (capability, scoped) = watch::channel(None);
    let socket = Arc::new(Socket {
        runtime,
        url: url.into(),
        device: device.into(),
        rooms: Mutex::new(HashSet::from([room.to_owned()])),
        retired: AtomicBool::new(false),
        scoped,
        tx,
    });
    if shared {
        sockets.push(Arc::downgrade(&socket));
    }
    let url = url.to_owned();
    tokio::spawn(async move {
        if let Err(err) = serve(&url, rx, capability).await {
            tracing::debug!(%err, "signaling transport ended");
        }
    });
    (socket, true)
}

// Keep enough headroom below the legacy 50/s bucket for jitter, even
// when several rooms finish gathering ICE candidates at the same time.
const BURST: u32 = 32;
const STEP: Duration = Duration::from_millis(22);
type Error = Box<dyn std::error::Error + Send + Sync>;

fn dispatch(
    routes: &mut HashMap<String, Inbox>,
    capability: &watch::Sender<Option<bool>>,
    frame: String,
) {
    let Ok(value) = serde_json::from_str::<Value>(&frame) else {
        return;
    };
    match value[0].as_str() {
        Some("EOSE" | "EVENT" | "CLOSED") => {
            let Some(id) = value[1].as_str() else { return };
            let Some(tx) = routes.get(id) else { return };
            if value[0] == "EOSE" && capability.borrow().is_none() {
                capability.send_replace(Some(value[2] == "mom-room-v1"));
            }
            // Don't let a stalled room block another room's negotiation.
            // Dropping its sender hands recovery to its own driver.
            if tx.try_send(frame).is_err() {
                routes.remove(id);
            }
        }
        Some("NOTICE") => {
            for tx in routes.values() {
                let _ = tx.try_send(frame.clone());
            }
        }
        _ => {}
    }
}

async fn serve(
    url: &str,
    mut commands: mpsc::Receiver<Command>,
    capability: watch::Sender<Option<bool>>,
) -> Result<(), Error> {
    let tls = tokio_tungstenite::Connector::Rustls(crate::relay_tls_config());
    let (mut ws, _) = timeout(
        HANDSHAKE,
        tokio_tungstenite::connect_async_tls_with_config(url, None, false, Some(tls)),
    )
    .await??;
    let mut routes: HashMap<String, Inbox> = HashMap::new();
    let mut next = Instant::now();
    let mut pending = None;
    let mut due = next;
    loop {
        // Pace writes without pausing inbound answers, candidates or pings.
        let (id, text) = tokio::select! {
            incoming = ws.next() => {
                let Some(msg) = incoming else { break };
                match msg? {
                    Message::Text(s) => dispatch(&mut routes, &capability, s),
                    Message::Binary(bytes) => {
                        if let Ok(s) = String::from_utf8(bytes) {
                            dispatch(&mut routes, &capability, s);
                        }
                    }
                    Message::Close(_) => break,
                    Message::Ping(_) => timeout(HANDSHAKE, ws.flush()).await??,
                    _ => {}
                }
                continue;
            }
            command = commands.recv(), if pending.is_none() => match command {
                None => break,
                Some(Command::Join(id, tx, ready)) => {
                    routes.insert(id, tx);
                    let _ = ready.send(());
                    continue;
                }
                Some(Command::Close(id)) => {
                    routes.remove(&id);
                    if routes.is_empty() { break; }
                    // The initial room may leave before it sees EOSE.
                    // Release queued rooms to independent sockets now.
                    if capability.borrow().is_none() {
                        capability.send_replace(Some(false));
                    }
                    if *capability.borrow() == Some(true) {
                        let close = json!(["CLOSE", id]).to_string();
                        timeout(HANDSHAKE, ws.send(Message::Text(close))).await??;
                    }
                    continue;
                }
                Some(Command::Frame(id, text, at)) => {
                    if routes.get(&id).is_none_or(Inbox::is_closed) { continue; }
                    let now = Instant::now();
                    if let Some(at) = at {
                        if now.duration_since(at) > Duration::from_millis(OUTBOUND_REPLAY_TTL_MS) {
                            routes.remove(&id);
                            continue;
                        }
                        next = next.max(now) + STEP;
                        due = next.checked_sub(STEP * BURST).unwrap_or(now);
                        if due > now {
                            pending = Some((id, text));
                            continue;
                        }
                    }
                    (id, text)
                }
            },
            _ = tokio::time::sleep_until(due), if pending.is_some() => {
                pending.take().expect("pending publication")
            }
        };
        if routes.get(&id).is_some_and(|tx| !tx.is_closed()) {
            timeout(HANDSHAKE, ws.send(Message::Text(text))).await??;
        }
    }
    let _ = timeout(Duration::from_secs(1), ws.close(None)).await;
    Ok(())
}
