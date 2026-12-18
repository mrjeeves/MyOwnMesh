//! Standalone TURN server (RFC 5766).
//!
//! Relays media / data for peers that can't establish a direct path
//! (symmetric NAT). A TURN server also answers STUN Binding requests, so
//! a single TURN listener covers both jobs in an ICE flow.
//!
//! This is a thin wrapper over the webrtc-rs `turn` crate's
//! [`Server`](turn::server::Server), wired to a single UDP listener and
//! a static long-term-credential auth handler driven by
//! [`TurnServiceConfig`]. Credentials are configured up front (mirror
//! them into each peer's `turn_servers` config); there's no dynamic
//! REST-style credential issuance.

use std::collections::HashMap;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Mutex as AsyncMutex;
use tracing::info;
use turn::auth::{generate_auth_key, AuthHandler};
use turn::relay::relay_static::RelayAddressGeneratorStatic;
use turn::relay::RelayAddressGenerator;
use turn::server::config::{ConnConfig, ServerConfig};
use turn::server::Server;
use turn::Error as TurnError;
use webrtc_util::vnet::net::Net;
use webrtc_util::Conn;

use myownmesh_core::config::{TurnCredential, TurnServiceConfig};

use crate::turn_stream::{TurnTcpBridge, MAX_TCP_CLIENTS};
use crate::turn_tls::TurnTls;
use crate::{Error, Result};
use myownmesh_core::config::TurnTlsConfig;
use tokio::sync::Semaphore;

/// Smallest burst the per-connection bandwidth cap always allows, so a
/// single full-size UDP datagram never deadlocks a tiny cap. The average
/// throughput still converges on the configured rate.
const MIN_BURST_BYTES: u64 = 65_536;

/// Token bucket over bytes, for per-allocation bandwidth shaping. A cap
/// of 0 is never wrapped (see [`ThrottledRelayGenerator`]), so `rate` is
/// always > 0 here.
struct ByteBucket {
    tokens: f64,
    capacity: f64,
    rate: f64,
    last: Instant,
}

impl ByteBucket {
    fn new(bps: u64) -> Self {
        let capacity = bps.max(MIN_BURST_BYTES) as f64;
        Self {
            tokens: capacity,
            capacity,
            rate: bps as f64,
            last: Instant::now(),
        }
    }

    /// Refill for elapsed time and try to consume `n` bytes. Returns
    /// `None` if consumed now, or `Some(wait)` if the caller must wait
    /// that long and retry. Pure (takes `now`) so it's unit-testable
    /// without real time. `n` is clamped to capacity so an oversized
    /// datagram still drains through.
    fn try_consume(&mut self, n: usize, now: Instant) -> Option<Duration> {
        let dt = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.rate).min(self.capacity);
        let need = (n as f64).min(self.capacity);
        if self.tokens >= need {
            self.tokens -= need;
            None
        } else {
            Some(Duration::from_secs_f64((need - self.tokens) / self.rate))
        }
    }
}

async fn consume(bucket: &AsyncMutex<ByteBucket>, n: usize) {
    loop {
        let wait = {
            let mut b = bucket.lock().await;
            b.try_consume(n, Instant::now())
        };
        match wait {
            None => return,
            Some(w) => tokio::time::sleep(w).await,
        }
    }
}

/// Wraps an allocation's relay [`Conn`] to shape its throughput to a
/// per-connection byte/sec cap, independently in each direction.
struct ThrottledConn {
    inner: Arc<dyn Conn + Send + Sync>,
    send_bucket: AsyncMutex<ByteBucket>,
    recv_bucket: AsyncMutex<ByteBucket>,
}

impl ThrottledConn {
    fn new(inner: Arc<dyn Conn + Send + Sync>, bps: u64) -> Self {
        Self {
            inner,
            send_bucket: AsyncMutex::new(ByteBucket::new(bps)),
            recv_bucket: AsyncMutex::new(ByteBucket::new(bps)),
        }
    }
}

#[async_trait]
impl Conn for ThrottledConn {
    async fn connect(&self, addr: SocketAddr) -> std::result::Result<(), webrtc_util::Error> {
        self.inner.connect(addr).await
    }
    async fn recv(&self, buf: &mut [u8]) -> std::result::Result<usize, webrtc_util::Error> {
        let n = self.inner.recv(buf).await?;
        consume(&self.recv_bucket, n).await;
        Ok(n)
    }
    async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> std::result::Result<(usize, SocketAddr), webrtc_util::Error> {
        let (n, addr) = self.inner.recv_from(buf).await?;
        consume(&self.recv_bucket, n).await;
        Ok((n, addr))
    }
    async fn send(&self, buf: &[u8]) -> std::result::Result<usize, webrtc_util::Error> {
        consume(&self.send_bucket, buf.len()).await;
        self.inner.send(buf).await
    }
    async fn send_to(
        &self,
        buf: &[u8],
        target: SocketAddr,
    ) -> std::result::Result<usize, webrtc_util::Error> {
        consume(&self.send_bucket, buf.len()).await;
        self.inner.send_to(buf, target).await
    }
    fn local_addr(&self) -> std::result::Result<SocketAddr, webrtc_util::Error> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        self.inner.remote_addr()
    }
    async fn close(&self) -> std::result::Result<(), webrtc_util::Error> {
        self.inner.close().await
    }
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}

/// Relay-address generator that delegates allocation to the static
/// generator, then wraps each allocation's relay socket in a
/// [`ThrottledConn`] when a per-connection cap is configured. The cap is
/// global (every allocation gets the same limit).
struct ThrottledRelayGenerator {
    inner: RelayAddressGeneratorStatic,
    max_bps: u64,
    /// Relay sockets are bound from this inclusive port window instead of
    /// the OS ephemeral range, so operators open one small, predictable
    /// UDP range at the firewall. `min <= max` is guaranteed at
    /// construction.
    min_port: u16,
    max_port: u16,
    /// Round-robin starting point so we don't rescan held low ports on
    /// every allocation — just a spread hint, not load-bearing.
    cursor: std::sync::atomic::AtomicU16,
}

impl ThrottledRelayGenerator {
    /// Bind a relay socket on the first free port in `[min_port, max_port]`,
    /// scanning from a rotating cursor. Returns the same `(conn, addr)`
    /// the static generator would, so the caller can wrap it.
    async fn allocate_in_range(
        &self,
        use_ipv4: bool,
    ) -> std::result::Result<(Arc<dyn Conn + Send + Sync>, SocketAddr), TurnError> {
        let span = (self.max_port - self.min_port) as u32 + 1;
        let start = self
            .cursor
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u32;
        let mut last_err: Option<TurnError> = None;
        for i in 0..span {
            let port = self.min_port + ((start + i) % span) as u16;
            match self.inner.allocate_conn(use_ipv4, port).await {
                Ok(pair) => return Ok(pair),
                Err(e) => last_err = Some(e),
            }
        }
        // `span >= 1` is guaranteed at construction (min <= max), so the
        // loop always ran at least once and set `last_err` on failure.
        Err(last_err.expect("relay port range is non-empty"))
    }
}

#[async_trait]
impl RelayAddressGenerator for ThrottledRelayGenerator {
    fn validate(&self) -> std::result::Result<(), TurnError> {
        self.inner.validate()
    }

    async fn allocate_conn(
        &self,
        use_ipv4: bool,
        requested_port: u16,
    ) -> std::result::Result<(Arc<dyn Conn + Send + Sync>, SocketAddr), TurnError> {
        // The TURN server passes 0 for normal allocations. With a fixed
        // window configured (min_port != 0) pick from it so relay traffic
        // lands on a small firewall-able range; otherwise (min_port == 0,
        // the default) fall through to the OS ephemeral range — unbounded.
        // A non-zero requested_port (e.g. EVEN-PORT) is always honored.
        let (conn, addr) = if requested_port == 0 && self.min_port != 0 {
            self.allocate_in_range(use_ipv4).await?
        } else {
            self.inner.allocate_conn(use_ipv4, requested_port).await?
        };
        if self.max_bps == 0 {
            return Ok((conn, addr));
        }
        let throttled: Arc<dyn Conn + Send + Sync> =
            Arc::new(ThrottledConn::new(conn, self.max_bps));
        Ok((throttled, addr))
    }
}

/// Long-term credential auth handler backed by a static username → key
/// map. The key is the MD5 digest `generate_auth_key` computes from
/// `username:realm:password`, which is what the TURN message-integrity
/// check compares against — so we never store the plaintext password
/// past startup.
struct StaticAuthHandler {
    cred_map: HashMap<String, Vec<u8>>,
    limits: (usize, usize),
}

impl StaticAuthHandler {
    fn new(realm: &str, creds: &[TurnCredential]) -> Self {
        let mut cred_map = HashMap::new();
        for c in creds {
            cred_map.insert(
                c.username.clone(),
                generate_auth_key(&c.username, realm, &c.password),
            );
        }
        // One credential can serve a whole fleet. Reserve room for
        // another username only when multiple users are configured.
        let per_user = if cred_map.len() > 1 { 512 } else { 1024 };
        Self {
            cred_map,
            limits: (1024, per_user),
        }
    }
}

impl AuthHandler for StaticAuthHandler {
    fn allocation_limits(&self) -> Option<(usize, usize)> {
        Some(self.limits)
    }

    fn auth_handle(
        &self,
        username: &str,
        _realm: &str,
        _src_addr: SocketAddr,
    ) -> std::result::Result<Vec<u8>, TurnError> {
        self.cred_map
            .get(username)
            .cloned()
            .ok_or(TurnError::ErrNoSuchUser)
    }
}

/// A running TURN server. Constructed via [`TurnServer::start`].
pub struct TurnServer;

/// Handle to a running TURN server. Call [`TurnServerHandle::stop`] to
/// shut it down cleanly (closing allocations and the listener); dropping
/// it also tears the listener task down, but `stop` is preferred so
/// in-flight allocations get a clean close.
pub struct TurnServerHandle {
    server: Server,
    tcp: Option<TurnTcpBridge>,
    tls: Option<TurnTls>,
    capacity: Arc<Semaphore>,
    udp_target: SocketAddr,
    local_addr: SocketAddr,
    relay_ip: IpAddr,
}

impl TurnServerHandle {
    /// The address the listener actually bound (resolves an ephemeral
    /// port to the real one — used in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The public/relay IP the server hands out in allocations.
    pub fn relay_ip(&self) -> IpAddr {
        self.relay_ip
    }

    pub fn tls_status(&self) -> Option<crate::TurnTlsStatus> {
        self.tls.as_ref().map(TurnTls::status)
    }

    /// Hand off TLS without tearing down the UDP engine or clear TCP sessions.
    pub async fn set_tls(&mut self, tls: Option<TurnTlsConfig>) {
        if let Some(old) = self.tls.take() {
            old.stop().await;
        }
        if let Some(config) = tls {
            let bind = SocketAddr::new(self.local_addr.ip(), config.port);
            self.tls =
                Some(TurnTls::start(config, bind, self.udp_target, self.capacity.clone()).await);
        }
    }

    /// Stop the server, closing allocations and the listener.
    pub async fn stop(self) -> Result<()> {
        if let Some(tls) = self.tls {
            tls.stop().await;
        }
        if let Some(tcp) = self.tcp {
            tcp.stop().await;
        }
        self.server
            .close()
            .await
            .map_err(|e| Error::Turn(e.to_string()))
    }
}

async fn bind_listener(addr: &str) -> std::io::Result<UdpSocket> {
    let socket = UdpSocket::bind(addr).await?;
    // Winsock reports an ICMP port-unreachable for a departed client on
    // the next recv_from. The TURN server treats any read error as fatal
    // to the shared listener. Suppress only that per-destination notice
    // here, leaving client sockets and individual relay allocations alone.
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{WSAIoctl, SIO_UDP_CONNRESET, SOCKET_ERROR};

        let report_resets = 0i32;
        let mut returned = 0;
        // SAFETY: the socket and both buffers live through this synchronous
        // call. No output buffer or asynchronous completion is requested.
        let result = unsafe {
            WSAIoctl(
                socket.as_raw_socket() as _,
                SIO_UDP_CONNRESET,
                std::ptr::from_ref(&report_resets).cast(),
                std::mem::size_of_val(&report_resets) as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
                None,
            )
        };
        if result == SOCKET_ERROR {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(socket)
}

/// Reserve both transports before starting either server. Windows can
/// reserve different blocks of ports for TCP and UDP. A port selected
/// automatically for one transport may be unavailable to the other.
async fn bind_listeners(config: &TurnServiceConfig) -> Result<(UdpSocket, Option<TcpListener>)> {
    use std::io::ErrorKind;

    let bind = format!("{}:{}", config.bind, config.port);
    if !config.tcp_enabled {
        let udp = bind_listener(&bind)
            .await
            .map_err(|e| Error::Bind(bind, e))?;
        return Ok((udp, None));
    }
    let mut addr: SocketAddr = bind
        .parse()
        .map_err(|e| Error::TurnConfig(format!("invalid TURN TCP bind: {e}")))?;
    // Start with the OS choice. Consecutive ephemeral assignments can
    // land in the same excluded block, so on conflict try one port per
    // 1024-port block of the dynamic range, keeping the OS-chosen offset.
    const DYNAMIC_START: u16 = 49152;
    const BLOCK: u16 = 1024;
    let mut attempts = if config.port == 0 { 16 } else { 1 };
    loop {
        let pair = async {
            let tcp = TcpListener::bind(addr).await?;
            addr = tcp.local_addr()?;
            let udp = bind_listener(&addr.to_string()).await?;
            Ok::<_, std::io::Error>((udp, Some(tcp)))
        }
        .await;
        attempts -= 1;
        match pair {
            Ok(sockets) => return Ok(sockets),
            Err(e)
                if attempts > 0
                    && addr.port() != 0
                    && matches!(e.kind(), ErrorKind::AddrInUse | ErrorKind::PermissionDenied) =>
            {
                let offset = addr.port().wrapping_add(BLOCK) % (u16::MAX - DYNAMIC_START + 1);
                addr.set_port(DYNAMIC_START + offset);
            }
            Err(e) => return Err(Error::Bind(addr.to_string(), e)),
        }
    }
}

impl TurnServer {
    /// Bind a UDP listener and start the TURN server. Fails fast on
    /// misconfiguration (no credentials, or a wildcard bind with no
    /// public IP to advertise) since a TURN server that can't be
    /// reached or authenticated against is worse than none.
    pub async fn start(config: &TurnServiceConfig) -> Result<TurnServerHandle> {
        Self::start_with_auth(
            config,
            StaticAuthHandler::new(&config.realm, &config.credentials),
        )
        .await
    }

    async fn start_with_auth(
        config: &TurnServiceConfig,
        auth: StaticAuthHandler,
    ) -> Result<TurnServerHandle> {
        if config.credentials.is_empty() {
            return Err(Error::TurnConfig(
                "TURN requires at least one username/password credential".into(),
            ));
        }
        let relay_ip = resolve_relay_ip(config)?;

        let (udp, tcp_listener) = bind_listeners(config).await?;
        let conn = Arc::new(udp);
        let local_addr = conn
            .local_addr()
            .map_err(|e| Error::Bind(format!("{}:{}", config.bind, config.port), e))?;

        let auth_handler = Arc::new(auth);

        // Clamp the relay range so `min <= max` always holds (a
        // misconfigured max collapses to a single port rather than
        // underflowing the span).
        let relay_port_min = config.relay_port_min;
        let relay_port_max = config.relay_port_max.max(config.relay_port_min);

        let server = Server::new(ServerConfig {
            conn_configs: vec![ConnConfig {
                conn,
                // Wrap the static generator so each allocation's relay
                // socket is drawn from the configured port range and
                // bandwidth-shaped to the configured cap (a no-op
                // passthrough when the cap is 0).
                relay_addr_generator: Box::new(ThrottledRelayGenerator {
                    inner: RelayAddressGeneratorStatic {
                        relay_address: relay_ip,
                        // Interface the relay sockets bind on; the
                        // wildcard is fine here — relay_address is what
                        // clients are told to use.
                        address: "0.0.0.0".to_owned(),
                        net: Arc::new(Net::new(None)),
                    },
                    max_bps: config.max_bps_per_connection,
                    min_port: relay_port_min,
                    max_port: relay_port_max,
                    cursor: std::sync::atomic::AtomicU16::new(0),
                }),
            }],
            realm: config.realm.clone(),
            auth_handler,
            // Zero = use the crate's DEFAULT_LIFETIME for channel binds.
            channel_bind_timeout: Duration::from_secs(0),
            alloc_close_notify: None,
        })
        .await
        .map_err(|e| Error::Turn(e.to_string()))?;

        let mut udp_target = local_addr;
        if local_addr.ip().is_unspecified() {
            udp_target.set_ip(if local_addr.is_ipv4() {
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            });
        }
        let capacity = Arc::new(Semaphore::new(MAX_TCP_CLIENTS));
        let tcp = tcp_listener
            .map(|listener| {
                TurnTcpBridge::start(listener, udp_target, capacity.clone(), None)
                    .map_err(|e| Error::Bind(local_addr.to_string(), e))
            })
            .transpose()?;

        let relay_ports = if relay_port_min == 0 {
            "OS ephemeral range".to_string()
        } else {
            format!("{relay_port_min}-{relay_port_max}")
        };
        info!(
            %local_addr,
            %relay_ip,
            realm = %config.realm,
            credentials = config.credentials.len(),
            relay_ports = %relay_ports,
            "TURN listening — open UDP {} (control) and the relay ports ({}) at the firewall AND your cloud/provider security group",
            local_addr.port(), relay_ports
        );
        let mut handle = TurnServerHandle {
            server,
            tcp,
            tls: None,
            capacity,
            udp_target,
            local_addr,
            relay_ip,
        };
        handle.set_tls(config.tls.clone()).await;
        Ok(handle)
    }
}

/// Resolve the IP a TURN allocation should advertise. Prefers
/// `public_ip`; falls back to the bind address; rejects a wildcard
/// (clients can't connect to 0.0.0.0).
fn resolve_relay_ip(config: &TurnServiceConfig) -> Result<IpAddr> {
    let candidate = if config.public_ip.trim().is_empty() {
        config.bind.trim().to_string()
    } else {
        config.public_ip.trim().to_string()
    };
    let ip: IpAddr = candidate
        .parse()
        .map_err(|_| Error::TurnConfig(format!("relay address '{candidate}' is not a valid IP")))?;
    if ip.is_unspecified() {
        return Err(Error::TurnConfig(
            "TURN public_ip must be set to the server's routable address when bind is a wildcard \
             (0.0.0.0 / ::)"
                .into(),
        ));
    }
    Ok(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    mod allocation;

    struct TcpTurnConn<S> {
        reader: AsyncMutex<tokio::io::ReadHalf<S>>,
        writer: AsyncMutex<tokio::io::WriteHalf<S>>,
        local: SocketAddr,
        remote: SocketAddr,
    }

    impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite> TcpTurnConn<S> {
        fn new(stream: S, local: SocketAddr, remote: SocketAddr) -> Self {
            let (reader, writer) = tokio::io::split(stream);
            Self {
                reader: AsyncMutex::new(reader),
                writer: AsyncMutex::new(writer),
                local,
                remote,
            }
        }
    }

    #[async_trait]
    impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static> Conn
        for TcpTurnConn<S>
    {
        async fn connect(&self, _addr: SocketAddr) -> std::result::Result<(), webrtc_util::Error> {
            Ok(())
        }

        async fn recv(&self, buf: &mut [u8]) -> std::result::Result<usize, webrtc_util::Error> {
            let frame =
                crate::turn_stream::read_turn_stream_frame(&mut *self.reader.lock().await).await?;
            if frame.len() > buf.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "TURN frame exceeds receive buffer",
                )
                .into());
            }
            buf[..frame.len()].copy_from_slice(&frame);
            Ok(frame.len())
        }

        async fn recv_from(
            &self,
            buf: &mut [u8],
        ) -> std::result::Result<(usize, SocketAddr), webrtc_util::Error> {
            Ok((self.recv(buf).await?, self.remote))
        }

        async fn send(&self, buf: &[u8]) -> std::result::Result<usize, webrtc_util::Error> {
            crate::turn_stream::write_turn_stream_frame(&mut *self.writer.lock().await, buf)
                .await?;
            Ok(buf.len())
        }

        async fn send_to(
            &self,
            buf: &[u8],
            _target: SocketAddr,
        ) -> std::result::Result<usize, webrtc_util::Error> {
            self.send(buf).await
        }

        fn local_addr(&self) -> std::result::Result<SocketAddr, webrtc_util::Error> {
            Ok(self.local)
        }

        fn remote_addr(&self) -> Option<SocketAddr> {
            Some(self.remote)
        }

        async fn close(&self) -> std::result::Result<(), webrtc_util::Error> {
            use tokio::io::AsyncWriteExt;
            self.writer.lock().await.shutdown().await?;
            Ok(())
        }

        fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
            self
        }
    }

    fn cred(u: &str, p: &str) -> TurnCredential {
        TurnCredential {
            username: u.into(),
            password: p.into(),
        }
    }

    fn loopback_config() -> TurnServiceConfig {
        TurnServiceConfig {
            enabled: true,
            tcp_enabled: false,
            tls: None,
            bind: "127.0.0.1".into(),
            port: 0,
            public_ip: "127.0.0.1".into(),
            realm: "myownmesh".into(),
            credentials: vec![cred("alice", "s3cret")],
            max_bps_per_connection: 0,
            relay_port_min: 49152,
            relay_port_max: 50151,
        }
    }

    #[tokio::test]
    async fn rejects_missing_credentials() {
        let mut cfg = loopback_config();
        cfg.credentials.clear();
        assert!(matches!(
            TurnServer::start(&cfg).await,
            Err(Error::TurnConfig(_))
        ));
    }

    #[tokio::test]
    async fn rejects_wildcard_bind_without_public_ip() {
        let cfg = TurnServiceConfig {
            enabled: true,
            tcp_enabled: false,
            tls: None,
            bind: "0.0.0.0".into(),
            port: 0,
            public_ip: "".into(),
            realm: "myownmesh".into(),
            credentials: vec![cred("alice", "pw")],
            max_bps_per_connection: 0,
            relay_port_min: 49152,
            relay_port_max: 50151,
        };
        assert!(matches!(
            TurnServer::start(&cfg).await,
            Err(Error::TurnConfig(_))
        ));
    }

    #[tokio::test]
    async fn tcp_and_udp_reserve_one_port_and_never_move_a_fixed_listener() {
        let mut cfg = loopback_config();
        cfg.tcp_enabled = true;
        let (udp, tcp) = bind_listeners(&cfg).await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = tcp.unwrap();
        assert_eq!(tcp.local_addr().unwrap(), addr);
        assert_ne!(addr.port(), 0);

        cfg.port = addr.port();
        drop(tcp);
        // Only UDP is occupied. The attempted TCP bind must unwind
        // without starting a server or selecting a different port.
        assert!(matches!(bind_listeners(&cfg).await, Err(Error::Bind(..))));
        let rebound = TcpListener::bind(addr).await.unwrap();
        assert_eq!(rebound.local_addr().unwrap(), addr);
    }

    #[tokio::test]
    async fn starts_and_stops_on_loopback() {
        let server = TurnServer::start(&loopback_config()).await.unwrap();
        assert_ne!(server.local_addr().port(), 0);
        assert_eq!(server.relay_ip().to_string(), "127.0.0.1");
        server.stop().await.unwrap();
    }

    #[tokio::test]
    async fn relay_allocations_land_in_configured_range() {
        // An allocation with no requested port must draw from the bounded
        // relay range, so operators can open one small UDP window.
        let generator = ThrottledRelayGenerator {
            inner: RelayAddressGeneratorStatic {
                relay_address: "127.0.0.1".parse().unwrap(),
                address: "127.0.0.1".to_owned(),
                net: Arc::new(Net::new(None)),
            },
            max_bps: 0,
            min_port: 50500,
            max_port: 50519,
            cursor: std::sync::atomic::AtomicU16::new(0),
        };
        match generator.allocate_conn(true, 0).await {
            Ok((_conn, addr)) => assert!(
                (50500..=50519).contains(&addr.port()),
                "relay port {} is outside the configured range",
                addr.port()
            ),
            // The whole 20-port window can be unbindable in a sandboxed CI
            // host, and that is not a logic failure. Windows reserves dynamic
            // "excluded port ranges" (Hyper-V/WinNAT) that shift per boot and
            // can swallow a small window entirely — the bind then returns
            // WSAEACCES (os error 10013); a hardened Linux sandbox can deny a
            // bind the same way. The allocator's contract is exactly what ran:
            // scan the range, surface an error only when nothing binds. So
            // accept an OS bind refusal instead of flaking CI over it, while
            // still failing on any *other* error (a real allocator bug).
            Err(e) => {
                let msg = e.to_string().to_lowercase();
                assert!(
                    msg.contains("permission")
                        || msg.contains("forbidden")
                        || msg.contains("denied")
                        || msg.contains("access"),
                    "relay allocation failed for a non-environmental reason: {e}"
                );
                eprintln!(
                    "relay_allocations_land_in_configured_range: host refused the whole \
                     50500-50519 window ({e}); skipping the range assertion"
                );
            }
        }
    }

    #[tokio::test]
    async fn unbounded_range_falls_back_to_os_ephemeral() {
        // min_port == 0 is the default: no fixed window, allocation still
        // succeeds on an OS-assigned port (just not constrained).
        let generator = ThrottledRelayGenerator {
            inner: RelayAddressGeneratorStatic {
                relay_address: "127.0.0.1".parse().unwrap(),
                address: "127.0.0.1".to_owned(),
                net: Arc::new(Net::new(None)),
            },
            max_bps: 0,
            min_port: 0,
            max_port: 0,
            cursor: std::sync::atomic::AtomicU16::new(0),
        };
        let (_conn, addr) = generator.allocate_conn(true, 0).await.unwrap();
        assert_ne!(addr.port(), 0);
    }

    #[test]
    fn byte_bucket_shapes_to_rate() {
        // rate 100_000 B/s → capacity max(100_000, 65_536) = 100_000.
        let mut b = ByteBucket::new(100_000);
        let t0 = Instant::now();
        // First 100KB fits in the burst — no wait.
        assert!(b.try_consume(100_000, t0).is_none());
        // Immediately asking for 50KB more must wait ~0.5s (no refill).
        let wait = b.try_consume(50_000, t0).expect("should need to wait");
        assert!(
            wait.as_millis() >= 400 && wait.as_millis() <= 600,
            "got {wait:?}"
        );
        // After 1s of refill, the bucket is full again.
        assert!(b.try_consume(50_000, t0 + Duration::from_secs(1)).is_none());
    }

    #[test]
    fn byte_bucket_oversized_datagram_never_deadlocks() {
        // A datagram larger than a tiny cap's per-second budget still
        // drains (clamped to capacity) rather than waiting forever.
        let mut b = ByteBucket::new(1_000); // capacity floored to 65_536
        let t0 = Instant::now();
        // Drain the burst, then a full datagram is clamped to capacity.
        assert!(b.try_consume(65_536, t0).is_none());
        let wait = b
            .try_consume(65_536, t0)
            .expect("should wait but not forever");
        assert!(wait.as_secs_f64().is_finite());
    }

    #[tokio::test]
    async fn turn_with_bandwidth_cap_starts() {
        // A configured cap must not break startup or allocation wiring.
        let mut cfg = loopback_config();
        cfg.max_bps_per_connection = 256_000;
        let server = TurnServer::start(&cfg).await.unwrap();
        assert_ne!(server.local_addr().port(), 0);
        server.stop().await.unwrap();
    }

    #[test]
    fn auth_handler_keys_known_users_only() {
        let handler = StaticAuthHandler::new("myownmesh", &[cred("alice", "pw")]);
        let src: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let key = handler.auth_handle("alice", "myownmesh", src).unwrap();
        assert_eq!(key, generate_auth_key("alice", "myownmesh", "pw"));
        assert!(handler.auth_handle("mallory", "myownmesh", src).is_err());
    }

    #[tokio::test]
    async fn departed_client_does_not_break_the_shared_udp_listener() {
        let listener = bind_listener("127.0.0.1:0").await.unwrap();
        let live = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let departed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gone = departed.local_addr().unwrap();
        drop(departed);
        listener.send_to(b"late reply", gone).await.unwrap();
        let mut buf = [0; 32];
        // Give loopback time to report the missing destination before the
        // next request. A listener that exits on reset loses all clients.
        let (request, received) = tokio::join!(
            async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                live.send_to(b"next request", listener.local_addr().unwrap())
                    .await
            },
            tokio::time::timeout(Duration::from_secs(3), listener.recv_from(&mut buf)),
        );
        let (len, sender) = received.unwrap().unwrap();
        assert_eq!(len, request.unwrap());
        assert_eq!(sender, live.local_addr().unwrap());
        assert_eq!(&buf[..len], b"next request");
    }

    // A real TURN client sends a STUN Binding request through the TURN
    // listener and gets a reflexive address back.
    #[tokio::test]
    async fn answers_binding_request_through_turn_listener() {
        use turn::client::{Client, ClientConfig};

        let server = TurnServer::start(&loopback_config()).await.unwrap();
        let server_port = server.local_addr().port();

        let conn = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = Client::new(ClientConfig {
            stun_serv_addr: String::new(),
            turn_serv_addr: String::new(),
            username: String::new(),
            password: String::new(),
            realm: String::new(),
            software: String::new(),
            rto_in_ms: 0,
            conn,
            vnet: None,
        })
        .await
        .unwrap();
        client.listen().await.unwrap();

        let mapped = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            client.send_binding_request_to(&format!("127.0.0.1:{server_port}")),
        )
        .await
        .expect("TURN binding request timed out")
        .expect("binding request failed");
        // The server saw us come from loopback.
        assert_eq!(mapped.ip().to_string(), "127.0.0.1");

        client.close().await.unwrap();
        server.stop().await.unwrap();
    }

    // Exercises the real TCP listener and its stream framing all the way
    // through the same TURN engine used by UDP. A parser-only test would not
    // catch a broken bind, five-tuple adapter, or response framing path.
    #[tokio::test]
    async fn answers_binding_request_through_tcp_listener() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let mut cfg = loopback_config();
        cfg.tcp_enabled = true;
        let server = TurnServer::start(&cfg).await.unwrap();
        let mut stream = TcpStream::connect(server.local_addr()).await.unwrap();
        let request = [
            0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ];
        stream.write_all(&request).await.unwrap();

        let mut header = [0u8; 20];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut header))
            .await
            .expect("TURN TCP binding response timed out")
            .unwrap();
        assert_eq!(&header[..2], &[0x01, 0x01]);
        assert_eq!(&header[4..8], &[0x21, 0x12, 0xa4, 0x42]);
        assert_eq!(&header[8..20], &request[8..20]);
        let body_len = u16::from_be_bytes([header[2], header[3]]) as usize;
        let mut body = vec![0u8; body_len];
        stream.read_exact(&mut body).await.unwrap();
        assert!(
            body_len >= 8,
            "binding response has no mapped-address attribute"
        );

        drop(stream);
        server.stop().await.unwrap();
    }

    #[tokio::test]
    async fn allocates_and_relays_data_through_tcp_listener() {
        let mut cfg = loopback_config();
        cfg.tcp_enabled = true;
        let server = TurnServer::start(&cfg).await.unwrap();
        let remote = server.local_addr();
        let stream = tokio::net::TcpStream::connect(remote).await.unwrap();
        let local = stream.local_addr().unwrap();
        relay_roundtrip(remote, Arc::new(TcpTurnConn::new(stream, local, remote))).await;
        server.stop().await.unwrap();
    }

    use crate::turn_tls::tests::{caddy_config, issue, DOMAIN};

    fn tls_addr(handle: &TurnServerHandle) -> SocketAddr {
        match handle.tls_status() {
            Some(crate::TurnTlsStatus::Listening(addr)) => addr,
            other => panic!("not listening: {other:?}"),
        }
    }

    async fn connect_tls(
        connector: &tokio_rustls::TlsConnector,
        addr: SocketAddr,
        name: &'static str,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
        let stream = tokio::net::TcpStream::connect(addr).await?;
        connector.connect(name.try_into().unwrap(), stream).await
    }

    #[tokio::test]
    async fn authenticated_tls_allocation_relays_both_directions() {
        let root = tempfile::tempdir().unwrap();
        let connector = issue(&root.path().join("certificates/issuer").join(DOMAIN));
        let mut cfg = loopback_config();
        cfg.tls = Some(caddy_config(root.path()));
        let server = TurnServer::start(&cfg).await.unwrap();
        let remote = tls_addr(&server);
        assert!(connect_tls(&connector, remote, "other.example.test")
            .await
            .is_err());
        let tls = connect_tls(&connector, remote, DOMAIN).await.unwrap();
        let local = tls.get_ref().0.local_addr().unwrap();
        let transport = Arc::new(TcpTurnConn::new(tls, local, remote));
        relay_roundtrip(remote, transport).await;
        server.stop().await.unwrap();
        assert!(tokio::net::TcpStream::connect(remote).await.is_err());
    }

    #[tokio::test]
    async fn live_handoff_retries_occupied_port_without_disrupting_tcp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let root = tempfile::tempdir().unwrap();
        let connector = issue(root.path());
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = loopback_config();
        cfg.tcp_enabled = true;
        let mut server = TurnServer::start(&cfg).await.unwrap();
        assert_eq!(server.tls_status(), None);
        let mut tcp = tokio::net::TcpStream::connect(server.local_addr())
            .await
            .unwrap();
        let request = [
            0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ];
        tcp.write_all(&request).await.unwrap();
        let response = crate::turn_stream::read_turn_stream_frame(&mut tcp)
            .await
            .unwrap();
        let tls = TurnTlsConfig {
            domain: DOMAIN.into(),
            port: proxy.local_addr().unwrap().port(),
            cert_file: Some(root.path().join(format!("{DOMAIN}.crt"))),
            key_file: Some(root.path().join(format!("{DOMAIN}.key"))),
            ..Default::default()
        };
        server.set_tls(Some(tls)).await;
        assert_eq!(
            server.tls_status(),
            Some(crate::TurnTlsStatus::WaitingForPort)
        );
        drop(proxy);
        tokio::time::timeout(Duration::from_secs(6), async {
            while !matches!(
                server.tls_status(),
                Some(crate::TurnTlsStatus::Listening(_))
            ) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let addr = tls_addr(&server);
            let mut clear = tokio::net::TcpStream::connect(addr).await.unwrap();
            clear.write_all(&request).await.unwrap();
            let mut header = [0; 2];
            assert!(clear.read_exact(&mut header).await.is_err() || header != [1, 1]);
            let mut stream = connect_tls(&connector, addr, DOMAIN).await.unwrap();
            stream.write_all(&request).await.unwrap();
            let frame = crate::turn_stream::read_turn_stream_frame(&mut stream)
                .await
                .unwrap();
            assert_eq!(&frame[..20], &response[..20]);
            server.set_tls(None).await;
            assert!(tokio::net::TcpStream::connect(addr).await.is_err());
            tcp.write_all(&request).await.unwrap();
            assert_eq!(
                crate::turn_stream::read_turn_stream_frame(&mut tcp)
                    .await
                    .unwrap(),
                response
            );
        })
        .await
        .expect("TLS handoff stalled");
        server.stop().await.unwrap();
    }

    async fn relay_roundtrip(remote: SocketAddr, transport: Arc<dyn Conn + Send + Sync>) {
        use turn::client::{Client, ClientConfig};
        let client = Client::new(ClientConfig {
            stun_serv_addr: remote.to_string(),
            turn_serv_addr: remote.to_string(),
            username: "alice".into(),
            password: "s3cret".into(),
            realm: "myownmesh".into(),
            software: "myownmesh-test".into(),
            rto_in_ms: 0,
            conn: transport,
            vnet: None,
        })
        .await
        .unwrap();
        client.listen().await.unwrap();
        let relay = tokio::time::timeout(Duration::from_secs(3), client.allocate())
            .await
            .expect("TURN TCP allocation timed out")
            .expect("TURN TCP allocation failed");

        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        relay.send_to(b"through-turn-tcp", echo_addr).await.unwrap();
        let mut packet = [0u8; 64];
        let (received, relay_source) =
            tokio::time::timeout(Duration::from_secs(3), echo.recv_from(&mut packet))
                .await
                .expect("relayed datagram did not reach echo socket")
                .unwrap();
        assert_eq!(&packet[..received], b"through-turn-tcp");
        echo.send_to(b"back-through-turn-tcp", relay_source)
            .await
            .unwrap();
        let (received, source) =
            tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut packet))
                .await
                .expect("echo did not return through TURN TCP")
                .unwrap();
        assert_eq!(source, echo_addr);
        assert_eq!(&packet[..received], b"back-through-turn-tcp");

        client.close().await.unwrap();
    }
}
