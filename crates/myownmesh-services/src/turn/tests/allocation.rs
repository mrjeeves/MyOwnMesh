//! Exercise the service's actual TURN listener with two local test identities.
use super::*;
use stun::agent::TransactionId;
use stun::attributes::{ATTR_NONCE, ATTR_REALM, ATTR_USERNAME};
use stun::error_code::{ErrorCodeAttribute, CODE_ALLOC_QUOTA_REACHED, CODE_WRONG_CREDENTIALS};
use stun::integrity::MessageIntegrity;
use stun::message::*;
use stun::textattrs::{Nonce, Realm, Username};
use turn::proto::{lifetime::Lifetime, reqtrans::RequestedTransport, PROTO_UDP};

async fn exchange(socket: &impl Conn, request: Message) -> Message {
    socket.send(&request.raw).await.unwrap();
    let mut buf = [0; 1500];
    let n = tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let mut reply = Message::new();
    reply.write(&buf[..n]).unwrap();
    assert_eq!(reply.transaction_id, request.transaction_id);
    assert_eq!(reply.typ.method, request.typ.method);
    reply
}

struct Client<C> {
    socket: C,
    nonce: Nonce,
    realm: Realm,
}

impl Client<UdpSocket> {
    async fn new(server: SocketAddr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(server).await.unwrap();
        Self::on(socket).await
    }
}

impl<C: Conn> Client<C> {
    async fn on(socket: C) -> Self {
        let mut request = Message::new();
        request
            .build(&[
                Box::new(TransactionId::new()),
                Box::new(MessageType::new(METHOD_ALLOCATE, CLASS_REQUEST)),
                Box::new(RequestedTransport {
                    protocol: PROTO_UDP,
                }),
            ])
            .unwrap();
        let challenge = exchange(&socket, request).await;
        Self {
            socket,
            nonce: Nonce::get_from_as(&challenge, ATTR_NONCE).unwrap(),
            realm: Realm::get_from_as(&challenge, ATTR_REALM).unwrap(),
        }
    }

    async fn send(&self, user: &str, method: Method, lifetime: u64) -> Message {
        let integrity = MessageIntegrity::new_long_term_integrity(
            user.to_owned(),
            self.realm.text.clone(),
            "s3cret".into(),
        );
        let mut request = Message::new();
        let mut attrs: Vec<Box<dyn Setter>> = vec![
            Box::new(TransactionId::new()),
            Box::new(MessageType::new(method, CLASS_REQUEST)),
            Box::new(Username::new(ATTR_USERNAME, user.into())),
            Box::new(self.realm.clone()),
            Box::new(self.nonce.clone()),
        ];
        if method == METHOD_ALLOCATE {
            attrs.push(Box::new(RequestedTransport {
                protocol: PROTO_UDP,
            }));
        }
        if method == METHOD_REFRESH {
            attrs.push(Box::new(Lifetime(Duration::from_secs(lifetime))));
        }
        attrs.push(Box::new(integrity.clone()));
        request.build(&attrs).unwrap();
        let mut reply = exchange(&self.socket, request).await;
        integrity.check(&mut reply).unwrap();
        reply
    }
}

#[tokio::test]
async fn allocation_belongs_to_creator_and_releases_capacity_on_delete() {
    let mut config = loopback_config();
    config.credentials.push(cred("bob", "s3cret"));
    let mut auth = StaticAuthHandler::new(&config.realm, &config.credentials);
    auth.limits = (2, 1);
    let server = TurnServer::start_with_auth(&config, auth).await.unwrap();
    let a = Client::new(server.local_addr()).await;
    let b = Client::new(server.local_addr()).await;
    assert_eq!(
        a.send("alice", METHOD_ALLOCATE, 0).await.typ.class,
        CLASS_SUCCESS_RESPONSE
    );
    for (method, lifetime) in [
        (METHOD_REFRESH, 60),
        (METHOD_REFRESH, 0),
        (METHOD_CREATE_PERMISSION, 0),
        (METHOD_CHANNEL_BIND, 0),
    ] {
        let reply = a.send("bob", method, lifetime).await;
        let mut err = ErrorCodeAttribute::default();
        err.get_from(&reply).unwrap();
        assert!(err.code == CODE_WRONG_CREDENTIALS);
    }
    let mut err = ErrorCodeAttribute::default();
    err.get_from(&b.send("alice", METHOD_ALLOCATE, 0).await)
        .unwrap();
    assert!(err.code == CODE_ALLOC_QUOTA_REACHED);
    assert_eq!(
        b.send("bob", METHOD_ALLOCATE, 0).await.typ.class,
        CLASS_SUCCESS_RESPONSE
    );
    for lifetime in [60, 0] {
        assert_eq!(
            a.send("alice", METHOD_REFRESH, lifetime).await.typ.class,
            CLASS_SUCCESS_RESPONSE
        );
    }
    assert_eq!(
        a.send("alice", METHOD_ALLOCATE, 0).await.typ.class,
        CLASS_SUCCESS_RESPONSE
    );
    server.stop().await.unwrap();
}

async fn stream(server: &TurnServerHandle) -> Client<TcpTurnConn<tokio::net::TcpStream>> {
    let addr = server.local_addr();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let local = tcp.local_addr().unwrap();
    Client::on(TcpTurnConn::new(tcp, local, addr)).await
}

async fn drained(server: &TurnServerHandle) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while server.capacity.available_permits() != MAX_TCP_CLIENTS {
            tokio::task::yield_now().await;
        }
        assert!(server
            .server
            .get_allocations_info(None)
            .await
            .unwrap()
            .is_empty());
    })
    .await
    .expect("stream did not return its slot and allocation");
}

#[tokio::test]
async fn stream_lifetime_tracks_authenticated_allocation_and_disconnect() {
    let mut cfg = loopback_config();
    cfg.tcp_enabled = true;
    cfg.credentials.push(cred("bob", "s3cret"));
    let server = TurnServer::start(&cfg).await.unwrap();
    let a = stream(&server).await;
    assert_eq!(
        a.send("alice", METHOD_ALLOCATE, 0).await.typ.class,
        CLASS_SUCCESS_RESPONSE
    );
    // Advance beyond setup while the allocation remains valid.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(45)).await;
    tokio::time::resume();
    let mut err = ErrorCodeAttribute::default();
    err.get_from(&a.send("bob", METHOD_REFRESH, 0).await)
        .unwrap();
    assert!(err.code == CODE_WRONG_CREDENTIALS);
    assert_eq!(
        a.send("alice", METHOD_REFRESH, 60).await.typ.class,
        CLASS_SUCCESS_RESPONSE
    );
    assert_eq!(
        a.send("alice", METHOD_REFRESH, 0).await.typ.class,
        CLASS_SUCCESS_RESPONSE
    );
    // The authenticated final reply must arrive before EOF, even if the
    // client itself never closes its connection.
    drained(&server).await;
    let b = stream(&server).await;
    assert_eq!(
        b.send("alice", METHOD_ALLOCATE, 0).await.typ.class,
        CLASS_SUCCESS_RESPONSE
    );
    drop(b);
    drained(&server).await;

    let c = stream(&server).await;
    assert_eq!(
        c.send("alice", METHOD_ALLOCATE, 0).await.typ.class,
        CLASS_SUCCESS_RESPONSE
    );
    assert_eq!(
        c.send("alice", METHOD_REFRESH, 60).await.typ.class,
        CLASS_SUCCESS_RESPONSE
    );
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
    drained(&server).await;
    server.stop().await.unwrap();
}

#[tokio::test]
async fn incomplete_setup_expires_even_after_a_challenge() {
    let mut cfg = loopback_config();
    cfg.tcp_enabled = true;
    let server = TurnServer::start(&cfg).await.unwrap();
    let _challenge = stream(&server).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    drained(&server).await;
    server.stop().await.unwrap();
}

#[tokio::test]
async fn simultaneous_udp_and_tcp_allocations_share_the_same_quota() {
    let mut cfg = loopback_config();
    cfg.tcp_enabled = true;
    let mut auth = StaticAuthHandler::new(&cfg.realm, &cfg.credentials);
    auth.limits = (1, 1);
    let server = TurnServer::start_with_auth(&cfg, auth).await.unwrap();
    let a = stream(&server).await;
    let b = Client::new(server.local_addr()).await;
    let (x, y) = tokio::join!(
        a.send("alice", METHOD_ALLOCATE, 0),
        b.send("alice", METHOD_ALLOCATE, 0)
    );
    let (success, failed) = if x.typ.class == CLASS_SUCCESS_RESPONSE {
        (x, y)
    } else {
        (y, x)
    };
    assert_eq!(success.typ.class, CLASS_SUCCESS_RESPONSE);
    let mut err = ErrorCodeAttribute::default();
    err.get_from(&failed).unwrap();
    assert!(err.code == CODE_ALLOC_QUOTA_REACHED);
    server.stop().await.unwrap();
}

#[tokio::test]
#[ignore = "needs more than 900 local descriptors for both ends of the test"]
async fn reconnect_burst_beyond_old_stream_limit_drains_without_idle_wait() {
    let mut cfg = loopback_config();
    cfg.tcp_enabled = true;
    let server = TurnServer::start(&cfg).await.unwrap();
    for _ in 0..2 {
        let mut clients = Vec::new();
        for _ in 0..300 {
            let client = stream(&server).await;
            assert_eq!(
                client.send("alice", METHOD_ALLOCATE, 0).await.typ.class,
                CLASS_SUCCESS_RESPONSE
            );
            clients.push(client);
        }
        assert_eq!(
            server.capacity.available_permits(),
            MAX_TCP_CLIENTS - clients.len()
        );
        drop(clients);
        drained(&server).await;
    }
    server.stop().await.unwrap();
}
