# webrtc-mdns 0.9.0

The library, tests and licenses come from the locked crates.io archive
with SHA-256 `979cc85259c53b7b620803509d10d35e2546fa505d228850cbe3f08765ea6ea8`.
The manifest uses the existing local webrtc-util and omits examples and
their dependencies. Tokio test utilities provide a paused clock.

`DnsConn::start` delegates to `src/conn/receive.rs`. After a failed receive,
retry after 100 ms, doubling up to five seconds. Report the first failure
and summarize repetitions once per minute per socket. Closing the server
interrupts a pending receive or delay. A datagram resets the failure streak.
This addresses the busy loop following a socket error. The trigger for the
disconnect is still unknown.

Query sends also back off after a routing failure. The default delay
doubles up to 30 seconds, reporting once until a send succeeds. Closing
the mDNS server interrupts pending queries even when the caller keeps its
own cancellation channel open. See `src/conn/send.rs`.

Embedding applications must also patch `webrtc-mdns` at their Cargo workspace
root to the same MyOwnMesh revision. Before replacing this patch, run
`cargo test --locked --manifest-path vendor/webrtc-mdns/Cargo.toml --lib -- conn::receive::tests conn::send::tests`.
