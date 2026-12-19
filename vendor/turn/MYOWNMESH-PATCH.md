# TURN 0.10.0

The base is the locked crates.io library (including its tests and licenses).
The manifest omits the example and bench targets.

The client uses the configured network's packet dialer for private TURN
stream routes. It releases ICE's temporary UDP socket before connecting.
Regular UDP clients keep their supplied socket. When ICE closes the reader
before the allocation, send the final zero-lifetime Refresh once. A retry
cannot receive a reply after close and would keep the old socket open.

Adapted from Nathan Fraske's MyOwnMesh #135 change f663c7e. Check the
allocation creator on authenticated Refresh, CreatePermission and ChannelBind
requests, including deletion. Scope expiry, socket failure and deletion to
the same allocation. Only the MyOwnMesh server enables the optional
allocation limits. The single-listener server can also attach framed TCP
and TLS connections to its allocation manager. UDP and stream requests
serialize quota checks with allocation creation. A stream owns its exact
transport and retires only that allocation when the connection ends.

Keep these changes together when upgrading webrtc-rs. Run the loopback
tests in myownmesh-services against any replacement before dropping the patch.
