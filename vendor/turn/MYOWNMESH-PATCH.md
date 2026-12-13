# TURN 0.10.0

The base is the locked crates.io library (including its tests and licenses).
The manifest omits the example and bench targets. No client changes.

Adapted from Nathan Fraske's MyOwnMesh #135 change f663c7e. Check the
allocation creator on authenticated Refresh, CreatePermission and ChannelBind
requests, including deletion. Scope expiry, socket failure and deletion to
the same allocation. Only the MyOwnMesh server enables the optional
allocation limits. The server processes requests serially per listener.

Keep these changes together when upgrading webrtc-rs. Run the loopback
tests in myownmesh-services against any replacement before dropping the patch.
