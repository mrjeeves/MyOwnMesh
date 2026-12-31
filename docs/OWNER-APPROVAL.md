# Optional owner approval

Every existing network keeps its current behavior. A direct owner of a **closed** network can opt in after updating every verifier, including browser and embedded clients. A device that cannot verify the new policy transition cannot follow protected governance. Leave this feature off during mixed-version rollouts.

## What changes

The signed network history records the owner's decision. Ordinary role checks and local custody MFA still apply. Approval adds an independent P-256 signature to selected roster actions. A client with access to the daemon can request a transition. It cannot produce this second signature using the daemon identity alone.

- The owner sets separate rules for adding members, removing members and changing controllers (managers). Choose `allow` for normal role checks, `approval` for an enrolled owner, `code` for an enrolled owner with an authenticator, or `manager` for the requesting controller to sign the action with its owner-approved device key.
- Changes to owners, keys, rules or the protection setting always need owner authorization once enabled. Revoke an enrolled owner's approval key before demoting that owner. Keep a second enrolled owner and test recovery.
- Reopening a protected network requires an explicit signed opt-out first. Routine traffic, discovery and unrelated networks do not require a second factor.

MoM verifies key possession and who is eligible to approve. The client that holds the extra key is responsible for user presence, PIN checks, rotation and consumption of six-digit codes. Never send a PIN, code, recovery secret or private key through the approval API.

## Client and CLI flow

1. Create a separate ECDSA P-256 key on the authorizing owner. Store only the public key in the policy, in standard Base64 of the uncompressed point. Use the bare device public ID as the map key. The first enrollment must contain only the initiating owner.
2. Put the action in `action.json`. The following example lets managers add members, requires a code for removal and asks an owner about promotions.

```json
{
  "kind": "set_policy",
  "policy": {
    "keys": { "OWNER_PUBLIC_ID": { "key": "BASE64_PUBLIC_POINT", "code": true } },
    "add": "allow",
    "remove": "code",
    "managers": "approval"
  }
}
```

3. Run `myownmesh ctl governance prepare-approval NETWORK action.json`. This read-only step returns `mode`, `at` and a UTF-8 `payload`. A reviewing client must reconstruct the payload from its verified state and the action the owner sees. Compare the exact bytes before signing. Never blindly sign text supplied by a requester.
4. After approval, sign the exact payload with ECDSA and SHA-256. Use the 64-byte WebCrypto fixed-width signature encoded as standard Base64. Save the detached proof as `{"signer":"OWNER_PUBLIC_ID","signature":"BASE64_SIGNATURE"}` in `seal.json`.
5. Run `myownmesh ctl governance submit-approval NETWORK action.json AT seal.json`, using the returned timestamp within 120 seconds. Recheck the resulting signed state with `myownmesh ctl governance state NETWORK`. A stale request must be prepared and reviewed again.

The equivalent control requests are `governance_prepare_approval` and `governance_submit_approval`. Pass `network` and the `action` object to both, plus `at` and `seal` on submission. Existing local custody deployments must still supply their separate local MFA. The portable protocol exposes `NetworkState::prepare_approval` for native and WASM clients.

Other actions use `role_grant` with a target and role, `role_revoke` or `evict` with a target, and `disable_policy` with no other fields. Use `set_policy` again to replace the full policy. A current enrolled owner must make that change.

## Replay and rollout

Policy transitions commit to the previous history and exact retained member records. Controller and owner edits bind to their governance history. Membership edits bind to the policy, authority term and removal receipts. Replay checks signatures without expiring historical entries. Divergent protected branches fail closed. Coordinate concurrent policy edits and reconcile stale devices before issuing more changes.

The first policy is authorized by the existing owner's identity. Until that first enrollment, keep local daemon access restricted. The policy does not protect a lost device profile, guarantee availability or prevent a separate network from being created. A new peer needs the correct history from a trusted source. Installing a newer daemon does not enroll AMS keys or migrate existing custody MFA.

## Manager enrollment

An owner can include a `manager_keys` map in the signed policy. Each entry maps a current controller ID to its own base64 P-256 public key. Leave it empty by default. A Manager PIN unlocks a device signing key in the client. Only that public key and action signatures reach the mesh.

Selecting `manager` on an action requires the requesting controller to sign that action with its own enrolled key. Owners still use their owner key. A manager cannot sign for another manager, authorize changes to owners, enroll keys, change rules or disable protection. Remove the enrollment with a signed policy edit before changing the registered controller's role or evicting it. Changes to or from Limited use the manager-change rule. Eviction of a Limited device uses the removal rule.

## Limited endpoints

Limited is an independent opt-in role for a device such as a KVM. A controller or owner can grant it on a closed network. The device remains reachable, can reply and has no roster authority. Granting ordinary membership again does not lift an existing restriction. Explicitly revoke the Limited role to return to prior member access, or evict to end membership.

Use the projected NetworkState::inherits_fleet_access(peer) for automatic application privileges. Check the actual authenticated requester. The role_of helper defaults absent entries to Member and cannot establish membership. A Limited endpoint can still receive an explicit device share or Support grant. Eviction preserves separately issued device grants until revoked or expired. No application share may confer membership.

MyOwnMesh transports messages. Receivers such as AMS must distinguish control requests from responses and enforce the grant on each resource. Update every receiver before assigning this role. Legacy clients cannot verify the new role. The role does not switch on owner policy or change existing members.
