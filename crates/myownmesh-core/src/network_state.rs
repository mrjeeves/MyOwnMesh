//! Native persistence for the shared signed network state.
use crate::error::{Error, Result};
pub use myownmesh_protocol::network_state::*;
use std::path::PathBuf;

// ---- on-disk persistence -------------------------------------------

fn state_path(network_id: &str) -> Result<PathBuf> {
    Ok(crate::dirs::states_dir()?.join(format!("{network_id}.json")))
}

/// Load the network state scoped to the given Network ID. Missing
/// file → fresh empty open state. Schema mismatch → error, so a
/// future revision can't silently parse the new shape into the old.
pub fn load(network_id: &str) -> Result<NetworkState> {
    let path = state_path(network_id)?;
    if !path.exists() {
        return Ok(NetworkState::empty_for(network_id));
    }
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| Error::Other(format!("read network_state at {}: {e}", path.display())))?;
    // Corrupt (a power cut mid-write leaves a truncated file) → the
    // same treatment as missing: quarantine + fresh, loudly. Failing
    // here failed every subsequent join of the network. Governance
    // state re-converges from the network's signed transition
    // broadcasts, so empty is always recoverable.
    let mut state: NetworkState = match serde_json::from_str(&raw) {
        Ok(s) => s,
        Err(e) => {
            let kept = crate::persist::quarantine(&path);
            tracing::error!(
                network = network_id,
                path = %path.display(),
                quarantined = ?kept,
                "network_state file is corrupt ({e}) — starting fresh; \
                 governance re-converges from the network's signed \
                 transitions"
            );
            return Ok(NetworkState::empty_for(network_id));
        }
    };
    match state.version {
        // v1 (legacy single log): split the member tier out of `transitions`
        // into `member_log`, then it is a v2 state. Idempotent and roster-
        // preserving — a migrated member still re-derives into the roles map.
        1 => {
            split_member_tier(&mut state);
            state.version = NETWORK_STATE_VERSION;
        }
        NETWORK_STATE_VERSION => {}
        other => {
            return Err(Error::Other(format!(
                "network_state version {other} unsupported (this build expects v{NETWORK_STATE_VERSION})"
            )));
        }
    }
    if state.network_id != network_id {
        // Filename is the index of truth; on mismatch, start fresh.
        return Ok(NetworkState::empty_for(network_id));
    }
    Ok(state)
}

pub fn save(state: &NetworkState) -> Result<()> {
    let path = state_path(&state.network_id)?;
    let parent = path
        .parent()
        .ok_or_else(|| Error::Other(format!("state path has no parent: {}", path.display())))?;
    std::fs::create_dir_all(parent)
        .map_err(|e| Error::Other(format!("create states dir at {}: {e}", parent.display())))?;
    let serialized = serde_json::to_string_pretty(state)?;
    crate::persist::write_atomic(&path, serialized.as_bytes())
        .map_err(|e| Error::Other(format!("write network_state to {}: {e}", path.display())))?;
    restrict_file_permissions(&path)?;
    Ok(())
}

/// Remove the per-network state file. Used by the "forget network"
/// path so removed networks don't leak governance state on disk.
pub fn delete(network_id: &str) -> Result<()> {
    let path = state_path(network_id)?;
    if path.exists() {
        std::fs::remove_file(&path).map_err(|e| {
            Error::Other(format!("remove network_state at {}: {e}", path.display()))
        })?;
    }
    Ok(())
}

#[cfg(unix)]
fn restrict_file_permissions(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)
        .map_err(|e| Error::io(path.to_path_buf(), e))?
        .permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(path, perms).map_err(|e| Error::io(path.to_path_buf(), e))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &std::path::Path) -> Result<()> {
    Ok(())
}
