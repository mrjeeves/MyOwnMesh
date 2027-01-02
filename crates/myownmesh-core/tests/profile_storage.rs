//! Separate integration-test process: no real identity, provider session or network.
#![cfg(any(windows, target_os = "linux"))]
use myownmesh_core::{custody, identity, MeshConfig, NetworkConfig};
use myownmesh_secrets::Store;
use std::fs;

#[test]
fn protected_profile_preserves_identity_policy_and_custody_across_restart_and_recovery() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("profile");
    let secrets = home.join(".secrets");
    let backup = root.path().join("recovery");
    std::env::set_var("MYOWNMESH_HOME", &home);
    #[cfg(windows)]
    let provider = "windows-machine";
    #[cfg(target_os = "linux")]
    let provider = {
        std::env::set_var("CREDENTIALS_DIRECTORY", root.path());
        fs::write(root.path().join("myownmesh.key"), [9; 32]).unwrap();
        "systemd"
    };
    let threads: Vec<_> = (0..8)
        .map(|_| std::thread::spawn(|| identity::load_or_create().unwrap().display_id()))
        .collect();
    let ids: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(ids.iter().all(|id| id == &ids[0]));
    let anchor = secrets.join("identity.json");
    fs::remove_file(secrets.join("profile.lock")).unwrap();
    assert_eq!(identity::load_or_create().unwrap().display_id(), ids[0]);
    assert!(!secrets.join("profile.lock").exists());
    let old: serde_json::Value = serde_json::from_slice(&fs::read(&anchor).unwrap()).unwrap();
    let enrolled = custody::enroll("lab", "owner").unwrap();
    let mut cfg = MeshConfig::default();
    let mut network = NetworkConfig::from_network_id("lab", "studio");
    network.turn_servers[0].credential = Some("client private password".to_string());
    cfg.networks.push(network);
    cfg.services.turn.credentials[0].password = "host private password".into();
    cfg.save().unwrap();
    let pass = b"scratch recovery passphrase";
    Store::provision(&secrets, provider, &backup, pass).unwrap();
    assert!(Store::provision(&secrets, provider, &backup, pass).is_err());
    let mut alternate: serde_json::Value =
        serde_json::from_slice(&fs::read(&backup).unwrap()).unwrap();
    alternate["id"] = "a different profile".into();
    let wrong = root.path().join("foreign");
    fs::write(&wrong, serde_json::to_vec(&alternate).unwrap()).unwrap();
    assert!(Store::recover(&secrets, provider, &wrong, pass).is_err());
    let id = identity::load_or_create().unwrap();
    assert_eq!(id.display_id(), ids[0]);
    identity::set_label("Studio").unwrap();
    // Activation interrupted before custody was sealed. Even a valid
    // recovery code cannot be spent against the legacy plaintext.
    assert!(custody::require("lab", Some(&enrolled.recovery_codes[1])).is_err());
    custody::protect_existing().unwrap();
    custody::protect_existing().unwrap();
    MeshConfig::load().unwrap().save().unwrap();
    assert_eq!(MeshConfig::load().unwrap(), cfg);
    let disk = fs::read_to_string(&anchor).unwrap();
    assert!(!disk.contains(old["secret_key"].as_str().unwrap()));
    assert!(!fs::read_to_string(home.join("config.json"))
        .unwrap()
        .contains("private password"));
    assert!(!fs::read_to_string(secrets.join("custody.json"))
        .unwrap()
        .contains(&enrolled.secret_b32));
    assert!(custody::require("lab", None).is_err());
    let code = &enrolled.recovery_codes[1];
    custody::require("lab", Some(code)).unwrap();
    assert!(custody::require("lab", Some(code)).is_err());

    let header = secrets.join("profile-key.json");
    let saved = fs::read(&header).unwrap();
    let mut tampered: serde_json::Value = serde_json::from_str(&disk).unwrap();
    tampered["public_key"] = "wrong".into();
    fs::write(&anchor, serde_json::to_vec(&tampered).unwrap()).unwrap();
    assert!(identity::load_or_create().is_err());
    fs::write(&anchor, &disk).unwrap();
    fs::remove_file(&header).unwrap();
    assert!(identity::load_or_create().is_err());
    assert!(MeshConfig::load().is_err());
    assert!(custody::require("lab", None).is_err());
    fs::write(&header, b"broken").unwrap();
    assert!(identity::load_or_create().is_err());
    assert_eq!(fs::read_to_string(&anchor).unwrap(), disk);
    fs::write(&header, &saved).unwrap();
    assert!(Store::recover(&secrets, provider, &backup, b"incorrect passphrase").is_err());
    assert_eq!(fs::read(&header).unwrap(), saved);
    #[cfg(target_os = "linux")]
    {
        fs::write(root.path().join("myownmesh.key"), [5; 32]).unwrap();
        assert!(identity::load_or_create().is_err());
    }
    #[cfg(windows)]
    let provider = "windows-user";
    Store::recover(&secrets, provider, &backup, pass).unwrap();
    let restored = identity::load_or_create().unwrap();
    assert_eq!(restored.display_id(), ids[0]);
    assert_eq!(restored.label(), "Studio");
    assert_eq!(MeshConfig::load().unwrap(), cfg);
    assert!(custody::require("lab", Some(code)).is_err());
    fs::remove_file(&anchor).unwrap();
    assert!(identity::load_or_create().is_err());
    assert!(!anchor.exists());
}
