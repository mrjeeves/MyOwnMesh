use super::*;
use Service::{AllMyStuff as Ams, MyOwnMesh as Mom};

#[cfg(target_os = "linux")]
#[test]
fn only_managed_system_profiles_inherit_service_ownership() {
    for dir in [
        "/var/lib/myownmesh",
        "/var/lib/private/allmystuff/.secrets",
        "/var/lib/allmystuff/.secrets",
    ] {
        assert!(managed_directory(Path::new(dir)));
    }
    for dir in [
        "/home/ams/.myownmesh/.secrets",
        "/var/lib/myownmesh-backup",
        "/var/lib/allmystuff/temp",
        "/etc/credstore.encrypted",
    ] {
        assert!(!managed_directory(Path::new(dir)));
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires two UIDs in a disposable Linux environment"]
fn offline_conversion_keeps_private_records_readable_by_the_service() -> io::Result<()> {
    use std::os::unix::{
        fs::{fchown, MetadataExt, PermissionsExt},
        process::CommandExt,
    };
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let uid = 65534;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    fchown(&fs::File::open(dir)?, Some(uid), Some(uid))?;
    let path = dir.join("identity.json");
    let read = || {
        std::process::Command::new("/bin/cat")
            .arg(&path)
            .uid(uid)
            .gid(uid)
            .output()
    };
    let file = new_file(&path)?;
    assert!(!read()?.status.success());
    inherit_owner(&file, dir)?;
    write_and_sync(file, &path, b"same identity")?;
    assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o600);
    assert_eq!(read()?.stdout, b"same identity");
    assert!(new_file(&path).is_err());
    Ok(())
}

#[cfg(any(windows, target_os = "linux"))]
fn acknowledge_in_context<F: FnOnce() -> io::Result<()>>(
    dir: &Path,
    service: Service,
    paired: F,
) -> io::Result<()> {
    let trial = Trial::in_context(dir, service)?;
    paired()?;
    let reply = Trial::in_context(dir, service)?.confirmation();
    trial.complete(Some(&reply)).map(drop)
}

#[test]
fn account_policy_covers_existing_services_and_desktops() {
    for (os, system, service, want) in [
        ("windows", true, Ams, "windows-machine"),
        ("linux", false, Ams, "systemd-user"),
        ("linux", false, Mom, "systemd-user"),
        ("linux", true, Ams, "systemd-ams"),
        ("linux", true, Mom, "systemd-mom"),
    ] {
        assert_eq!(choose(os, "auto", &[service], system).unwrap(), want);
        for wrong in ["keychain", "windows-user", "secret-service"] {
            assert!(choose(os, wrong, &[service], system).is_err());
        }
    }
    assert!(choose("macos", "auto", &[Ams], false).is_err());
    assert!(choose("macos", "keychain", &[Mom], true).is_err());
    assert_eq!(
        choose("windows", "auto", &[], false).unwrap(),
        "windows-user"
    );
    assert_eq!(choose("macos", "auto", &[], false).unwrap(), "keychain");
    assert_eq!(
        choose("linux", "systemd", &[Ams], false).unwrap(),
        "systemd"
    );
}

#[test]
fn portable_start_is_inert_and_install_catches_login_only_profiles() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    assert!(Trial::begin(dir, Ams).unwrap().is_none());
    check_install(dir, Ams, false).unwrap();
    assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
    let header = Header {
        version: 1,
        provider: "windows-user".into(),
        id: B64.encode(&[0; 32]),
        wrapped: String::new(),
    };
    fs::write(dir.join(HEADER), serde_json::to_vec(&header).unwrap()).unwrap();
    assert!(check_install(dir, Ams, true).is_err());
    assert!(check_restart(dir, Mom, false).is_err());
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn enrollment_checks_every_reader_and_preserves_the_live_binding() {
    // Isolate Linux's credential directory from all parallel tests.
    #[cfg(target_os = "linux")]
    if std::env::var_os("MOM_TEST_CREDENTIAL_CHILD").is_none() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("myownmesh.key"), [6; 32]).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "service::tests::enrollment_checks_every_reader_and_preserves_the_live_binding",
            ])
            .env("MOM_TEST_CREDENTIAL_CHILD", "yes")
            .env("CREDENTIALS_DIRECTORY", tmp.path())
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let anchor = dir.join("identity.json");
    let original = br#"{"version":1,"public_key":"original"}"#;
    fs::write(&anchor, original).unwrap();
    let provider = if cfg!(windows) {
        "windows-machine"
    } else {
        "systemd"
    };
    let plan = Plan {
        services: vec![Ams, Mom],
        provider: provider.into(),
        system: cfg!(windows),
    };
    let key = Zeroizing::new(random::<32>().unwrap());
    let stage = || activate(dir, &plan, &key).unwrap();
    let finish_trial = |chosen: &Plan| {
        let (req, bytes) = read_pending(dir)?;
        commit(dir, req, &bytes, chosen)
    };
    stage();
    assert!(pending(dir).unwrap());
    assert!(check_install(dir, Ams, true).is_err());
    assert!(Store::load(dir).is_ok_and(|s| !s.protected()));
    assert!(finish_trial(&plan).is_err());
    assert!(acknowledge_in_context(dir, Ams, || Err(invalid("paired daemon too old"))).is_err());
    assert!(!dir.join(receipt(Ams)).exists());
    assert!(acknowledge_in_context(dir, Ams, || {
        fs::write(dir.join(PENDING), b"changed concurrently")
    })
    .is_err());
    assert!(!dir.join(receipt(Ams)).exists());
    cancel(dir).unwrap();
    stage();
    acknowledge_in_context(dir, Ams, || Ok(())).unwrap();
    let trial = Trial::in_context(dir, Ams).unwrap();
    let reply = trial.confirmation();
    let active = trial.complete(Some(&reply)).unwrap();
    assert!(lease(dir, true).is_err());
    drop(active);
    assert!(lease(dir, true).is_ok());
    let proof = fs::read(dir.join(receipt(Ams))).unwrap();
    for response in [
        None,
        Some("old daemon"),
        Some("profile-verified-v1 unrelated"),
    ] {
        assert!(Trial::in_context(dir, Ams)
            .unwrap()
            .complete(response)
            .is_err());
    }
    assert!(finish_trial(&plan).is_err());
    fs::write(dir.join(receipt(Mom)), &proof).unwrap();
    assert!(finish_trial(&plan).is_err());
    acknowledge_in_context(dir, Mom, || Ok(())).unwrap();
    let mut changed = plan.clone();
    changed.services.pop();
    assert!(finish_trial(&changed).is_err());
    fs::write(&anchor, br#"{"version":1,"public_key":"other"}"#).unwrap();
    assert!(finish_trial(&plan).is_err());
    fs::write(&anchor, original).unwrap();
    assert!(!dir.join(HEADER).exists());
    finish_trial(&plan).unwrap();
    assert!(!pending(dir).unwrap());
    assert_eq!(fs::read(&anchor).unwrap(), original);
    let before = fs::read(dir.join(HEADER)).unwrap();
    let record = Store::load(dir)
        .unwrap()
        .encode("sample", b"unchanged")
        .unwrap();

    // Rebinding must require fresh evidence, including for the same key.
    stage();
    fs::write(dir.join(receipt(Ams)), proof).unwrap();
    acknowledge_in_context(dir, Mom, || Ok(())).unwrap();
    assert!(finish_trial(&plan).is_err());
    assert_eq!(fs::read(dir.join(HEADER)).unwrap(), before);
    cancel(dir).unwrap();
    assert_eq!(fs::read(dir.join(HEADER)).unwrap(), before);
    stage();
    for s in [Ams, Mom] {
        acknowledge_in_context(dir, s, || Ok(())).unwrap();
    }
    finish_trial(&plan).unwrap();
    assert_eq!(
        &*Store::load(dir).unwrap().decode("sample", &record).unwrap(),
        b"unchanged"
    );
}

#[test]
fn staging_never_changes_an_unrelated_or_missing_profile() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join(PENDING), b"broken").unwrap();
    assert!(verified(dir).is_err());
    assert!(finish(dir).is_err());
    assert!(ensure_idle(dir).is_err());
    cancel(dir).unwrap();
    assert!(!pending(dir).unwrap());
    assert!(!dir.join("identity.json").exists());
    assert!(!dir.join(HEADER).exists());
}

// Run explicitly on a Linux desktop with a systemd user manager. No persistent
// units or network sockets. Recreate the transient unit to prove fresh delivery.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a running user systemd manager"]
fn systemd_restart_reopens_an_offline_service_profile() {
    if let Ok(path) = std::env::var("MOM_TEST_SYSTEMD_PROFILE") {
        let name = std::env::var("MOM_TEST_SYSTEMD_UNIT").unwrap();
        verify_unit(&name).unwrap();
        assert!(verify_context(Ams).is_err());
        let dir = Path::new(&path);
        let store = Store::load(dir).unwrap();
        let payload = dir.join("record");
        if !payload.exists() {
            fs::write(&payload, store.encode("test", b"persisted").unwrap()).unwrap();
        } else {
            assert_eq!(
                &*store.decode("test", &fs::read(payload).unwrap()).unwrap(),
                b"persisted"
            );
        }
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::write(dir.join("myownmesh.key"), random::<32>().unwrap()).unwrap();
    let prepare = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "service::tests::prepare_systemd_test_profile",
        ])
        .env("CREDENTIALS_DIRECTORY", dir)
        .env("MOM_TEST_SYSTEMD_FIXTURE", dir)
        .status()
        .unwrap();
    assert!(prepare.success() && dir.join(HEADER).exists());
    for attempt in 0..2 {
        let unit = format!("mom-profile-test-{}-{attempt}", std::process::id());
        let status = std::process::Command::new("systemd-run")
            .args(["--user", "--quiet", "--pipe", "--wait", "--collect"])
            .arg(format!("--unit={unit}"))
            .arg(format!("--setenv=MOM_TEST_SYSTEMD_UNIT={unit}"))
            .arg(format!(
                "--setenv=MOM_TEST_SYSTEMD_PROFILE={}",
                dir.display()
            ))
            .arg(format!(
                "--property=LoadCredential=myownmesh.key:{}/myownmesh.key",
                dir.display()
            ))
            .arg(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "service::tests::systemd_restart_reopens_an_offline_service_profile",
            ])
            .status()
            .unwrap();
        assert!(status.success() && dir.join("record").exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "helper for transient unit test, requires a disposable credential directory"]
fn prepare_systemd_test_profile() {
    let dir = std::path::PathBuf::from(
        std::env::var_os("MOM_TEST_SYSTEMD_FIXTURE").expect("isolated fixture only"),
    );
    Store::provision(
        &dir,
        "systemd",
        &dir.join("backup"),
        b"disposable test password",
    )
    .unwrap();
}

#[test]
fn service_command_identifies_the_configured_profile() {
    assert!(windows_profile("ams.exe --service", false)
        .unwrap()
        .is_none());
    assert!(windows_profile("ams.exe --service", true).is_err());
    assert!(windows_profile("ams.exe --service --state-home \"\"", false).is_err());
    let home = windows_home(
        r#""C:\Program Files\AMS.exe" --service --state-home "C:\Users\Test Name" --log "other""#,
    )
    .unwrap();
    assert_eq!(home, Path::new(r"C:\Users\Test Name"));
    assert_eq!(
        windows_home(r#"ams.exe --state-home C:\Users\User --service"#).unwrap(),
        Path::new(r"C:\Users\User")
    );
    assert!(windows_home("ams.exe --service").is_none());
    assert!(windows_home("ams.exe --service --state-home \"\"").is_none());
}
