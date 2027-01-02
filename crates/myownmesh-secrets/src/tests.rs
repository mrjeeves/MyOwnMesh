use super::*;
#[test]
fn records_are_randomized_and_bound_to_purpose_and_key() {
    let vault = Store {
        key: Some(Zeroizing::new([5; 32])),
        provider: "test".into(),
    };
    let sealed = vault.encode("identity", b"a private value").unwrap();
    assert_ne!(
        sealed,
        vault.encode("identity", b"a private value").unwrap()
    );
    assert_eq!(
        &*vault.decode("identity", &sealed).unwrap(),
        b"a private value"
    );
    assert!(vault.decode("custody", &sealed).is_err());
    let other = Store {
        key: Some(Zeroizing::new([8; 32])),
        provider: "other".into(),
    };
    assert!(other.decode("identity", &sealed).is_err());
    for end in PREFIX.len()..sealed.len() {
        assert!(vault.decode("identity", &sealed[..end]).is_err())
    }
    assert!(vault.decode("identity", b"mom:protected:2:x").is_err());
}
#[test]
fn portable_never_opens_a_sealed_record_or_overwrites_existing_backup() {
    let tmp = tempfile::tempdir().unwrap();
    let portable = Store::load(tmp.path()).unwrap();
    assert_eq!(portable.provider(), "portable");
    assert_eq!(&*portable.encode("test", b"legacy").unwrap(), b"legacy");
    assert!(portable.decode("test", b"mom:protected:1:AA").is_err());
    let file = tmp.path().join("existing");
    fs::write(&file, b"save me").unwrap();
    assert!(Store::provision(tmp.path(), "unsupported", &file, b"the long passphrase").is_err());
    assert_eq!(fs::read(file).unwrap(), b"save me");
    assert!(!tmp.path().join(HEADER).exists());
}
