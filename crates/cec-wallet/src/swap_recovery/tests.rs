use super::*;
#[test]
fn malformed_and_unknown_package_versions_refuse_before_authority() {
    for raw in [&b""[..], &b"CECS08RC\0\0"[..], &b"CECS08RC\0\x01\x02"[..]] {
        assert!(wire::decode(raw).is_err());
    }
}
#[test]
fn encrypted_eof_and_limits_are_required() {
    let identity = Identity::generate();
    let mut outer = OUTER.to_vec();
    outer.extend(age::encrypt(&identity.to_public(), b"bounded plaintext").unwrap());
    assert_eq!(
        decrypt(&outer, &identity).unwrap().as_slice(),
        b"bounded plaintext"
    );
    let mut trailing = outer.clone();
    trailing.push(0);
    assert!(decrypt(&trailing, &identity).is_err());
    outer.pop();
    assert!(decrypt(&outer, &identity).is_err());
    assert!(decrypt(&trailing, &Identity::generate()).is_err());
}

#[test]
fn private_saved_publication_preserves_existing_bytes_and_rejects_aliases() {
    use rand_core::RngCore;
    use std::os::unix::fs::{DirBuilderExt, symlink};
    let root = std::env::temp_dir().join(format!(
        "cec-s08-file-{}-{}",
        std::process::id(),
        hex::encode(rand_core::OsRng.next_u64().to_be_bytes())
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    let path = root.join("capture.age");
    files::publish_new(&path, b"interrupted selected output").unwrap();
    assert!(files::publish_new(&path, b"replacement").is_err());
    assert_eq!(
        files::read(&path, 128).unwrap().as_slice(),
        b"interrupted selected output"
    );
    let alias = root.join("alias");
    symlink(&path, &alias).unwrap();
    assert!(files::read(&alias, 128).is_err());
    let link = root.join("hardlink");
    std::fs::hard_link(&path, &link).unwrap();
    assert!(files::read(&path, 128).is_err());
    std::fs::remove_dir_all(root).unwrap();
}
