use super::*;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};

struct Fixture(std::path::PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "pndr-db-files-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn file(&self, name: &str) {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.0.join(name))
            .unwrap();
    }
    fn fill(&self, count: usize) {
        for n in 0..count {
            self.file(&format!("{n:06}.sst"));
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn nonlog_budget_keeps_old_boundary() {
    let f = Fixture::new();
    f.fill(256);
    assert!(verify_db_files(&f.0).is_ok());
    f.file("000256.sst");
    assert!(matches!(verify_db_files(&f.0), Err(Error::Denied)));
}

#[test]
fn realistic_retained_shape_and_archive_budget() {
    let f = Fixture::new();
    f.fill(82);
    for n in 0..181 {
        f.file(&format!("LOG.old.{n}"));
    }
    assert!(verify_db_files(&f.0).is_ok()); // original total263
    for n in 181..DB_INFO_LOG_RETENTION {
        f.file(&format!("LOG.old.{n}"));
    }
    for n in 82..256 {
        f.file(&format!("{n:06}.sst"));
    }
    assert!(verify_db_files(&f.0).is_ok()); // exact total1256
    f.file("LOG.old.1000");
    assert!(matches!(verify_db_files(&f.0), Err(Error::Denied)));
}

#[test]
fn only_library_archive_names_receive_archive_budget() {
    for name in ["LOG.old", "LOG.old.0", "LOG.old.18446744073709551615"] {
        let f = Fixture::new();
        f.fill(256);
        f.file(name);
        assert!(verify_db_files(&f.0).is_ok(), "{name}");
    }
    for name in [
        "LOG",
        "LOG.old.",
        "LOG.old.x",
        "LOG.old.-1",
        "LOG.old.18446744073709551616",
        "000001.log",
        "MANIFEST-1",
        "OPTIONS-1",
    ] {
        let f = Fixture::new();
        f.fill(256);
        f.file(name);
        assert!(
            matches!(verify_db_files(&f.0), Err(Error::Denied)),
            "{name}"
        );
    }
}

#[test]
fn metadata_refusals_apply_to_archives_too() {
    let f = Fixture::new();
    f.file("LOG.old.1");
    let p = f.0.join("LOG.old.1");
    let m = fs::symlink_metadata(&p).unwrap();
    let owner = unsafe { libc::geteuid() };
    assert!(verify_db_file_metadata(&m, owner).is_ok());
    assert!(matches!(
        verify_db_file_metadata(&m, owner.wrapping_add(1)),
        Err(Error::Denied)
    ));
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(verify_db_files(&f.0), Err(Error::Denied)));
    fs::remove_file(&p).unwrap();
    fs::create_dir(&p).unwrap();
    assert!(matches!(verify_db_files(&f.0), Err(Error::Denied)));
    fs::remove_dir(&p).unwrap();
    f.file("target");
    symlink(f.0.join("target"), &p).unwrap();
    assert!(matches!(verify_db_files(&f.0), Err(Error::Denied)));
}
