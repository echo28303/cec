//! Confidential delivery of one canonical, still-untrusted S05 snapshot.
//!
//! Envelope authentication is not sender authentication or snapshot verification.
//! Call [`crate::snapshot::verify`] with independent expectations and public history
//! before reporting any receipt, control or accounting facts.
use crate::snapshot::{Bundle, MAX_BUNDLE_BYTES};
use age::{secrecy::ExposeSecret, x25519};
use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use zeroize::Zeroizing;

const TAG: &[u8; 8] = b"CECVAG01";
pub const MAX_GRANT_BYTES: usize = 32_768;
pub const MAX_PLAINTEXT_BYTES: usize = 8 + 4 + MAX_BUNDLE_BYTES;
pub const MAX_KEY_FILE_BYTES: usize = 256;

/// Bounded nonsensitive refusal classes. No private input is retained in errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Length,
    Encoding,
    Authentication,
    Snapshot,
    Encryption,
    KeyEncoding,
    KeyFile,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GRANT_{self:?}")
    }
}
impl std::error::Error for Error {}

/// Newly generated ciphertext and its separate bearer capability. Deliberately
/// has no Debug or Clone implementation. The caller must publish them separately.
pub struct EncryptedGrant {
    pub ciphertext: Vec<u8>,
    pub audit_key: Zeroizing<Vec<u8>>,
}

fn canonical_snapshot(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(Error::Length);
    }
    let bundle = Bundle::decode(bytes).map_err(|_| Error::Snapshot)?;
    let canonical = bundle.encode().map_err(|_| Error::Snapshot)?;
    if canonical.as_slice() != bytes {
        return Err(Error::Snapshot);
    }
    Ok(())
}

fn serialize_identity(identity: &x25519::Identity) -> Zeroizing<Vec<u8>> {
    let secret = identity.to_string();
    let mut bytes = Zeroizing::new(Vec::with_capacity(secret.expose_secret().len() + 1));
    bytes.extend_from_slice(secret.expose_secret().as_bytes());
    bytes.push(b'\n');
    bytes
}

fn parse_identity(bytes: &[u8]) -> Result<x25519::Identity, Error> {
    if bytes.is_empty() || bytes.len() > MAX_KEY_FILE_BYTES {
        return Err(Error::KeyEncoding);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::KeyEncoding)?;
    let line = text.strip_suffix('\n').ok_or(Error::KeyEncoding)?;
    let identity: x25519::Identity = line.parse().map_err(|_| Error::KeyEncoding)?;
    if serialize_identity(&identity).as_slice() != bytes {
        return Err(Error::KeyEncoding);
    }
    Ok(identity)
}

/// Generate a fresh independent native age identity for this export only.
/// There is intentionally no generation argument accepting a key or recipient.
/// The bundle is structurally checked here, never promoted to verified evidence.
pub fn encrypt_snapshot(bundle: &[u8]) -> Result<EncryptedGrant, Error> {
    canonical_snapshot(bundle)?;
    let length = u32::try_from(bundle.len()).map_err(|_| Error::Length)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(MAX_PLAINTEXT_BYTES));
    plaintext.extend_from_slice(TAG);
    plaintext.extend_from_slice(&length.to_le_bytes());
    plaintext.extend_from_slice(bundle);
    let identity = x25519::Identity::generate();
    let encrypted =
        age::encrypt(&identity.to_public(), &plaintext).map_err(|_| Error::Encryption)?;
    let total = TAG
        .len()
        .checked_add(encrypted.len())
        .ok_or(Error::Length)?;
    if total > MAX_GRANT_BYTES {
        return Err(Error::Length);
    }
    let mut ciphertext = Vec::with_capacity(total);
    ciphertext.extend_from_slice(TAG);
    ciphertext.extend_from_slice(&encrypted);
    Ok(EncryptedGrant {
        ciphertext,
        audit_key: serialize_identity(&identity),
    })
}

/// Authenticate the complete age stream, then check inner framing and canonical
/// S05 syntax. Returned bytes remain UNTRUSTED until `snapshot::verify` succeeds.
/// Only the supplied native X25519 identity is used: no plugins or fallbacks.
pub fn decrypt_snapshot(grant: &[u8], audit_key: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if grant.len() <= TAG.len() || grant.len() > MAX_GRANT_BYTES {
        return Err(Error::Length);
    }
    if !grant.starts_with(TAG) {
        return Err(Error::Encoding);
    }
    let identity = parse_identity(audit_key)?;
    let decryptor =
        age::Decryptor::new_buffered(&grant[TAG.len()..]).map_err(|_| Error::Authentication)?;
    let reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|_| Error::Authentication)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(MAX_PLAINTEXT_BYTES + 1));
    // With length <= MAX, read_to_end must have observed the real authenticated
    // EOF: the take limit is MAX+1, never a successful substitute for EOF.
    reader
        .take(MAX_PLAINTEXT_BYTES as u64 + 1)
        .read_to_end(&mut plaintext)
        .map_err(|_| Error::Authentication)?;
    if plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(Error::Length);
    }
    if plaintext.len() < 12 || !plaintext.starts_with(TAG) {
        return Err(Error::Encoding);
    }
    let length = u32::from_le_bytes(plaintext[8..12].try_into().map_err(|_| Error::Encoding)?);
    let length = usize::try_from(length).map_err(|_| Error::Length)?;
    if length > MAX_BUNDLE_BYTES {
        return Err(Error::Length);
    }
    if 12usize.checked_add(length) != Some(plaintext.len()) {
        return Err(Error::Encoding);
    }
    canonical_snapshot(&plaintext[12..])?;
    // Move the already-zeroizing allocation; avoid a second plaintext buffer.
    plaintext.copy_within(12.., 0);
    // The copied tail still contains private bytes, so explicitly wipe it before
    // truncation (Zeroizing only erases the vector's current initialized length).
    use zeroize::Zeroize;
    plaintext[length..].zeroize();
    plaintext.truncate(length);
    Ok(plaintext)
}

fn private_parent(path: &Path) -> Result<fs::Metadata, Error> {
    if !path.is_absolute()
        || fs::canonicalize(path)
            .map_err(|_| Error::KeyFile)?
            .as_os_str()
            != path.as_os_str()
    {
        return Err(Error::KeyFile);
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| Error::KeyFile)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(Error::KeyFile);
    }
    Ok(metadata)
}
fn private_key(metadata: &fs::Metadata) -> bool {
    metadata.is_file()
        && metadata.uid() == unsafe { libc::geteuid() }
        && metadata.mode() & 0o7777 == 0o600
        && metadata.len() <= MAX_KEY_FILE_BYTES as u64
}
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// Strict bounded private-file read, zeroizing from the first read allocation.
/// Paths/permissions and descriptor identity are rechecked after I/O. Invalid
/// keys refuse here, before an independent viewer starts expensive replay.
pub fn read_audit_key(path: &Path) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !path.is_absolute() {
        return Err(Error::KeyFile);
    }
    let parent = path.parent().ok_or(Error::KeyFile)?;
    let parent_identity = private_parent(parent)?;
    let leaf = path.file_name().ok_or(Error::KeyFile)?;
    if parent.join(leaf).as_os_str() != path.as_os_str() {
        return Err(Error::KeyFile);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::KeyFile)?;
    let original = file.metadata().map_err(|_| Error::KeyFile)?;
    if !private_key(&original) {
        return Err(Error::KeyFile);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE_BYTES + 1));
    Read::by_ref(&mut file)
        .take(MAX_KEY_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::KeyFile)?;
    if bytes.len() > MAX_KEY_FILE_BYTES {
        return Err(Error::KeyFile);
    }
    let current_parent = private_parent(parent)?;
    let descriptor = file.metadata().map_err(|_| Error::KeyFile)?;
    let current = fs::symlink_metadata(path).map_err(|_| Error::KeyFile)?;
    if !same_file(&parent_identity, &current_parent)
        || !same_file(&original, &descriptor)
        || !same_file(&original, &current)
        || !private_key(&descriptor)
        || !private_key(&current)
        || descriptor.len() != bytes.len() as u64
        || current.len() != bytes.len() as u64
    {
        return Err(Error::KeyFile);
    }
    parse_identity(&bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        SelectedOutputDisclosureV1,
        snapshot::{Coverage, Manifest, Mode, Role, Row},
    };
    use cec_nam::{
        note::{FieldBytes, Opening},
        operation::Context as NamContext,
    };
    use pasta_curves::Fp;
    use std::{
        ffi::CString,
        os::unix::{
            ffi::OsStrExt,
            fs::{PermissionsExt, symlink},
        },
        sync::atomic::{AtomicU64, Ordering},
    };

    fn bundle() -> Zeroizing<Vec<u8>> {
        let nam_context = NamContext {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        Bundle::new(
            Manifest {
                mode: Mode::ReceiptOnly,
                coverage: Coverage::SelectedRecords,
                context: cec_core::wire::Context {
                    network: [5; 32],
                    config: [6; 32],
                    profile: [7; 32],
                },
                nam_context: nam_context.clone(),
                engine_genesis_sha256: [8; 32],
                cut_height: 1,
                cut_state_hash: [9; 32],
                anchor_height: 2,
                anchor_block_hash: [10; 32],
                creation_start: 1,
                creation_end: 1,
                assets: vec![[0; 32]],
                control_profile: None,
                rows: vec![Row {
                    disclosure: SelectedOutputDisclosureV1 {
                        context: nam_context,
                        transaction: [11; 32],
                        output_index: 0,
                        opening: Opening {
                            asset: [0; 32],
                            amount: 7,
                            owner: FieldBytes::from_field(Fp::from(11)),
                            rho: FieldBytes::from_field(Fp::from(31)),
                        },
                    },
                    role: Role::IncomingOutput,
                }],
            },
            vec![],
        )
        .unwrap()
        .encode()
        .unwrap()
    }
    fn frame(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::new());
        out.extend_from_slice(TAG);
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(bytes);
        out
    }
    fn encrypt_raw(identity: &x25519::Identity, plaintext: &[u8]) -> Vec<u8> {
        let mut out = TAG.to_vec();
        out.extend(age::encrypt(&identity.to_public(), plaintext).unwrap());
        out
    }
    #[test]
    fn fresh_keys_isolate_identical_canonical_snapshots() {
        assert_eq!(MAX_PLAINTEXT_BYTES, 18_485);
        let bytes = bundle();
        let a = encrypt_snapshot(&bytes).unwrap();
        let b = encrypt_snapshot(&bytes).unwrap();
        assert!(a.audit_key.as_slice() != b.audit_key.as_slice());
        assert!(
            parse_identity(&a.audit_key).unwrap().to_public()
                != parse_identity(&b.audit_key).unwrap().to_public()
        );
        assert_ne!(a.ciphertext, b.ciphertext);
        assert!(a.ciphertext.starts_with(TAG));
        assert!(
            decrypt_snapshot(&a.ciphertext, &a.audit_key)
                .unwrap()
                .as_slice()
                == bytes.as_slice()
        );
        assert!(
            decrypt_snapshot(&b.ciphertext, &b.audit_key)
                .unwrap()
                .as_slice()
                == bytes.as_slice()
        );
        assert_eq!(
            decrypt_snapshot(&a.ciphertext, &b.audit_key).err(),
            Some(Error::Authentication)
        );
        assert_eq!(
            decrypt_snapshot(&b.ciphertext, &a.audit_key).err(),
            Some(Error::Authentication)
        );
        assert_eq!(
            encrypt_snapshot(b"wallet data").err().unwrap(),
            Error::Snapshot
        );
    }
    #[test]
    fn complete_age_authentication_refuses_mutations_and_concatenation() {
        let a = encrypt_snapshot(&bundle()).unwrap();
        let key = &a.audit_key;
        let mut bad = a.ciphertext.clone();
        bad[0] ^= 1;
        assert_eq!(decrypt_snapshot(&bad, key).err(), Some(Error::Encoding));
        let mut bad = a.ciphertext.clone();
        bad[7] = b'2';
        assert_eq!(decrypt_snapshot(&bad, key).err(), Some(Error::Encoding));
        // Header, payload and final authentication-tag truncation/corruption.
        for end in [
            9,
            20,
            a.ciphertext.len() / 2,
            a.ciphertext.len() - 17,
            a.ciphertext.len() - 1,
        ] {
            assert_eq!(
                decrypt_snapshot(&a.ciphertext[..end], key).err(),
                Some(Error::Authentication)
            );
        }
        for offset in [9, 30, a.ciphertext.len() / 2, a.ciphertext.len() - 1] {
            let mut bad = a.ciphertext.clone();
            bad[offset] ^= 1;
            assert_eq!(
                decrypt_snapshot(&bad, key).err(),
                Some(Error::Authentication)
            );
        }
        let mut trailing = a.ciphertext.clone();
        trailing.push(0);
        assert_eq!(
            decrypt_snapshot(&trailing, key).err(),
            Some(Error::Authentication)
        );
        let mut concat = a.ciphertext.clone();
        concat.extend_from_slice(&a.ciphertext[8..]);
        assert!(concat.len() < MAX_GRANT_BYTES);
        assert_eq!(
            decrypt_snapshot(&concat, key).err(),
            Some(Error::Authentication)
        );
        let mut complete_concat = a.ciphertext.clone();
        complete_concat.extend_from_slice(&a.ciphertext);
        assert!(complete_concat.len() < MAX_GRANT_BYTES);
        assert_eq!(
            decrypt_snapshot(&complete_concat, key).err(),
            Some(Error::Authentication)
        );
        assert_eq!(decrypt_snapshot(TAG, key).err(), Some(Error::Length));
        assert_eq!(
            decrypt_snapshot(&vec![0; MAX_GRANT_BYTES + 1], key).err(),
            Some(Error::Length)
        );
    }
    #[test]
    fn authenticated_inner_framing_and_bounds_are_not_snapshot_authority() {
        let identity = x25519::Identity::generate();
        let key = serialize_identity(&identity);
        let bytes = bundle();
        let valid = frame(&bytes);
        for end in [0, 7, 8, 11] {
            assert_eq!(
                decrypt_snapshot(&encrypt_raw(&identity, &valid[..end]), &key).err(),
                Some(Error::Encoding)
            );
        }
        let mut wrong = valid.clone();
        wrong[0] ^= 1;
        assert_eq!(
            decrypt_snapshot(&encrypt_raw(&identity, &wrong), &key).err(),
            Some(Error::Encoding)
        );
        for length in [0, (bytes.len() - 1) as u32, (bytes.len() + 1) as u32] {
            let mut wrong = valid.clone();
            wrong[8..12].copy_from_slice(&length.to_le_bytes());
            assert_eq!(
                decrypt_snapshot(&encrypt_raw(&identity, &wrong), &key).err(),
                Some(Error::Encoding)
            );
        }
        let mut wrong = valid.clone();
        wrong.push(0);
        assert_eq!(
            decrypt_snapshot(&encrypt_raw(&identity, &wrong), &key).err(),
            Some(Error::Encoding)
        );
        let mut wrong = valid.clone();
        wrong[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            decrypt_snapshot(&encrypt_raw(&identity, &wrong), &key).err(),
            Some(Error::Length)
        );
        assert_eq!(
            decrypt_snapshot(&encrypt_raw(&identity, b"raw wallet payload"), &key).err(),
            Some(Error::Encoding)
        );
        let malformed = frame(b"CECVSB01broken");
        assert_eq!(
            decrypt_snapshot(&encrypt_raw(&identity, &malformed), &key).err(),
            Some(Error::Snapshot)
        );
        let too_big = Zeroizing::new(vec![0; MAX_PLAINTEXT_BYTES + 1]);
        assert_eq!(
            decrypt_snapshot(&encrypt_raw(&identity, &too_big), &key).err(),
            Some(Error::Length)
        );
    }
    #[test]
    fn only_one_canonical_native_identity_line_is_accepted() {
        let identity = x25519::Identity::generate();
        let key = serialize_identity(&identity);
        assert!(parse_identity(&key).is_ok());
        let mut no_lf = key.clone();
        no_lf.pop();
        assert!(parse_identity(&no_lf).is_err());
        let mut lower = key.clone();
        lower.make_ascii_lowercase();
        assert!(parse_identity(&lower).is_err());
        let mut two = key.clone();
        two.extend_from_slice(&key);
        assert!(parse_identity(&two).is_err());
        let mut comment = Zeroizing::new(b"# identity\n".to_vec());
        comment.extend_from_slice(&key);
        assert!(parse_identity(&comment).is_err());
        let mut extra = key.clone();
        extra.push(b'\n');
        assert!(parse_identity(&extra).is_err());
        let mut whitespace = Zeroizing::new(b" ".to_vec());
        whitespace.extend_from_slice(&key);
        assert!(parse_identity(&whitespace).is_err());
        assert!(parse_identity(identity.to_public().to_string().as_bytes()).is_err());
        assert!(parse_identity(b"AGE-PLUGIN-TEST-1DEADBEEF\n").is_err());
        assert!(parse_identity(&vec![b'x'; MAX_KEY_FILE_BYTES + 1]).is_err());
        assert!(parse_identity(b"\xff\n").is_err());
    }
    #[test]
    fn private_reader_refuses_unsafe_files_without_blocking() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "cec-view-grant-key-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let key = serialize_identity(&x25519::Identity::generate());
        let path = root.join("audit.key");
        fs::write(&path, &key).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_audit_key(&path).unwrap().as_slice() == key.as_slice());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_audit_key(&path).err(), Some(Error::KeyFile));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let link = root.join("link");
        symlink(&path, &link).unwrap();
        assert_eq!(read_audit_key(&link).err(), Some(Error::KeyFile));
        let dir = root.join("dir");
        fs::create_dir(&dir).unwrap();
        assert_eq!(read_audit_key(&dir).err(), Some(Error::KeyFile));
        let fifo = root.join("fifo");
        let fifo_c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        assert_eq!(read_audit_key(&fifo).err(), Some(Error::KeyFile));
        fs::write(&path, vec![0; MAX_KEY_FILE_BYTES + 1]).unwrap();
        assert_eq!(read_audit_key(&path).err(), Some(Error::KeyFile));
        fs::write(&path, b"not an identity\n").unwrap();
        assert_eq!(read_audit_key(&path).err(), Some(Error::KeyEncoding));
        fs::write(&path, &key).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(read_audit_key(&path).err(), Some(Error::KeyFile));
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let alias = root.parent().unwrap().join(format!(
            "cec-view-grant-alias-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        symlink(&root, &alias).unwrap();
        assert_eq!(
            read_audit_key(&alias.join("audit.key")).err(),
            Some(Error::KeyFile)
        );
        fs::remove_file(alias).unwrap();
        assert_eq!(
            read_audit_key(Path::new("relative.key")).err(),
            Some(Error::KeyFile)
        );
        fs::remove_dir_all(root).unwrap();
    }
}
