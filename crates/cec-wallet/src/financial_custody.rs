//! Trusted backend composition for the current joint/indexed financial store.
//! Caller custody is independent of financial derivation. No factor, transport,
//! session, recovery or payment authority is created by supplying an age identity.
use crate::{Result, WalletError, indexed_store::IndexedStore, secret_store};
use age::x25519;
use cec_abci::joint_head::{Context, OpenedJointHead};
use serde::{Deserialize, Serialize};
use std::{path::Path, sync::Arc};
use zeroize::Zeroizing;

#[derive(Serialize)]
struct FreshInitialization<'a> {
    schema: &'static str,
    seed: &'a [u8; 32],
    network: [u8; 32],
    config: [u8; 32],
    genesis: [u8; 32],
    profile: [u8; 32],
    engine_genesis: [u8; 32],
}

pub(crate) fn initialization_bytes(
    seed: &[u8; 32],
    context: &Context,
    engine_genesis: [u8; 32],
) -> Result<Zeroizing<Vec<u8>>> {
    serde_json::to_vec(&FreshInitialization {
        schema: "cec-pndr-offline-fresh-receiver-v1",
        seed,
        network: context.network,
        config: context.config,
        genesis: context.genesis,
        profile: context.profile,
        engine_genesis,
    })
    .map(Zeroizing::new)
    .map_err(|_| WalletError::Artifact)
}

/// Create or exactly retry the established purpose-bound enrollment. Custody
/// must retain `identity` durably BEFORE calling this function. No identity file
/// is created, read or used as a fallback. This does not activate a wallet.
pub fn prepare_initialization(
    wallet: &Path,
    keyring: &Path,
    seed: &[u8; 32],
    context: &Context,
    engine_genesis: [u8; 32],
    identity: &x25519::Identity,
) -> Result<[u8; 32]> {
    let raw = initialization_bytes(seed, context, engine_genesis)?;
    secret_store::prepare_initial_with_identity(wallet, keyring, &raw, identity)?;
    secret_store::initial_wallet_identity(keyring)
}

// Only the context is projected out of the zeroizing enrollment plaintext.
// The seed remains in that buffer; it is not copied into a general JSON value.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollmentContext {
    schema: String,
    #[serde(rename = "seed")]
    _seed: serde::de::IgnoredAny,
    network: [u8; 32],
    config: [u8; 32],
    genesis: [u8; 32],
    profile: [u8; 32],
    #[serde(rename = "engine_genesis")]
    _engine_genesis: [u8; 32],
}

/// Open existing current financial selection DATA with caller-custodied
/// material. `create_initial` permits only the existing exact initial-selector
/// contract, never replacement of missing current state. `authority` selects
/// the existing enrolled opener; omission cannot bypass its retained marker.
/// The returned head still needs IndexedStore/WalletStore and genuine replay.
pub fn open_joint_head(
    wallet: &Path,
    keyring: &Path,
    context: Context,
    wallet_id: [u8; 32],
    identity: &x25519::Identity,
    create_initial: bool,
    authority: Option<Arc<cec_abci::pndr_publication::Authority>>,
) -> Result<OpenedJointHead> {
    secret_store::private_dir(wallet)?;
    secret_store::private_dir(keyring)?;
    secret_store::separate_locations(wallet, keyring)?;
    let indexed = wallet.join("indexed-objects-v2");
    secret_store::private_dir(&indexed)?;
    let mut refusal = None;
    let result = OpenedJointHead::open_custodied(
        keyring,
        &indexed.join("objects"),
        context,
        wallet_id,
        identity.clone(),
        create_initial,
        authority,
        |selection, material| {
            let result = authenticate_selection(wallet, keyring, selection, material);
            result.map_err(|error| {
                refusal = Some(error);
                cec_abci::joint_head::Error::Corrupt
            })
        },
    );
    match result {
        Ok(head) => Ok(head),
        Err(error) => Err(refusal.unwrap_or_else(|| crate::indexed_store::joint_error(error))),
    }
}

/// Same trusted ciphertext/context authentication shared by successor and
/// prospective history paths; no mode-dependent failure can fall back to disk.
pub(crate) fn authenticate_selection(
    wallet: &Path,
    keyring: &Path,
    selection: &cec_abci::joint_head::OpeningSelection<'_>,
    material: &x25519::Identity,
) -> Result<()> {
    // Compare the retained independent wallet id under the same lease.
    let retained = secret_store::read_private(&keyring.join("llwr-wallet-id"), 32)?;
    if retained.as_slice() != selection.wallet_identity() {
        return Err(WalletError::JournalRollback);
    }
    match selection.private_selection() {
        Err(cec_abci::joint_head::Error::InitializationRequired) => {
            let raw = secret_store::initial_plaintext_with_identity(wallet, material)?;
            let enrolled: EnrollmentContext =
                serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
            let context = selection.expected_context();
            if enrolled.schema != "cec-pndr-offline-fresh-receiver-v1"
                || enrolled.network != context.network
                || enrolled.config != context.config
                || enrolled.genesis != context.genesis
                || enrolled.profile != context.profile
            {
                return Err(WalletError::Network);
            }
        }
        Ok(_) => (),
        Err(e) => return Err(crate::indexed_store::joint_error(e)),
    }
    IndexedStore::authenticate_opening(selection, material)
}

pub fn open_successor_joint_head(
    wallet: &Path,
    keyring: &Path,
    context: Context,
    wallet_id: [u8; 32],
    identity: &x25519::Identity,
    authority: Arc<cec_abci::pndr_publication::Authority>,
    expected_head: [u8; 32],
) -> Result<OpenedJointHead> {
    let indexed = wallet.join("indexed-objects-v2");
    let mut refusal = None;
    let result = OpenedJointHead::open_successor_publication_custodied(
        keyring,
        &indexed.join("objects"),
        context,
        wallet_id,
        identity.clone(),
        authority,
        expected_head,
        |selection, material| {
            authenticate_selection(wallet, keyring, selection, material).map_err(|error| {
                refusal = Some(error);
                cec_abci::joint_head::Error::Corrupt
            })
        },
    );
    result.map_err(|error| refusal.unwrap_or_else(|| crate::indexed_store::joint_error(error)))
}

pub fn open_initial_publication_joint_head(
    wallet: &Path,
    keyring: &Path,
    context: Context,
    wallet_id: [u8; 32],
    identity: &x25519::Identity,
    authority: Arc<cec_abci::pndr_publication::Authority>,
) -> Result<OpenedJointHead> {
    let indexed = wallet.join("indexed-objects-v2");
    let mut refusal = None;
    let result = OpenedJointHead::open_initial_publication_custodied(
        keyring,
        &indexed.join("objects"),
        context,
        wallet_id,
        identity.clone(),
        authority,
        |selection, material| {
            authenticate_selection(wallet, keyring, selection, material).map_err(|error| {
                refusal = Some(error);
                cec_abci::joint_head::Error::Corrupt
            })
        },
    );
    result.map_err(|error| refusal.unwrap_or_else(|| crate::indexed_store::joint_error(error)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;
    use sha2::{Digest, Sha256};
    use std::{
        collections::BTreeMap,
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt, symlink},
        path::PathBuf,
    };

    struct Fixture {
        root: PathBuf,
        wallet: PathBuf,
        keyring: PathBuf,
        indexed: PathBuf,
        identity: x25519::Identity,
        wallet_id: [u8; 32],
        context: Context,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "cec-custody-{}-{}",
                std::process::id(),
                rand_core::RngCore::next_u64(&mut rand_core::OsRng)
            ));
            secret_store::create_private_dir(&root).unwrap();
            let wallet = root.join("wallet");
            let keyring = root.join("keyring");
            let context = Context {
                network: [1; 32],
                config: [2; 32],
                genesis: [3; 32],
                profile: [4; 32],
            };
            let identity = x25519::Identity::generate();
            let wallet_id =
                prepare_initialization(&wallet, &keyring, &[7; 32], &context, [5; 32], &identity)
                    .unwrap();
            let indexed = wallet.join("indexed-objects-v2");
            secret_store::create_private_dir(&indexed).unwrap();
            secret_store::create_private_dir(&indexed.join("objects")).unwrap();
            Self {
                root,
                wallet,
                keyring,
                indexed,
                identity,
                wallet_id,
                context,
            }
        }
        fn open(&self, identity: &x25519::Identity, fresh: bool) -> Result<OpenedJointHead> {
            open_joint_head(
                &self.wallet,
                &self.keyring,
                self.context.clone(),
                self.wallet_id,
                identity,
                fresh,
                None,
            )
        }
        fn stage(&self) {
            let head = self.open(&self.identity, true).unwrap();
            let mut engine = IndexedStore::stage_joint_fresh(&self.indexed, head).unwrap();
            let mut tx = engine.transaction().unwrap();
            tx.put(b"p/custody-row", b"retained row").unwrap();
            tx.set_metadata(b"retained metadata").unwrap();
            assert_eq!(tx.commit().unwrap(), 0);
        }
        // Content hashes and inode identities, never plaintext fixture material.
        fn snapshot(&self) -> BTreeMap<PathBuf, (u64, u32, [u8; 32])> {
            fn visit(root: &Path, path: &Path, out: &mut BTreeMap<PathBuf, (u64, u32, [u8; 32])>) {
                for item in fs::read_dir(path).unwrap() {
                    let path = item.unwrap().path();
                    let meta = fs::symlink_metadata(&path).unwrap();
                    if meta.is_dir() {
                        visit(root, &path, out);
                    } else {
                        let bytes = if meta.file_type().is_symlink() {
                            fs::read_link(&path)
                                .unwrap()
                                .as_os_str()
                                .as_encoded_bytes()
                                .to_vec()
                        } else {
                            fs::read(&path).unwrap()
                        };
                        out.insert(
                            path.strip_prefix(root).unwrap().to_path_buf(),
                            (meta.ino(), meta.mode(), Sha256::digest(bytes).into()),
                        );
                    }
                }
            }
            let mut out = BTreeMap::new();
            visit(&self.root, &self.root, &mut out);
            out
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[test]
    fn supplied_material_stages_and_reopens_real_index_without_plaintext_identity() {
        let fixture = Fixture::new();
        fixture.stage();
        let original = fixture.snapshot();
        let head = fixture.open(&fixture.identity, false).unwrap();
        let selection = head.selected_head_bytes().unwrap();
        assert_eq!(
            head.private_selection(),
            Err(cec_abci::joint_head::Error::InitializationRequired)
        );
        assert_eq!(head.wallet_identity().unwrap(), fixture.wallet_id);
        assert!(matches!(
            fixture.open(&fixture.identity, false),
            Err(WalletError::Busy)
        ));
        let mut engine = IndexedStore::stage_joint_fresh(&fixture.indexed, head).unwrap();
        assert_eq!(
            engine
                .read(b"p/custody-row")
                .unwrap()
                .as_deref()
                .map(|v| v.as_slice()),
            Some(b"retained row".as_slice())
        );
        assert_eq!(engine.metadata().unwrap(), b"retained metadata");
        assert_eq!(
            engine.joint_head().unwrap().selected_head_bytes().unwrap(),
            selection
        );
        // The archive/intent reader uses the same supplied identity, with no file.
        engine
            .joint_head()
            .unwrap()
            .with_identity_reader(|reader| {
                let mut raw = cec_crypto::Zeroizing::new(Vec::new());
                reader.read_to_end(&mut raw).unwrap();
                assert!(raw.as_slice() == fixture.identity.to_string().expose_secret().as_bytes());
                Ok(())
            })
            .unwrap();
        drop(engine);
        let head = fixture.open(&fixture.identity, false).unwrap();
        assert!(matches!(
            crate::wallet_store::WalletStore::open_joint(&fixture.indexed, head),
            Err(WalletError::Artifact)
        ));
        assert!(!fixture.keyring.join("identity.txt").exists());
        assert_eq!(fixture.snapshot(), original);
    }

    #[test]
    fn wrong_material_never_installs_head_or_falls_back_and_exact_retry_is_preserved() {
        let fixture = Fixture::new();
        let wrong = x25519::Identity::generate();
        let original = fixture.snapshot();
        assert!(matches!(
            fixture.open(&wrong, true),
            Err(WalletError::Encryption)
        ));
        assert!(!fixture.keyring.join("current-head").exists());
        assert_eq!(fixture.snapshot(), original);
        assert!(
            prepare_initialization(
                &fixture.wallet,
                &fixture.keyring,
                &[7; 32],
                &fixture.context,
                [5; 32],
                &wrong
            )
            .is_err()
        );
        assert_eq!(fixture.snapshot(), original);
        assert_eq!(
            prepare_initialization(
                &fixture.wallet,
                &fixture.keyring,
                &[7; 32],
                &fixture.context,
                [5; 32],
                &fixture.identity
            )
            .unwrap(),
            fixture.wallet_id
        );
        assert_eq!(fixture.snapshot(), original);
        fixture.stage();
        // A valid disk key cannot rescue the explicitly wrong supplied key.
        let disk = fixture.keyring.join("identity.txt");
        fs::write(
            &disk,
            fixture.identity.to_string().expose_secret().as_bytes(),
        )
        .unwrap();
        fs::set_permissions(&disk, fs::Permissions::from_mode(0o600)).unwrap();
        let before = fixture.snapshot();
        assert!(matches!(
            fixture.open(&wrong, false),
            Err(WalletError::Encryption)
        ));
        assert_eq!(fixture.snapshot(), before);
        drop(fixture.open(&fixture.identity, false).unwrap());
        // Supplied opening also ignores an unusable disk path; it does not read it.
        fs::remove_file(&disk).unwrap();
        symlink("nonexistent-identity", &disk).unwrap();
        let before = fixture.snapshot();
        drop(fixture.open(&fixture.identity, false).unwrap());
        assert_eq!(fixture.snapshot(), before);
    }

    #[test]
    fn context_stage_and_missing_ciphertext_refuse_without_replacement() {
        let fixture = Fixture::new();
        let mut foreign = fixture.context.clone();
        foreign.network[0] ^= 1;
        let before = fixture.snapshot();
        assert!(matches!(
            open_joint_head(
                &fixture.wallet,
                &fixture.keyring,
                foreign,
                fixture.wallet_id,
                &fixture.identity,
                true,
                None
            ),
            Err(WalletError::Network)
        ));
        assert!(
            open_joint_head(
                &fixture.wallet,
                &fixture.keyring,
                fixture.context.clone(),
                [8; 32],
                &fixture.identity,
                true,
                None
            )
            .is_err()
        );
        assert_eq!(fixture.snapshot(), before);
        fixture.stage();
        let stage = fs::read_dir(&fixture.keyring)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("llwr-initialization-stage-")
            })
            .unwrap();
        let bytes = fs::read(&stage).unwrap();
        let mut data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        data["source_selection"][0] = serde_json::json!(99);
        fs::write(&stage, serde_json::to_vec(&data).unwrap()).unwrap();
        let before = fixture.snapshot();
        assert!(matches!(
            fixture.open(&fixture.identity, false),
            Err(WalletError::JournalRollback)
        ));
        assert_eq!(fixture.snapshot(), before);
        fs::write(&stage, &bytes).unwrap();
        let stage_data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let manifest: [u8; 32] =
            serde_json::from_value(stage_data["anchor"]["manifest"].clone()).unwrap();
        let manifest_path = fixture.indexed.join("objects").join(hex::encode(manifest));
        let cipher_bytes = fs::read(&manifest_path).unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut tampered = cipher_bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        fs::write(&manifest_path, tampered).unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o400)).unwrap();
        let before = fixture.snapshot();
        assert!(matches!(
            fixture.open(&fixture.identity, false),
            Err(WalletError::JournalRollback)
        ));
        assert_eq!(fixture.snapshot(), before);
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&manifest_path, cipher_bytes).unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o400)).unwrap();
        let cipher = fixture.wallet.join("enrollment.age");
        let bytes = fs::read(&cipher).unwrap();
        fs::remove_file(&cipher).unwrap();
        let before = fixture.snapshot();
        assert!(fixture.open(&fixture.identity, false).is_err());
        assert!(
            prepare_initialization(
                &fixture.wallet,
                &fixture.keyring,
                &[7; 32],
                &fixture.context,
                [5; 32],
                &fixture.identity
            )
            .is_err()
        );
        assert_eq!(fixture.snapshot(), before);
        fs::write(&cipher, bytes).unwrap();
        fs::set_permissions(&cipher, fs::Permissions::from_mode(0o600)).unwrap();
        drop(fixture.open(&fixture.identity, false).unwrap());
    }
}
