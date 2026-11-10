use super::*;
use std::os::unix::fs::PermissionsExt;
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "cec-import-custody-{}-{}",
            std::process::id(),
            hex::encode(random().unwrap())
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn wallet(&self, id: Id) -> ProtectedSetup {
        ProtectedSetup::create(
            &self.0.join(hex::encode(id)),
            id,
            Protection::Unprotected,
            hash(b"allocate", &[id]),
            [3; 32],
            "private R",
        )
        .unwrap()
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn approval(destination: Id) -> ImportedAccountApproval {
    ImportedAccountApproval {
        request_id: [1; 32],
        destination,
        recipient: [2; 32],
        identity: ImportedIdentity {
            owner: [3; 32],
            network: [4; 32],
            configuration: [5; 32],
            profile: [6; 32],
            genesis: [7; 32],
        },
        origin: ImportedOrigin::Spending,
        authority_digest: [8; 32],
    }
}
#[test]
fn imported_record_closed_codec_and_identity_bindings() {
    let scope = Scope {
        wallet_id: [9; 32],
        root_ref: [10; 32],
    };
    let a = approval([11; 32]);
    let record = StoredImport {
        command: ImportCommand {
            scope,
            request_id: a.request_id,
            expected_generation: 1,
            metadata: metadata(scope, &a),
            approval_digest: a.digest([12; 32]),
        },
        minimum_required_until: 43,
        material: Zeroizing::new(b"codec-only, deliberately not valid authority".to_vec()),
    };
    let raw = encode_record(&record).unwrap();
    let parsed = decode_record(&raw).unwrap();
    assert!(parsed.command == record.command);
    assert_eq!(parsed.minimum_required_until, 43);
    assert_eq!(parsed.material.as_slice(), record.material.as_slice());
    let mut trailing = raw.to_vec();
    trailing.push(0);
    assert!(decode_record(&trailing).is_err());
    assert!(decode_record(&raw[..raw.len() - 1]).is_err());
    let mut changed = record.command.clone();
    changed.metadata.identity.genesis = [13; 32];
    assert!(check_metadata(&changed).is_err());
    changed = record.command.clone();
    changed.metadata.origin = ImportedOrigin::Viewing;
    assert!(check_metadata(&changed).is_err());
}
#[test]
fn destination_receiver_and_private_allocations_survive_ordinary_reopen() {
    let scratch = Scratch::new();
    let mut wallet = scratch.wallet([20; 32]);
    let (private_owner, original) = wallet
        .allocate_private_initial(Credential::Unprotected)
        .unwrap();
    let data = wallet.load().unwrap();
    let root_digest: Id = Sha256::digest(data.root).into();
    let generation = wallet
        .import_catalog(&data)
        .unwrap()
        .identity()
        .unwrap()
        .generation;
    drop(data);
    let recipient = wallet.import_recipient(Credential::Unprotected).unwrap();
    let imports = wallet.import_root();
    assert!(entries(&imports).unwrap().is_empty()); // No recipient/key sidecar.
    let destination = wallet.import_destination().unwrap();
    let directory = wallet.directory.clone();
    drop(wallet);
    let mut wallet = ProtectedSetup::open(&directory, [20; 32], Credential::Unprotected).unwrap();
    let (same_owner, same_receipt) = wallet
        .allocate_private_initial(Credential::Unprotected)
        .unwrap();
    assert_eq!(same_owner, private_owner);
    assert!(same_receipt == original);
    assert_eq!(
        wallet
            .import_recipient(Credential::Unprotected)
            .unwrap()
            .to_string(),
        recipient.to_string()
    );
    assert_eq!(wallet.import_destination().unwrap(), destination);
    let data = wallet.load().unwrap();
    assert_eq!(<Id>::from(Sha256::digest(data.root)), root_digest);
    assert_eq!(
        wallet
            .import_catalog(&data)
            .unwrap()
            .identity()
            .unwrap()
            .generation,
        generation
    );
    drop(data);
    let (q, q_receipt) = wallet
        .allocate_private_sibling(Credential::Unprotected, [21; 32], [3; 32], "private Q")
        .unwrap();
    assert_ne!(q, private_owner);
    assert!(
        wallet
            .allocate_private_sibling(Credential::Unprotected, [21; 32], [3; 32], "private Q")
            .unwrap()
            .1
            == q_receipt
    );
    // Absence/corruption of established receiving custody cannot generate a
    // replacement key, even when this wallet has no import receipt yet.
    fs::remove_dir(&imports).unwrap();
    assert!(wallet.import_recipient(Credential::Unprotected).is_err());
    assert!(!imports.exists());
}
#[test]
fn protected_material_refuses_foreign_destination_and_changed_origin() {
    let scratch = Scratch::new();
    let mut a = scratch.wallet([30; 32]);
    let mut b = scratch.wallet([31; 32]);
    let owner_a = a
        .allocate_private_initial(Credential::Unprotected)
        .unwrap()
        .0;
    b.allocate_private_initial(Credential::Unprotected).unwrap();
    a.import_recipient(Credential::Unprotected).unwrap();
    b.import_recipient(Credential::Unprotected).unwrap();
    let data_a = a.load().unwrap();
    let data_b = b.load().unwrap();
    let approved = approval(a.import_destination().unwrap());
    let m = metadata(data_a.allocation.scope, &approved);
    let key = a.material_key(&data_a, &m).unwrap();
    let path = a.material_path(&m);
    let ciphertext = key
        .seal(
            &path,
            crate::protected_records::RecordPurpose::Authority,
            b"codec-only",
            64,
        )
        .unwrap();
    assert!(
        b.material_key(&data_b, &m)
            .unwrap()
            .open(
                &b.material_path(&m),
                crate::protected_records::RecordPurpose::Authority,
                &ciphertext,
                64
            )
            .is_err()
    );
    let mut other = m.clone();
    other.origin = ImportedOrigin::Viewing;
    assert!(
        a.material_key(&data_a, &other)
            .unwrap()
            .open(
                &path,
                crate::protected_records::RecordPurpose::Authority,
                &ciphertext,
                64
            )
            .is_err()
    );
    assert!(
        a.refuse_derived_collision(
            &data_a,
            &a.import_catalog(&data_a).unwrap(),
            ImportedIdentity {
                owner: owner_a,
                ..approved.identity
            }
        )
        .is_err()
    );
}
