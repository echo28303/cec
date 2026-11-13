use super::*;
use cec_wallet_catalog::{Action, Command as CatalogCommand, Scope};
use cec_wallet_keys::{DerivationVersion, Purpose};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    process::Command,
};

fn temp() -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "cec-w03-recovery-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
    p
}
fn path(index: u32) -> DerivationPath {
    DerivationPath {
        version: DerivationVersion::DevV1,
        network_namespace: [0x41; 32],
        account_index: index,
        purpose: Purpose::FinancialSeed,
    }
}
fn synthetic() -> wire::Payload {
    wire::Payload {
        root: Zeroizing::new([0x51; 32]),
        key: Zeroizing::new([0x52; 32]),
        catalog: Expectation {
            scope: Scope {
                wallet_id: [0x11; 32],
                root_ref: [0x12; 32],
            },
            generation: 7,
            digest: [0x13; 32],
        },
        recipient: [0x14; 32],
        checkpoint: Zeroizing::new(b"SYNTHETIC-CHECKPOINT-NOT-AUTHENTIC".to_vec()),
        factors: vec![wire::Factor {
            path: path(0),
            association: [0x61; 32],
            kit: Zeroizing::new(b"SYNTHETIC-KIT-NOT-RECOVERY-AUTHORITY".to_vec()),
            card: Zeroizing::new(b"SYNTHETIC-CARD-NOT-TRUST".to_vec()),
        }],
    }
}
fn cipher(raw: &[u8], identity: &Identity) -> Vec<u8> {
    let mut c = OUTER.to_vec();
    c.extend(age::encrypt(&identity.to_public(), raw).unwrap());
    c
}

#[test]
fn framing_bounds_canonical_order_and_independent_interoperability() {
    let p = synthetic();
    let raw = wire::encode(&p).unwrap();
    assert_eq!(
        wire::encode(&wire::decode(&raw).unwrap())
            .unwrap()
            .as_slice(),
        raw.as_slice()
    );
    for n in [0, 9, 50, raw.len() - 1] {
        assert!(wire::decode(&raw[..n]).is_err());
    }
    let mut b = raw.to_vec();
    b.push(0);
    assert!(wire::decode(&b).is_err());
    b = raw.to_vec();
    b[9] = 2;
    assert!(wire::decode(&b).is_err());
    b = raw.to_vec();
    b[0] ^= 1;
    assert!(wire::decode(&b).is_err());
    // First nested length follows 10+32+64+8+32+32+32 = 210 bytes.
    for n in [
        0,
        u32::MAX,
        cec_wallet_catalog::MAX_CHECKPOINT_CIPHERTEXT_BYTES as u32 + 1,
    ] {
        b = raw.to_vec();
        b[210..214].copy_from_slice(&n.to_be_bytes());
        assert!(wire::decode(&b).is_err());
    }
    let count = 214 + p.checkpoint.len();
    for n in [0u16, 17, u16::MAX] {
        b = raw.to_vec();
        b[count..count + 2].copy_from_slice(&n.to_be_bytes());
        assert!(wire::decode(&b).is_err());
    }
    let start = count + 2;
    for off in [start, start + 38] {
        b = raw.to_vec();
        b[off..off + 2].copy_from_slice(&2u16.to_be_bytes());
        assert!(wire::decode(&b).is_err());
    }
    b = raw.to_vec();
    b[start + 72..start + 76].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(wire::decode(&b).is_err());
    let mut p = synthetic();
    p.factors.push(wire::Factor {
        path: path(0),
        association: [1; 32],
        kit: Zeroizing::new(vec![1]),
        card: Zeroizing::new(vec![2]),
    });
    assert!(wire::encode(&p).is_err());
    p.factors[0].path = path(1);
    assert!(wire::encode(&p).is_err());
    let dir = temp();
    let rust = dir.join("rust-synthetic");
    files::publish_new(&rust, &raw).unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/recovery_package_reference.py");
    assert!(
        Command::new("python3")
            .args([
                script.as_os_str(),
                std::ffi::OsStr::new("--check"),
                rust.as_os_str()
            ])
            .status()
            .unwrap()
            .success()
    );
    let independent = dir.join("independent-synthetic");
    assert!(
        Command::new("python3")
            .args([
                script.as_os_str(),
                std::ffi::OsStr::new("--write-vector"),
                independent.as_os_str()
            ])
            .status()
            .unwrap()
            .success()
    );
    let b = fs::read(independent).unwrap();
    let decoded = wire::decode(&b).unwrap();
    assert_eq!(*decoded.root, [0x51; 32]);
    assert_eq!(*decoded.key, [0x52; 32]);
    assert_eq!(wire::encode(&decoded).unwrap().as_slice(), b);
    // This tests framing only: synthetic checkpoint/kit bytes never validate.
    assert!(
        ImportedSnapshot::from_bytes(
            &decoded.checkpoint,
            &StorageKey::from_bytes(*decoded.key),
            decoded.catalog.scope,
            None
        )
        .is_err()
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn protection_requires_complete_authenticated_eof_and_intended_recipient() {
    let id = Identity::generate();
    let raw = wire::encode(&synthetic()).unwrap();
    let encrypted = cipher(&raw, &id);
    assert_eq!(decrypt(&encrypted, &id).unwrap().as_slice(), raw.as_slice());
    assert!(decrypt(&encrypted, &Identity::generate()).is_err());
    for n in [0, 8, encrypted.len() - 1, encrypted.len() - 16] {
        assert!(decrypt(&encrypted[..n], &id).is_err());
    }
    for at in [0, 8, encrypted.len() - 1] {
        let mut b = encrypted.clone();
        b[at] ^= 1;
        assert!(decrypt(&b, &id).is_err());
    }
    let mut b = encrypted.clone();
    b.push(0);
    assert!(decrypt(&b, &id).is_err());
    assert_ne!(
        recipient_commitment(&id.to_public()),
        recipient_commitment(&Identity::generate().to_public())
    );
    let mut b = raw.to_vec();
    b.push(0);
    assert!(wire::decode(&decrypt(&cipher(&b, &id), &id).unwrap()).is_err());
}

#[test]
fn private_publication_refuses_symlinks_substitution_and_overwrite() {
    let dir = temp();
    let p = dir.join("package");
    files::publish_new(&p, b"first").unwrap();
    assert!(files::publish_new(&p, b"second").is_err());
    assert_eq!(files::read(&p, 5).unwrap().as_slice(), b"first");
    assert!(files::read(&p, 4).is_err());
    assert!(files::resync(&p, b"other").is_err());
    files::resync(&p, b"first").unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    assert!(files::exists(&link).is_err());
    assert!(files::read(&link, 9).is_err());
    let parent_link = dir.join("parent-link");
    std::os::unix::fs::symlink(&dir, &parent_link).unwrap();
    assert!(files::publish_new(&parent_link.join("x"), b"x").is_err());
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(files::read(&p, 9).is_err());
    fs::remove_dir_all(dir).unwrap();
}

pub(super) fn after_publication() {
    if let Some(marker) = std::env::var_os("CEC_W03_S06_STOP_AFTER_PUBLICATION") {
        files::publish_new(
            Path::new(&marker),
            b"published; saved coverage not returned",
        )
        .unwrap();
        unsafe { libc::raise(libc::SIGSTOP) };
    }
}

fn command(scope: Scope, generation: u64, id: u8, action: Action) -> CatalogCommand {
    CatalogCommand {
        scope,
        expected_generation: generation,
        request_id: [id; 32],
        action,
    }
}
#[test]
fn disposable_catalog_coverage_distinguishes_metadata_factors_and_later_accounts() {
    let dir = temp();
    let scope = Scope {
        wallet_id: [1; 32],
        root_ref: [2; 32],
    };
    let mut catalog =
        Catalog::create_new(&dir.join("catalog"), StorageKey::from_bytes([3; 32]), scope).unwrap();
    let receipt = catalog
        .execute(&command(
            scope,
            0,
            1,
            Action::Allocate {
                version: DerivationVersion::DevV1,
                namespace: [0x41; 32],
                label: "initial".into(),
            },
        ))
        .unwrap();
    let checkpoint = dir.join("checkpoint");
    catalog.checkpoint(&checkpoint).unwrap();
    let snapshot =
        ImportedSnapshot::read(&checkpoint, &StorageKey::from_bytes([3; 32]), scope, None).unwrap();
    let trust = KitTrust {
        original: [1; 160],
        receive_root: [2; 32],
        change_root: [3; 32],
        required_until: 4,
        transport: TransportMode::Off,
    };
    let mut expected = AccountExpectation {
        allocation: receipt,
        account: catalog.accounts().unwrap()[0].clone(),
        expected: ExpectedKitAccount {
            owner: [4; 32],
            network: [5; 32],
            config: [6; 32],
            profile: [7; 32],
            genesis: [8; 32],
            association: [9; 32],
        },
        trust: trust.clone(),
        kit_digest: [10; 32],
        card_digest: [11; 32],
    };
    // Coverage projection unit fixture, not a genuine imported recovery package.
    let package = ValidatedRecoveryPackage {
        _raw: Zeroizing::new(vec![]),
        snapshot,
        preview: RecoveryPreview {
            personal: None,
            current: None,
            content_digest: [12; 32],
            recipient_commitment: [13; 32],
            catalog: catalog.identity().unwrap(),
            known_uncovered: vec![],
            accounts: vec![FactorSummary {
                path: path(0),
                owner: [4; 32],
                native_context: [[5; 32], [6; 32], [7; 32], [8; 32]],
                trust,
                association: [9; 32],
                kit_digest: [10; 32],
                card_digest: [11; 32],
                original_roles: vec![],
                included_material: vec![],
                excluded_audit_dependencies: vec![],
            }],
        },
    };
    assert!(
        package
            .coverage_against(&catalog, &[expected.clone()])
            .unwrap()
            .uncovered
            .is_empty()
    );
    catalog
        .execute(&command(
            scope,
            1,
            2,
            Action::Rename {
                path: path(0),
                label: "new label".into(),
            },
        ))
        .unwrap();
    expected.account = catalog.accounts().unwrap()[0].clone();
    let c = package
        .coverage_against(&catalog, &[expected.clone()])
        .unwrap();
    assert!(!c.metadata_matches && c.uncovered.is_empty());
    let mut changed = expected.clone();
    changed.kit_digest[0] ^= 1;
    assert_eq!(
        package
            .coverage_against(&catalog, &[changed])
            .unwrap()
            .uncovered
            .len(),
        1
    );
    changed = expected.clone();
    changed.expected.network[0] ^= 1;
    assert_eq!(
        package
            .coverage_against(&catalog, &[changed])
            .unwrap()
            .uncovered
            .len(),
        1
    );
    catalog
        .execute(&command(
            scope,
            2,
            3,
            Action::DeclareDependencies {
                path: path(0),
                dependencies: vec![Dependency {
                    role: DependencyRole::Recovery,
                    opaque_id: [20; 32],
                    version: 2,
                }],
            },
        ))
        .unwrap();
    expected.account = catalog.accounts().unwrap()[0].clone();
    assert_eq!(
        package
            .coverage_against(&catalog, &[expected.clone()])
            .unwrap()
            .uncovered
            .len(),
        1
    );
    catalog
        .execute(&command(
            scope,
            3,
            4,
            Action::Allocate {
                version: DerivationVersion::DevV1,
                namespace: [0x41; 32],
                label: "later".into(),
            },
        ))
        .unwrap();
    assert_eq!(
        package
            .coverage_against(&catalog, &[expected])
            .unwrap()
            .uncovered
            .len(),
        2
    );
    assert_eq!(package.later_account_count(), None);
    assert_eq!(package.catalog().accounts().len(), 1);
    drop(catalog);
    fs::remove_dir_all(dir).unwrap();
}

// Synthetic framing/trust-record fixtures only. These do not claim a valid
// original spending/viewing import or a recoverable financial account.
fn current_synthetic() -> wire::CurrentPayload {
    use cec_wallet_catalog::{
        ImportCommand, ImportMetadata, ImportReceipt, ImportedIdentity, ImportedOrigin,
    };
    let mut derived = synthetic();
    derived.factors.clear();
    let receipt = ImportReceipt {
        command: ImportCommand {
            scope: derived.catalog.scope,
            request_id: [0x71; 32],
            expected_generation: 6,
            metadata: ImportMetadata {
                identity: ImportedIdentity {
                    owner: [0x72; 32],
                    network: [0x73; 32],
                    configuration: [0x74; 32],
                    profile: [0x75; 32],
                    genesis: [0x76; 32],
                },
                origin: ImportedOrigin::Spending,
                authority_digest: [0x77; 32],
                scope_digest: [0x78; 32],
                material_id: [0x79; 32],
                coverage_digest: [0x7a; 32],
            },
            approval_digest: [0x7b; 32],
        },
        generation: 7,
    };
    wire::CurrentPayload {
        personal: crate::personal_records::PersonalSnapshot::empty(derived.catalog.scope).unwrap(),
        derived,
        imports: vec![wire::ImportedFactor {
            receipt,
            minimum_required_until: 17,
            material: Zeroizing::new(b"SYNTHETIC-IMPORTED-AUTHORITY-NOT-VALID".to_vec()),
        }],
    }
}
fn current_intended(p: &wire::CurrentPayload) -> IntendedCapture {
    IntendedCapture {
        personal: Some(PersonalCaptureSummary::capture(
            p.derived.catalog.scope,
            &p.personal,
        )),
        catalog: p.derived.catalog.clone(),
        accounts: vec![],
        current: Some(CurrentInventoryExpectation {
            root_binding: root_capture_binding(&p.derived.root, &p.derived.key, &p.derived.catalog),
            imports: p
                .imports
                .iter()
                .map(|i| ImportedExpectation {
                    receipt: i.receipt.clone(),
                    minimum_required_until: i.minimum_required_until,
                })
                .collect(),
        }),
    }
}
#[test]
fn s06_current_framing_has_explicit_zero_derived_factor_dispatch() {
    let mut p = current_synthetic();
    assert!(wire::encode_portable(&p.derived).is_err());
    let raw = wire::encode_current(&p).unwrap();
    assert!(wire::decode_portable(&raw).is_err());
    assert!(wire::decode(&raw).is_err());
    let decoded = wire::decode_current(&raw).unwrap();
    assert!(decoded.derived.factors.is_empty());
    assert!(decoded.imports[0].receipt == p.imports[0].receipt);
    assert_eq!(
        wire::encode_current(&decoded).unwrap().as_slice(),
        raw.as_slice()
    );
    assert_eq!(wire::portable_context(&raw).unwrap(), p.derived.recipient);
    for n in [0, 9, 214, raw.len() - 1] {
        assert!(wire::decode_current(&raw[..n]).is_err());
    }
    let mut malformed = raw.to_vec();
    malformed.push(0);
    assert!(wire::decode_current(&malformed).is_err());
    malformed = raw.to_vec();
    malformed[9] = 2;
    assert!(wire::portable_context(&malformed).is_err());
    // A duplicated identity cannot gain authority by changing its origin tag.
    let mut duplicate = wire::decode_current(&raw).unwrap().imports.remove(0);
    duplicate.receipt.command.metadata.origin = cec_wallet_catalog::ImportedOrigin::Viewing;
    p.imports.push(duplicate);
    assert!(wire::encode_current(&p).is_err());
    p.imports.clear();
    assert!(wire::encode_current(&p).is_err());
}
#[test]
fn s06_import_or_rootref_alone_never_authenticates_current_root() {
    let mut p = current_synthetic();
    let intended = current_intended(&p);
    let independent = intended.current.as_ref().unwrap();
    check_current_root(&p, independent).unwrap();
    p.derived.root[0] ^= 1;
    // The exact same Catalog/RootRef and imported factors still cannot replace B.
    assert!(check_current_root(&p, independent).is_err());
    p.derived.root[0] ^= 1;
    p.derived.key[0] ^= 1;
    assert!(check_current_root(&p, independent).is_err());
    p.derived.key[0] ^= 1;
    p.derived.catalog.generation += 1;
    assert!(check_current_root(&p, independent).is_err());
    p.derived.catalog.generation -= 1;
    let mut no_root_custody = independent.clone();
    no_root_custody.root_binding = [0; 32];
    assert!(check_current_root(&p, &no_root_custody).is_err());
}
#[test]
fn s06_current_intended_and_approval_records_preserve_exact_imports() {
    let p = current_synthetic();
    let intended = current_intended(&p);
    let encoded = serde_json::to_vec(&records::IntendedRecord::new(&intended)).unwrap();
    let decoded: records::IntendedRecord = serde_json::from_slice(&encoded).unwrap();
    let decoded = decoded.intended().unwrap();
    assert!(decoded.accounts.is_empty() && decoded.current == intended.current);
    let mut schema_one: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    schema_one["schema"] = serde_json::json!(1);
    assert!(
        serde_json::from_value::<records::IntendedRecord>(schema_one)
            .unwrap()
            .intended()
            .is_err()
    );
    let preview = RecoveryPreview {
        personal: intended.personal.clone(),
        content_digest: digest(&wire::encode_current(&p).unwrap()),
        recipient_commitment: p.derived.recipient,
        catalog: intended.catalog.clone(),
        accounts: vec![],
        known_uncovered: vec![path(0)],
        current: Some(CurrentInventorySummary {
            root_binding: intended.current.as_ref().unwrap().root_binding,
            imports: intended.current.as_ref().unwrap().imports.clone(),
            known_uncovered_imports: vec![],
        }),
    };
    let encoded = serde_json::to_vec(&records::ApprovalRecord::new(&preview)).unwrap();
    let decoded: records::ApprovalRecord = serde_json::from_slice(&encoded).unwrap();
    assert!(decoded.approval().unwrap() == preview);
    let mut old = intended.clone();
    old.current = None;
    assert!(records::IntendedRecord::new(&old).intended().is_err());
}

#[test]
fn s02_current_full_wallet_requires_scoped_snapshot_and_refuses_v2() {
    let p = current_synthetic();
    let raw = wire::encode_current(&p).unwrap();
    assert_eq!(&raw[..10], b"CECW05RB\x00\x03");
    let decoded = wire::decode_current(&raw).unwrap();
    assert!(decoded.personal == p.personal);
    assert_eq!(decoded.personal.commitment(), p.personal.commitment());

    let mut old_version = raw.to_vec();
    old_version[9] = 2;
    assert!(wire::decode_current(&old_version).is_err());
    assert!(wire::portable_context(&old_version).is_err());
    let mut wrong_scope = current_synthetic();
    wrong_scope.derived.catalog.scope.wallet_id[0] ^= 1;
    assert!(wire::encode_current(&wrong_scope).is_err());

    // Framing and independent trust records distinguish an authenticated empty
    // snapshot from absent metadata. No financial validity is claimed here.
    let intended = current_intended(&p);
    let mut absent = serde_json::to_value(records::IntendedRecord::new(&intended)).unwrap();
    absent.as_object_mut().unwrap().remove("personal");
    assert!(
        serde_json::from_value::<records::IntendedRecord>(absent)
            .unwrap()
            .intended()
            .is_err()
    );
    let mut old_record = serde_json::to_value(records::IntendedRecord::new(&intended)).unwrap();
    old_record["schema"] = serde_json::json!(2);
    assert!(
        serde_json::from_value::<records::IntendedRecord>(old_record)
            .unwrap()
            .intended()
            .is_err()
    );
    let mut old_personal = intended.clone();
    old_personal.personal.as_mut().unwrap().snapshot.version = 1;
    assert!(
        records::IntendedRecord::new(&old_personal)
            .intended()
            .is_err()
    );
    let mut foreign = intended.clone();
    foreign.personal.as_mut().unwrap().scope.wallet_id[0] ^= 1;
    assert!(records::IntendedRecord::new(&foreign).intended().is_err());
}

#[test]
fn s02_current_own_only_composition_keeps_factors_and_empty_snapshot() {
    let mut p = current_synthetic();
    p.derived = synthetic();
    p.imports.clear();
    let raw = wire::encode_current(&p).unwrap();
    let decoded = wire::decode_current(&raw).unwrap();
    assert!(decoded.imports.is_empty());
    assert_eq!(decoded.derived.factors.len(), p.derived.factors.len());
    assert!(decoded.personal == p.personal);
    assert_eq!(
        wire::encode_current(&decoded).unwrap().as_slice(),
        raw.as_slice()
    );
    let mut no_metadata = raw.to_vec();
    let snapshot_bytes = p.personal.canonical_bytes().unwrap();
    no_metadata.truncate(no_metadata.len() - snapshot_bytes.len() - 4);
    assert!(wire::decode_current(&no_metadata).is_err());
}

#[test]
fn s02_personal_account_references_require_checkpoint_receipts_even_after_delete() {
    use crate::personal_records::{
        PersonalAccount, PersonalMutation, PersonalSnapshot, PersonalValue,
    };
    let dir = temp();
    let mut framing = current_synthetic();
    let scope = framing.derived.catalog.scope;
    let mut catalog =
        Catalog::create_new(&dir.join("catalog"), StorageKey::from_bytes([3; 32]), scope).unwrap();
    let mut command = framing.imports.remove(0).receipt.command;
    command.expected_generation = 0;
    let receipt = catalog.execute_import(&command).unwrap();
    let checkpoint = catalog.capture_checkpoint_bytes().unwrap();
    let catalog =
        ImportedSnapshot::from_bytes(&checkpoint, &StorageKey::from_bytes([3; 32]), scope, None)
            .unwrap();
    let intended = IntendedCapture {
        catalog: catalog.identity().unwrap(),
        accounts: vec![],
        current: None,
        personal: None,
    };
    let mutation = PersonalMutation {
        request_id: [31; 32],
        record_id: [32; 32],
        expected_parent: None,
        value: Some(PersonalValue::Note {
            account: Some(PersonalAccount::Imported {
                receipt: receipt.clone(),
            }),
            text: "private context fixture".into(),
            categories: vec![],
        }),
    };
    let valid = PersonalSnapshot::empty(scope)
        .unwrap()
        .successor(&mutation)
        .unwrap();
    validate_personal_contexts(&valid, &catalog, &[1; 32], &intended).unwrap();
    let mut foreign = receipt;
    foreign.command.metadata.identity.genesis[0] ^= 1;
    let forged = PersonalSnapshot::empty(scope)
        .unwrap()
        .successor(&PersonalMutation {
            value: Some(PersonalValue::Note {
                account: Some(PersonalAccount::Imported { receipt: foreign }),
                text: "private forged context".into(),
                categories: vec![],
            }),
            ..mutation
        })
        .unwrap();
    assert!(validate_personal_contexts(&forged, &catalog, &[1; 32], &intended).is_err());
    let deleted = forged
        .successor(&PersonalMutation {
            request_id: [33; 32],
            record_id: [32; 32],
            expected_parent: Some(forged.records()[0].revision),
            value: None,
        })
        .unwrap();
    assert!(deleted.records()[0].value.is_none());
    assert!(validate_personal_contexts(&deleted, &catalog, &[1; 32], &intended).is_err());
    fs::remove_dir_all(dir).unwrap();
}
