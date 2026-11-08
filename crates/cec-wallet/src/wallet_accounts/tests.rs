use super::*;
use cec_wallet_catalog::{
    FullRecoveryStatus, IndependentMaterialStatus, KnownCoverage, MetadataFreshness, StorageKey,
};
use cec_wallet_keys::DerivationVersion;
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

const ROOT: [u8; 32] = *b"W03-S03-ROOT-SENTINEL-PRIVATE!!!";
const KEY: [u8; 32] = *b"W03-S03-CATALOG-INDEPENDENT-KEY!";
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        use rand_core::RngCore;
        let mut nonce = [0; 16];
        rand_core::OsRng.try_fill_bytes(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!("cec-w03-s03-{}", hex::encode(nonce)));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
    fn catalog(&self) -> Catalog {
        Catalog::create_new(
            &self.0.join("catalog"),
            StorageKey::from_bytes(KEY),
            scope(),
        )
        .unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}
fn scope() -> Scope {
    Scope {
        wallet_id: [0x71; 32],
        root_ref: [0x72; 32],
    }
}
fn command(c: &Catalog, request_id: Id, action: Action) -> Command {
    Command {
        scope: scope(),
        request_id,
        expected_generation: c.identity().unwrap().generation,
        action,
    }
}
fn allocate(c: &mut Catalog, id: u8, namespace: u8) -> Receipt {
    c.execute(&command(
        c,
        [id; 32],
        Action::Allocate {
            version: DerivationVersion::DevV1,
            namespace: [namespace; 32],
            label: "private synthetic account".into(),
        },
    ))
    .unwrap()
}
fn selected(c: &Catalog, receipt: &Receipt) -> AllocatedAccount {
    AllocatedAccount::authenticate(
        c,
        &RootSecret::from_bytes(ROOT),
        scope(),
        receipt,
        receipt.path,
    )
    .unwrap()
}
fn binding() -> AccountBinding {
    AccountBinding {
        backend: BackendReference {
            opaque_id: [0xa1; 32],
            version: 1,
            genesis: [0xa2; 32],
            configuration: [0xa3; 32],
            profile: [0xa4; 32],
        },
        context: AccountContext {
            network: [0xa5; 32],
            genesis: [0xa2; 32],
            configuration: [0xa3; 32],
            profile: [0xa4; 32],
        },
    }
}

#[test]
fn authenticate_original_allocation_and_preserve_identity_after_metadata_changes() {
    let t = Temp::new();
    let mut c = t.catalog();
    let a = allocate(&mut c, 1, 1);
    let b = allocate(&mut c, 2, 1);
    let other = allocate(&mut c, 3, 2);
    let aa = selected(&c, &a);
    let bb = selected(&c, &b);
    let cc = selected(&c, &other);
    assert_ne!(aa.owner().unwrap(), bb.owner().unwrap());
    assert_ne!(aa.owner().unwrap(), cc.owner().unwrap());
    assert_ne!(aa.leaf.borrow_for_nam(), bb.leaf.borrow_for_nam());
    assert_eq!(
        aa.owner().unwrap(),
        crate::nam_owner_from_seed(
            RootSecret::from_bytes(ROOT)
                .derive_nam_account_seed(a.path)
                .borrow_for_nam()
        )
        .unwrap()
    );
    c.execute(&command(
        &c,
        [4; 32],
        Action::Rename {
            path: a.path,
            label: "renamed".into(),
        },
    ))
    .unwrap();
    c.execute(&command(
        &c,
        [5; 32],
        Action::SetArchived {
            path: a.path,
            archived: true,
        },
    ))
    .unwrap();
    let before = c.identity().unwrap();
    assert_eq!(selected(&c, &a).owner().unwrap(), aa.owner().unwrap());
    assert!(c.identity().unwrap() == before);
    assert!(aa.account(&c).unwrap().archived);
    let mut forged = a.clone();
    forged.path = b.path;
    assert!(
        AllocatedAccount::authenticate(&c, &RootSecret::from_bytes(ROOT), scope(), &forged, b.path)
            .is_err()
    );
    forged = a.clone();
    forged.command.expected_generation += 1;
    assert!(
        AllocatedAccount::authenticate(&c, &RootSecret::from_bytes(ROOT), scope(), &forged, a.path)
            .is_err()
    );
    let rename = c.lookup_request([4; 32]).unwrap().unwrap();
    assert!(
        AllocatedAccount::authenticate(&c, &RootSecret::from_bytes(ROOT), scope(), rename, a.path)
            .is_err()
    );
    assert!(
        AllocatedAccount::authenticate(
            &c,
            &RootSecret::from_bytes(ROOT),
            Scope {
                root_ref: [0; 32],
                ..scope()
            },
            &a,
            a.path
        )
        .is_err()
    );
    assert!(
        AllocatedAccount::authenticate(&c, &RootSecret::from_bytes(ROOT), scope(), &a, other.path)
            .is_err()
    );
    let foreign = Temp::new();
    let foreign_catalog = foreign.catalog();
    assert!(
        AllocatedAccount::authenticate(
            &foreign_catalog,
            &RootSecret::from_bytes(ROOT),
            scope(),
            &a,
            a.path
        )
        .is_err()
    );
}

#[test]
fn immutable_binding_distinguishes_account_backend_context_setup_and_destination() {
    let t = Temp::new();
    let mut c = t.catalog();
    let a = allocate(&mut c, 1, 1);
    let b = allocate(&mut c, 2, 1);
    let aa = selected(&c, &a);
    let bb = selected(&c, &b);
    let mut bound = binding();
    let mut request = setup::CreateWallet {
        command_id: [1; 16],
        directory: t.0.join("owner"),
        transport: crate::pndr_recovery_kit::TransportMode::Off,
    };
    let original = aa.association(&bound, &request).unwrap();
    assert_ne!(original, bb.association(&bound, &request).unwrap());
    bound.backend.opaque_id = [9; 32];
    assert_ne!(original, aa.association(&bound, &request).unwrap());
    bound = binding();
    bound.context.network = [9; 32];
    assert_ne!(original, aa.association(&bound, &request).unwrap());
    bound = binding();
    request.command_id = [2; 16];
    assert_ne!(original, aa.association(&bound, &request).unwrap());
    request.command_id = [1; 16];
    request.directory = t.0.join("other");
    assert_ne!(original, aa.association(&bound, &request).unwrap());
    request.directory = t.0.join("owner");
    let wrong_root = AllocatedAccount::authenticate(
        &c,
        &RootSecret::from_bytes([0xff; 32]),
        scope(),
        &a,
        a.path,
    )
    .unwrap();
    assert_ne!(original, wrong_root.association(&bound, &request).unwrap());
    c.execute(&command(
        &c,
        [3; 32],
        Action::Rename {
            path: a.path,
            label: "later".into(),
        },
    ))
    .unwrap();
    assert_eq!(
        original,
        selected(&c, &a).association(&bound, &request).unwrap()
    );
    // First-use RootRef is deliberately not a public root fingerprint; the
    // retained setup binding/byte check owns wrong-root refusal on reentry.
    request.command_id = [0; 16];
    assert!(aa.association(&bound, &request).is_err());
}

#[test]
fn exact_followups_survive_reopen_and_preserve_unrelated_declarations_and_coverage() {
    let t = Temp::new();
    let mut c = t.catalog();
    let a = allocate(&mut c, 1, 1);
    let account = selected(&c, &a);
    let unrelated = Dependency {
        role: DependencyRole::Audit,
        opaque_id: [0x66; 32],
        version: 7,
    };
    c.execute(&command(
        &c,
        [2; 32],
        Action::DeclareDependencies {
            path: a.path,
            dependencies: vec![unrelated.clone()],
        },
    ))
    .unwrap();
    c.checkpoint(&t.0.join("before.enc")).unwrap();
    let association = [0x91; 32];
    let bound = binding();
    account
        .declare_backend(&mut c, &bound, association)
        .unwrap();
    let delivery = Dependency {
        role: DependencyRole::Delivery,
        opaque_id: [0x92; 32],
        version: 1,
    };
    account
        .declare_dependencies(&mut c, association, vec![delivery.clone()])
        .unwrap();
    let original = c
        .lookup_request(followup_id(association, b"identity-dependencies"))
        .unwrap()
        .unwrap()
        .clone();
    c.execute(&command(
        &c,
        [3; 32],
        Action::SetArchived {
            path: a.path,
            archived: true,
        },
    ))
    .unwrap();
    drop(c);
    let mut c = Catalog::open(
        &t.0.join("catalog"),
        StorageKey::from_bytes(KEY),
        scope(),
        None,
    )
    .unwrap();
    let before = c.identity().unwrap();
    account
        .declare_backend(&mut c, &bound, association)
        .unwrap();
    account
        .declare_dependencies(&mut c, association, vec![delivery.clone()])
        .unwrap();
    assert!(c.identity().unwrap() == before);
    assert!(c.lookup_request(original.command.request_id).unwrap() == Some(&original));
    assert!(account.account(&c).unwrap().archived);
    assert!(
        account
            .account(&c)
            .unwrap()
            .dependencies
            .contains(&unrelated)
    );
    let provider = Dependency {
        role: DependencyRole::Provider,
        opaque_id: [0x93; 32],
        version: 1,
    };
    account
        .declare_dependencies(&mut c, association, vec![delivery, provider])
        .unwrap();
    let coverage = c.coverage().unwrap();
    assert!(matches!(
        coverage.metadata,
        MetadataFreshness::MetadataOlder
    ));
    assert!(matches!(
        coverage.known,
        KnownCoverage::MissingKnownAccountsOrDependencies { .. }
    ));
    assert!(matches!(
        coverage.independent_material,
        IndependentMaterialStatus::Unknown
    ));
    assert!(matches!(
        coverage.full_recovery,
        FullRecoveryStatus::FullRecoveryExportNotImplemented
    ));
    c.checkpoint(&t.0.join("after.enc")).unwrap();
    assert!(matches!(
        c.coverage().unwrap().known,
        KnownCoverage::CompleteForKnownDeclarations
    ));
    let bytes = fs::read(t.0.join("catalog/catalog.enc")).unwrap();
    for sentinel in [
        &ROOT[..],
        &KEY[..],
        account.leaf.borrow_for_nam().as_slice(),
    ] {
        assert!(
            !bytes
                .windows(sentinel.len())
                .any(|window| window == sentinel)
        );
    }
}
