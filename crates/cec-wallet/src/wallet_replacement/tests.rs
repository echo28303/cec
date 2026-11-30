use super::*;
use std::{fs, os::unix::fs::DirBuilderExt};

struct Fixture {
    dir: PathBuf,
    catalog: Catalog,
    root: RootSecret,
    receipt: Receipt,
}
impl Fixture {
    fn new() -> Self {
        let mut nonce = [0; 16];
        rand_core::OsRng.fill_bytes(&mut nonce);
        let dir = std::env::temp_dir().join(format!("cec-w03-s08-{}", hex::encode(nonce)));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let root = RootSecret::from_bytes([0x11; 32]);
        let scope = Scope {
            wallet_id: [0x12; 32],
            root_ref: [0x13; 32],
        };
        let mut catalog = Catalog::create_new(
            &dir.join("source"),
            StorageKey::from_bytes([0x14; 32]),
            scope,
        )
        .unwrap();
        let receipt = catalog
            .execute(&Command {
                scope,
                request_id: [0x15; 32],
                expected_generation: 0,
                action: Action::Allocate {
                    version: DerivationVersion::DevV1,
                    namespace: [0x16; 32],
                    label: "source".into(),
                },
            })
            .unwrap();
        Self {
            dir,
            catalog,
            root,
            receipt,
        }
    }
    fn source(&self) -> SourceAccount {
        let selected = AllocatedAccount::authenticate(
            &self.catalog,
            &self.root,
            self.receipt.command.scope,
            &self.receipt,
            self.receipt.path,
        )
        .unwrap();
        SourceAccount::authenticate(
            &self.catalog,
            &self.root,
            self.receipt.command.scope,
            &self.receipt,
            selected.owner().unwrap(),
        )
        .unwrap()
    }
    fn assessment(&self, exposure: Exposure, parent: bool) -> Assessment {
        Assessment::declare(
            self.source(),
            exposure,
            "trusted synthetic declaration".into(),
            parent,
            vec![
                NamespaceCoverage {
                    namespace: [0x16; 32],
                    context: Some(context()),
                    assessed: true,
                },
                NamespaceCoverage {
                    namespace: [0x17; 32],
                    context: None,
                    assessed: false,
                },
            ],
            vec![Obligation::Staking, Obligation::UnselectedOrdinaryFunds],
        )
        .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            fs::remove_dir_all(&self.dir).unwrap();
        }
    }
}
fn context() -> AccountContext {
    AccountContext {
        network: [1; 32],
        configuration: [2; 32],
        profile: [3; 32],
        genesis: [4; 32],
    }
}

#[test]
fn classifications_keep_unknown_scope_and_independent_obligations() {
    let f = Fixture::new();
    for (exposure, parent, expected) in [
        (
            Exposure::ViewingMaterial,
            true,
            Requirement::DistinctReceivingAccount,
        ),
        (
            Exposure::FinancialLeaf,
            true,
            Requirement::NewProtectedRootAccount,
        ),
        (Exposure::FinancialLeaf, false, Requirement::IndependentRoot),
        (Exposure::FinancialRoot, true, Requirement::IndependentRoot),
        (Exposure::UnknownWider, true, Requirement::IndependentRoot),
    ] {
        let a = f.assessment(exposure, parent);
        assert!(a.requirement() == expected);
        let p = Progress::declared(&a);
        assert!(p.unresolved.contains(&Obligation::UnassessedNamespace));
        assert!(p.unresolved.contains(&Obligation::UnknownLaterAccounts));
        assert!(!p.whole_root_complete() && !p.whole_wallet_complete());
        assert!(!p.selected_receipt_verified && p.financial.is_none());
    }
}

#[test]
fn source_expected_owner_and_namespace_substitution_refuse_without_effects() {
    let f = Fixture::new();
    let before = f.catalog.identity().unwrap();
    assert!(
        SourceAccount::authenticate(
            &f.catalog,
            &f.root,
            f.receipt.command.scope,
            &f.receipt,
            [0xff; 32]
        )
        .is_err()
    );
    assert!(
        Assessment::declare(
            f.source(),
            Exposure::FinancialRoot,
            "operator".into(),
            false,
            vec![NamespaceCoverage {
                namespace: [99; 32],
                context: None,
                assessed: false
            }],
            vec![]
        )
        .is_err()
    );
    assert!(f.catalog.identity().unwrap() == before);
}

#[test]
fn independent_preparation_generates_new_root_storage_scope_and_real_allocation() {
    let f = Fixture::new();
    let a = f.assessment(Exposure::FinancialRoot, false);
    let before = f.catalog.identity().unwrap();
    let mut captured = Zeroizing::new([0; 160]);
    let prep = prepare_independent(
        &a,
        IndependentRequest {
            catalog_directory: f.dir.join("replacement"),
            namespace: [0x16; 32],
            request_id: [0x61; 32],
            label: "replacement".into(),
        },
        |input| {
            captured.copy_from_slice(input);
            Ok(())
        },
    )
    .unwrap();
    assert_ne!(&captured[..32], &[0x11; 32]);
    assert_ne!(&captured[32..64], &[0x14; 32]);
    assert_ne!(&captured[..32], &captured[32..64]);
    assert!(prep.scope() != f.receipt.command.scope);
    assert_eq!(prep.allocation().path.account_index, 0);
    assert!(prep.account().owner().unwrap() != a.source.owner);
    assert!(f.catalog.identity().unwrap() == before);
    assert_eq!(prep.catalog().accounts().unwrap().len(), 1);
    // Only one real metadata Allocate; no setup/financial client exists here.
    assert!(matches!(
        prep.allocation().command.action,
        Action::Allocate { .. }
    ));
    assert!(prep.catalog().accounts().unwrap()[0].backend.is_none());
}

#[test]
fn copied_root_relabelled_under_other_namespace_is_not_independent() {
    let f = Fixture::new();
    let a = f.assessment(Exposure::FinancialRoot, false);
    let scope = Scope {
        wallet_id: [90; 32],
        root_ref: [91; 32],
    };
    let mut c = Catalog::create_new(
        &f.dir.join("copied"),
        StorageKey::from_bytes([92; 32]),
        scope,
    )
    .unwrap();
    let r = c
        .execute(&Command {
            scope,
            request_id: [93; 32],
            expected_generation: 0,
            action: Action::Allocate {
                version: DerivationVersion::DevV1,
                namespace: [94; 32],
                label: "relabeled copied root".into(),
            },
        })
        .unwrap();
    let owner = AllocatedAccount::authenticate(&c, &f.root, scope, &r, r.path)
        .unwrap()
        .owner()
        .unwrap();
    assert!(owner != a.source.owner);
    assert!(
        PreparedReplacement::authenticate_existing(
            &a,
            &c,
            &f.root,
            scope,
            &r,
            owner,
            &f.dir.join("missing-preparation")
        )
        .is_err()
    );
    assert!(
        PreparedReplacement::authenticate_association(&a, &c, &f.root, scope, &r, owner).is_err()
    );
}

#[test]
fn same_root_requires_protected_parent_and_exact_retry_reuses_allocation() {
    let mut f = Fixture::new();
    let a = f.assessment(Exposure::FinancialLeaf, true);
    let no_parent = f.assessment(Exposure::FinancialLeaf, false);
    let command = Command {
        scope: f.receipt.command.scope,
        request_id: [0x22; 32],
        expected_generation: 1,
        action: Action::Allocate {
            version: DerivationVersion::DevV1,
            namespace: [0x16; 32],
            label: "replacement".into(),
        },
    };
    assert!(prepare_same_root(&no_parent, &mut f.catalog, &f.root, &command).is_err());
    assert_eq!(f.catalog.accounts().unwrap().len(), 1);
    let p = prepare_same_root(&a, &mut f.catalog, &f.root, &command).unwrap();
    assert_eq!(p.allocation.path.account_index, 1);
    let retry = prepare_same_root(&a, &mut f.catalog, &f.root, &command).unwrap();
    assert!(p.allocation == retry.allocation);
    assert_eq!(f.catalog.accounts().unwrap().len(), 2);
    let mut changed = command.clone();
    if let Action::Allocate { label, .. } = &mut changed.action {
        *label = "changed".into();
    }
    assert!(prepare_same_root(&a, &mut f.catalog, &f.root, &changed).is_err());
}

fn quote() -> api::Quote {
    api::Quote {
        admission: None,
        quote_id: hex::encode([21; 32]),
        legs: vec![api::QuoteLeg {
            payment: api::PaymentLeg {
                root_hex: hex::encode([7; 32]),
                asset_hex: hex::encode([0; 32]),
                amount: 37,
            },
            bundle_id_hex: hex::encode([8; 32]),
            policy_commitment_hex: hex::encode([9; 32]),
            bundle_generation: 1,
        }],
        reviewed_changes: None,
        sender_bundle_id_hex: hex::encode([10; 32]),
        sender_policy_commitment_hex: hex::encode([11; 32]),
        sender_bundle_generation: 1,
        network_hex: hex::encode([1; 32]),
        config_hex: hex::encode([2; 32]),
        profile_hex: hex::encode([3; 32]),
        genesis_hex: hex::encode([4; 32]),
        fee: 1,
        memo: "exact selected ordinary payment".into(),
        request_id: None,
        valid_until: 100,
        service_allowance: api::ServiceAllowance::Covered,
    }
}
fn verified(a: &Assessment) -> (VerifiedDestination, VerifiedSource) {
    (
        VerifiedDestination {
            assessment: a.association().unwrap(),
            source_owner: a.source.owner,
            owner: [6; 32],
            context: context(),
            namespace: [0x16; 32],
            destination_binding: [88; 32],
            root: [7; 32],
            bundle: [8; 32],
            policy: [9; 32],
            generation: 1,
            until: 200,
        },
        VerifiedSource {
            owner: a.source.owner,
            context: context_ids(context()),
            bundle: [10; 32],
            policy: [11; 32],
            generation: 1,
            until: 200,
        },
    )
}
#[test]
fn approval_binds_full_quote_scope_context_source_and_destination() {
    let f = Fixture::new();
    let a = f.assessment(Exposure::FinancialRoot, false);
    let (d, s) = verified(&a);
    let q = quote();
    assert!(d.approve(&a, &s, q.clone(), &q).is_ok());
    for changed in 0..7 {
        let mut bad = q.clone();
        match changed {
            0 => bad.fee += 1,
            1 => bad.legs[0].payment.amount += 1,
            2 => bad.legs[0].payment.root_hex = hex::encode([99; 32]),
            3 => bad.genesis_hex = hex::encode([99; 32]),
            4 => bad.sender_bundle_generation += 1,
            5 => bad.legs[0].bundle_generation += 1,
            _ => bad.memo.push('!'),
        }
        assert!(d.approve(&a, &s, bad, &q).is_err());
    }
    let changed = f.assessment(Exposure::UnknownWider, false);
    assert!(d.approve(&changed, &s, q.clone(), &q).is_err());
}

#[test]
fn retained_original_load_is_exact_and_changed_approval_cannot_replace_it() {
    let f = Fixture::new();
    let a = f.assessment(Exposure::FinancialRoot, false);
    let (d, s) = verified(&a);
    let q = quote();
    let approved = d.approve(&a, &s, q.clone(), &q).unwrap();
    let state = f.dir.join("client");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let client = RuntimeClient::open(&f.dir.join("no-live-socket"), &state).unwrap();
    let retained = approved.retain(&client, "ab".repeat(16)).unwrap();
    let before = fs::read(client.request_file(retained.original()).unwrap()).unwrap();
    let loaded = approved
        .load(&client, retained.original.local_request_id())
        .unwrap();
    assert_eq!(
        retained.original.request_sha256_hex(),
        loaded.original.request_sha256_hex()
    );
    let mut changed = q.clone();
    changed.fee = 2;
    let different = d.approve(&a, &s, changed.clone(), &changed).unwrap();
    assert!(
        different
            .load(&client, retained.original.local_request_id())
            .is_err()
    );
    assert_eq!(
        before,
        fs::read(client.request_file(retained.original()).unwrap()).unwrap()
    );
    assert!(!client.receipt_file(retained.original()).unwrap().exists());
    // The complete scope declaration is independently retained, even when the
    // exact financial Confirm bytes would otherwise match.
    let changed_assessment = f.assessment(Exposure::UnknownWider, false);
    let (changed_destination, changed_source) = verified(&changed_assessment);
    let changed_approval = changed_destination
        .approve(&changed_assessment, &changed_source, q.clone(), &q)
        .unwrap();
    assert!(
        changed_approval
            .load(&client, retained.original.local_request_id())
            .is_err()
    );
    assert!(client.load(retained.original.local_request_id()).is_ok());
    assert_eq!(
        before,
        fs::read(client.request_file(retained.original()).unwrap()).unwrap()
    );
    let binding = client
        .request_file(retained.original())
        .unwrap()
        .with_extension("replacement.json");
    fs::remove_file(&binding).unwrap();
    assert!(
        approved
            .load(&client, retained.original.local_request_id())
            .is_err()
    );
    setup::write_new(&client.receipt_file(retained.original()).unwrap(), b"{}").unwrap();
    assert!(
        approved
            .retain(&client, retained.original.local_request_id().into())
            .is_err()
    );
    assert!(!binding.exists());
}

#[test]
fn independent_reauthentication_requires_original_sealed_preparation() {
    let f = Fixture::new();
    let a = f.assessment(Exposure::FinancialRoot, false);
    let dir = f.dir.join("destination");
    let mut input = Zeroizing::new([0; 160]);
    let prep = prepare_independent(
        &a,
        IndependentRequest {
            catalog_directory: dir.clone(),
            namespace: [0x16; 32],
            request_id: [44; 32],
            label: "replacement".into(),
        },
        |bytes| {
            input.copy_from_slice(bytes);
            Ok(())
        },
    )
    .unwrap();
    let root = RootSecret::from_bytes(input[..32].try_into().unwrap());
    let owner = prep.account().owner().unwrap();
    let path = dir.join("replacement-preparation.json");
    assert!(
        PreparedReplacement::authenticate_existing(
            &a,
            prep.catalog(),
            &root,
            prep.scope(),
            prep.allocation(),
            owner,
            &path
        )
        .is_ok()
    );
    let different = f.assessment(Exposure::UnknownWider, false);
    assert!(
        PreparedReplacement::authenticate_existing(
            &different,
            prep.catalog(),
            &root,
            prep.scope(),
            prep.allocation(),
            owner,
            &path
        )
        .is_err()
    );
    let mut sealed: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    sealed["record"]["owner"] = serde_json::json!(vec![99; 32]);
    fs::write(&path, serde_json::to_vec(&sealed).unwrap()).unwrap();
    assert!(
        PreparedReplacement::authenticate_existing(
            &a,
            prep.catalog(),
            &root,
            prep.scope(),
            prep.allocation(),
            owner,
            &path
        )
        .is_err()
    );
}

#[test]
fn authenticated_imported_snapshot_is_source_only_and_independent_preparation_works() {
    let mut f = Fixture::new();
    let checkpoint = f.dir.join("checkpoint");
    f.catalog.checkpoint(&checkpoint).unwrap();
    let snapshot = cec_wallet_catalog::ImportedSnapshot::read(
        &checkpoint,
        &StorageKey::from_bytes([0x14; 32]),
        f.receipt.command.scope,
        None,
    )
    .unwrap();
    let owner = f.source().owner();
    let source =
        SourceAccount::from_imported_snapshot(&snapshot, &f.root, &f.receipt, owner).unwrap();
    assert!(
        SourceAccount::from_imported_snapshot(&snapshot, &f.root, &f.receipt, [99; 32]).is_err()
    );
    let a = Assessment::declare(
        source,
        Exposure::FinancialRoot,
        "imported captured source".into(),
        false,
        vec![NamespaceCoverage {
            namespace: [0x16; 32],
            context: Some(context()),
            assessed: true,
        }],
        vec![Obligation::Staking],
    )
    .unwrap();
    let p = prepare_independent(
        &a,
        IndependentRequest {
            catalog_directory: f.dir.join("new-wallet"),
            namespace: [0x16; 32],
            request_id: [55; 32],
            label: "new independent wallet".into(),
        },
        |_| Ok(()),
    )
    .unwrap();
    assert!(p.scope() != snapshot.identity().unwrap().scope);
    assert_eq!(snapshot.accounts().len(), 1);
}
