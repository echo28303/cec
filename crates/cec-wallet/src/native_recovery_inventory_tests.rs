//! Component-only joins. CapturedFacts below is intentionally synthetic, not a
//! genuine validated package/import, saved-copy claim, payment or restore.
use super::*;
use crate::{
    pndr_recovery_kit::KitTrust,
    wallet_recovery_package::{CurrentInventorySummary, FactorSummary, ImportedExpectation},
};
use cec_wallet_catalog::{
    Action, BackendReference, Command, Dependency, DependencyRole, ImportCommand, ImportMetadata,
    ImportedIdentity, ImportedOrigin, Scope,
};
use cec_wallet_keys::{DerivationPath, DerivationVersion, Purpose};

fn path(index: u32) -> DerivationPath {
    DerivationPath {
        version: DerivationVersion::DevV1,
        network_namespace: [1; 32],
        account_index: index,
        purpose: Purpose::FinancialSeed,
    }
}
fn fixture() -> (LocalRecoveryFacts, CapturedFacts) {
    let scope = Scope {
        wallet_id: [2; 32],
        root_ref: [3; 32],
    };
    let receipt = Receipt {
        command: Command {
            scope,
            request_id: [4; 32],
            expected_generation: 0,
            action: Action::Allocate {
                version: DerivationVersion::DevV1,
                namespace: [1; 32],
                label: "original".into(),
            },
        },
        generation: 1,
        path: path(0),
    };
    let row = Account {
        path: path(0),
        label: "original".into(),
        archived: false,
        enrollment: cec_wallet_catalog::Enrollment::Unenrolled,
        independent_material: cec_wallet_catalog::MaterialStatus::Pending,
        dependencies: vec![Dependency {
            role: DependencyRole::Recovery,
            opaque_id: [5; 32],
            version: 1,
        }],
        backend: Some(BackendReference {
            opaque_id: [6; 32],
            version: 1,
            genesis: [10; 32],
            configuration: [8; 32],
            profile: [9; 32],
        }),
    };
    let identity = Expectation {
        scope,
        generation: 1,
        digest: [11; 32],
    };
    let context = [[7; 32], [8; 32], [9; 32], [10; 32]];
    let local = LocalRecoveryFacts {
        identity: Some(identity.clone()),
        accounts: vec![(row.clone(), receipt.clone())],
        derived_owners: vec![(path(0), [12; 32])],
        contexts: vec![(path(0), context, [13; 32])],
        imports: vec![],
        personal: None,
        obligations: RecoveryObligations {
            original_requests: vec![[14; 32]],
            known_pending_count: 1,
            details_complete: true,
            financial_inventory_complete: false,
            catalog_operations_complete: false,
            reservations: MaterialState::Unknown,
        },
    };
    let preview = RecoveryPreview {
        content_digest: [15; 32],
        recipient_commitment: [16; 32],
        catalog: identity.clone(),
        accounts: vec![FactorSummary {
            path: path(0),
            owner: [12; 32],
            native_context: context,
            trust: KitTrust {
                original: [0x91; 160],
                receive_root: [0x92; 32],
                change_root: [0x93; 32],
                required_until: 1,
                transport: crate::pndr_recovery_kit::TransportMode::Off,
            },
            association: [13; 32],
            kit_digest: [17; 32],
            card_digest: [18; 32],
            original_roles: vec![],
            included_material: row.dependencies.clone(),
            excluded_audit_dependencies: vec![],
        }],
        known_uncovered: vec![],
        current: None,
        personal: None,
    };
    let captured = CapturedFacts {
        identity,
        accounts: vec![(row, receipt)],
        imports: vec![],
        preview,
        verified_at: None,
        display: CaptureFacts {
            content_digest: [15; 32],
            package_id: None,
            ciphertext_digest: None,
            catalog_generation: 1,
            metadata_matches: true,
            saved_copy_verified: false,
            opening_methods: vec![],
            opening_methods_established: false,
            opened_on_this_platform: false,
            restored: false,
        },
    };
    (local, captured)
}
#[test]
fn s01_component_exact_derived_joins_and_metadata() {
    let (local, captured) = fixture();
    let (row, receipt) = &local.accounts[0];
    assert_eq!(
        derived_material(row, receipt, &local, &captured),
        (MaterialState::Included, true)
    );
    let mut renamed = row.clone();
    renamed.label = "renamed".into();
    renamed.archived = true;
    assert_eq!(
        derived_material(&renamed, receipt, &local, &captured).0,
        MaterialState::Included
    );
    for change in 0..12 {
        let mut c = captured.clone();
        match change {
            0 => c.accounts[0].1.command.scope.wallet_id[0] ^= 1,
            1 => c.accounts[0].1.command.scope.root_ref[0] ^= 1,
            2 => c.accounts[0].1.command.request_id[0] ^= 1,
            3 => c.accounts[0].1.path.network_namespace[0] ^= 1,
            4 => c.preview.accounts[0].owner[0] ^= 1,
            5..=8 => c.preview.accounts[0].native_context[change - 5][0] ^= 1,
            9 => c.preview.accounts[0].association[0] ^= 1,
            10 => c.accounts[0].0.backend.as_mut().unwrap().opaque_id[0] ^= 1,
            _ => c.accounts[0].0.dependencies[0].version += 1,
        }
        assert_ne!(
            derived_material(row, receipt, &local, &c).0,
            MaterialState::Included,
            "substitution {change}"
        );
    }
    let mut later = row.clone();
    later.path.account_index = 1;
    assert_eq!(
        derived_material(&later, receipt, &local, &captured).0,
        MaterialState::Missing
    );
    let mut changed = row.clone();
    changed.dependencies[0].version += 1;
    assert_eq!(
        derived_material(&changed, receipt, &local, &captured).0,
        MaterialState::Missing
    );
    let mut unknown = local.clone();
    unknown.contexts.clear();
    assert_eq!(
        derived_material(row, receipt, &unknown, &captured),
        (MaterialState::Included, false)
    );
}
fn imported(scope: Scope, origin: ImportedOrigin, n: u8) -> ImportReceipt {
    ImportReceipt {
        command: ImportCommand {
            scope,
            request_id: [n; 32],
            expected_generation: 1,
            metadata: ImportMetadata {
                identity: ImportedIdentity {
                    owner: [n + 1; 32],
                    network: [7; 32],
                    configuration: [8; 32],
                    profile: [9; 32],
                    genesis: [10; 32],
                },
                origin,
                authority_digest: [n + 2; 32],
                scope_digest: [n + 3; 32],
                material_id: [n + 4; 32],
                coverage_digest: [n + 5; 32],
            },
            approval_digest: [n + 6; 32],
        },
        generation: 2,
    }
}
fn observation(local: LocalRecoveryFacts, captured: CapturedFacts) -> RecoveryObservation {
    let authority = InteractiveAuthority::new([0x21; 32], true, [0x22; 32]).unwrap();
    let stamp = authority.authentication_stamp().unwrap();
    let session = authority.open_session_if(&stamp).unwrap();
    let now = Instant::now();
    RecoveryObservation {
        session,
        authority,
        local,
        captured: Some(captured),
        catalog_observed: now,
        capture_observed: Some(now),
        attempted: now,
        refresh: ObservationState::RetainedLocal,
        exposure: Exposure::UserDeclaredPossibleExposure,
        exposure_observed: Some(now),
        applied_personal: None,
        saved_copies: None,
        backup_policy: None,
    }
}
#[test]
fn s01_component_mixed_scope_unavailable_and_safe_output() {
    let (mut local, mut captured) = fixture();
    let scope = local.identity.as_ref().unwrap().scope;
    let missing = imported(scope, ImportedOrigin::Spending, 30);
    let viewing = imported(scope, ImportedOrigin::Viewing, 50);
    local.imports = vec![missing, viewing.clone()];
    captured.imports = vec![viewing.clone()];
    captured.preview.current = Some(CurrentInventorySummary {
        root_binding: [60; 32],
        imports: vec![ImportedExpectation {
            receipt: viewing.clone(),
            minimum_required_until: 0,
        }],
        known_uncovered_imports: vec![],
    });
    let mut o = observation(local, captured);
    let view = project(&o);
    assert_eq!(
        view.rows
            .iter()
            .map(|r| r.financial_material)
            .collect::<Vec<_>>(),
        vec![
            MaterialState::Included,
            MaterialState::Missing,
            MaterialState::Included
        ]
    );
    assert_eq!(view.rows[2].origin, RecoveryOrigin::ImportedViewing);
    assert!(
        view.rows
            .iter()
            .all(|r| r.usability == Usability::NotEstablished)
    );
    assert!(!view.whole_wallet_complete && view.later_inventory_unknown);
    assert_eq!(view.personal_records, MaterialState::Unknown);
    assert_eq!(view.validator_applicability, MaterialState::Unknown);
    let keys = serde_json::to_value(&view)
        .unwrap()
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(
        keys,
        vec![
            "actions",
            "backup_policy",
            "catalog_generation",
            "exposure",
            "external_swap_closure",
            "later_inventory_unknown",
            "obligations",
            "personal",
            "personal_records",
            "refresh",
            "rows",
            "saved_copies",
            "selected_capture",
            "validator_applicability",
            "validator_signing_history",
            "whole_wallet_complete"
        ]
    );
    let row_keys = serde_json::to_value(&view.rows[0])
        .unwrap()
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(
        row_keys,
        vec![
            "actions",
            "archived",
            "audit_credentials",
            "context_established",
            "current_factors",
            "dependencies",
            "financial_material",
            "label",
            "origin",
            "reference",
            "usability"
        ]
    );
    // Inspect actual serialized and Debug output; synthetic secret sentinels are
    // in the owning facts, never in the public allowlist.
    let serialized = serde_json::to_string(&view).unwrap();
    let debug = format!("{view:?}");
    assert!(!serialized.contains("145,145,145") && !debug.contains("145, 145, 145"));
    for field in [
        "trust",
        "root_binding",
        "native_context",
        "original_roles",
        "record_key",
        "directory",
        "scope_digest",
    ] {
        assert!(!serialized.contains(field));
    }
    o.refresh = ObservationState::Unavailable;
    let offline = project(&o);
    assert_eq!(offline.rows, view.rows);
    assert_eq!(offline.obligations, view.obligations);
    assert_eq!(offline.catalog_observed, view.catalog_observed);
    assert_eq!(offline.capture_observed, view.capture_observed);
    assert_eq!(offline.selected_capture, view.selected_capture);
    assert_eq!(offline.exposure, view.exposure);
    for change in 0..9 {
        let mut changed = viewing.clone();
        match change {
            0 => changed.command.scope.wallet_id[0] ^= 1,
            1 => changed.command.metadata.identity.owner[0] ^= 1,
            2 => changed.command.metadata.identity.network[0] ^= 1,
            3 => changed.command.metadata.identity.configuration[0] ^= 1,
            4 => changed.command.metadata.identity.profile[0] ^= 1,
            5 => changed.command.metadata.identity.genesis[0] ^= 1,
            6 => changed.command.request_id[0] ^= 1,
            7 => changed.command.metadata.origin = ImportedOrigin::Spending,
            _ => changed.command.metadata.material_id[0] ^= 1,
        }
        o.local.imports[1] = changed;
        assert_eq!(
            project(&o).rows[2].financial_material,
            MaterialState::Missing,
            "import substitution {change}"
        );
    }
    o.local.accounts.clear();
    o.local.imports.clear();
    assert!(!project(&o).whole_wallet_complete);
}
