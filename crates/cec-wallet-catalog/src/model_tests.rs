use super::*;

fn scope() -> Scope {
    Scope {
        wallet_id: [0x11; 32],
        root_ref: [0x22; 32],
    }
}

fn allocate(body: &Body, id: u8, namespace: u8) -> (Body, Receipt) {
    body.apply(&Command {
        scope: body.scope,
        request_id: [id; 32],
        expected_generation: body.generation,
        action: Action::Allocate {
            version: DerivationVersion::DevV1,
            namespace: [namespace; 32],
            label: "synthetic label".into(),
        },
    })
    .unwrap()
}

fn change(body: &Body, id: u8, action: Action) -> Body {
    body.apply(&Command {
        scope: body.scope,
        request_id: [id; 32],
        expected_generation: body.generation,
        action,
    })
    .unwrap()
    .0
}

fn dependency(version: u64) -> Dependency {
    Dependency {
        role: DependencyRole::Recovery,
        opaque_id: [0x77; 32],
        version,
    }
}

fn backend() -> BackendReference {
    BackendReference {
        opaque_id: [0x81; 32],
        version: 1,
        genesis: [0x82; 32],
        configuration: [0x83; 32],
        profile: [0x84; 32],
    }
}

#[test]
fn identity_lifecycle_and_external_s01_derivation_stay_exact() {
    let (body, receipt) = allocate(&Body::new(scope()), 1, 0);
    let first_path = receipt.path;
    let root = cec_wallet_keys::RootSecret::from_bytes([0xa5; 32]);
    let seed = root.derive_nam_account_seed(first_path);
    let body = change(
        &body,
        2,
        Action::Rename {
            path: first_path,
            label: "renamed".into(),
        },
    );
    let body = change(
        &body,
        3,
        Action::SetArchived {
            path: first_path,
            archived: true,
        },
    );
    let (body, second) = allocate(&body, 4, 0xff);
    let (body, third) = allocate(&body, 5, 0);
    let body = change(
        &body,
        6,
        Action::SetArchived {
            path: first_path,
            archived: false,
        },
    );
    let restored: Body = decode(&encode(&body).unwrap()).unwrap();
    restored.validate().unwrap();
    assert!(restored.accounts()[0].path == first_path);
    assert!(!restored.accounts()[0].archived);
    assert!(restored.accounts()[0].label == "renamed");
    assert!(second.path.account_index == 0 && second.path.network_namespace == [0xff; 32]);
    assert!(third.path.account_index == 1);
    assert!(
        seed.borrow_for_nam()
            == root
                .derive_nam_account_seed(restored.accounts()[0].path)
                .borrow_for_nam()
    );
    assert!(seed.borrow_for_nam() != root.derive_nam_account_seed(second.path).borrow_for_nam());
    let other_scope = Scope {
        wallet_id: [0x33; 32],
        root_ref: [0x44; 32],
    };
    let (other, other_receipt) = allocate(&Body::new(other_scope), 1, 0);
    assert!(other_receipt.path == first_path);
    assert!(other.identity().unwrap() != Body::new(scope()).identity().unwrap());
    assert!(
        restored
            .accounts()
            .iter()
            .all(|a| a.enrollment == Enrollment::Unenrolled
                && a.independent_material == MaterialStatus::Pending
                && a.backend.is_none())
    );
}

#[test]
fn committed_retry_precedes_current_generation_and_does_not_reapply() {
    let (initial, original) = allocate(&Body::new(scope()), 1, 9);
    let renamed = change(
        &initial,
        2,
        Action::Rename {
            path: original.path,
            label: "later".into(),
        },
    );
    let (retry, receipt) = renamed.apply(&original.command).unwrap();
    assert!(receipt == original && retry == renamed);
    assert!(retry.accounts()[0].label == "later" && retry.generation == 2);
    let mut changed = original.command.clone();
    changed.expected_generation = 2;
    assert!(matches!(renamed.apply(&changed), Err(Error::Conflict)));
    changed = original.command.clone();
    if let Action::Allocate { label, .. } = &mut changed.action {
        *label = "different".into();
    }
    assert!(matches!(renamed.apply(&changed), Err(Error::Conflict)));
    changed = original.command.clone();
    changed.scope.root_ref = [9; 32];
    assert!(renamed.apply(&changed).is_err());
    let (next, fresh) = allocate(&renamed, 3, 9);
    assert!(fresh.path.account_index == 1 && next.generation == 3);
    let rename_receipt = renamed.lookup_request(&[2; 32]).unwrap();
    assert!(next.apply(&rename_receipt.command).unwrap().0 == next);
    let mut stale = original.command.clone();
    stale.request_id = [99; 32];
    assert!(matches!(next.apply(&stale), Err(Error::Stale)));
}

#[test]
fn last_index_is_represented_without_wrap_and_malformed_cursors_refuse() {
    assert!(allocate_index(u32::MAX as u64).unwrap() == (u32::MAX, INDEX_END));
    assert!(matches!(allocate_index(INDEX_END), Err(Error::Exhausted)));
    assert!(matches!(allocate_index(INDEX_END + 1), Err(Error::Invalid)));
    let (body, _) = allocate(&Body::new(scope()), 1, 7);
    let mut bad = body.clone();
    bad.cursors[0].next_index = 0;
    assert!(bad.validate().is_err());
    bad = body.clone();
    bad.cursors[0].next_index = INDEX_END;
    assert!(bad.validate().is_err());
    bad = body.clone();
    bad.accounts.push(bad.accounts[0].clone());
    assert!(bad.validate().is_err());
    bad = body.clone();
    bad.requests.push(bad.requests[0].clone());
    assert!(bad.validate().is_err());
    bad = body.clone();
    bad.requests[0].path.account_index = 1;
    assert!(bad.validate().is_err());
    bad = body;
    bad.generation = u64::MAX;
    assert!(bad.validate().is_err());
}

#[test]
fn strict_codec_rejects_duplicate_unknown_noncanonical_and_unsupported_data() {
    let (body, _) = allocate(&Body::new(scope()), 1, 7);
    let canonical = String::from_utf8(encode(&body).unwrap().to_vec()).unwrap();
    assert!(decode::<Body>(canonical.as_bytes()).unwrap() == body);
    let malformed = [
        canonical.replacen("\"schema\":1", "\"schema\":1,\"schema\":1", 1),
        canonical.replacen("\"schema\":1", "\"schema\":1,\"unknown\":0", 1),
        canonical.replacen("\"schema\":1", "\"schema\" :1", 1),
        canonical.replacen("\"version\":1", "\"version\":2", 1),
        canonical.replacen("\"purpose\":1", "\"purpose\":2", 1),
        canonical.replacen("\"kind\":\"Allocate\"", "\"kind\":\"Unknown\"", 1),
        format!("{canonical}\n"),
        format!("{canonical}{{}}"),
    ];
    for value in malformed {
        assert!(decode::<Body>(value.as_bytes()).is_err());
    }
    let mut unsupported: Body = decode(
        canonical
            .replacen("\"schema\":1", "\"schema\":2", 1)
            .as_bytes(),
    )
    .unwrap();
    assert!(matches!(unsupported.validate(), Err(Error::Unsupported)));
    unsupported.schema = 1;
    unsupported.requests[0].command.expected_generation = 1;
    assert!(unsupported.validate().is_err());
    assert!(matches!(
        decode::<Body>(&vec![b' '; MAX_PLAINTEXT + 1]),
        Err(Error::Limit)
    ));
}

#[test]
fn declarations_are_bounded_and_cannot_claim_enrollment_or_move_backend() {
    let (body, allocation) = allocate(&Body::new(scope()), 1, 7);
    let path = allocation.path;
    let body = change(
        &body,
        2,
        Action::DeclareBackend {
            path,
            backend: backend(),
        },
    );
    let body = change(
        &body,
        3,
        Action::DeclareBackend {
            path,
            backend: backend(),
        },
    );
    let mut changed_backend = backend();
    changed_backend.genesis = [0x99; 32];
    let command = Command {
        scope: scope(),
        request_id: [4; 32],
        expected_generation: body.generation,
        action: Action::DeclareBackend {
            path,
            backend: changed_backend,
        },
    };
    assert!(matches!(body.apply(&command), Err(Error::Conflict)));
    let mut command = command;
    command.action = Action::DeclareDependencies {
        path,
        dependencies: vec![dependency(1), dependency(2)],
    };
    assert!(body.apply(&command).is_err());
    command.action = Action::DeclareDependencies {
        path,
        dependencies: vec![dependency(0)],
    };
    assert!(body.apply(&command).is_err());
    command.action = Action::DeclareDependencies {
        path,
        dependencies: vec![dependency(1); MAX_REFERENCES + 1],
    };
    assert!(matches!(body.apply(&command), Err(Error::Limit)));
    command.action = Action::Rename {
        path,
        label: "x".repeat(MAX_LABEL_BYTES + 1),
    };
    assert!(matches!(body.apply(&command), Err(Error::Limit)));
    assert!(body.accounts()[0].enrollment == Enrollment::Unenrolled);
    assert!(body.accounts()[0].independent_material == MaterialStatus::Pending);
}

#[test]
fn capture_bookkeeping_is_noncircular_and_coverage_tracks_actual_projection() {
    let (body, allocation) = allocate(&Body::new(scope()), 1, 7);
    let path = allocation.path;
    let body = change(
        &body,
        2,
        Action::DeclareDependencies {
            path,
            dependencies: vec![dependency(1)],
        },
    );
    let identity = body.identity().unwrap();
    let stored = Stored {
        body,
        checked: None,
    };
    assert!(stored.coverage().metadata == MetadataFreshness::NeverCaptured);
    let checked = stored
        .complete_capture(
            CheckedCapture::from_verified_body(&stored.body).unwrap(),
            &identity,
        )
        .unwrap();
    assert!(checked.body.identity().unwrap() == identity);
    assert!(checked.coverage().metadata == MetadataFreshness::CatalogMetadataChecked);
    assert!(checked.coverage().known == KnownCoverage::CompleteForKnownDeclarations);
    assert!(checked.coverage().independent_material == IndependentMaterialStatus::Unknown);
    assert!(
        checked.coverage().full_recovery == FullRecoveryStatus::FullRecoveryExportNotImplemented
    );
    let renamed = Stored {
        body: change(
            &checked.body,
            3,
            Action::Rename {
                path,
                label: "new name".into(),
            },
        ),
        checked: checked.checked.clone(),
    };
    renamed.validate().unwrap();
    assert!(renamed.coverage().metadata == MetadataFreshness::MetadataOlder);
    assert!(renamed.coverage().known == KnownCoverage::CompleteForKnownDeclarations);
    let changed = Stored {
        body: change(
            &renamed.body,
            4,
            Action::DeclareDependencies {
                path,
                dependencies: vec![dependency(2)],
            },
        ),
        checked: renamed.checked.clone(),
    };
    changed.validate().unwrap();
    assert!(
        changed.coverage().known
            == KnownCoverage::MissingKnownAccountsOrDependencies {
                accounts: 0,
                dependencies: 1
            }
    );
    let (body, _) = allocate(&changed.body, 5, 0xee);
    let changed = Stored {
        body,
        checked: changed.checked,
    };
    changed.validate().unwrap();
    assert!(
        changed.coverage().known
            == KnownCoverage::MissingKnownAccountsOrDependencies {
                accounts: 1,
                dependencies: 1
            }
    );
    let renewed = changed
        .complete_capture(
            CheckedCapture::from_verified_body(&changed.body).unwrap(),
            &changed.body.identity().unwrap(),
        )
        .unwrap();
    let decoded: Stored = decode(&encode(&renewed).unwrap()).unwrap();
    decoded.validate().unwrap();
    assert!(
        decoded == renewed
            && decoded.coverage().metadata == MetadataFreshness::CatalogMetadataChecked
    );
}

#[test]
fn late_conflicting_or_fabricated_capture_never_replaces_current_body() {
    let (body, allocation) = allocate(&Body::new(scope()), 1, 7);
    let older = CheckedCapture::from_verified_body(&body).unwrap();
    let old_identity = body.identity().unwrap();
    let later = change(
        &body,
        2,
        Action::SetArchived {
            path: allocation.path,
            archived: true,
        },
    );
    let stored = Stored {
        body: later,
        checked: None,
    };
    assert!(matches!(
        stored.complete_capture(older.clone(), &old_identity),
        Err(Error::Conflict)
    ));
    let current = stored.body.identity().unwrap();
    assert!(matches!(
        stored.complete_capture(older, &current),
        Err(Error::Stale)
    ));
    let capture = CheckedCapture::from_verified_body(&stored.body).unwrap();
    let checked = stored.complete_capture(capture.clone(), &current).unwrap();
    let mut conflicting = capture.clone();
    conflicting.identity.digest[0] ^= 1;
    assert!(checked.complete_capture(conflicting, &current).is_err());
    let mut fabricated = capture;
    fabricated.accounts.clear();
    assert!(checked.complete_capture(fabricated, &current).is_err());
    assert!(checked.body == stored.body);
    assert!(
        checked
            .complete_capture(checked.checked.clone().unwrap(), &current)
            .unwrap()
            == checked
    );
}

#[test]
fn independent_expectation_rejects_stale_scope_and_same_generation_conflict() {
    let empty = Body::new(scope()).identity().unwrap();
    let (body, _) = allocate(&Body::new(scope()), 1, 7);
    let latest = body.identity().unwrap();
    assert!(matches!(latest.check(&empty), Err(Error::Stale)));
    empty.check(&latest).unwrap();
    latest.check(&latest).unwrap();
    let mut conflicting = latest.clone();
    conflicting.digest[0] ^= 1;
    assert!(matches!(latest.check(&conflicting), Err(Error::Conflict)));
    conflicting = latest.clone();
    conflicting.scope.wallet_id[0] ^= 1;
    assert!(matches!(latest.check(&conflicting), Err(Error::Invalid)));
}
