//! Synthetic, exact-root coordinator inputs for the finite W03 native case.
//! This is not root custody or a runtime configuration format. All authority
//! bytes stay in owner-private fixture files and transient trusted coordination.
use super::{Check, ck, need};
use crate::wallet_accounts::AllocatedAccount;
use cec_wallet_catalog::{Action, Catalog, Command, Scope, StorageKey};
use cec_wallet_keys::{DerivationPath, DerivationVersion, Purpose, RootSecret};
use std::path::{Path, PathBuf};

pub(crate) fn exact_root(root: &Path) -> bool {
    cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS
        .iter()
        .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS.iter())
        .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS.iter())
        .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS.iter())
        .any(|allowed| root == Path::new(allowed))
}

/// Roles remain P=0/Q=1 while independent S08 Catalogs both allocate index 0.
pub(crate) fn independent_root(root: &Path) -> bool {
    cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS
        .iter()
        .any(|allowed| root == Path::new(allowed))
}
pub(crate) fn input_path(root: &Path, role: usize) -> Check<PathBuf> {
    need(exact_root(root) && role < 2, "W03_EXACT_FIXTURE_SELECTION")?;
    Ok(root.join(if independent_root(root) {
        ["fixture-input-p", "fixture-input-q"][role]
    } else {
        "fixture-input"
    }))
}
pub(crate) fn catalog_path(root: &Path, role: usize) -> Check<PathBuf> {
    need(exact_root(root) && role < 2, "W03_EXACT_FIXTURE_SELECTION")?;
    Ok(root.join(if independent_root(root) {
        ["account-catalog-p", "account-catalog-q"][role]
    } else {
        "account-catalog"
    }))
}
pub(crate) fn derivation_index(root: &Path, role: usize) -> Check<u32> {
    need(exact_root(root) && role < 2, "W03_EXACT_FIXTURE_SELECTION")?;
    Ok(if independent_root(root) {
        0
    } else {
        role as u32
    })
}
pub(crate) fn allocation_request(root: &Path, role: usize) -> Check<[u8; 32]> {
    Ok([0x61 + derivation_index(root, role)? as u8; 32])
}

/// The private 160-byte test input is root || storage key || wallet ID ||
/// opaque root reference || independent local derivation namespace.
pub(crate) fn with_selected<T>(
    root: &Path,
    account_index: usize,
    initialize: bool,
    action: impl FnOnce(&mut Catalog, &AllocatedAccount) -> Check<T>,
) -> Check<T> {
    need(
        exact_root(root)
            && account_index < 2
            && !(independent_root(root) && account_index == 1 && initialize),
        "W03_EXACT_FIXTURE_SELECTION",
    )?;
    let input = ck(
        crate::pndr_owner_setup::read(&input_path(root, account_index)?, 160),
        "W03_PRIVATE_INPUT",
    )?;
    need(input.len() == 160, "W03_PRIVATE_INPUT_LENGTH")?;
    let scope = Scope {
        wallet_id: input[64..96].try_into().map_err(|_| "W03_PRIVATE_INPUT")?,
        root_ref: input[96..128].try_into().map_err(|_| "W03_PRIVATE_INPUT")?,
    };
    let namespace = input[128..160]
        .try_into()
        .map_err(|_| "W03_PRIVATE_INPUT")?;
    let key = StorageKey::from_bytes(input[32..64].try_into().map_err(|_| "W03_PRIVATE_INPUT")?);
    let path = catalog_path(root, account_index)?;
    let mut catalog = if initialize && !path.exists() {
        // Missing metadata after identity/genesis/setup is never a fresh fallback.
        need(
            !root.join("owners.json").exists()
                && !root.join("w/p/setup-command").exists()
                && !root.join("w/q/setup-command").exists(),
            "W03_NO_MISSING_CATALOG_RESET",
        )?;
        ck(Catalog::create_new(&path, key, scope), "W03_CATALOG_CREATE")?
    } else {
        ck(Catalog::open(&path, key, scope, None), "W03_CATALOG_OPEN")?
    };
    if initialize {
        for index in 0..if staged_root(root) || independent_root(root) {
            1
        } else {
            2
        } {
            let command = Command {
                scope,
                request_id: [0x61 + index as u8; 32],
                expected_generation: index as u64,
                action: Action::Allocate {
                    version: DerivationVersion::DevV1,
                    namespace,
                    label: format!("W03 synthetic account {index}"),
                },
            };
            ck(catalog.execute(&command), "W03_ORIGINAL_ALLOCATE")?;
        }
        let capture = root.join(if independent_root(root) {
            ["catalog-before-setup-p", "catalog-before-setup-q"][account_index]
        } else {
            "catalog-before-setup"
        });
        ck(
            catalog.checkpoint(&capture),
            "W03_INITIAL_METADATA_CHECKPOINT",
        )?;
    }
    let original = ck(
        catalog.lookup_request(allocation_request(root, account_index)?),
        "W03_ORIGINAL_ALLOCATION",
    )?
    .ok_or("W03_ORIGINAL_ALLOCATION_REQUIRED")?
    .clone();
    let selected = {
        let authority =
            RootSecret::from_bytes(input[..32].try_into().map_err(|_| "W03_PRIVATE_INPUT")?);
        ck(
            AllocatedAccount::authenticate(
                &catalog,
                &authority,
                scope,
                &original,
                DerivationPath {
                    version: DerivationVersion::DevV1,
                    network_namespace: namespace,
                    account_index: derivation_index(root, account_index)?,
                    purpose: Purpose::FinancialSeed,
                },
            ),
            "W03_AUTHENTICATED_ACCOUNT",
        )?
    };
    // Neither the borrowed root nor the private input enters the selected actor.
    drop(input);
    action(&mut catalog, &selected)
}

pub(crate) fn selected_owner(root: &Path, index: usize, initialize: bool) -> Check<[u8; 32]> {
    with_selected(root, index, initialize, |_, account| {
        ck(account.owner(), "W03_SELECTED_OWNER")
    })
}

/// Only public points are derived prospectively. This does not open/create the
/// Catalog or any account-specific identity, store, factor or delivery material.
pub(crate) fn with_public_leaf<T>(
    root: &Path,
    index: usize,
    action: impl FnOnce(&cec_wallet_keys::NamAccountSeed) -> Check<T>,
) -> Check<T> {
    need(
        (staged_root(root) || independent_root(root)) && index < 2,
        "W03_STAGED_PUBLIC_SELECTION",
    )?;
    let input = ck(
        crate::pndr_owner_setup::read(&input_path(root, index)?, 160),
        "W03_PRIVATE_INPUT",
    )?;
    need(input.len() == 160, "W03_PRIVATE_INPUT_LENGTH")?;
    let authority =
        RootSecret::from_bytes(input[..32].try_into().map_err(|_| "W03_PRIVATE_INPUT")?);
    let leaf = authority.derive_nam_account_seed(DerivationPath {
        version: DerivationVersion::DevV1,
        network_namespace: input[128..160]
            .try_into()
            .map_err(|_| "W03_PRIVATE_INPUT")?,
        account_index: derivation_index(root, index)?,
        purpose: Purpose::FinancialSeed,
    });
    action(&leaf)
}
pub(crate) fn public_owner(root: &Path, index: usize) -> Check<[u8; 32]> {
    with_public_leaf(root, index, |leaf| {
        ck(
            crate::nam_owner_from_seed(leaf.borrow_for_nam()),
            "W03_PUBLIC_OWNER",
        )
    })
}

pub(crate) fn staged_root(root: &Path) -> bool {
    cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS
        .iter()
        .any(|r| root == Path::new(r))
}

/// The marker is emitted by the trusted harness only after saved old-package
/// verification. Its digest binds the retained checked capture, not a guessed
/// catalog generation. Q's allocation request is durably saved before execute;
/// exact replay therefore survives an unavailable allocation reply.
pub(crate) fn allocate_later_q(root: &Path) -> Check<()> {
    need(staged_root(root), "W03_STAGED_ROOT")?;
    let capture = root.join("p-only-capture-checked.json");
    let checked = ck(
        crate::pndr_owner_setup::read(&capture, 65536),
        "W03_CHECKED_OLD_CAPTURE_REQUIRED",
    )?;
    let checked: serde_json::Value =
        ck(serde_json::from_slice(&checked), "W03_CHECKED_OLD_CAPTURE")?;
    need(
        checked["status"] == "PASS"
            && checked["accounts"] == 1
            && checked["saved_file_checked"] == true,
        "W03_CHECKED_OLD_CAPTURE_REQUIRED",
    )?;
    with_selected(root, 0, false, |catalog, _| {
        let request_path = root.join("q-allocation-request.json");
        let command = if request_path.exists() {
            ck(
                serde_json::from_slice::<Command>(&ck(
                    crate::pndr_owner_setup::read(&request_path, 65536),
                    "W03_Q_REQUEST_READ",
                )?),
                "W03_Q_REQUEST",
            )?
        } else {
            need(
                !root.join("w/q").exists()
                    && !root.join("q").exists()
                    && ck(catalog.accounts(), "W03_ACCOUNTS")?.len() == 1,
                "W03_Q_MUST_BE_ACTUALLY_LATER",
            )?;
            let command = later_q_command(catalog)?;
            ck(
                crate::pndr_owner_setup::write_new(
                    &request_path,
                    &ck(serde_json::to_vec(&command), "W03_Q_REQUEST_ENCODE")?,
                ),
                "W03_Q_REQUEST_DURABLE",
            )?;
            command
        };
        let p = ck(catalog.lookup_request([0x61; 32]), "W03_P_ALLOCATION")?
            .ok_or("W03_P_ALLOCATION")?;
        need(
            command.scope == p.command.scope
                && command.request_id == [0x62; 32]
                && matches!(&command.action, Action::Allocate {version, namespace, ..} if *version == p.path.version && *namespace == p.path.network_namespace),
            "W03_Q_EXACT_REQUEST",
        )?;
        let receipt = ck(catalog.execute(&command), "W03_Q_ALLOCATION")?;
        need(receipt.path.account_index == 1, "W03_Q_EXACT_INDEX")?;
        Ok(())
    })
}

#[test]
fn staged_roots_are_finite_and_cross_attempts_refuse() {
    for root in cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS {
        assert!(staged_root(Path::new(root)));
        assert!(exact_root(Path::new(root)));
        assert!(!staged_root(&Path::new(root).join("child")));
    }
    assert!(!staged_root(Path::new("/tmp/w03-s07/r1")));
}

fn later_q_command(catalog: &Catalog) -> Check<Command> {
    need(
        ck(catalog.accounts(), "W03_ACCOUNTS")?.len() == 1,
        "W03_P_ONLY_CATALOG",
    )?;
    let p =
        ck(catalog.lookup_request([0x61; 32]), "W03_P_ALLOCATION")?.ok_or("W03_P_ALLOCATION")?;
    Ok(Command {
        scope: p.command.scope,
        request_id: [0x62; 32],
        expected_generation: ck(catalog.identity(), "W03_CURRENT_GENERATION")?.generation,
        action: Action::Allocate {
            version: p.path.version,
            namespace: p.path.network_namespace,
            label: "W03 synthetic account 1".into(),
        },
    })
}
#[test]
fn later_q_uses_current_generation_after_p_setup_and_replays_exact_allocation() {
    use rand_core::RngCore;
    use std::os::unix::fs::DirBuilderExt;
    let path = std::env::temp_dir().join(format!(
        "cec-w03-staging-{}-{}",
        std::process::id(),
        rand_core::OsRng.next_u64()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .unwrap();
    let scope = Scope {
        wallet_id: [0x41; 32],
        root_ref: [0x42; 32],
    };
    let mut c = Catalog::create_new(
        &path.join("catalog"),
        StorageKey::from_bytes([0x43; 32]),
        scope,
    )
    .unwrap();
    let p = c
        .execute(&Command {
            scope,
            request_id: [0x61; 32],
            expected_generation: 0,
            action: Action::Allocate {
                version: DerivationVersion::DevV1,
                namespace: [0x44; 32],
                label: "P".into(),
            },
        })
        .unwrap();
    assert_eq!(c.accounts().unwrap().len(), 1);
    c.execute(&Command {
        scope,
        request_id: [0x63; 32],
        expected_generation: 1,
        action: Action::Rename {
            path: p.path,
            label: "P protected capture".into(),
        },
    })
    .unwrap();
    let q = later_q_command(&c).unwrap();
    assert_eq!(q.expected_generation, 2);
    let r = c.execute(&q).unwrap();
    assert_eq!(r.path.account_index, 1);
    let selected = c.identity().unwrap();
    assert!(c.execute(&q).unwrap() == r);
    assert!(c.identity().unwrap() == selected);
    assert_eq!(c.accounts().unwrap().len(), 2);
    assert!(later_q_command(&c).is_err());
    drop(c);
    std::fs::remove_dir_all(path).unwrap();
}

/// Fresh initialization invokes the production independent-root boundary before
/// genesis owners are emitted. Partial preparation is retained and never reset.
pub(crate) fn initialize_independent(root: &Path) -> Check<()> {
    use crate::wallet_replacement::{self as replacement, IndependentRequest};
    need(
        independent_root(root) && !root.join("owners.json").exists(),
        "W03_S08_INITIALIZATION_ONLY",
    )?;
    let marker = root.join("independent-preparation.json");
    if marker.exists() {
        // Exact retained retry authenticates the original Catalogs and markers.
        // It must not rewrite a checkpoint or allocate/generate new identities.
        return with_prepared(root, None, |_, _, _| Ok(()));
    }
    with_selected(root, 0, true, |_, _| Ok(()))?;
    need(
        !input_path(root, 1)?.exists() && !catalog_path(root, 1)?.exists(),
        "W03_S08_NO_PREPARATION_RESET",
    )?;
    let assessment = assessment(root, None)?;
    let input = input_path(root, 1)?;
    let mut prepared = ck(
        replacement::prepare_independent(
            &assessment,
            IndependentRequest {
                catalog_directory: catalog_path(root, 1)?,
                namespace: assessment.source().path().network_namespace,
                request_id: allocation_request(root, 1)?,
                label: "W03 S08 independent replacement Q".into(),
            },
            |bytes| crate::pndr_owner_setup::write_new(&input, bytes),
        ),
        "W03_S08_PREPARE_INDEPENDENT",
    )?;
    need(
        prepared.allocation().path.account_index == 0,
        "W03_S08_Q_INDEX_ZERO",
    )?;
    let owner = ck(prepared.account().owner(), "W03_S08_Q_OWNER")?;
    let provenance = serde_json::json!({
        "schema":"cec-wallet-w03-s08-independent-preparation-v1",
        "source_owner":hex::encode(assessment.source().owner()),
        "destination_scope":prepared.scope(), "destination_allocation":prepared.allocation(),
        "destination_owner":hex::encode(owner),
        "independent_os_entropy":true,"financial_dispatches":0,"payment_effects":0,
        "configured_namespace":hex::encode(assessment.source().path().network_namespace),
        "operating_context":"NOT_YET_GENERATED","root_wide_response":"PARTIAL"
    });
    ck(
        prepared
            .catalog_mut()
            .checkpoint(&root.join("catalog-before-setup-q")),
        "W03_S08_Q_CHECKPOINT",
    )?;
    ck(
        crate::pndr_owner_setup::write_new(
            &marker,
            &ck(serde_json::to_vec(&provenance), "W03_S08_PROVENANCE_ENCODE")?,
        ),
        "W03_S08_PROVENANCE_DURABLE",
    )?;
    // Release Q's sole writer lease before validating through its normal reopen.
    drop(prepared);
    with_prepared(root, None, |_, _, _| Ok(()))
}

/// Authenticate P from its actual original Catalog/root before declaring scope.
/// The initial namespace has no genesis; later movement supplies its actual
/// authenticated context without inventing a second network.
pub(crate) fn assessment(
    root: &Path,
    context: Option<crate::wallet_accounts::AccountContext>,
) -> Check<crate::wallet_replacement::Assessment> {
    use crate::wallet_replacement::{
        Assessment, Exposure, NamespaceCoverage, Obligation, SourceAccount,
    };
    need(independent_root(root), "W03_S08_EXACT_ROOT")?;
    with_selected(root, 0, false, |catalog, selected| {
        let bytes = ck(
            crate::pndr_owner_setup::read(&input_path(root, 0)?, 160),
            "W03_PRIVATE_INPUT",
        )?;
        need(bytes.len() == 160, "W03_PRIVATE_INPUT_LENGTH")?;
        let authority =
            RootSecret::from_bytes(bytes[..32].try_into().map_err(|_| "W03_PRIVATE_INPUT")?);
        let original = ck(
            catalog.lookup_request(allocation_request(root, 0)?),
            "W03_P_ALLOCATION",
        )?
        .ok_or("W03_P_ALLOCATION")?;
        let source = ck(
            SourceAccount::authenticate(
                catalog,
                &authority,
                original.command.scope,
                original,
                ck(selected.owner(), "W03_P_OWNER")?,
            ),
            "W03_S08_SOURCE",
        )?;
        ck(
            Assessment::declare(
                source,
                Exposure::FinancialRoot,
                "S08 synthetic declared root exposure".into(),
                false,
                vec![NamespaceCoverage {
                    namespace: original.path.network_namespace,
                    context,
                    assessed: context.is_some(),
                }],
                vec![Obligation::Staking, Obligation::UnselectedOrdinaryFunds],
            ),
            "W03_S08_ASSESSMENT",
        )
    })
}

/// Reopen Q through its retained production preparation association. The role
/// ordinal never becomes the Q derivation index or a shared-Catalog row number.
pub(crate) fn with_prepared<T>(
    root: &Path,
    context: Option<crate::wallet_accounts::AccountContext>,
    action: impl FnOnce(
        &mut Catalog,
        &crate::wallet_replacement::PreparedReplacement,
        &crate::wallet_replacement::Assessment,
    ) -> Check<T>,
) -> Check<T> {
    need(independent_root(root), "W03_S08_EXACT_ROOT")?;
    let assessment = assessment(root, context)?;
    let marker: serde_json::Value = ck(
        serde_json::from_slice(&ck(
            crate::pndr_owner_setup::read(&root.join("independent-preparation.json"), 65536),
            "W03_S08_PROVENANCE_REQUIRED",
        )?),
        "W03_S08_PROVENANCE",
    )?;
    let scope: Scope = ck(
        serde_json::from_value(marker["destination_scope"].clone()),
        "W03_S08_SCOPE",
    )?;
    let allocation: cec_wallet_catalog::Receipt = ck(
        serde_json::from_value(marker["destination_allocation"].clone()),
        "W03_S08_ALLOCATION",
    )?;
    let owner: [u8; 32] = ck(
        hex::decode(
            marker["destination_owner"]
                .as_str()
                .ok_or("W03_S08_OWNER")?,
        ),
        "W03_S08_OWNER",
    )?
    .try_into()
    .map_err(|_| "W03_S08_OWNER")?;
    need(
        marker["schema"] == "cec-wallet-w03-s08-independent-preparation-v1"
            && marker["source_owner"] == hex::encode(assessment.source().owner())
            && marker["independent_os_entropy"] == true
            && marker["financial_dispatches"] == 0
            && allocation.path.account_index == 0
            && allocation.command.request_id == allocation_request(root, 1)?,
        "W03_S08_EXACT_PREPARATION",
    )?;
    with_selected(root, 1, false, |catalog, selected| {
        let bytes = ck(
            crate::pndr_owner_setup::read(&input_path(root, 1)?, 160),
            "W03_PRIVATE_INPUT",
        )?;
        need(bytes.len() == 160, "W03_PRIVATE_INPUT_LENGTH")?;
        let authority =
            RootSecret::from_bytes(bytes[..32].try_into().map_err(|_| "W03_PRIVATE_INPUT")?);
        need(
            ck(selected.owner(), "W03_S08_SELECTED_OWNER")? == owner,
            "W03_S08_RETAINED_OWNER",
        )?;
        let prepared = ck(
            crate::wallet_replacement::PreparedReplacement::authenticate_existing(
                &assessment,
                catalog,
                &authority,
                scope,
                &allocation,
                owner,
                &catalog_path(root, 1)?.join("replacement-preparation.json"),
            ),
            "W03_S08_PREPARED_ASSOCIATION",
        )?;
        action(catalog, &prepared, &assessment)
    })
}

#[test]
fn independent_replacement_role_paths_do_not_reuse_account_ordinals() {
    let root = Path::new(cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS[0]);
    assert!(exact_root(root) && independent_root(root) && !staged_root(root));
    for role in 0..2 {
        assert_eq!(derivation_index(root, role).unwrap(), 0);
        assert_eq!(allocation_request(root, role).unwrap(), [0x61; 32]);
    }
    assert_ne!(input_path(root, 0).unwrap(), input_path(root, 1).unwrap());
    assert_ne!(
        catalog_path(root, 0).unwrap(),
        catalog_path(root, 1).unwrap()
    );
    assert!(input_path(root, 2).is_err());
    for refused in [
        root.join("child"),
        root.parent().unwrap().join("r2"),
        PathBuf::from("/tmp/w03-s08/r1"),
    ] {
        assert!(!exact_root(&refused));
        assert!(!independent_root(&refused));
        assert!(catalog_path(&refused, 0).is_err());
    }
    for prior in cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS
        .into_iter()
        .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS)
        .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS)
    {
        let prior = Path::new(prior);
        assert!(!independent_root(prior));
        assert_eq!(input_path(prior, 1).unwrap(), prior.join("fixture-input"));
        assert_eq!(
            catalog_path(prior, 1).unwrap(),
            prior.join("account-catalog")
        );
        assert_eq!(derivation_index(prior, 1).unwrap(), 1);
        assert_eq!(allocation_request(prior, 1).unwrap(), [0x62; 32]);
    }
}
