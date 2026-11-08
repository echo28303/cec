//! Synthetic, exact-root coordinator inputs for the finite W03 native case.
//! This is not root custody or a runtime configuration format. All authority
//! bytes stay in owner-private fixture files and transient trusted coordination.
use super::{Check, ck, need};
use crate::wallet_accounts::AllocatedAccount;
use cec_wallet_catalog::{Action, Catalog, Command, Scope, StorageKey};
use cec_wallet_keys::{DerivationPath, DerivationVersion, Purpose, RootSecret};
use std::path::Path;

pub(crate) fn exact_root(root: &Path) -> bool {
    cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS
        .iter()
        .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS.iter())
        .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS.iter())
        .any(|allowed| root == Path::new(allowed))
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
        exact_root(root) && account_index < 2,
        "W03_EXACT_FIXTURE_SELECTION",
    )?;
    let input = ck(
        crate::pndr_owner_setup::read(&root.join("fixture-input"), 160),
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
    let path = root.join("account-catalog");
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
        for index in 0..if staged_root(root) { 1 } else { 2 } {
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
        let capture = root.join("catalog-before-setup");
        ck(
            catalog.checkpoint(&capture),
            "W03_INITIAL_METADATA_CHECKPOINT",
        )?;
    }
    let original = ck(
        catalog.lookup_request([0x61 + account_index as u8; 32]),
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
                    account_index: account_index as u32,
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
        staged_root(root) && index < 2,
        "W03_STAGED_PUBLIC_SELECTION",
    )?;
    let input = ck(
        crate::pndr_owner_setup::read(&root.join("fixture-input"), 160),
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
        account_index: index as u32,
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
