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
        for index in 0..2 {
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
