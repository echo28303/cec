//! One fresh unfunded original enrollment, stopping at authenticated saved kit.
//! Preparation services end before the ordinary-library exchange consumer runs.
use crate::{
    pndr_owner_setup::CreateWallet,
    pndr_recovery_kit::TransportMode,
    protected_setup::{Credential, ProtectedSetup, Protection},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_w04_w05_s01b_native::{self as base, NativeFixture},
};
use cec_core::pndr_wallet_s07r1_binding as binding;
use serde_json::json;
use std::{fs, path::Path};
use zeroize::Zeroizing;

#[test]
#[ignore = "explicit fresh protected tmpfs original-factor preparation only"]
fn prepare_genuine_spending_source() {
    assert_eq!(std::env::var("CEC_S07R1_PREPARE").as_deref(), Ok("1"));
    let root = Path::new(binding::RUN_ROOT);
    assert_eq!(
        std::path::PathBuf::from(std::env::var_os("CEC_S07R1_FIXTURE").unwrap()),
        root
    );
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    crate::protected_worker::require_tmpfs(root).unwrap();
    assert!(!root.join("source").exists());
    let roles = base::selected_roles("cec-wallet-w06-w10-s07r1-artifacts-v1");
    let password = Zeroizing::new(fs::read(root.join("source-password")).unwrap());
    assert_eq!(password.len(), 32);
    let slot = [0x71; 16];
    let credential = || Credential::Password {
        slot,
        password: &password,
    };
    let id = base::random();
    let command_id = [0x71; 16];
    let mut vault = ProtectedSetup::create(
        &root.join("source"),
        id,
        Protection::Password {
            slot,
            password: &password,
        },
        base::random(),
        base::random(),
        "S07-R1 original selected account",
    )
    .unwrap();
    // The unfunded base fixture creates two genuine signed bootstrap blocks,
    // authenticates 12000-ms cadence and five-block epochs, then joins its signer.
    let fixture = NativeFixture::build_s07r1(roles, vault.public_owner().unwrap());
    let env = fixture.environment();
    let request = CreateWallet {
        command_id,
        directory: root.join("source/account"),
        transport: TransportMode::Off,
    };
    let c = fixture.genesis.ledger().context();
    let account = AccountBinding {
        context: AccountContext::from_setup(&env),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: base::random(),
            version: 1,
            genesis: fixture.genesis.ledger().genesis_hash(),
            configuration: c.config,
            profile: c.profile,
        },
    };
    let initialized = vault
        .initialize(credential(), &account, &request, &env)
        .unwrap();
    assert_eq!(initialized.verified_height, 1);
    let selected = vault
        .enroll(credential(), &account, &request, &env)
        .unwrap();
    let expected = selected.expected_kit_account().unwrap();
    let services = fixture.services(&selected);
    let history = fixture.history_service(&selected);
    let protected = selected
        .protect(
            &request,
            &env,
            fixture.settings(&selected),
            fixture.history_trust.clone(),
        )
        .unwrap();
    let saved = selected.directory().join("saved");
    base::directory(&saved);
    let checked = selected
        .save_recovery(
            &protected,
            &saved.join("original-kit.cec"),
            &saved.join("original-card.cec"),
        )
        .unwrap();
    assert!(checked.report.read_back_authenticated);
    assert_eq!(checked.report.original_files, 8);
    let until = protected.recovery_card().required_until;
    drop(protected);
    // Drop joins/terminates every preparation child and retains encrypted
    // diagnostics before publishing the completed fixture descriptor.
    drop(history);
    drop(services);
    assert!(
        !root.join("p/c.sock").exists()
            || std::os::unix::net::UnixStream::connect(root.join("p/c.sock")).is_err()
    );
    drop(selected);
    let (sibling_owner, _) = vault
        .allocate_private_sibling(
            credential(),
            base::random(),
            base::random(),
            "S07-R1 private sibling",
        )
        .unwrap();
    assert_ne!(sibling_owner, expected.owner);
    base::save(
        &root.join("meta.json"),
        &json!({
            "schema":"cec-wallet-s07r1-source-v1", "source":root.join("source"),
            "id":id, "slot":slot, "command_id":command_id,
            "minimum_required_until":until, "sibling_owner":sibling_owner,
            "identity":{"owner":expected.owner,"network":expected.network,
                "configuration":expected.config,"profile":expected.profile,"genesis":expected.genesis},
            "selected_wallet_funded":false, "new_payments":0,
            "bootstrap_blocks":2,"block_interval_ms":12000,"epoch_blocks":5,
            "preparation_services_stopped":true
        }),
    );
    drop(vault);
}
