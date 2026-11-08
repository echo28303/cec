//! Private component tests of the new immutable setup/leaf seam. Native actor
//! integration uses the maintained selected-wallet fixture, not a mock writer.
use super::*;
use cec_wallet_keys::{DerivationPath, DerivationVersion, Purpose as KeyPurpose, RootSecret};

fn leaf(index: u32) -> cec_wallet_keys::NamAccountSeed {
    RootSecret::from_bytes([0x73; 32]).derive_nam_account_seed(DerivationPath {
        version: DerivationVersion::DevV1,
        network_namespace: [0x51; 32],
        account_index: index,
        purpose: KeyPurpose::FinancialSeed,
    })
}
fn root() -> PathBuf {
    crate::tests::scratch().canonicalize().unwrap()
}
fn bind_command(root: &Path) {
    retain(
        &root.join("setup-command"),
        b"immutable synthetic full setup command",
    )
    .unwrap();
}

#[test]
fn interruption_after_binding_and_before_reply_preserves_every_identity_factor() {
    let root = root();
    let leaf = leaf(0);
    let identity = DerivedSetupIdentity {
        leaf: &leaf,
        directory: &root,
        association: [0x17; 32],
        request_digest: Sha256::digest(b"immutable synthetic full setup command").into(),
    };
    {
        let _lease = lock(&root).unwrap();
        // Stop after durable binding but before independent identity generation.
        check_identity_locked(&root, SetupIdentity::Derived(&identity), true).unwrap();
    }
    assert!(!root.join("setup-secrets").exists());
    assert!(prepare_wallet_identity(&root).is_err());
    assert!(runtime_setup_lease(&root, SetupIdentity::Legacy).is_err());
    {
        let _lease = lock(&root).unwrap();
        bind_command(&root);
        prepare_identity_locked(&root, SetupIdentity::Derived(&identity)).unwrap();
    }
    let before = read(&root.join("setup-secrets"), 224).unwrap();
    assert_eq!(before.len(), 224);
    assert!(before[..32] == *leaf.borrow_for_nam());
    let binding = read(&root.join(DERIVED_BINDING), 256).unwrap();
    // Lost response before the bridge's later catalog declaration: reopen the
    // exact immutable association, retaining both delivery and contact factors.
    {
        let _lease = lock(&root).unwrap();
        bind_command(&root);
        prepare_identity_locked(&root, SetupIdentity::Derived(&identity)).unwrap();
    }
    assert!(before.as_slice() == read(&root.join("setup-secrets"), 224).unwrap().as_slice());
    assert!(binding.as_slice() == read(&root.join(DERIVED_BINDING), 256).unwrap().as_slice());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retained_identity_ready_cannot_bypass_exact_leaf_or_request_binding() {
    let root = root();
    let leaf = leaf(0);
    let other = self::leaf(1);
    let identity = DerivedSetupIdentity {
        leaf: &leaf,
        directory: &root,
        association: [0x17; 32],
        request_digest: Sha256::digest(b"immutable synthetic full setup command").into(),
    };
    check_identity_locked(&root, SetupIdentity::Derived(&identity), true).unwrap();
    bind_command(&root);
    prepare_identity_locked(&root, SetupIdentity::Derived(&identity)).unwrap();
    write_new(&root.join("identity-ready"), &[9; 32]).unwrap();
    let before = read(&root.join("setup-secrets"), 224).unwrap();
    let wrong = DerivedSetupIdentity {
        leaf: &other,
        directory: &root,
        association: identity.association,
        request_digest: identity.request_digest,
    };
    assert!(check_identity_locked(&root, SetupIdentity::Derived(&wrong), true).is_err());
    let another_directory = root.join("sibling");
    let wrong_directory = DerivedSetupIdentity {
        leaf: &leaf,
        directory: &another_directory,
        association: identity.association,
        request_digest: identity.request_digest,
    };
    assert!(check_identity_locked(&root, SetupIdentity::Derived(&wrong_directory), false).is_err());
    let wrong_association = DerivedSetupIdentity {
        leaf: &leaf,
        directory: &root,
        association: [0x18; 32],
        request_digest: identity.request_digest,
    };
    assert!(
        check_identity_locked(&root, SetupIdentity::Derived(&wrong_association), true).is_err()
    );
    assert!(check_identity_locked(&root, SetupIdentity::Legacy, false).is_err());
    assert!(before.as_slice() == read(&root.join("setup-secrets"), 224).unwrap().as_slice());
    // Binding includes the full retained command's digest, not only owner/hash.
    fs::write(root.join("setup-command"), b"substituted environment").unwrap();
    assert!(check_identity_locked(&root, SetupIdentity::Derived(&identity), true).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn strict_binding_and_missing_secret_refuse_without_regeneration() {
    let root = root();
    let leaf = leaf(0);
    let identity = DerivedSetupIdentity {
        leaf: &leaf,
        directory: &root,
        association: [0x17; 32],
        request_digest: Sha256::digest(b"immutable synthetic full setup command").into(),
    };
    check_identity_locked(&root, SetupIdentity::Derived(&identity), true).unwrap();
    bind_command(&root);
    prepare_identity_locked(&root, SetupIdentity::Derived(&identity)).unwrap();
    let binding = read(&root.join(DERIVED_BINDING), 256).unwrap();
    for invalid in [
        binding[..binding.len() - 1].to_vec(),
        [binding.as_slice(), &[0]].concat(),
        {
            let mut changed = binding.to_vec();
            changed[DERIVED_TAG.len() - 1] = 2;
            changed
        },
    ] {
        fs::write(root.join(DERIVED_BINDING), invalid).unwrap();
        assert!(check_identity_locked(&root, SetupIdentity::Derived(&identity), true).is_err());
    }
    fs::write(root.join(DERIVED_BINDING), binding.as_slice()).unwrap();
    write_new(&root.join("original"), &[0x19; 160]).unwrap();
    fs::remove_file(root.join("setup-secrets")).unwrap();
    assert!(prepare_identity_locked(&root, SetupIdentity::Derived(&identity)).is_err());
    assert!(!root.join("setup-secrets").exists());
    assert!(prepare_wallet_identity(&root).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn legacy_identity_is_unchanged_and_cannot_be_relabelled_derived() {
    let root = root();
    let owner = prepare_wallet_identity(&root).unwrap();
    let before = read(&root.join("setup-secrets"), 224).unwrap();
    assert_eq!(owner, prepare_wallet_identity(&root).unwrap());
    assert!(before.as_slice() == read(&root.join("setup-secrets"), 224).unwrap().as_slice());
    let leaf = leaf(0);
    let identity = DerivedSetupIdentity {
        leaf: &leaf,
        directory: &root,
        association: [0x17; 32],
        request_digest: Sha256::digest(b"immutable synthetic full setup command").into(),
    };
    bind_command(&root);
    assert!(prepare_identity_locked(&root, SetupIdentity::Derived(&identity)).is_err());
    assert!(!root.join(DERIVED_BINDING).exists());
    assert!(before.as_slice() == read(&root.join("setup-secrets"), 224).unwrap().as_slice());
    fs::remove_dir_all(root).unwrap();
}
