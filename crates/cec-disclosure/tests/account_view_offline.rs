//! Explicit package-only process evidence. This target does not depend on
//! cec-wallet or receive an owner directory, root, leaf, kit, or service config.
#![cfg(target_os = "linux")]
use age::{secrecy::ExposeSecret, x25519::Identity};
use cec_disclosure::account_view_wire as wire;
use cec_disclosure::{
    account_view::{self as view, ImportExpectations, NativeContext, PinnedHelpers},
    grant,
};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    str::FromStr,
};
use zeroize::Zeroizing;

fn good<T, E>(result: Result<T, E>) -> T {
    match result {
        Ok(v) => v,
        Err(_) => panic!("ACCOUNT_VIEW_PRIVATE_EVIDENCE_FAILURE"),
    }
}
fn private_root() -> PathBuf {
    let p = PathBuf::from(
        std::env::var_os("CEC_ACCOUNT_VIEW_TEST_DIR").expect("PRIVATE_TEST_DIRECTORY_REQUIRED"),
    );
    let m = good(fs::symlink_metadata(&p));
    assert!(
        p.is_absolute()
            && good(p.canonicalize()) == p
            && m.is_dir()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o7777 == 0o700
    );
    p
}
fn write_new(path: &Path, bytes: &[u8]) {
    let mut file = good(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
    );
    good(file.write_all(bytes));
    good(file.sync_all());
}
fn private_read(path: &Path, cap: usize) -> Zeroizing<Vec<u8>> {
    use std::io::Read;
    let f = good(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
    );
    let m = good(f.metadata());
    assert!(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o7777 == 0o600
            && m.len() <= cap as u64
    );
    let mut b = Zeroizing::new(Vec::new());
    good(f.take(cap as u64 + 1).read_to_end(&mut b));
    assert!(b.len() <= cap);
    b
}
fn id(value: &Value) -> [u8; 32] {
    good(good(hex::decode(value.as_str().expect("EXPECTED_HEX_ID"))).try_into())
}
fn expectations(value: &Value) -> ImportExpectations {
    assert_eq!(
        value["schema"],
        "cec-account-view-independent-expectations-v1"
    );
    ImportExpectations {
        owner: id(&value["owner"]),
        context: NativeContext {
            network: id(&value["network"]),
            configuration: id(&value["configuration"]),
            profile: id(&value["profile"]),
            genesis: id(&value["genesis"]),
        },
        content_digest: id(&value["content_digest"]),
    }
}

// These helpers exercise untrusted input construction in this test only. No
// plaintext package is written and no validated handle exposes a seed getter.
fn untrusted_plaintext(ciphertext: &[u8], identity: &Identity) -> Zeroizing<Vec<u8>> {
    use std::io::Read;
    let decryptor = good(age::Decryptor::new_buffered(&ciphertext[8..]));
    let reader = good(decryptor.decrypt(std::iter::once(identity as &dyn age::Identity)));
    let mut raw = Zeroizing::new(Vec::new());
    good(
        reader
            .take((wire::MAX_PLAINTEXT_BYTES + 1) as u64)
            .read_to_end(&mut raw),
    );
    assert!(raw.len() <= wire::MAX_PLAINTEXT_BYTES);
    raw
}
fn protected_test_bytes(raw: &[u8], identity: &Identity) -> Vec<u8> {
    let mut ciphertext = view::OUTER_TAG.to_vec();
    ciphertext.extend(good(age::encrypt(&identity.to_public(), raw)));
    ciphertext
}

#[test]
#[ignore = "explicit independent recipient creation in an existing private S04 directory"]
fn independent_recipient() {
    let root = private_root();
    let identity = Identity::generate();
    let secret = identity.to_string();
    let mut bytes = Zeroizing::new(secret.expose_secret().as_bytes().to_vec());
    bytes.push(b'\n');
    write_new(&root.join("recipient.identity"), &bytes);
    write_new(
        &root.join("recipient.txt"),
        format!("{}\n", identity.to_public()).as_bytes(),
    );
}

#[test]
#[ignore = "explicit package-only import with separately supplied approved expectations and immutable helper pins"]
fn import_saved_package() {
    let root = private_root();
    let config: Value = good(serde_json::from_slice(&private_read(
        &root.join("consumer-input.json"),
        16384,
    )));
    assert_eq!(config["schema"], "cec-account-view-package-only-check-v1");
    let path = |key: &str| PathBuf::from(config[key].as_str().expect("TRUSTED_INPUT_PATH"));
    let pin = |name: &str| {
        (
            PathBuf::from(config[name]["path"].as_str().expect("TRUSTED_HELPER_PATH")),
            id(&config[name]["sha256_hex"]),
        )
    };
    let (crypto, crypto_hash) = pin("crypto");
    let (scopes, scopes_hash) = pin("scopes");
    let helpers = good(PinnedHelpers::pin(
        &crypto,
        crypto_hash,
        &scopes,
        scopes_hash,
    ));
    let raw_identity = private_read(&path("identity"), 256);
    let identity = good(Identity::from_str(
        good(std::str::from_utf8(&raw_identity)).trim_end(),
    ));
    let approved: Value = good(serde_json::from_slice(&private_read(
        &path("expectations"),
        16384,
    )));
    let expected = expectations(&approved);
    let ciphertext = private_read(&path("ciphertext"), view::MAX_CIPHERTEXT_BYTES);
    let reencrypted = private_read(&path("same_content"), view::MAX_CIPHERTEXT_BYTES);
    assert_ne!(ciphertext.as_slice(), reencrypted.as_slice());
    let accepted = good(view::import(&ciphertext, &identity, &expected, &helpers));
    assert!(
        accepted.owner() == expected.owner
            && accepted.context() == expected.context
            && accepted.content_digest() == expected.content_digest
    );
    assert_eq!(
        accepted
            .delivery_inventory()
            .iter()
            .map(|d| (d.role, d.generation))
            .collect::<Vec<_>>(),
        [(1, 1), (2, 1)]
    );
    assert_eq!(accepted.read_scopes().len(), 4);
    for _ in 0..2 {
        assert_eq!(
            good(view::import(&ciphertext, &identity, &expected, &helpers)).content_digest(),
            expected.content_digest
        )
    }
    assert_eq!(
        good(view::import(&reencrypted, &identity, &expected, &helpers)).content_digest(),
        expected.content_digest
    );
    let replaced = good(view::replace(
        &accepted,
        expected.content_digest,
        &reencrypted,
        &identity,
        expected.content_digest,
        &helpers,
    ));
    assert_eq!(replaced.content_digest(), expected.content_digest);
    good(accepted.verify_delivery_utility(&helpers));
    good(replaced.verify_delivery_utility(&helpers));

    let original_plain = untrusted_plaintext(&ciphertext, &identity);
    // Authentically signed READ bytes from another exported namespace are a
    // structurally canonical nested substitution, not random corruption. Even
    // explicit test approval of its new content digest cannot waive native
    // credential/namespace relationships or return a partial replacement.
    let mut substituted = good(wire::decode(&original_plain));
    let other_read = substituted.scopes[2].read.clone();
    substituted.scopes[0].read = other_read;
    let substituted_raw = good(wire::encode(&substituted));
    let substituted_digest = wire::content_digest(&substituted_raw);
    let substituted_cipher = protected_test_bytes(&substituted_raw, &identity);
    assert!(
        view::replace(
            &accepted,
            expected.content_digest,
            &substituted_cipher,
            &identity,
            substituted_digest,
            &helpers
        )
        .is_err()
    );
    assert_eq!(accepted.content_digest(), expected.content_digest);

    // A synthetic contact signer exercises a distinct, separately approved
    // complete-content replacement with real native signatures. This is test
    // authority only: it uses no retained contact signer, writes no owner state,
    // issues no provider credential and claims no enrolled contact rotation.
    let mut updated = good(wire::decode(&original_plain));
    let signer = good(cec_crypto::pndr_contacts::ContactIssuer::generate());
    let root_key = signer.public_key().contact_exchange_bytes();
    updated.deliveries[0].contact_root = root_key;
    updated.deliveries[0].bundle[11..43].copy_from_slice(&root_key);
    let signature =
        good(signer.sign_bundle(
            &updated.deliveries[0].bundle[..cec_crypto::pndr_contacts::BUNDLE_BODY_LEN],
        ));
    updated.deliveries[0].bundle[cec_crypto::pndr_contacts::BUNDLE_BODY_LEN..]
        .copy_from_slice(&signature);
    let updated_raw = good(wire::encode(&updated));
    let approved_new_digest = wire::content_digest(&updated_raw);
    assert_ne!(approved_new_digest, expected.content_digest);
    let updated_cipher = protected_test_bytes(&updated_raw, &identity);
    assert!(
        view::replace(
            &accepted,
            expected.content_digest,
            &updated_cipher,
            &identity,
            expected.content_digest,
            &helpers
        )
        .is_err()
    );
    let new_handle = good(view::replace(
        &accepted,
        expected.content_digest,
        &updated_cipher,
        &identity,
        approved_new_digest,
        &helpers,
    ));
    assert_eq!(new_handle.content_digest(), approved_new_digest);
    good(new_handle.verify_delivery_utility(&helpers));
    good(accepted.verify_delivery_utility(&helpers));
    for which in 0..6 {
        let mut wrong = expected;
        match which {
            0 => wrong.owner[0] ^= 1,
            1 => wrong.context.network[0] ^= 1,
            2 => wrong.context.configuration[0] ^= 1,
            3 => wrong.context.profile[0] ^= 1,
            4 => wrong.context.genesis[0] ^= 1,
            _ => wrong.content_digest[0] ^= 1,
        }
        assert!(view::import(&ciphertext, &identity, &wrong, &helpers).is_err());
    }
    assert!(view::import(&ciphertext, &Identity::generate(), &expected, &helpers).is_err());
    let mut wrong_pin = crypto_hash;
    wrong_pin[0] ^= 1;
    assert!(PinnedHelpers::pin(&crypto, wrong_pin, &scopes, scopes_hash).is_err());
    let old_digest = accepted.content_digest();
    let mut prior = old_digest;
    prior[0] ^= 1;
    assert!(
        view::replace(
            &accepted,
            prior,
            &reencrypted,
            &identity,
            expected.content_digest,
            &helpers
        )
        .is_err()
    );
    assert!(
        view::replace(
            &accepted,
            old_digest,
            &reencrypted,
            &identity,
            prior,
            &helpers
        )
        .is_err()
    );
    let mut tampered = ciphertext.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let mut trailing = ciphertext.to_vec();
    trailing.push(0);
    let mut mixed = ciphertext.to_vec();
    mixed[..8].copy_from_slice(b"CECVAG01");
    let oversized = vec![0; view::MAX_CIPHERTEXT_BYTES + 1];
    for bad in [
        &ciphertext[..ciphertext.len() - 1],
        tampered.as_slice(),
        trailing.as_slice(),
        mixed.as_slice(),
        oversized.as_slice(),
    ] {
        assert!(
            view::replace(
                &accepted,
                old_digest,
                bad,
                &identity,
                expected.content_digest,
                &helpers
            )
            .is_err()
        );
        assert_eq!(accepted.content_digest(), old_digest);
    }
    // Fixed purpose refuses new account ciphertext even with the same identity.
    assert!(grant::decrypt_snapshot(&ciphertext, &raw_identity).is_err());
    assert!(
        accepted
            .open_delivery(&helpers, 1, b"partial frame")
            .is_err()
    );
    good(accepted.verify_delivery_utility(&helpers));
    write_new(
        &root.join("consumer-result.json"),
        &good(serde_json::to_vec(
            &json!({"status":"PASS","consumer":"cec-disclosure-package-only",
        "saved_bytes_imported":true,"repeat_and_reencrypted_reuse":true,"explicit_same_content_replacement":true,
        "wrong_owner_context_digest_recipient_helper_refused":true,"malformed_outer_and_partial_replacement_refused":true,
        "old_handle_remains_usable":true,"actual_nd1_and_owner_knowledge_checks":true,"delivery_generations":[1,1],"signed_scope_records":4,
                "canonical_valid_signed_nested_read_substitution_refused":true,"synthetic_distinct_content_replacement":true,
        "owner_runtime_inputs":false,"provider_access":false,"os_sandbox_claimed":false}),
        )),
    );
}
