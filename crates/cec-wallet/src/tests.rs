//! Current address and purpose-tagged setup boundaries. No old serialized
//! wallet, converter, proof campaign, or public-history authority is constructed.
use super::*;
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

pub(crate) fn scratch() -> PathBuf {
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let root = std::env::temp_dir().join(format!("cec-current-setup-{}", hex::encode(nonce)));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    root
}

#[test]
fn cec_addresses_are_canonical_and_network_specific() {
    let network = [11; 32];
    let key = cec_crypto::generate_spending_key();
    let viewing = cec_crypto::FullViewingKey::from(&key);
    let a = address::encode_address(
        &network,
        &viewing.address_at(0u32, cec_crypto::Scope::External),
    )
    .unwrap();
    let b = address::encode_address(
        &network,
        &viewing.address_at(1u32, cec_crypto::Scope::External),
    )
    .unwrap();
    assert!(a != b);
    assert!(a.len() == address::CEC_ADDRESS_BYTES);
    assert!(address::decode_address(&a, &network).is_ok());
    assert!(matches!(
        address::decode_address(&a, &[0; 32]),
        Err(WalletError::Network)
    ));
    assert!(address::decode_address(&a.to_uppercase(), &network).is_err());
    assert!(address::decode_address(&(a.clone() + " "), &network).is_err());
    let mut changed = a.as_bytes().to_vec();
    changed[172] = if changed[172] == b'0' { b'1' } else { b'0' };
    assert!(address::decode_address(std::str::from_utf8(&changed).unwrap(), &network).is_err());
    assert!(PaymentRequest::from_address(&a, &network, 0).is_err());
    let bad_receiver = [0u8; 43];
    let checksum = cec_core::wire::hash("NETWORK", &[&network, &bad_receiver]).unwrap();
    let invalid = format!(
        "cec0:{}:{}:{}",
        hex::encode(network),
        hex::encode(bad_receiver),
        hex::encode(&checksum[..8])
    );
    assert!(address::decode_address(&invalid, &network).is_err());
}

#[test]
fn current_setup_reopens_the_exact_reserved_genesis_receiver() {
    let root = scratch();
    let wallet = root.join("wallet");
    let keyring = root.join("keyring");
    let setup = crate::wallet_setup::WalletSetup::create(
        &wallet,
        &keyring,
        [11; 32],
        cec_crypto::reference_profile_id(),
    )
    .unwrap();
    let receiver = setup.receiver().unwrap();
    assert!(receiver == setup.receiver().unwrap());
    let ciphertext = fs::read(wallet.join("enrollment.age")).unwrap();
    assert!(ciphertext.starts_with(b"age-encryption.org/v1\n"));
    let data = crate::wallet_setup::WalletSetup::read_data(&wallet, &keyring).unwrap();
    assert!(data.next_receiver == [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(!ciphertext.windows(32).any(|part| part == data.seed));
    drop(setup);
    let reopened = crate::wallet_setup::WalletSetup::open(&wallet, &keyring).unwrap();
    assert!(receiver == reopened.receiver().unwrap());
    assert!(fs::read(wallet.join("enrollment.age")).unwrap() == ciphertext);
    assert!(
        crate::wallet_setup::WalletSetup::create(
            &wallet,
            &keyring,
            [11; 32],
            cec_crypto::reference_profile_id()
        )
        .is_err()
    );
    assert!(fs::read(wallet.join("enrollment.age")).unwrap() == ciphertext);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn current_setup_foreign_profile_refuses_before_creating_destinations() {
    let root = scratch();
    let wallet = root.join("wallet");
    let keyring = root.join("keyring");
    let mut foreign = cec_crypto::reference_profile_id();
    foreign[0] ^= 1;
    assert!(matches!(
        crate::wallet_setup::WalletSetup::create(&wallet, &keyring, [11; 32], foreign),
        Err(WalletError::Network)
    ));
    assert!(!wallet.exists() && !keyring.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn recovery_amount_boundaries_preserve_exact_positive_native_outputs() {
    let maximum = u128::from(u64::MAX);
    for (total, fee, expected) in [
        (maximum, 1, vec![u64::MAX - 1]),
        (maximum + 1, 1, vec![u64::MAX]),
        (maximum + 10, 1, vec![u64::MAX, 9]),
        (2 * maximum, 1, vec![u64::MAX, u64::MAX - 1]),
        (2 * maximum, 0, vec![u64::MAX, u64::MAX]),
        (u128::from(i64::MAX as u64) + 1, i64::MAX as u64, vec![1]),
        (1, 0, vec![1]),
    ] {
        let values = recovery_output_values(total, fee).unwrap();
        assert!(values == expected, "RECOVERY_AMOUNT_BOUNDARY");
        assert!(values.len() <= cec_crypto::ACTIONS, "NATIVE_OUTPUT_LIMIT");
        assert!(values.iter().all(|value| *value > 0), "POSITIVE_OUTPUTS");
        let sum: u128 = values.iter().map(|value| u128::from(*value)).sum();
        assert!(sum + u128::from(fee) == total, "EXACT_CONSERVATION");
    }
}

#[test]
fn recovery_amount_refuses_insufficient_zero_and_unsupported_aggregates() {
    for (total, fee) in [(0, 0), (0, 1), (1, 1), (1, 2), (20, 21)] {
        assert!(matches!(
            recovery_output_values(total, fee),
            Err(WalletError::Insufficient)
        ));
    }
    for total in [2 * u128::from(u64::MAX) + 1, u128::MAX] {
        assert!(matches!(
            recovery_output_values(total, 1),
            Err(WalletError::Arithmetic)
        ));
    }
}
