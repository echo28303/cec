//! All values in this module/fixture are PUBLIC SYNTHETIC test data.

use super::*;
use std::collections::BTreeSet;

fn hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

// Published primitive answers, independent of the CEC encoder/fixtures.
// https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1
#[test]
fn rfc5869_sha256_case_1() {
    let (prk, hkdf) =
        Hkdf::<Sha256>::extract(Some(&hex::<13>("000102030405060708090a0b0c")), &[0x0b; 22]);
    assert_eq!(
        prk.as_slice(),
        hex::<32>("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let mut output = [0; 42];
    hkdf.expand(&hex::<10>("f0f1f2f3f4f5f6f7f8f9"), &mut output)
        .unwrap();
    assert_eq!(
        output,
        hex::<42>(concat!(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
            "34007208d5b887185865"
        ))
    );
}

// https://www.rfc-editor.org/rfc/rfc5869#appendix-A.3
#[test]
fn rfc5869_sha256_case_3() {
    let (prk, hkdf) = Hkdf::<Sha256>::extract(Some(&[]), &[0x0b; 22]);
    assert_eq!(
        prk.as_slice(),
        hex::<32>("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
    );
    let mut output = [0; 42];
    hkdf.expand(&[], &mut output).unwrap();
    assert_eq!(
        output,
        hex::<42>(concat!(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d",
            "9d201395faa4b61a96c8"
        ))
    );
}

#[test]
fn independent_cec_vectors_and_repeatability() {
    let mut roots = BTreeSet::new();
    let mut networks = BTreeSet::new();
    let mut accounts = BTreeSet::new();
    let mut purposes = BTreeSet::new();
    let mut outputs = BTreeSet::new();
    let mut count = 0;
    for line in include_str!("../tests/vectors.txt").lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 7);
        let root_bytes = hex::<32>(fields[0]);
        let namespace = hex::<32>(fields[1]);
        let index: u32 = fields[2].parse().unwrap();
        let purpose: u16 = fields[3].parse().unwrap();
        let expected_network = hex::<32>(fields[4]);
        let expected_account = hex::<32>(fields[5]);
        let expected_leaf = hex::<32>(fields[6]);
        let root = RootSecret::from_bytes(root_bytes);
        let path = DerivationPath {
            version: DerivationVersion::DevV1,
            network_namespace: namespace,
            account_index: index,
            purpose: Purpose::FinancialSeed,
        };
        assert_eq!(*root.derive_network(&path), expected_network);
        let account = root.derive_account(&path);
        assert_eq!(*account, expected_account);
        for _ in 0..2 {
            match purpose {
                1 => assert_eq!(
                    root.derive_nam_account_seed(path).borrow_for_nam(),
                    &expected_leaf
                ),
                // Test-only domain, not a production purpose or viewer API.
                65535 => assert_eq!(
                    *derive_purpose(&account, path.version, 65535),
                    expected_leaf
                ),
                _ => panic!("unexpected synthetic fixture purpose"),
            }
        }
        roots.insert(root_bytes);
        networks.insert(namespace);
        accounts.insert(index);
        purposes.insert(purpose);
        assert!(outputs.insert(expected_leaf), "duplicate synthetic output");
        count += 1;
    }
    assert_eq!(count, 8);
    assert_eq!(roots.len(), 2);
    assert_eq!(networks.len(), 2);
    assert_eq!(accounts, BTreeSet::from([0, 1, 0x01020304, u32::MAX]));
    assert_eq!(purposes, BTreeSet::from([1, 65535]));
}

#[test]
fn supported_version_and_nonsecret_errors() {
    assert_eq!(DerivationVersion::try_from(1), Ok(DerivationVersion::DevV1));
    assert_eq!(DerivationVersion::DevV1.as_u16(), 1);
    assert_eq!(Purpose::FinancialSeed.as_u16(), 1);
    for version in [0, 2, 256, u16::MAX] {
        let error = DerivationVersion::try_from(version).unwrap_err();
        assert_eq!(error, UnsupportedVersion);
        assert_eq!(format!("{error:?}"), "UnsupportedVersion");
        assert_eq!(error.to_string(), "unsupported W03 derivation version");
        assert!(std::error::Error::source(&error).is_none());
    }
}

#[test]
fn leaf_owns_its_seed_after_root_drops() {
    let seed = {
        let root = RootSecret::from_bytes(std::array::from_fn(|i| i as u8));
        root.derive_nam_account_seed(DerivationPath {
            version: DerivationVersion::DevV1,
            network_namespace: std::array::from_fn(|i| 0xa0 + i as u8),
            account_index: 0,
            purpose: Purpose::FinancialSeed,
        })
    };
    let borrowed: &[u8; 32] = seed.borrow_for_nam();
    assert_eq!(borrowed.len(), 32);
}
