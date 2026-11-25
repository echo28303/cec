//! Shared test-only signed viewing fixture inputs and exact public helper pins.
//! Owning validation and native application always call their actual libraries.
use cec_disclosure::{
    account_view::{Content, Delivery, NativeContext, ReadScope},
    bounded_worker::{self, Limits, PinnedSealWorker},
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
type Id = [u8; 32];

// Source paths are installation inputs. Hashes bind compatible existing helper
// builds; copying freezes executable bytes without changing mutable build files.
pub(crate) fn helper(root: &Path, variable: &str, name: &str, expected: &str) -> (PathBuf, Id) {
    let source =
        PathBuf::from(std::env::var_os(variable).expect("explicit S01 public helper required"));
    let bytes = fs::read(source).unwrap();
    let digest: Id = Sha256::digest(&bytes).into();
    assert_eq!(hex::encode(digest), expected);
    let path = root.join(name);
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
    (path, digest)
}
pub(crate) fn nd1_helper(root: &Path) -> (PathBuf, Id) {
    const HISTORICAL: &str = "be88fe429884c62b034a5137648372b05187e331650493d880d2e348503b61b3";
    match std::env::var("CEC_SAVED_COPY_ND1_FIXTURE_SHA256") {
        Ok(digest) => helper(root, "CEC_SAVED_COPY_ND1_FIXTURE", "nd1", &digest),
        Err(std::env::VarError::NotPresent) => {
            assert!(std::env::var_os("CEC_SAVED_COPY_ND1_FIXTURE").is_none());
            helper(root, "CEC_S01_ND1_FIXTURE", "nd1", HISTORICAL)
        }
        Err(_) => panic!("invalid independently selected ND1 fixture digest"),
    }
}
fn delivery(worker: &PinnedSealWorker) -> (Zeroizing<[u8; 32]>, Vec<u8>) {
    let response = bounded_worker::exchange(
        worker,
        b"PNDRNAMF\x01\x01",
        Instant::now() + Duration::from_secs(30),
        Limits {
            input: 10,
            output: 1248,
            diagnostic: 4096,
        },
        &[],
    )
    .unwrap_or_else(|error| panic!("S01 ND1 helper refused: {:?}", error.kind()))
    .into_stdout();
    assert_eq!(response.len(), 1248);
    (
        Zeroizing::new(response[..32].try_into().unwrap()),
        response[32..].to_vec(),
    )
}
fn signed(key: &SigningKey, domain: &[u8], mut body: Vec<u8>) -> Vec<u8> {
    let mut message = domain.to_vec();
    message.push(1);
    message.extend((body.len() as u32).to_be_bytes());
    message.extend(&body);
    body.extend(key.sign(&message).to_bytes());
    body
}
// These are untrusted fixture inputs, with real test-only native signatures.
// The unchanged owning scope and crypto helpers validate every encoded byte;
// constructing them here does not create a validated handle or enrolled scope.
fn scopes() -> Vec<ReadScope> {
    (0..4)
        .map(|i| {
            let domain = (i % 2) as u8;
            let key = SigningKey::from_bytes(&[51 + domain; 32]);
            let public_key = key.verifying_key().to_bytes();
            let service: Id =
                Sha256::digest([b"CEC-PNDR-S09-SERVICE\x01".as_slice(), &public_key].concat())
                    .into();
            let namespace = [21 + i as u8; 32];
            let mut read = b"PNDRS09C\x03".to_vec();
            for id in [[1; 32], service, namespace, [8; 32]] {
                read.extend(id);
            }
            read.push(2);
            read.extend(16u32.to_be_bytes());
            read.extend(1024u64.to_be_bytes());
            read.extend(64u32.to_be_bytes());
            read.extend(1u64.to_be_bytes());
            assert_eq!(read.len(), 162);
            let mut discover = b"PNDRS11C\x01".to_vec();
            for id in [[1; 32], service, namespace, [4; 32], [7; 32]] {
                discover.extend(id);
            }
            discover.extend(1u64.to_be_bytes());
            discover.extend([1, 8]);
            assert_eq!(discover.len(), 179);
            ReadScope {
                role: 1 + (i / 2) as u8,
                domain,
                network: [1; 32],
                service,
                public_key,
                failure_domain: [10 + domain; 32],
                namespace,
                account: [5; 32],
                policy: [6; 32],
                catalog: [4; 32],
                configuration: [9; 32],
                max_events: 64,
                generation: 1,
                read: signed(&key, b"CEC-PNDR-S09-AUTH\x01", read),
                discover: signed(&key, b"CEC-PNDR-S11-AUTH\x01", discover),
            }
        })
        .collect()
}
fn references(pair: &[ReadScope]) -> (Id, Id) {
    let mut directory = b"PNDRS17-CONTACT-DIRECTORY\x01".to_vec();
    let mut policy = b"PNDRS17-CONTACT-POLICY\x01".to_vec();
    for s in pair {
        for id in [
            s.network,
            s.service,
            s.public_key,
            s.failure_domain,
            s.namespace,
            s.account,
            s.policy,
            s.catalog,
            s.configuration,
        ] {
            directory.extend(id);
        }
        directory.extend(s.max_events.to_be_bytes());
        for id in [s.account, s.policy, s.configuration] {
            policy.extend(id);
        }
        policy.extend(s.max_events.to_be_bytes());
    }
    (
        Sha256::digest(directory).into(),
        Sha256::digest(policy).into(),
    )
}
pub(crate) fn content(worker: &PinnedSealWorker) -> Content {
    let context = NativeContext {
        network: [1; 32],
        configuration: [2; 32],
        profile: [3; 32],
        genesis: [4; 32],
    };
    let mut owner = [0; 32];
    owner[0] = 9;
    let scopes = scopes();
    let (_, recovery) = delivery(worker);
    let deliveries = (1..=2)
        .map(|role| {
            let (seed, public) = delivery(worker);
            let issuer = cec_crypto::pndr_contacts::ContactIssuer::generate().unwrap();
            let root = issuer.public_key().contact_exchange_bytes();
            let (directory, policy) =
                references(&scopes[(role as usize - 1) * 2..role as usize * 2]);
            let mut bundle = b"PNDRS08B\x02".to_vec();
            bundle.extend(1u16.to_be_bytes());
            bundle.extend(root);
            for id in [
                context.network,
                context.configuration,
                context.profile,
                context.genesis,
            ] {
                bundle.extend(id);
            }
            bundle.extend(1u64.to_be_bytes());
            bundle.extend([0; 32]);
            bundle.extend(10u64.to_be_bytes());
            bundle.extend(20u64.to_be_bytes());
            bundle.push(4);
            bundle.extend(owner);
            bundle.extend(1u64.to_be_bytes());
            bundle.extend(public);
            bundle.extend(1u64.to_be_bytes());
            bundle.extend(&recovery);
            bundle.push(0);
            for suite in [0x647au16, 1, 3] {
                bundle.extend(suite.to_be_bytes());
            }
            for id in [directory, [6; 32], policy, [8; 32]] {
                bundle.extend(id);
            }
            bundle.push(1);
            assert_eq!(bundle.len(), cec_crypto::pndr_contacts::BUNDLE_BODY_LEN);
            bundle.extend(issuer.sign_bundle(&bundle).unwrap());
            Delivery {
                role,
                generation: 1,
                seed,
                contact_root: root,
                bundle,
            }
        })
        .collect();
    Content {
        owner,
        context,
        deliveries,
        scopes,
    }
}
