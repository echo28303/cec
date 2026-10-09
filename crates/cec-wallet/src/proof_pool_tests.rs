use super::*;
use cec_core::cj;
use cec_ledger::{NetworkDescriptor, generate_genesis};
use ed25519_dalek::SigningKey;
use libp2p_identity::Keypair;
use serde_json::json;
use std::{fs, os::unix::fs::DirBuilderExt, time::Instant};

#[test]
fn proof_builder_pool_boundary_routes_only_builder_and_restores_caller() {
    assert!(rayon::current_thread_index().is_none());
    let legacy = run_proof_builder(None, || {
        assert!(rayon::current_thread_index().is_none());
        17
    });
    assert_eq!(legacy, 17);
    for width in [1, 8, 10, 32] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(width)
            .build()
            .unwrap();
        let observed = run_proof_builder(Some(&pool), || {
            assert!(rayon::current_thread_index().is_some());
            rayon::current_num_threads()
        });
        assert_eq!(observed, width);
        assert!(rayon::current_thread_index().is_none());
    }
}

fn scratch() -> std::path::PathBuf {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/wallet-proof-pool-tests");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)
        .unwrap();
    let mut nonce = [0; 16];
    OsRng.fill_bytes(&mut nonce);
    let directory = parent.join(hex::encode(nonce));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    directory
}

fn descriptor() -> NetworkDescriptor {
    let roster = (0..4)
        .map(|_| {
            let mut seed = Zeroizing::new([0; 32]);
            OsRng.fill_bytes(seed.as_mut());
            let cec = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            OsRng.fill_bytes(seed.as_mut());
            let comet = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            json!({"cec_public_key_hex":hex::encode(cec),
                "comet_public_key_hex":hex::encode(comet),
                "transport_peer_id":Keypair::generate_ed25519().public().to_peer_id().to_string()})
        })
        .collect::<Vec<_>>();
    let mut nonce = [0; 32];
    OsRng.fill_bytes(&mut nonce);
    let raw = cj::encode(&json!({"schema_version":"cec-network-descriptor-v0",
        "protocol_version":0,"epoch":0,"network_nonce_hex":hex::encode(nonce),
        "mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
        "roster":roster,"fixed_fee_atomic":"1","consensus_limits":{
            "max_transaction_bytes":10000,"max_frame_bytes":65536,
            "max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}}))
    .unwrap();
    NetworkDescriptor::parse(&raw).unwrap()
}

#[test]
#[ignore = "genuine genesis plus two native payment proofs and synchronous encrypted wallet IO"]
fn genuine_proof_builder_pool_preserves_verified_durable_original_pending_history() {
    assert!(rayon::current_thread_index().is_none());
    let root = scratch();
    let descriptor = descriptor();
    let network = descriptor.network_id();
    let crypto = NativeCrypto::new();
    let profile = descriptor.profile_id();
    let mut recipient = Wallet::create(
        &root.join("recipient"),
        &root.join("recipient-keyring"),
        network,
        profile,
    )
    .unwrap();
    let request =
        PaymentRequest::from_address(&recipient.receiver().unwrap(), &network, 18).unwrap();
    drop(recipient);
    let mut senders = Vec::new();
    let mut outputs = Vec::new();
    for width in [1, 8] {
        let directory = root.join(format!("sender-{width}"));
        let keyring = root.join(format!("sender-{width}-keyring"));
        let mut wallet = Wallet::create(&directory, &keyring, network, profile).unwrap();
        outputs.push(PaymentOutput::new(
            address::decode_address(&wallet.receiver().unwrap(), &network).unwrap(),
            20,
        ));
        senders.push((width, directory, keyring, wallet));
    }
    let genesis = generate_genesis(&crypto, &descriptor, &outputs).unwrap();
    let ledger = Ledger::initialize(
        &crypto,
        descriptor.bytes(),
        &genesis.metadata,
        &genesis.bundles,
    )
    .unwrap();
    let mut unique = BTreeSet::new();
    for (width, directory, keyring, mut wallet) in senders {
        wallet
            .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
            .unwrap();
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(width)
            .build()
            .unwrap();
        let mut timings = WalletTimings::new(Instant::now());
        let submission = wallet
            .prepare_payment_with_timings_in_proof_pool(&crypto, &request, &mut timings, &pool)
            .unwrap();
        assert!(rayon::current_thread_index().is_none());
        let tx = *submission.tx_id();
        assert!(unique.insert(tx));
        let original = submission.bytes().to_vec();
        let verified = crypto
            .verify_payment(
                &original,
                &ledger.payment_context(),
                ledger.accepted_roots(),
            )
            .unwrap();
        assert_eq!(*verified.tx_id(), tx);
        let mut malformed = original.clone();
        *malformed.last_mut().unwrap() ^= 1;
        assert!(
            crypto
                .verify_payment(
                    &malformed,
                    &ledger.payment_context(),
                    ledger.accepted_roots()
                )
                .is_err()
        );
        assert!(timings.stages().all(|(_, offset)| offset.is_some()));
        assert!(
            timings
                .native()
                .stages()
                .all(|(_, offset)| offset.is_some())
        );
        assert_eq!(wallet.balances().unwrap().pending, 20);
        assert_eq!(wallet.balances().unwrap().spendable, 0);
        let persisted = wallet.disk.clone();
        assert_eq!(persisted.operations.len(), 1);
        assert!(persisted.operations[0].bytes == original);
        assert!(persisted.operations[0].state == OperationState::Pending);
        drop(wallet);
        let mut reopened = Wallet::open(&directory, &keyring).unwrap();
        // Compare the complete encrypted private state without formatting it
        // on failure: operation order/inputs/state, receiver/change cursors,
        // receipts, original identity and monotonic history all stay bound.
        assert!(reopened.disk == persisted);
        assert!(reopened.retry(&tx).unwrap().bytes() == original);
        reopened
            .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
            .unwrap();
        assert!(reopened.disk == persisted);
        assert_eq!(reopened.balances().unwrap().pending, 20);
        assert_eq!(reopened.balances().unwrap().spendable, 0);
        assert!(matches!(
            reopened.prepare_payment_with_timings_in_proof_pool(
                &crypto,
                &request,
                &mut timings,
                &pool
            ),
            Err(WalletError::Insufficient)
        ));
        assert!(reopened.disk == persisted);
        assert!(reopened.retry(&tx).unwrap().bytes() == original);
    }
    assert_eq!(unique.len(), 2);
    // This is genuine wallet/proof component qualification, with no native
    // engine, certificate campaign, throughput claim or initializer attempt.
}
