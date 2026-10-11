//! Recovery authority is exercised with real native payments below. Pure
//! journal tests cover structural bounds/associations, never cryptographic claims.
use super::tests::{commit_component, descriptor, fresh_signing_key, receipt, scratch};
use super::*;
use cec_core::{
    certificate::{Certificate, Vote},
    cj,
    wire::{Phase, put_bytes},
};
use cec_ledger::{NetworkDescriptor, generate_genesis};
use ed25519_dalek::{Signer, SigningKey};
use std::{fs, os::unix::process::ExitStatusExt, path::PathBuf, process::Command};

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

#[test]
#[ignore = "genuine proof/receipt/ledger components, durable two-output recovery, reopen and both-output re-spend"]
fn native_recovery_above_single_output_limit_persists_both_owned_outputs() {
    // These are genuine monetary and durable-wallet components. Mathematical
    // receipt fixtures and scan_verified do not establish native BFT acceptance.
    let root = scratch();
    let crypto = NativeCrypto::new();
    let keys = (0..4).map(|_| fresh_signing_key()).collect::<Vec<_>>();
    let mut descriptor_value: serde_json::Value =
        serde_json::from_slice(&descriptor(&keys)).unwrap();
    descriptor_value["schema_version"] = "cec-network-descriptor-v1".into();
    descriptor_value["recovery_contract"] = cec_ledger::RECOVERY_CONTRACT.into();
    let raw = cj::encode(&descriptor_value).unwrap();
    let descriptor = NetworkDescriptor::parse(&raw).unwrap();
    let network = descriptor.network_id();
    let profile = descriptor.profile_id();
    let mut wallet = Wallet::create(
        &root.join("sender"),
        &root.join("sender-keyring"),
        network,
        profile,
    )
    .unwrap();
    let mut recipient = Wallet::create(
        &root.join("recipient"),
        &root.join("recipient-keyring"),
        network,
        profile,
    )
    .unwrap();
    let first = address::decode_address(&wallet.receiver().unwrap(), &network).unwrap();
    let second = address::decode_address(&wallet.receiver().unwrap(), &network).unwrap();
    let third = address::decode_address(&wallet.receiver().unwrap(), &network).unwrap();
    let entry_max = 1_u64 << 63;
    // The production generator groups outputs in pairs. Zero padding keeps
    // each independently verified genesis entry within the signed-i64 bound.
    let genesis = generate_genesis(
        &crypto,
        &descriptor,
        &[
            PaymentOutput::new(first, entry_max),
            PaymentOutput::new(first, 0),
            PaymentOutput::new(second, entry_max - 10),
            PaymentOutput::new(second, 0),
            PaymentOutput::new(third, 20),
        ],
    )
    .unwrap();
    let mut ledger =
        Ledger::initialize(&crypto, &raw, &genesis.metadata, &genesis.bundles).unwrap();
    assert!(
        ledger.issued() == u128::from(u64::MAX) + 11,
        "LEGITIMATE_U128_SUPPLY"
    );
    wallet
        .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
        .unwrap();
    recipient
        .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
        .unwrap();

    // The production ordinary wallet merges the two large genesis notes to
    // reach M-10. The separate 20-unit note remains available and untouched.
    let self_address = wallet.receiver().unwrap();
    let merge_request =
        PaymentRequest::from_address(&self_address, &network, u64::MAX - 10).unwrap();
    let merge = wallet.prepare_payment(&crypto, &merge_request).unwrap();
    assert!(
        wallet.disk.operations[0].inputs.len() == 2,
        "GENUINE_TWO_INPUT_MERGE"
    );
    let merge_final = receipt(&ledger, merge.bytes(), &keys);
    commit_component(&crypto, &mut ledger, &merge_final);
    wallet.scan_verified(&crypto, &ledger).unwrap();
    assert!(wallet.balances().unwrap().spendable == u128::from(u64::MAX) + 10);

    let destination = recipient.receiver().unwrap();
    let request = PaymentRequest::from_address(&destination, &network, u64::MAX).unwrap();
    let original = wallet.prepare_payment(&crypto, &request).unwrap();
    let original_tx = *original.tx_id();
    assert!(
        wallet.disk.operations[1].inputs.len() == 2,
        "ABOVE_M_ORIGINAL_INPUTS"
    );
    let before_counter = wallet.disk.next_change;
    let before_receiver = wallet.disk.next_receiver;
    let viewing = wallet.viewing_key().unwrap();
    let first_change = viewing.address_at(
        zip32::DiversifierIndex::from(before_counter),
        Scope::Internal,
    );
    let mut once = before_counter;
    increment_diversifier(&mut once).unwrap();
    let second_change = viewing.address_at(zip32::DiversifierIndex::from(once), Scope::Internal);
    let mut expected_counter = once;
    increment_diversifier(&mut expected_counter).unwrap();

    let recovery = wallet.prepare_recovery(&crypto, &original_tx).unwrap();
    let recovery_tx = *recovery.tx_id();
    assert!(
        wallet.disk.next_change == expected_counter,
        "BOTH_COUNTERS_DURABLE"
    );
    assert!(
        wallet.disk.next_receiver == before_receiver,
        "EXTERNAL_COUNTER_UNCHANGED"
    );
    let verified = crypto
        .verify_payment(
            recovery.bytes(),
            &ledger.payment_context(),
            ledger.accepted_roots(),
        )
        .unwrap();
    let owned = verified.trial_decrypt(&viewing.to_ivk(Scope::Internal));
    assert!(owned.len() == 2, "BOTH_OUTPUTS_DECRYPT");
    assert!(
        owned
            .iter()
            .any(|note| note.address == first_change && note.note.value().inner() == u64::MAX),
        "FIRST_OWNED_VALUE"
    );
    assert!(
        owned
            .iter()
            .any(|note| note.address == second_change && note.note.value().inner() == 9),
        "SECOND_OWNED_VALUE"
    );
    let stable_ciphertext = fs::read(root.join("sender/wallet.age")).unwrap();
    assert!(
        wallet
            .prepare_recovery(&crypto, &original_tx)
            .unwrap()
            .bytes()
            == recovery.bytes()
    );
    assert!(
        wallet.disk.next_change == expected_counter,
        "RETRY_COUNTER_STABLE"
    );
    assert!(fs::read(root.join("sender/wallet.age")).unwrap() == stable_ciphertext);
    drop(wallet);
    wallet = Wallet::open(&root.join("sender"), &root.join("sender-keyring")).unwrap();
    assert!(
        wallet.disk.next_change == expected_counter,
        "REOPEN_COUNTERS"
    );
    wallet.scan_verified(&crypto, &ledger).unwrap();
    assert!(
        wallet
            .prepare_recovery(&crypto, &original_tx)
            .unwrap()
            .bytes()
            == recovery.bytes()
    );
    assert!(
        wallet.disk.next_change == expected_counter,
        "REOPEN_RETRY_COUNTER_STABLE"
    );

    let finalized = recovery_receipt(&ledger, recovery.bytes(), &keys);
    wallet.receive_final(&crypto, &finalized, None).unwrap();
    assert!(wallet.balances().unwrap().final_not_yet_spendable == u128::from(u64::MAX) + 9);
    commit_component(&crypto, &mut ledger, &finalized);
    wallet.scan_verified(&crypto, &ledger).unwrap();
    assert!(wallet.operation_state(&original_tx).unwrap() == OperationStatus::Recovered);
    assert!(wallet.balances().unwrap().spendable == u128::from(u64::MAX) + 9);
    let successors = wallet
        .notes
        .values()
        .filter(|note| note.origin == recovery_tx)
        .collect::<Vec<_>>();
    assert!(successors.len() == 2, "TWO_CHECKPOINTED_SUCCESSORS");
    for note in successors {
        assert!(note.state == NoteState::Spendable, "SUCCESSOR_SPENDABLE");
        let position = note.position.unwrap();
        let commitment = ExtractedNoteCommitment::from(note.note.commitment());
        assert!(
            ledger.tree().witness(position).unwrap().root(commitment) == ledger.tree().root(),
            "SUCCESSOR_WITNESS"
        );
    }
    // Paying M again requires both recovered notes; its change is exactly 8.
    let onward = wallet.prepare_payment(&crypto, &request).unwrap();
    let operation = wallet
        .disk
        .operations
        .iter()
        .find(|op| op.tx == *onward.tx_id())
        .unwrap();
    assert!(operation.inputs.len() == 2, "BOTH_OUTPUTS_RESPENT");
    for note in &owned {
        assert!(
            operation
                .inputs
                .contains(&note.note.nullifier(&viewing).to_bytes()),
            "EXACT_SUCCESSOR_INPUT"
        );
    }
    let onward_final = receipt(&ledger, onward.bytes(), &keys);
    commit_component(&crypto, &mut ledger, &onward_final);
    wallet.scan_verified(&crypto, &ledger).unwrap();
    recipient.scan_verified(&crypto, &ledger).unwrap();
    assert!(recipient.balances().unwrap().spendable == u128::from(u64::MAX));
    assert!(wallet.balances().unwrap().spendable == 8);
    assert!(ledger.burned() == 3, "ONLY_COMMITTED_FEES_BURNED");
    assert!(
        ledger.issued()
            == ledger.burned()
                + recipient.balances().unwrap().spendable
                + wallet.balances().unwrap().spendable,
        "END_TO_END_CONSERVATION"
    );
}

fn journal() -> WalletDisk {
    WalletDisk {
        version: VERSION.into(),
        recovery_v2: false,
        seed: [0x42; 32],
        network: [3; 32],
        profile: cec_crypto::reference_profile_id(),
        binding: Some(Binding {
            config: [4; 32],
            genesis: [5; 32],
            fee: 1,
        }),
        next_receiver: [0; 11],
        next_change: [0; 11],
        seed_only_guard: false,
        contradiction_guard: false,
        contradiction_evidence: None,
        resolution_cursor: 0,
        observed: None,
        operations: Vec::new(),
        receipts: Vec::new(),
        escrows: Vec::new(),
        escrow_preparations: Vec::new(),
        swap_restore_uncertain: false,
    }
}

fn structural_operation(disk: &WalletDisk, marker: u8, recovery_of: Option<Id>) -> Operation {
    let binding = disk.binding.as_ref().unwrap();
    let context = cec_crypto::PaymentContext {
        network_id: disk.network,
        config_hash: binding.config,
        profile_id: disk.profile,
        fee: binding.fee,
    };
    let mut bytes = vec![0; PAYMENT_BYTES];
    bytes[..HEADER_BYTES].copy_from_slice(&context.header_bytes().unwrap());
    bytes[HEADER_BYTES - 1] = if recovery_of.is_some() { 2 } else { 1 };
    bytes[HEADER_BYTES] = marker;
    Operation {
        tx: cec_crypto::transaction_id(&bytes),
        bytes,
        inputs: vec![[6; 32], [7; 32]],
        state: OperationState::Pending,
        recovery_of,
        invalidated: None,
    }
}

#[test]
fn recovery_journal_defaults_preserve_legacy_exact_bytes() {
    let mut disk = journal();
    disk.operations.push(structural_operation(&disk, 1, None));
    let encoded = encode(&disk).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    assert!(value["operations"][0].get("recovery_of").is_none());
    assert!(decode_disk(&encoded).unwrap() == disk);
}

#[test]
fn recovery_journal_allows_only_one_linked_active_overlap() {
    let mut disk = journal();
    let original = structural_operation(&disk, 1, None);
    let recovery = structural_operation(&disk, 2, Some(original.tx));
    disk.operations = vec![original.clone(), recovery.clone()];
    assert!(validate_disk(&disk).is_ok());
    assert!(decode_disk(&encode(&disk).unwrap()).unwrap() == disk);

    let mut unlinked = disk.clone();
    unlinked
        .operations
        .push(structural_operation(&disk, 3, None));
    assert!(matches!(
        validate_disk(&unlinked),
        Err(WalletError::Artifact)
    ));
    let mut duplicate_child = disk.clone();
    duplicate_child
        .operations
        .push(structural_operation(&disk, 3, Some(original.tx)));
    assert!(matches!(
        validate_disk(&duplicate_child),
        Err(WalletError::Artifact)
    ));
    let mut missing_parent = disk.clone();
    missing_parent.operations.remove(0);
    assert!(matches!(
        validate_disk(&missing_parent),
        Err(WalletError::Artifact)
    ));
    let mut wrong_inputs = disk.clone();
    wrong_inputs.operations[1].inputs[0] = [0xf1; 32];
    assert!(matches!(
        validate_disk(&wrong_inputs),
        Err(WalletError::Artifact)
    ));
    let mut subset = disk.clone();
    subset.operations[1].inputs.pop();
    assert!(matches!(validate_disk(&subset), Err(WalletError::Artifact)));
    subset.operations[0].state = OperationState::Conflicted;
    assert!(validate_disk(&subset).is_ok());
    let mut empty_subset = subset.clone();
    empty_subset.operations[1].inputs.clear();
    assert!(matches!(
        validate_disk(&empty_subset),
        Err(WalletError::Artifact)
    ));
    let mut nested = disk.clone();
    nested
        .operations
        .push(structural_operation(&disk, 3, Some(recovery.tx)));
    assert!(matches!(validate_disk(&nested), Err(WalletError::Artifact)));
    let mut forged_terminal = disk.clone();
    forged_terminal.operations[0].state = OperationState::Recovered;
    assert!(matches!(
        validate_disk(&forged_terminal),
        Err(WalletError::Artifact)
    ));
    forged_terminal.operations[1].state = OperationState::Checkpointed;
    assert!(validate_disk(&forged_terminal).is_ok());
    let mut wrong_kind = disk.clone();
    wrong_kind.operations[1].bytes[HEADER_BYTES - 1] = 1;
    wrong_kind.operations[1].tx = cec_crypto::transaction_id(&wrong_kind.operations[1].bytes);
    assert!(matches!(
        validate_disk(&wrong_kind),
        Err(WalletError::Artifact)
    ));
}

#[test]
fn v2_journal_retains_invalidated_siblings_with_one_active_candidate() {
    // Structural-only metadata fixture: actual committed invalidation is
    // independently re-derived by scan and preparation in the genuine test.
    let mut disk = journal();
    disk.recovery_v2 = true;
    disk.observed = Some(Observed {
        height: 1,
        state_hash: [30; 32],
    });
    let mut original = structural_operation(&disk, 1, None);
    original.state = OperationState::Conflicted;
    let mut old = structural_operation(&disk, 2, Some(original.tx));
    old.state = OperationState::Conflicted;
    old.invalidated = Some(Invalidation {
        nullifier: [6; 32],
        spending_tx: [31; 32],
        height: 1,
        state_hash: [30; 32],
    });
    let mut next = structural_operation(&disk, 3, Some(original.tx));
    next.inputs = vec![[7; 32]];
    disk.operations = vec![original.clone(), old.clone(), next];
    assert!(validate_disk(&disk).is_ok());
    assert!(decode_disk(&encode(&disk).unwrap()).unwrap() == disk);
    let mut duplicate = disk.clone();
    let mut another = structural_operation(&disk, 4, Some(original.tx));
    another.inputs = vec![[7; 32]];
    duplicate.operations.push(another);
    assert!(matches!(
        validate_disk(&duplicate),
        Err(WalletError::Artifact)
    ));
    let mut unsupported = disk.clone();
    unsupported.recovery_v2 = false;
    assert!(matches!(
        validate_disk(&unsupported),
        Err(WalletError::Artifact)
    ));
    let mut future = disk.clone();
    future.operations[1].invalidated.as_mut().unwrap().height = 2;
    assert!(matches!(validate_disk(&future), Err(WalletError::Artifact)));
    assert!(resolution_selection(&disk, 16).unwrap().0 == vec![original.tx]);
    assert!(disk.operations[1].bytes == old.bytes);
}

#[test]
fn v2_resolution_selection_includes_uncheckpointed_final_originals() {
    let mut disk = journal();
    let mut original = structural_operation(&disk, 40, None);
    original.state = OperationState::Final;
    disk.operations.push(original.clone());
    assert!(resolution_selection(&disk, 16).unwrap().0.is_empty());
    disk.recovery_v2 = true;
    assert!(resolution_selection(&disk, 16).unwrap().0 == vec![original.tx]);
}

#[test]
#[ignore = "genuine ordinary final exact completion and discovery of independently committed public Seal"]
fn native_v2_known_final_completes_original_without_refund_child() {
    use cec_core::recovery_v2::{Candidate, Disposition, Report, Resolve, Seal};
    let root = scratch();
    let crypto = NativeCrypto::new();
    let keys = (0..4).map(|_| fresh_signing_key()).collect::<Vec<_>>();
    let mut value: serde_json::Value = serde_json::from_slice(&descriptor(&keys)).unwrap();
    value["schema_version"] = "cec-network-descriptor-v2".into();
    value["recovery_contract"] = cec_ledger::RECOVERY_V2_CONTRACT.into();
    let mut f = fixture_from_raw(root, crypto, keys, cj::encode(&value).unwrap());
    let tx = *f.original.tx_id();
    let final_original = receipt(&f.ledger, f.original.bytes(), &f.keys);
    f.wallet
        .receive_final(&f.crypto, &final_original, None)
        .unwrap();
    let before = f.wallet.disk.clone();
    let ciphertext = fs::read(f.root.join("sender/wallet.age")).unwrap();
    assert!(f.wallet.recovery_work_ids(&tx, 16).unwrap().is_empty());
    let exact = f.wallet.retry_final_original(&tx).unwrap();
    assert!(exact.bytes() == f.original.bytes() && *exact.tx_id() == tx);
    assert!(f.wallet.disk == before);
    assert!(fs::read(f.root.join("sender/wallet.age")).unwrap() == ciphertext);
    assert!(f.wallet.recovery_eligible(&tx).unwrap());
    assert!(f.wallet.resolution_batch(16).unwrap().0 == vec![tx]);
    assert!(matches!(
        f.wallet.prepare_recovery(&f.crypto, &tx),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(
        f.wallet
            .disk
            .operations
            .iter()
            .all(|op| op.recovery_of.is_none())
    );

    // Another owner-capable driver supplies genuine work; the target wallet
    // has no private child association with this public Seal. P's genuine PC
    // predates Seal and the complete report fixtures must disclose P.
    let receiver = f
        .wallet
        .viewing_key()
        .unwrap()
        .address_at(99_u32, Scope::Internal);
    let (recovery_bytes, _) =
        single_real_input_payment(&f.wallet, &f.crypto, &f.ledger, 40, true, receiver);
    let seal = Seal {
        context: f.ledger.context(),
        payment: recovery_bytes,
    };
    let seal_id = seal.id().unwrap();
    commit_v2_control(&f.crypto, &mut f.ledger, seal.encode_entry().unwrap());
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.wallet.recovery_work_ids(&tx, 16).unwrap() == vec![seal_id]);
    assert!(
        f.wallet
            .disk
            .operations
            .iter()
            .all(|op| op.recovery_of.is_none())
    );
    assert!(matches!(
        f.wallet.retry_final_original(&tx),
        Err(WalletError::RecoveryGuarded)
    ));
    let sealed = f.ledger.recovery_seal(&seal_id).unwrap();
    let reports = (0..f.ledger.descriptor().roster().quorum())
        .map(|signer| {
            let mut report = Report {
                context: f.ledger.context(),
                seal_id,
                seal_height: sealed.first_height(),
                scope: *sealed.scope(),
                signer: signer as u32,
                candidates: vec![tx],
                signature: [0; 64],
            };
            report.signature = f.keys[signer].sign(&report.statement().unwrap()).to_bytes();
            report
        })
        .collect();
    let decoded = Receipt::decode(
        &final_original,
        &f.ledger.context(),
        f.ledger.descriptor().roster(),
        PAYMENT_BYTES,
    )
    .unwrap();
    let resolve = Resolve {
        context: f.ledger.context(),
        seal_id,
        reports,
        candidates: vec![Candidate {
            id: tx,
            payment: f.original.bytes().to_vec(),
            reserve: decoded.reserve.certificate().clone(),
        }],
        selected: vec![tx],
        disposition: Disposition::OrdinarySelected,
    };
    commit_v2_control(&f.crypto, &mut f.ledger, resolve.encode_entry().unwrap());
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    f.recipient.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.wallet.operation_state(&tx).unwrap() == OperationStatus::Checkpointed);
    assert!(
        f.wallet.disk.operations.len() == 1
            && f.wallet.disk.operations[0].bytes == f.original.bytes()
    );
    assert!(f.wallet.disk.next_change == before.next_change);
    assert!(f.wallet.balances().unwrap().spendable == 39);
    assert!(f.recipient.balances().unwrap().spendable == 60);
    assert!(f.ledger.burned() == 1);
    assert!(matches!(
        f.wallet.retry_final_original(&tx),
        Err(WalletError::TerminalOperation)
    ));
}

fn commit_v2_control(crypto: &NativeCrypto, ledger: &mut Ledger, entry: Vec<u8>) {
    let prepared = ledger
        .prepare(crypto, ledger.height() + 1, &[entry])
        .unwrap();
    ledger.activate(&prepared).unwrap();
}

fn empty_v2_resolution(
    ledger: &Ledger,
    seal_id: Id,
    keys: &[SigningKey],
    disposition: cec_core::recovery_v2::Disposition,
) -> Vec<u8> {
    use cec_core::recovery_v2::{Disposition, Report, Resolve};
    let seal = ledger.recovery_seal(&seal_id).unwrap();
    let reports = (0..ledger.descriptor().roster().quorum())
        .map(|signer| {
            let mut report = Report {
                context: ledger.context(),
                seal_id,
                seal_height: seal.first_height(),
                scope: *seal.scope(),
                signer: signer as u32,
                candidates: Vec::new(),
                signature: [0; 64],
            };
            report.signature = keys[signer].sign(&report.statement().unwrap()).to_bytes();
            report
        })
        .collect();
    Resolve {
        context: ledger.context(),
        seal_id,
        reports,
        candidates: Vec::new(),
        selected: if disposition == Disposition::RecoverySelected {
            vec![seal.recovery_id()]
        } else {
            Vec::new()
        },
        disposition,
    }
    .encode_entry()
    .unwrap()
}

#[test]
#[ignore = "genuine v2 invalidated child, survivor replacement with fresh padding, encrypted reopen and successor spend"]
fn native_v2_invalidated_child_continues_with_verified_owned_survivor() {
    use cec_core::recovery_v2::{Disposition, Seal};
    // Genuine native proofs and durable wallet/ledger components. The signed
    // reports below are explicit complete empty mathematical fixtures, not
    // evidence of a native validator's retained-history enumeration.
    let root = scratch();
    let crypto = NativeCrypto::new();
    let keys = (0..4).map(|_| fresh_signing_key()).collect::<Vec<_>>();
    let mut value: serde_json::Value = serde_json::from_slice(&descriptor(&keys)).unwrap();
    value["schema_version"] = "cec-network-descriptor-v2".into();
    value["recovery_contract"] = cec_ledger::RECOVERY_V2_CONTRACT.into();
    let mut f = fixture_from_raw(root, crypto, keys, cj::encode(&value).unwrap());
    let original = *f.original.tx_id();
    let old = f.wallet.prepare_recovery(&f.crypto, &original).unwrap();
    let old_bytes = old.bytes().to_vec();
    let old_tx = *old.tx_id();
    // Authorize W before Seal. P has no RC/PC; this fixture never fabricates
    // two conflicting live ordinary quorum certificates.
    let mut winner = fork_for_test(&f.before_prepare, &f.root, "v2-winner");
    winner.scan_verified(&f.crypto, &f.ledger).unwrap();
    let destination = f.recipient.receiver().unwrap();
    let request =
        PaymentRequest::from_address(&destination, &f.ledger.context().network, 59).unwrap();
    let winning = winner.prepare_payment(&f.crypto, &request).unwrap();
    let winning_final = receipt(&f.ledger, winning.bytes(), &f.keys);
    let seal = Seal {
        context: f.ledger.context(),
        payment: old_bytes.clone(),
    };
    let old_seal = seal.id().unwrap();
    commit_v2_control(&f.crypto, &mut f.ledger, seal.encode_entry().unwrap());
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(matches!(
        f.wallet.retry(&original),
        Err(WalletError::TerminalOperation)
    ));
    assert!(
        f.wallet
            .prepare_recovery(&f.crypto, &original)
            .unwrap()
            .bytes()
            == old_bytes
    );
    assert!(matches!(
        f.wallet.receive_final(
            &f.crypto,
            &recovery_receipt(&f.ledger, &old_bytes, &f.keys),
            None
        ),
        Err(WalletError::Receipt)
    ));
    commit_component(&f.crypto, &mut f.ledger, &winning_final);
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.wallet.operation_state(&original).unwrap() == OperationStatus::Conflicted);
    assert!(f.wallet.recovery_eligible(&original).unwrap());
    assert!(f.wallet.balances().unwrap().pending == 40);
    assert!(f.wallet.balances().unwrap().spendable == 0);
    assert!(
        f.wallet
            .disk
            .operations
            .iter()
            .find(|op| op.tx == old_tx)
            .unwrap()
            .invalidated
            .is_some()
    );
    assert!(f.wallet.recovery_work_ids(&original, 16).unwrap() == vec![old_seal]);
    let close_old = empty_v2_resolution(&f.ledger, old_seal, &f.keys, Disposition::Superseded);
    commit_v2_control(&f.crypto, &mut f.ledger, close_old);
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(
        f.wallet.recovery_eligible(&original).unwrap(),
        "SUPERSEDED_IS_NOT_EPISODE_TERMINAL"
    );
    drop(f.wallet);
    f.wallet = Wallet::open(&f.root.join("sender"), &f.root.join("sender-keyring")).unwrap();
    assert!(matches!(
        f.wallet.prepare_recovery(&f.crypto, &original),
        Err(WalletError::NotSynchronized)
    ));
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    let counter = f.wallet.disk.next_change;
    let next = f.wallet.prepare_recovery(&f.crypto, &original).unwrap();
    assert!(next.tx_id() != old.tx_id());
    let child = f
        .wallet
        .disk
        .operations
        .iter()
        .find(|op| op.tx == *next.tx_id())
        .unwrap();
    assert!(child.inputs.len() == 1);
    let survivor = child.inputs[0];
    assert!(f.wallet.notes[&survivor].note.value().inner() == 40);
    let verified = f
        .crypto
        .verify_payment(
            next.bytes(),
            &f.ledger.payment_context(),
            f.ledger.accepted_roots(),
        )
        .unwrap();
    assert!(verified.nullifiers().contains(&survivor));
    assert!(
        verified
            .nullifiers()
            .iter()
            .any(|nf| !f.wallet.disk.operations[0].inputs.contains(nf)),
        "FRESH_NATIVE_PADDING"
    );
    let mut expected = counter;
    increment_diversifier(&mut expected).unwrap();
    assert!(f.wallet.disk.next_change == expected);
    assert!(
        f.wallet
            .disk
            .operations
            .iter()
            .filter(|op| op.recovery_of == Some(original))
            .count()
            == 2
    );
    assert!(
        f.wallet
            .disk
            .operations
            .iter()
            .find(|op| op.tx == old_tx)
            .unwrap()
            .bytes
            == old_bytes
    );
    drop(f.wallet);
    f.wallet = Wallet::open(&f.root.join("sender"), &f.root.join("sender-keyring")).unwrap();
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(
        f.wallet
            .prepare_recovery(&f.crypto, &original)
            .unwrap()
            .bytes()
            == next.bytes()
    );
    assert!(f.wallet.disk.next_change == expected);
    let seal = Seal {
        context: f.ledger.context(),
        payment: next.bytes().to_vec(),
    };
    let new_seal = seal.id().unwrap();
    commit_v2_control(&f.crypto, &mut f.ledger, seal.encode_entry().unwrap());
    let finish = empty_v2_resolution(&f.ledger, new_seal, &f.keys, Disposition::RecoverySelected);
    commit_v2_control(&f.crypto, &mut f.ledger, finish);
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.wallet.operation_state(&original).unwrap() == OperationStatus::Recovered);
    assert!(f.wallet.balances().unwrap().spendable == 39);
    assert!(f.wallet.balances().unwrap().pending == 0);
    assert!(matches!(
        f.wallet.retry(&original),
        Err(WalletError::TerminalOperation)
    ));
    assert!(matches!(
        f.wallet.retry(&old_tx),
        Err(WalletError::TerminalOperation)
    ));
    let onward_request =
        PaymentRequest::from_address(&destination, &f.ledger.context().network, 38).unwrap();
    let onward = f
        .wallet
        .prepare_payment(&f.crypto, &onward_request)
        .unwrap();
    let final_onward = receipt(&f.ledger, onward.bytes(), &f.keys);
    commit_component(&f.crypto, &mut f.ledger, &final_onward);
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    f.recipient.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.recipient.balances().unwrap().spendable == 97);
    assert!(f.ledger.burned() == 3);
    let backup = f.root.join("v2-seed.age");
    f.wallet.export_seed(&backup).unwrap();
    drop(f.wallet);
    let mut guarded = Wallet::restore_seed(
        &f.root.join("v2-seed-restored"),
        &f.root.join("v2-seed-keyring"),
        &f.root.join("sender-keyring"),
        &backup,
    )
    .unwrap();
    guarded.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(guarded.disk.recovery_v2 && guarded.balances().unwrap().spendable == 0);
    assert!(matches!(
        guarded.prepare_recovery(&f.crypto, &original),
        Err(WalletError::RecoveryGuarded)
    ));
}

#[test]
#[ignore = "genuine single-real-input episode closes despite retained unspent dummy nullifiers"]
fn native_v2_terminal_owned_subset_ignores_unspent_public_dummy() {
    use cec_core::recovery_v2::Seal;
    let root = scratch();
    let crypto = NativeCrypto::new();
    let keys = (0..4).map(|_| fresh_signing_key()).collect::<Vec<_>>();
    let mut value: serde_json::Value = serde_json::from_slice(&descriptor(&keys)).unwrap();
    value["schema_version"] = "cec-network-descriptor-v2".into();
    value["recovery_contract"] = cec_ledger::RECOVERY_V2_CONTRACT.into();
    let mut f = fixture_from_raw(root, crypto, keys, cj::encode(&value).unwrap());
    // Test-only retained pre-intent copies construct competing legitimate
    // owners. Only W obtains an ordinary receipt, before any Seal exists.
    let mut owner = fork_for_test(&f.before_prepare, &f.root, "single-owner");
    owner.scan_verified(&f.crypto, &f.ledger).unwrap();
    let mut winner = fork_for_test(&f.before_prepare, &f.root, "single-winner");
    winner.scan_verified(&f.crypto, &f.ledger).unwrap();
    let destination = f.recipient.receiver().unwrap();
    let request =
        PaymentRequest::from_address(&destination, &f.ledger.context().network, 59).unwrap();
    let original = owner.prepare_payment(&f.crypto, &request).unwrap();
    let original_tx = *original.tx_id();
    let real = owner.disk.operations[0].inputs[0];
    assert!(owner.disk.operations[0].inputs.len() == 1);
    let ordinary = f
        .crypto
        .verify_payment(
            original.bytes(),
            &f.ledger.payment_context(),
            f.ledger.accepted_roots(),
        )
        .unwrap();
    let dummy = *ordinary
        .nullifiers()
        .iter()
        .find(|nf| **nf != real)
        .unwrap();
    let recovery = owner.prepare_recovery(&f.crypto, &original_tx).unwrap();
    let winning = winner.prepare_payment(&f.crypto, &request).unwrap();
    let winning_final = receipt(&f.ledger, winning.bytes(), &f.keys);
    let seal = Seal {
        context: f.ledger.context(),
        payment: recovery.bytes().to_vec(),
    };
    let seal_id = seal.id().unwrap();
    commit_v2_control(&f.crypto, &mut f.ledger, seal.encode_entry().unwrap());
    commit_component(&f.crypto, &mut f.ledger, &winning_final);
    owner.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(
        !f.ledger.spends().contains_key(&dummy),
        "PUBLIC_DUMMY_STAYS_UNSPENT"
    );
    assert!(
        f.ledger
            .recovery_seal(&seal_id)
            .unwrap()
            .scope()
            .iter()
            .any(|nf| !f.ledger.spends().contains_key(nf)),
        "SEAL_PUBLIC_SCOPE_NOT_EPISODE_SCOPE"
    );
    assert!(
        !owner.recovery_eligible(&original_tx).unwrap(),
        "ALL_OWNED_INPUTS_CONSUMED"
    );
    assert!(owner.operation_state(&original_tx).unwrap() == OperationStatus::Conflicted);
    assert!(owner.balances().unwrap().pending == 0);
    assert!(owner.balances().unwrap().spendable == 40);
    assert!(owner.resolution_batch(16).unwrap().0.is_empty());
    assert!(matches!(
        owner.retry(&original_tx),
        Err(WalletError::TerminalOperation)
    ));
    let history = owner.disk.clone();
    drop(owner);
    owner = Wallet::open(
        &f.root.join("single-owner"),
        &f.root.join("single-owner-keyring"),
    )
    .unwrap();
    owner.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(owner.disk.operations == history.operations);
    assert!(!owner.recovery_eligible(&original_tx).unwrap());
    let onward_request =
        PaymentRequest::from_address(&destination, &f.ledger.context().network, 39).unwrap();
    let onward = owner.prepare_payment(&f.crypto, &onward_request).unwrap();
    let final_onward = receipt(&f.ledger, onward.bytes(), &f.keys);
    commit_component(&f.crypto, &mut f.ledger, &final_onward);
    owner.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(owner.balances().unwrap().spendable == 0);
}

#[test]
fn recovery_terminal_locks_preserve_legacy_guard_and_historical_records() {
    for state in [OperationState::Pending, OperationState::Final] {
        assert!(operation_locks_inputs(state, false));
        assert!(operation_locks_inputs(state, true));
    }
    assert!(operation_locks_inputs(OperationState::Conflicted, false));
    assert!(operation_locks_inputs(OperationState::Conflicted, true));
    for state in [OperationState::Checkpointed, OperationState::Recovered] {
        assert!(!operation_locks_inputs(state, false));
        assert!(!operation_locks_inputs(state, true));
    }
    let mut disk = journal();
    let mut old = structural_operation(&disk, 1, None);
    old.state = OperationState::Conflicted;
    let replacement = structural_operation(&disk, 2, None);
    disk.operations = vec![old.clone(), replacement];
    assert!(matches!(validate_disk(&disk), Err(WalletError::Artifact)));
    assert!(disk.operations[0].bytes == old.bytes);
    disk.operations[0].state = OperationState::Pending;
    assert!(matches!(validate_disk(&disk), Err(WalletError::Artifact)));
}

#[test]
fn recovery_history_prefix_rejects_incompatible_higher_history_and_missing_blocks() {
    let mut blocks = vec![cec_abci::observer::BlockEvidence {
        height: 1,
        block_hash: [1; 32],
        block_file_sha256: [2; 32],
        commit_file_sha256: [3; 32],
        consensus_time: None,
        data_hash: [4; 32],
        validator_hash: [5; 32],
        result_hash: [6; 32],
        state_hash: [7; 32],
    }];
    let observed = Observed {
        height: 1,
        state_hash: [7; 32],
    };
    assert!(check_observed_prefix(&observed, [8; 32], &blocks).is_ok());
    blocks.push(cec_abci::observer::BlockEvidence {
        height: 2,
        state_hash: [9; 32],
        ..blocks[0].clone()
    });
    assert!(check_observed_prefix(&observed, [8; 32], &blocks).is_ok());
    blocks[0].state_hash = [10; 32];
    assert!(matches!(
        check_observed_prefix(&observed, [8; 32], &blocks),
        Err(WalletError::History)
    ));
    assert!(matches!(
        check_observed_prefix(&observed, [8; 32], &[]),
        Err(WalletError::History)
    ));
    blocks[0].state_hash = observed.state_hash;
    blocks[0].height = 2;
    assert!(matches!(
        check_observed_prefix(&observed, [8; 32], &blocks),
        Err(WalletError::History)
    ));
    let genesis = Observed {
        height: 0,
        state_hash: [8; 32],
    };
    assert!(check_observed_prefix(&genesis, [8; 32], &blocks).is_ok());
    assert!(matches!(
        check_observed_prefix(&genesis, [9; 32], &blocks),
        Err(WalletError::History)
    ));
}

#[test]
fn recovery_resolution_rotation_visits_later_roots_despite_first_sixteen_resolving() {
    let mut disk = journal();
    let mut roots = Vec::new();
    for marker in 0..20u8 {
        let mut original = structural_operation(&disk, marker, None);
        original.inputs = vec![[marker; 32], [marker + 64; 32]];
        roots.push(original.tx);
        disk.operations.push(original.clone());
        if marker < 16 {
            let mut recovery = structural_operation(&disk, marker + 128, Some(original.tx));
            recovery.inputs = original.inputs;
            disk.operations.push(recovery);
        }
    }
    assert!(validate_disk(&disk).is_ok());
    let (first, more, cursor) = resolution_selection(&disk, 16).unwrap();
    assert!(first == roots[..16]);
    assert!(more && cursor == 16);
    disk.resolution_cursor = cursor;
    disk = decode_disk(&encode(&disk).unwrap()).unwrap();
    let (second, more, cursor) = resolution_selection(&disk, 16).unwrap();
    assert!(second[..4] == roots[16..]);
    assert!(more && cursor == 12);
    let visited = first.into_iter().chain(second).collect::<BTreeSet<_>>();
    assert!(roots.iter().all(|root| visited.contains(root)));
    disk.resolution_cursor = cursor;
    let (third, _, _) = resolution_selection(&disk, 16).unwrap();
    assert!(third[0] == roots[12]);
    assert!(matches!(
        resolution_selection(&disk, 0),
        Err(WalletError::Limit)
    ));
    assert!(matches!(
        resolution_selection(&disk, 17),
        Err(WalletError::Limit)
    ));
    // A conflicted root with surviving guarded inputs remains schedulable;
    // an invalidated exact child instead makes that root explicitly guarded.
    disk.operations
        .iter_mut()
        .find(|op| op.tx == roots[19])
        .unwrap()
        .state = OperationState::Conflicted;
    disk.resolution_cursor = 0;
    let eligible = BTreeSet::from([roots[19]]);
    assert!(
        resolution_selection_filtered(&disk, 16, Some(&eligible))
            .unwrap()
            .0
            == vec![roots[19]]
    );
    disk.operations
        .iter_mut()
        .find(|op| op.recovery_of == Some(roots[0]))
        .unwrap()
        .state = OperationState::Conflicted;
    assert!(
        !resolution_selection(&disk, 16)
            .unwrap()
            .0
            .contains(&roots[0])
    );
}

struct Fixture {
    root: PathBuf,
    crypto: NativeCrypto,
    keys: Vec<SigningKey>,
    ledger: Ledger,
    wallet: Wallet,
    recipient: Wallet,
    original: Submission,
    before_prepare: WalletDisk,
    stale: PathBuf,
    seed: PathBuf,
}

fn fixture(recovery_enabled: bool) -> Fixture {
    let root = scratch();
    let crypto = NativeCrypto::new();
    let keys = (0..4).map(|_| fresh_signing_key()).collect::<Vec<_>>();
    let mut raw = descriptor(&keys);
    if recovery_enabled {
        let mut value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        value["schema_version"] = "cec-network-descriptor-v1".into();
        value["recovery_contract"] = cec_ledger::RECOVERY_CONTRACT.into();
        raw = cj::encode(&value).unwrap();
    }
    fixture_from_raw(root, crypto, keys, raw)
}

fn fixture_from_raw(
    root: PathBuf,
    crypto: NativeCrypto,
    keys: Vec<SigningKey>,
    raw: Vec<u8>,
) -> Fixture {
    let descriptor = NetworkDescriptor::parse(&raw).unwrap();
    let network = descriptor.network_id();
    let profile = descriptor.profile_id();
    let mut wallet = Wallet::create(
        &root.join("sender"),
        &root.join("sender-keyring"),
        network,
        profile,
    )
    .unwrap();
    let mut recipient = Wallet::create(
        &root.join("recipient"),
        &root.join("recipient-keyring"),
        network,
        profile,
    )
    .unwrap();
    let first = address::decode_address(&wallet.receiver().unwrap(), &network).unwrap();
    let second = address::decode_address(&wallet.receiver().unwrap(), &network).unwrap();
    let receiver = recipient.receiver().unwrap();
    let genesis = generate_genesis(
        &crypto,
        &descriptor,
        &[
            PaymentOutput::new(first, 60),
            PaymentOutput::new(second, 40),
        ],
    )
    .unwrap();
    let ledger = Ledger::initialize(&crypto, &raw, &genesis.metadata, &genesis.bundles).unwrap();
    wallet
        .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
        .unwrap();
    recipient
        .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
        .unwrap();
    let stale = root.join("before-preparation.age");
    let seed = root.join("seed.age");
    wallet.export_journal(&stale).unwrap();
    wallet.export_seed(&seed).unwrap();
    let before_prepare = wallet.disk.clone();
    let request = PaymentRequest::from_address(&receiver, &network, 60).unwrap();
    let original = wallet.prepare_payment(&crypto, &request).unwrap();
    assert!(wallet.disk.operations[0].inputs.len() == 2);
    Fixture {
        root,
        crypto,
        keys,
        ledger,
        wallet,
        recipient,
        original,
        before_prepare,
        stale,
        seed,
    }
}

fn recovery_receipt(ledger: &Ledger, payment: &[u8], keys: &[SigningKey]) -> Vec<u8> {
    let tx = cec_crypto::transaction_id(payment);
    let votes = (0..3)
        .map(|index| Vote {
            phase: Phase::Recover,
            tx,
            signer: index as u32,
            signature: keys[index]
                .sign(&ledger.context().statement(Phase::Recover, tx))
                .to_bytes(),
        })
        .collect::<Vec<_>>();
    let cert = Certificate::collect(
        &ledger.context(),
        ledger.descriptor().roster(),
        Phase::Recover,
        tx,
        &votes,
    )
    .unwrap();
    Receipt::encode_recovery(payment, &cert).unwrap()
}

fn fork_for_test(disk: &WalletDisk, root: &Path, name: &str) -> Wallet {
    // Deliberate test-only competing sender, made from a pre-intent snapshot.
    // No validator history is copied or reset; every branch remains retained.
    let store = EncryptedStore::create(
        &root.join(name),
        &root.join(format!("{name}-keyring")),
        &encode(disk).unwrap(),
    )
    .unwrap();
    Wallet::from_validated_disk(store, disk.clone())
}

#[test]
#[ignore = "genuine native recovery proof, certificates, encrypted restart, checkpoint and dependent spend"]
fn native_recovery_pending_exact_restart_final_checkpoint_and_respend() {
    let mut f = fixture(true);
    let original_tx = *f.original.tx_id();
    let original_bytes = f.original.bytes().to_vec();
    assert!(f.wallet.operation_state(&original_tx).unwrap() == OperationStatus::Pending);
    let recovery = f.wallet.prepare_recovery(&f.crypto, &original_tx).unwrap();
    let recovery_tx = *recovery.tx_id();
    assert!(recovery_tx != original_tx);
    assert!(f.wallet.operation_state(&original_tx).unwrap() == OperationStatus::Resolving);
    assert!(f.wallet.operation_state(&recovery_tx).unwrap() == OperationStatus::Resolving);
    assert!(
        f.wallet
            .prepare_recovery(&f.crypto, &original_tx)
            .unwrap()
            .bytes()
            == recovery.bytes()
    );
    assert!(f.wallet.retry(&recovery_tx).unwrap().bytes() == recovery.bytes());
    assert!(matches!(
        f.wallet.retry(&original_tx),
        Err(WalletError::TerminalOperation)
    ));
    assert!(f.wallet.balances().unwrap().pending == 100);
    assert!(f.wallet.balances().unwrap().spendable == 0);
    let current = f.root.join("current-recovery.age");
    f.wallet.export_journal(&current).unwrap();
    let raw = fs::read(f.root.join("sender/wallet.age")).unwrap();
    assert!(matches!(
        Wallet::restore_journal(
            &f.root.join("stale-restored"),
            &f.root.join("sender-keyring"),
            &f.stale
        ),
        Err(WalletError::Busy)
    ));
    drop(f.wallet);
    assert!(matches!(
        Wallet::restore_journal(
            &f.root.join("stale-restored"),
            &f.root.join("sender-keyring"),
            &f.stale
        ),
        Err(WalletError::JournalRollback)
    ));
    assert!(!f.root.join("stale-restored").exists());
    f.wallet = Wallet::restore_journal(
        &f.root.join("current-restored"),
        &f.root.join("sender-keyring"),
        &current,
    )
    .unwrap();
    assert!(f.wallet.operation_state(&original_tx).unwrap() == OperationStatus::Unknown);
    assert!(matches!(
        f.wallet.prepare_recovery(&f.crypto, &original_tx),
        Err(WalletError::NotSynchronized)
    ));
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.wallet.operation_state(&original_tx).unwrap() == OperationStatus::Resolving);
    assert!(
        f.wallet
            .prepare_recovery(&f.crypto, &original_tx)
            .unwrap()
            .bytes()
            == recovery.bytes()
    );
    assert!(fs::read(f.root.join("current-restored/wallet.age")).unwrap() == raw);

    let finalized = recovery_receipt(&f.ledger, recovery.bytes(), &f.keys);
    let mut malformed = finalized.clone();
    malformed.push(0);
    assert!(matches!(
        f.wallet.receive_final(&f.crypto, &malformed, None),
        Err(WalletError::Receipt)
    ));
    f.wallet.receive_final(&f.crypto, &finalized, None).unwrap();
    assert!(
        f.wallet.operation_state(&recovery_tx).unwrap() == OperationStatus::FinalNotYetSpendable
    );
    assert!(f.wallet.operation_state(&original_tx).unwrap() == OperationStatus::Resolving);
    assert!(f.wallet.balances().unwrap().pending == 100);
    assert!(f.wallet.balances().unwrap().final_not_yet_spendable == 99);
    assert!(f.wallet.balances().unwrap().spendable == 0);
    let recipient_address = f.recipient.receiver().unwrap();
    let request =
        PaymentRequest::from_address(&recipient_address, &f.ledger.context().network, 97).unwrap();
    assert!(matches!(
        f.wallet.prepare_payment(&f.crypto, &request),
        Err(WalletError::Insufficient)
    ));
    assert!(
        f.wallet
            .prepare_recovery(&f.crypto, &original_tx)
            .unwrap()
            .bytes()
            == recovery.bytes()
    );
    commit_component(&f.crypto, &mut f.ledger, &finalized);
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.wallet.operation_state(&original_tx).unwrap() == OperationStatus::Recovered);
    assert!(f.wallet.operation_state(&recovery_tx).unwrap() == OperationStatus::Checkpointed);
    assert!(f.wallet.balances().unwrap().spendable == 99);
    assert!(f.wallet.balances().unwrap().pending == 0);
    assert!(f.wallet.balances().unwrap().final_not_yet_spendable == 0);
    assert!(
        f.wallet
            .disk
            .operations
            .iter()
            .find(|op| op.tx == original_tx)
            .unwrap()
            .bytes
            == original_bytes
    );
    assert!(matches!(
        f.wallet.retry(&original_tx),
        Err(WalletError::TerminalOperation)
    ));
    assert!(matches!(
        f.wallet.retry(&recovery_tx),
        Err(WalletError::TerminalOperation)
    ));
    let stable = fs::read(f.root.join("current-restored/wallet.age")).unwrap();
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(fs::read(f.root.join("current-restored/wallet.age")).unwrap() == stable);
    let onward = f.wallet.prepare_payment(&f.crypto, &request).unwrap();
    let onward_final = receipt(&f.ledger, onward.bytes(), &f.keys);
    commit_component(&f.crypto, &mut f.ledger, &onward_final);
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    f.recipient.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.recipient.balances().unwrap().spendable == 97);
    assert!(f.wallet.balances().unwrap().spendable == 1);
    assert!(f.ledger.burned() == 2);
    let old_final = receipt(&f.ledger, &original_bytes, &f.keys);
    assert!(matches!(
        f.wallet.receive_final(&f.crypto, &old_final, None),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(f.wallet.operation_state(&original_tx).unwrap() == OperationStatus::Guarded);
    assert!(
        f.wallet
            .disk
            .contradiction_evidence
            .as_ref()
            .is_some_and(|evidence| evidence.bytes == old_final)
    );
    drop(f.wallet);
    let mut seed_only = Wallet::restore_seed(
        &f.root.join("seed-restored"),
        &f.root.join("seed-restored-keyring"),
        &f.root.join("sender-keyring"),
        &f.seed,
    )
    .unwrap();
    seed_only.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(seed_only.balances().unwrap().spendable == 0);
    assert!(seed_only.balances().unwrap().guarded == 1);
    assert!(matches!(
        seed_only.prepare_recovery(&f.crypto, &original_tx),
        Err(WalletError::RecoveryGuarded)
    ));
}

#[test]
#[ignore = "genuine competing payments, authenticated checkpoint effects and survivor re-spend"]
fn native_recovery_conflict_survivor_reuse_and_old_bytes_refused() {
    let mut f = fixture(true);
    let original_tx = *f.original.tx_id();
    let mut winner = fork_for_test(&f.before_prepare, &f.root, "winner");
    winner.scan_verified(&f.crypto, &f.ledger).unwrap();
    let destination = f.recipient.receiver().unwrap();
    let request =
        PaymentRequest::from_address(&destination, &f.ledger.context().network, 59).unwrap();
    let payment = winner.prepare_payment(&f.crypto, &request).unwrap();
    assert!(winner.disk.operations[0].inputs.len() == 1);
    let final_winner = receipt(&f.ledger, payment.bytes(), &f.keys);
    commit_component(&f.crypto, &mut f.ledger, &final_winner);
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.wallet.operation_state(&original_tx).unwrap() == OperationStatus::Conflicted);
    assert!(f.wallet.balances().unwrap().pending == 40);
    assert!(f.wallet.balances().unwrap().spendable == 0);
    assert!(f.wallet.recovery_eligible(&original_tx).unwrap());
    assert!(matches!(
        f.wallet.retry(&original_tx),
        Err(WalletError::TerminalOperation)
    ));
    let recovery = f.wallet.prepare_recovery(&f.crypto, &original_tx).unwrap();
    assert!(f.wallet.disk.operations[1].inputs.len() == 1);
    assert!(f.wallet.operation_state(&original_tx).unwrap() == OperationStatus::Resolving);
    assert!(
        f.wallet
            .prepare_recovery(&f.crypto, &original_tx)
            .unwrap()
            .bytes()
            == recovery.bytes()
    );
    assert!(f.wallet.balances().unwrap().spendable == 0);
    assert!(f.wallet.disk.operations[0].bytes == f.original.bytes());
    let preserved = fs::read(f.root.join("sender/wallet.age")).unwrap();
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(fs::read(f.root.join("sender/wallet.age")).unwrap() == preserved);
    drop(f.wallet);
    f.wallet = Wallet::open(&f.root.join("sender"), &f.root.join("sender-keyring")).unwrap();
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    let final_recovery = recovery_receipt(&f.ledger, recovery.bytes(), &f.keys);
    f.wallet
        .receive_final(&f.crypto, &final_recovery, None)
        .unwrap();
    assert!(f.wallet.balances().unwrap().spendable == 0);
    commit_component(&f.crypto, &mut f.ledger, &final_recovery);
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.wallet.operation_state(&original_tx).unwrap() == OperationStatus::Recovered);
    assert!(f.wallet.balances().unwrap().spendable == 39);
    let request =
        PaymentRequest::from_address(&destination, &f.ledger.context().network, 37).unwrap();
    let survivor_payment = f.wallet.prepare_payment(&f.crypto, &request).unwrap();
    let final_survivor = receipt(&f.ledger, survivor_payment.bytes(), &f.keys);
    commit_component(&f.crypto, &mut f.ledger, &final_survivor);
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    f.recipient.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.recipient.balances().unwrap().spendable == 96);
    assert!(f.wallet.balances().unwrap().spendable == 1);
    assert!(f.ledger.burned() == 3);
}

fn single_real_input_payment(
    wallet: &Wallet,
    crypto: &NativeCrypto,
    ledger: &Ledger,
    value: u64,
    recovery: bool,
    receiver: Address,
) -> (Vec<u8>, Id) {
    let owned = wallet
        .notes
        .values()
        .find(|note| note.note.value().inner() == value)
        .unwrap();
    let input = SpendInput {
        spending_key: wallet.spending_key().unwrap(),
        note: owned.note,
        path: ledger.tree().witness(owned.position.unwrap()).unwrap(),
    };
    let outputs = [PaymentOutput::new(
        receiver,
        value - ledger.payment_context().fee,
    )];
    let bytes = if recovery {
        crypto
            .build_recovery_payment(
                &ledger.payment_context(),
                &[input],
                &outputs,
                ledger.tree().root(),
            )
            .unwrap()
    } else {
        crypto
            .build_payment(
                &ledger.payment_context(),
                &[input],
                &outputs,
                ledger.tree().root(),
            )
            .unwrap()
    };
    (bytes, owned.nullifier)
}

#[test]
#[ignore = "genuine omitted-survivor child and authenticated checkpoint coverage guard"]
fn native_recovery_malformed_subset_keeps_omitted_survivor_guarded() {
    let mut f = fixture(true);
    let receiver = f
        .wallet
        .viewing_key()
        .unwrap()
        .address_at(99u32, Scope::Internal);
    let (bytes, consumed) =
        single_real_input_payment(&f.wallet, &f.crypto, &f.ledger, 60, true, receiver);
    let tx = cec_crypto::transaction_id(&bytes);
    let omitted = *f.wallet.disk.operations[0]
        .inputs
        .iter()
        .find(|nf| **nf != consumed)
        .unwrap();
    let original = *f.original.tx_id();
    let mut malformed = f.wallet.disk.clone();
    // Also forge the parent's cached Conflicted label: only independently
    // committed coverage can defeat this omitted-survivor counterexample.
    malformed.operations[0].state = OperationState::Conflicted;
    malformed.operations.push(Operation {
        tx,
        bytes: bytes.clone(),
        inputs: vec![consumed],
        state: OperationState::Pending,
        recovery_of: Some(original),
        invalidated: None,
    });
    // Structural subset linkage alone supplies no release authority. This
    // intentionally malformed local association omits a still-unspent note.
    f.wallet.persist(malformed).unwrap();
    let finalized = recovery_receipt(&f.ledger, &bytes, &f.keys);
    commit_component(&f.crypto, &mut f.ledger, &finalized);
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.wallet.operation_state(&original).unwrap() == OperationStatus::Guarded);
    assert!(f.wallet.notes[&omitted].state == NoteState::Pending);
    assert!(f.wallet.notes[&consumed].state == NoteState::Spent);
    assert!(!f.wallet.recovery_eligible(&original).unwrap());
    assert!(matches!(
        f.wallet.retry(&original),
        Err(WalletError::TerminalOperation)
    ));
    assert!(f.wallet.disk.observed.as_ref().unwrap().height == f.ledger.height());
    drop(f.wallet);
    f.wallet = Wallet::open(&f.root.join("sender"), &f.root.join("sender-keyring")).unwrap();
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.wallet.operation_state(&original).unwrap() == OperationStatus::Guarded);
    assert!(f.wallet.notes[&omitted].state == NoteState::Pending);
}

#[test]
#[ignore = "fresh native proofs and four honest durable validators with withheld Publish quorum"]
fn native_recovery_withheld_disjoint_publish_keeps_survivor_unavailable() {
    use cec_store::{DurableWriter, ProvisionedIdentity, VoteOutcome, WriterConfig};
    let root = scratch();
    let cfg = |index: usize| WriterConfig {
        database: root.join(format!("honest-db-{index}")),
        identity: root.join(format!("honest-identity-{index}")),
    };
    let identities = (0..4)
        .map(|index| ProvisionedIdentity::provision(&cfg(index).identity).unwrap())
        .collect::<Vec<_>>();
    let keys = (0..4).map(|_| fresh_signing_key()).collect::<Vec<_>>();
    let mut raw: serde_json::Value = serde_json::from_slice(&descriptor(&keys)).unwrap();
    raw["schema_version"] = "cec-network-descriptor-v1".into();
    raw["recovery_contract"] = cec_ledger::RECOVERY_CONTRACT.into();
    for (index, identity) in identities.iter().enumerate() {
        raw["roster"][index]["cec_public_key_hex"] = hex::encode(identity.public_key()).into();
    }
    // These unused helper keys never issue a certificate. Every vote below is
    // emitted by its original durable validator after normal native checks.
    let mut f = fixture_from_raw(
        root.clone(),
        NativeCrypto::new(),
        keys,
        cj::encode(&raw).unwrap(),
    );
    let genesis = f.ledger.clone();
    let mut writers = identities
        .into_iter()
        .enumerate()
        .map(|(index, identity)| {
            DurableWriter::create(
                cfg(index),
                identity,
                genesis.clone(),
                cec_crypto::ProfileArtifacts::embedded(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let vote = |outcome| match outcome {
        VoteOutcome::Vote(pending) => pending.vote,
        _ => panic!("HONEST_VOTE_REQUIRED"),
    };
    let cert = |phase, tx, votes: &[Vote]| {
        Certificate::collect(
            &genesis.context(),
            genesis.descriptor().roster(),
            phase,
            tx,
            votes,
        )
        .unwrap()
    };
    let ordinary = |payment: &[u8], writers: &[DurableWriter]| {
        let tx = cec_crypto::transaction_id(payment);
        // Honest quorum subset {1,2,3}; validator0 retains minority P(A,B).
        let reserves = [1, 2, 3].map(|index| vote(writers[index].reserve(payment).unwrap()));
        let reserve = cert(Phase::Reserve, tx, &reserves);
        let publications = [1, 2, 3].map(|index| {
            vote(
                writers[index]
                    .publish(payment, &reserve.encode().unwrap())
                    .unwrap(),
            )
        });
        let publish = cert(Phase::Publish, tx, &publications);
        Receipt::encode(payment, &reserve, &publish).unwrap()
    };
    let original = *f.original.tx_id();
    assert!(matches!(
        writers[0].reserve(f.original.bytes()).unwrap(),
        VoteOutcome::Vote(_)
    ));
    let receiver =
        address::decode_address(&f.recipient.receiver().unwrap(), &genesis.context().network)
            .unwrap();
    let (t, b) = single_real_input_payment(&f.wallet, &f.crypto, &genesis, 40, false, receiver);
    let withheld_t = ordinary(&t, &writers);
    let (w, a) = single_real_input_payment(&f.wallet, &f.crypto, &genesis, 60, false, receiver);
    assert!(a != b);
    let final_w = ordinary(&w, &writers);
    let checkpoint = |writers: &[DurableWriter], height: u64, receipt: &[u8]| {
        let mut entry = Vec::new();
        put_bytes(&mut entry, receipt).unwrap();
        for writer in writers {
            let prepared = writer
                .prepare_checkpoint(height, &[entry.clone()], [height as u8; 32])
                .unwrap();
            writer
                .commit_checkpoint(height, prepared.input_hash)
                .unwrap();
        }
    };
    checkpoint(&writers, 1, &final_w);
    f.ledger = writers[0].snapshot().unwrap();
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.wallet.operation_state(&original).unwrap() == OperationStatus::Conflicted);
    assert!(f.wallet.balances().unwrap().spendable == 0);
    assert!(f.wallet.balances().unwrap().pending == 40);
    // Cached W(A) finality must not forbid construction on disjoint survivor B.
    f.wallet.receive_final(&f.crypto, &final_w, None).unwrap();
    assert!(f.wallet.recovery_eligible(&original).unwrap());
    assert!(f.wallet.resolution_batch(16).unwrap().0 == vec![original]);
    let recovery = f.wallet.prepare_recovery(&f.crypto, &original).unwrap();
    assert!(f.wallet.disk.operations[1].inputs == vec![b]);
    assert!(f.wallet.operation_state(&original).unwrap() == OperationStatus::Resolving);
    assert!(f.wallet.balances().unwrap().spendable == 0);
    for index in [1, 2, 3] {
        assert!(writers[index].recover(recovery.bytes()).is_err());
    }
    // Restart complete original histories; withheld T Publish remains durable.
    drop(writers);
    writers = (0..4)
        .map(|index| {
            DurableWriter::open(
                cfg(index),
                genesis.clone(),
                cec_crypto::ProfileArtifacts::embedded(),
            )
            .unwrap()
        })
        .collect();
    for index in [1, 2, 3] {
        assert!(writers[index].recover(recovery.bytes()).is_err());
    }
    assert!(matches!(
        writers[0].recover(recovery.bytes()).unwrap(),
        VoteOutcome::Vote(_)
    ));
    // One honest Recover vote cannot replace T's already authentic quorum.
    checkpoint(&writers, 2, &withheld_t);
    f.ledger = writers[0].snapshot().unwrap();
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    f.recipient.scan_verified(&f.crypto, &f.ledger).unwrap();
    assert!(f.wallet.balances().unwrap().spendable == 0);
    assert!(f.wallet.balances().unwrap().pending == 0);
    assert!(f.wallet.notes[&a].state == NoteState::Spent);
    assert!(f.wallet.notes[&b].state == NoteState::Spent);
    assert!(f.recipient.balances().unwrap().spendable == 98);
    assert!(f.ledger.burned() == 2);
    assert!(f.wallet.operation_state(&original).unwrap() == OperationStatus::Guarded);
    assert!(!f.wallet.recovery_eligible(&original).unwrap());
    assert!(f.wallet.resolution_batch(16).unwrap().0.is_empty());
    assert!(matches!(
        f.wallet.prepare_recovery(&f.crypto, &original),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(matches!(
        f.wallet.retry(recovery.tx_id()),
        Err(WalletError::TerminalOperation)
    ));
    assert!(f.wallet.disk.operations[0].bytes == f.original.bytes());
    assert!(f.wallet.disk.operations[1].bytes == recovery.bytes());
}

#[test]
#[ignore = "genuine contradictory final receipt, committed conflict, durable guard and anti-rewind restart"]
fn native_recovery_cached_final_contradiction_latches_guard_and_history_across_restart() {
    let mut f = fixture(true);
    let old_history = f.ledger.clone();
    let original_tx = *f.original.tx_id();
    let old_final = receipt(&f.ledger, f.original.bytes(), &f.keys);
    f.wallet.receive_final(&f.crypto, &old_final, None).unwrap();
    let mut winner = fork_for_test(&f.before_prepare, &f.root, "contradictory-winner");
    winner.scan_verified(&f.crypto, &f.ledger).unwrap();
    let destination = f.recipient.receiver().unwrap();
    let request =
        PaymentRequest::from_address(&destination, &f.ledger.context().network, 59).unwrap();
    let payment = winner.prepare_payment(&f.crypto, &request).unwrap();
    // Test-only malicious signer set produces conflicting genuine signatures.
    // No claim that honest protocol fences permit these two final certificates.
    let final_winner = receipt(&f.ledger, payment.bytes(), &f.keys);
    commit_component(&f.crypto, &mut f.ledger, &final_winner);
    let mut quota = fork_for_test(&f.before_prepare, &f.root, "receipt-quota");
    quota.scan_verified(&f.crypto, &f.ledger).unwrap();
    let mut full = quota.disk.clone();
    // Structural cache-capacity fixture only. These distinct bounded public IDs
    // make no cryptographic claim; the newly received contradiction below is
    // independently verified as a genuine payment plus final certificate.
    full.receipts = (0..MAX_OPERATIONS)
        .map(|index| {
            let mut tx = [0; 32];
            tx[..8].copy_from_slice(&(index as u64).to_le_bytes());
            CachedReceipt { tx, bytes: vec![0] }
        })
        .collect();
    let retained_cache = full.receipts.clone();
    quota.persist(full).unwrap();
    assert!(matches!(
        quota.receive_final(&f.crypto, &old_final, None),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(quota.disk.receipts == retained_cache);
    assert!(quota.disk.receipts.len() == MAX_OPERATIONS);
    assert!(
        quota
            .disk
            .contradiction_evidence
            .as_ref()
            .is_some_and(|evidence| evidence.bytes == old_final)
    );
    let quota_bytes = fs::read(f.root.join("receipt-quota/wallet.age")).unwrap();
    drop(quota);
    let quota = Wallet::open(
        &f.root.join("receipt-quota"),
        &f.root.join("receipt-quota-keyring"),
    )
    .unwrap();
    assert!(quota.operation_state(&original_tx).unwrap() == OperationStatus::Guarded);
    assert!(quota.disk.receipts == retained_cache);
    assert!(fs::read(f.root.join("receipt-quota/wallet.age")).unwrap() == quota_bytes);
    assert!(
        quota
            .disk
            .contradiction_evidence
            .as_ref()
            .is_some_and(|evidence| evidence.bytes == old_final)
    );
    assert!(matches!(
        f.wallet.scan_verified(&f.crypto, &f.ledger),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(f.wallet.disk.contradiction_guard);
    assert!(
        f.wallet
            .disk
            .receipts
            .iter()
            .any(|cached| cached.bytes == old_final)
    );
    assert!(f.wallet.disk.observed.as_ref().unwrap().height == f.ledger.height());
    assert!(f.wallet.disk.observed.as_ref().unwrap().state_hash == f.ledger.state_hash());
    assert!(f.wallet.operation_state(&original_tx).unwrap() == OperationStatus::Guarded);
    assert!(matches!(
        f.wallet.retry(&original_tx),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(matches!(
        f.wallet.prepare_payment(&f.crypto, &request),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(matches!(
        f.wallet.prepare_recovery(&f.crypto, &original_tx),
        Err(WalletError::RecoveryGuarded)
    ));
    let guarded_bytes = fs::read(f.root.join("sender/wallet.age")).unwrap();
    drop(f.wallet);
    f.wallet = Wallet::open(&f.root.join("sender"), &f.root.join("sender-keyring")).unwrap();
    assert!(f.wallet.operation_state(&original_tx).unwrap() == OperationStatus::Guarded);
    assert!(matches!(
        f.wallet.scan_verified(&f.crypto, &old_history),
        Err(WalletError::History)
    ));
    assert!(matches!(
        f.wallet
            .initialize_genesis(&f.crypto, &old_history, old_history.genesis_hash()),
        Err(WalletError::History)
    ));
    assert!(matches!(
        f.wallet.scan_verified(&f.crypto, &f.ledger),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(fs::read(f.root.join("sender/wallet.age")).unwrap() == guarded_bytes);
    assert!(
        f.wallet
            .disk
            .receipts
            .iter()
            .any(|cached| cached.bytes == old_final)
    );
}

#[test]
#[ignore = "genuine legacy payment and immutable guarded pending journal"]
fn native_recovery_refuses_legacy_network_and_authentic_ordinary_finality() {
    let mut legacy = fixture(false);
    let original_tx = *legacy.original.tx_id();
    let before = fs::read(legacy.root.join("sender/wallet.age")).unwrap();
    assert!(matches!(
        legacy.wallet.prepare_recovery(&legacy.crypto, &original_tx),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(fs::read(legacy.root.join("sender/wallet.age")).unwrap() == before);
    assert!(legacy.wallet.retry(&original_tx).unwrap().bytes() == legacy.original.bytes());
    let mut f = fixture(true);
    let original_tx = *f.original.tx_id();
    let final_original = receipt(&f.ledger, f.original.bytes(), &f.keys);
    f.wallet
        .receive_final(&f.crypto, &final_original, None)
        .unwrap();
    assert!(
        f.wallet.operation_state(&original_tx).unwrap() == OperationStatus::FinalNotYetSpendable
    );
    let before = fs::read(f.root.join("sender/wallet.age")).unwrap();
    assert!(matches!(
        f.wallet.prepare_recovery(&f.crypto, &original_tx),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(fs::read(f.root.join("sender/wallet.age")).unwrap() == before);
    assert!(f.wallet.balances().unwrap().spendable == 0);
}

#[test]
#[ignore = "genuine recovery proof with exact encrypted-wallet persistence interruption"]
fn native_recovery_head_durable_error_reopens_exact_candidate_without_unlock() {
    let mut f = fixture(true);
    let original_tx = *f.original.tx_id();
    f.wallet
        .store
        .fail_once(secret_store::Failpoint::AfterHeadDurable);
    assert!(matches!(
        f.wallet.prepare_recovery(&f.crypto, &original_tx),
        Err(WalletError::PersistenceUncertain)
    ));
    assert!(matches!(
        f.wallet.balances(),
        Err(WalletError::PersistenceUncertain)
    ));
    drop(f.wallet);
    f.wallet = Wallet::open(&f.root.join("sender"), &f.root.join("sender-keyring")).unwrap();
    f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
    let recovery = f
        .wallet
        .disk
        .operations
        .iter()
        .find(|op| op.recovery_of == Some(original_tx))
        .unwrap();
    let exact = recovery.bytes.clone();
    assert!(
        f.wallet
            .prepare_recovery(&f.crypto, &original_tx)
            .unwrap()
            .bytes()
            == exact
    );
    assert!(f.wallet.balances().unwrap().pending == 100);
    assert!(f.wallet.balances().unwrap().spendable == 0);
    assert!(matches!(
        f.wallet.retry(&original_tx),
        Err(WalletError::TerminalOperation)
    ));
}

#[test]
#[ignore = "genuine recovery proof with ciphertext/head interruption and rollback refusal"]
fn native_recovery_ciphertext_durable_error_refuses_reopen() {
    let mut f = fixture(true);
    let original_tx = *f.original.tx_id();
    f.wallet
        .store
        .fail_once(secret_store::Failpoint::AfterCiphertextDurable);
    assert!(matches!(
        f.wallet.prepare_recovery(&f.crypto, &original_tx),
        Err(WalletError::PersistenceUncertain)
    ));
    assert!(matches!(
        f.wallet.retry(&original_tx),
        Err(WalletError::PersistenceUncertain)
    ));
    drop(f.wallet);
    assert!(matches!(
        Wallet::open(&f.root.join("sender"), &f.root.join("sender-keyring")),
        Err(WalletError::JournalRollback)
    ));
}

#[test]
#[ignore = "test-only actual SIGKILL subprocess, invoked by parent boundary test"]
fn recovery_secret_store_sigkill_child() {
    let Some(root) = std::env::var_os("CEC_WALLET_CRASH_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let boundary = std::env::var("CEC_WALLET_CRASH_BOUNDARY").expect("CRASH_BOUNDARY_REQUIRED");
    let (mut store, _) = EncryptedStore::open(&root.join("wallet"), &root.join("keyring")).unwrap();
    store.fail_once(match boundary.as_str() {
        "ciphertext" => secret_store::Failpoint::KillAfterCiphertextDurable,
        "head" => secret_store::Failpoint::KillAfterHeadDurable,
        _ => panic!("INVALID_CRASH_BOUNDARY"),
    });
    let _ = store.save(b"exact durable recovery candidate and locks");
    panic!("CRASH_BOUNDARY_NOT_REACHED");
}

#[test]
fn recovery_secret_store_actual_sigkill_preserves_boundary_decisions() {
    for boundary in ["ciphertext", "head"] {
        let root = scratch();
        let store = EncryptedStore::create(
            &root.join("wallet"),
            &root.join("keyring"),
            b"original durable pending state",
        )
        .unwrap();
        drop(store);
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "recovery_tests::recovery_secret_store_sigkill_child",
            ])
            .env("CEC_WALLET_CRASH_ROOT", &root)
            .env("CEC_WALLET_CRASH_BOUNDARY", boundary)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap()
            .wait()
            .unwrap();
        assert!(status.signal() == Some(libc::SIGKILL));
        if boundary == "ciphertext" {
            assert!(matches!(
                EncryptedStore::open(&root.join("wallet"), &root.join("keyring")),
                Err(WalletError::JournalRollback)
            ));
        } else {
            let (_store, raw) =
                EncryptedStore::open(&root.join("wallet"), &root.join("keyring")).unwrap();
            assert!(raw.as_slice() == b"exact durable recovery candidate and locks");
        }
    }
}

fn v2_crash_fixture() -> Fixture {
    // Genuine production NativeCrypto proofs, committed ledger replay and the
    // original durable encrypted wallet. This component fixture does not claim
    // native consensus-engine execution or signed-observer replay acceptance.
    let root = scratch();
    let crypto = NativeCrypto::new();
    let keys = (0..4).map(|_| fresh_signing_key()).collect::<Vec<_>>();
    let mut value: serde_json::Value = serde_json::from_slice(&descriptor(&keys)).unwrap();
    value["schema_version"] = "cec-network-descriptor-v2".into();
    value["recovery_contract"] = cec_ledger::RECOVERY_V2_CONTRACT.into();
    fixture_from_raw(root, crypto, keys, cj::encode(&value).unwrap())
}

fn private_crash_file(path: &Path, bytes: &[u8]) {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn crash_replay_files(f: &Fixture, entries: &[Vec<u8>]) {
    // Only descriptor, public genesis artifacts, authenticated encrypted
    // monetary/control envelopes and their exact expected state binding.
    // Never serialize WalletDisk, spending keys, witnesses or keyring contents.
    let replay = serde_json::to_vec(&serde_json::json!({
        "schema":"cec-wallet-v2-component-crash-replay-v1",
        "descriptor_hex":hex::encode(f.ledger.descriptor().bytes()),
        "genesis_metadata_hex":hex::encode(&f.ledger.genesis_artifacts().metadata),
        "genesis_bundles_hex":hex::encode(&f.ledger.genesis_artifacts().bundles),
        "entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>(),
        "expected_state_hash_hex":hex::encode(f.ledger.state_hash()),
        "expected_height":f.ledger.height(),
        "original_tx_hex":hex::encode(f.original.tx_id()),
    }))
    .unwrap();
    private_crash_file(&f.root.join("v2-component-replay.json"), &replay);
}

fn commit_crash_entry(f: &mut Fixture, entries: &mut Vec<Vec<u8>>, entry: Vec<u8>) {
    commit_v2_control(&f.crypto, &mut f.ledger, entry.clone());
    entries.push(entry);
}

fn framed_ordinary_receipt(receipt: &[u8]) -> Vec<u8> {
    let mut entry = Vec::new();
    put_bytes(&mut entry, receipt).unwrap();
    entry
}

fn run_v2_crash_child(root: &Path, phase: &str, boundary: &str) {
    use std::{
        os::unix::fs::OpenOptionsExt,
        time::{Duration, Instant},
    };
    let log = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join(format!("v2-{phase}-{boundary}-child.log")))
        .unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "recovery_tests::v2_wallet_original_state_sigkill_child",
        ])
        .env("CEC_WALLET_V2_CRASH_ROOT", root)
        .env("CEC_WALLET_V2_CRASH_PHASE", phase)
        .env("CEC_WALLET_V2_CRASH_BOUNDARY", boundary)
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("V2_WALLET_CRASH_CHILD_TIMEOUT_REAPED");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(
        status.signal() == Some(libc::SIGKILL),
        "EXACT_WALLET_SAVE_SIGKILL"
    );
}

#[test]
#[ignore = "parent-controlled actual v2 wallet SIGKILL child, requires original private fixture root"]
fn v2_wallet_original_state_sigkill_child() {
    let Some(root) = std::env::var_os("CEC_WALLET_V2_CRASH_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let phase = std::env::var("CEC_WALLET_V2_CRASH_PHASE").expect("V2_CRASH_PHASE_REQUIRED");
    let boundary =
        std::env::var("CEC_WALLET_V2_CRASH_BOUNDARY").expect("V2_CRASH_BOUNDARY_REQUIRED");
    let mut wallet = Wallet::open(&root.join("sender"), &root.join("sender-keyring")).unwrap();
    let bytes = fs::read(root.join("v2-component-replay.json")).unwrap();
    assert!(
        bytes.len() <= cec_ledger::MAX_BOOTSTRAP_BYTES,
        "BOUNDED_COMPONENT_REPLAY"
    );
    let replay: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(replay["schema"] == "cec-wallet-v2-component-crash-replay-v1");
    let decode = |field: &str| hex::decode(replay[field].as_str().unwrap()).unwrap();
    let crypto = NativeCrypto::new();
    let mut ledger = Ledger::initialize(
        &crypto,
        &decode("descriptor_hex"),
        &decode("genesis_metadata_hex"),
        &decode("genesis_bundles_hex"),
    )
    .unwrap();
    let mut states = BTreeMap::from([(0, ledger.state_hash())]);
    for entry in replay["entries_hex"].as_array().unwrap() {
        commit_v2_control(
            &crypto,
            &mut ledger,
            hex::decode(entry.as_str().unwrap()).unwrap(),
        );
        states.insert(ledger.height(), ledger.state_hash());
    }
    assert!(
        replay["expected_height"].as_u64() == Some(ledger.height()),
        "COMPONENT_REPLAY_HEIGHT"
    );
    assert!(
        decode("expected_state_hash_hex") == ledger.state_hash(),
        "COMPONENT_REPLAY_STATE_BINDING"
    );
    if let Some(observed) = &wallet.disk.observed {
        assert!(
            states.get(&observed.height) == Some(&observed.state_hash),
            "RETAINED_AUTHENTICATED_PREFIX"
        );
    }
    for invalidated in wallet
        .disk
        .operations
        .iter()
        .filter_map(|op| op.invalidated.as_ref())
    {
        assert!(
            states.get(&invalidated.height) == Some(&invalidated.state_hash),
            "RETAINED_INVALIDATION_PREFIX"
        );
    }
    let failpoint = match boundary.as_str() {
        "ciphertext" => secret_store::Failpoint::KillAfterCiphertextDurable,
        "head" => secret_store::Failpoint::KillAfterHeadDurable,
        _ => panic!("INVALID_V2_CRASH_BOUNDARY"),
    };
    match phase.as_str() {
        "terminal" => {
            wallet.store.fail_once(failpoint);
            wallet.scan_verified(&crypto, &ledger).unwrap();
        }
        "candidate" => {
            wallet.scan_verified(&crypto, &ledger).unwrap();
            let original: Id = decode("original_tx_hex").try_into().unwrap();
            wallet.store.fail_once(failpoint);
            wallet.prepare_recovery(&crypto, &original).unwrap();
        }
        _ => panic!("INVALID_V2_CRASH_PHASE"),
    }
    panic!("V2_WALLET_CRASH_BOUNDARY_NOT_REACHED");
}

#[test]
#[ignore = "genuine v2 candidate/address save actual SIGKILL at ciphertext and head durability boundaries"]
fn native_v2_candidate_save_actual_sigkill_preserves_exact_bytes_and_counters() {
    for boundary in ["ciphertext", "head"] {
        let mut f = v2_crash_fixture();
        let original = *f.original.tx_id();
        let original_bytes = f.original.bytes().to_vec();
        let counter = f.wallet.disk.next_change;
        crash_replay_files(&f, &[]);
        drop(f.wallet);
        run_v2_crash_child(&f.root, "candidate", boundary);
        if boundary == "ciphertext" {
            assert!(
                matches!(
                    Wallet::open(&f.root.join("sender"), &f.root.join("sender-keyring")),
                    Err(WalletError::JournalRollback)
                ),
                "NO_GUESSED_HEAD_REPAIR"
            );
            continue;
        }
        f.wallet = Wallet::open(&f.root.join("sender"), &f.root.join("sender-keyring")).unwrap();
        let child = f
            .wallet
            .disk
            .operations
            .iter()
            .find(|op| op.recovery_of == Some(original))
            .unwrap();
        let exact_child = child.bytes.clone();
        let child_tx = child.tx;
        assert!(
            f.wallet
                .disk
                .operations
                .iter()
                .find(|op| op.tx == original)
                .unwrap()
                .bytes
                == original_bytes
        );
        let mut expected_counter = counter;
        increment_diversifier(&mut expected_counter).unwrap();
        assert!(
            f.wallet.disk.next_change == expected_counter,
            "CANDIDATE_COUNTER_DURABLE"
        );
        assert!(matches!(
            f.wallet.balances(),
            Err(WalletError::NotSynchronized)
        ));
        f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
        assert!(
            f.wallet
                .prepare_recovery(&f.crypto, &original)
                .unwrap()
                .bytes()
                == exact_child
        );
        assert!(
            f.wallet.disk.next_change == expected_counter,
            "EXACT_RETRY_NO_NEW_ADDRESS"
        );
        assert!(f.wallet.retry(&child_tx).unwrap().bytes() == exact_child);
        assert!(
            f.wallet.balances().unwrap().pending == 100
                && f.wallet.balances().unwrap().spendable == 0
        );
        assert!(matches!(
            f.wallet.retry(&original),
            Err(WalletError::TerminalOperation)
        ));
    }
}

#[test]
#[ignore = "genuine v2 terminal owned-survivor scan actual SIGKILL, original-state reopen, authenticated successor spend"]
fn native_v2_terminal_subset_scan_actual_sigkill_fails_closed_or_reopens() {
    use cec_core::recovery_v2::{Disposition, Seal};
    for boundary in ["ciphertext", "head"] {
        let mut f = v2_crash_fixture();
        let mut entries = Vec::new();
        let original = *f.original.tx_id();
        let original_bytes = f.original.bytes().to_vec();
        let old = f.wallet.prepare_recovery(&f.crypto, &original).unwrap();
        let old_bytes = old.bytes().to_vec();
        let mut winner = fork_for_test(&f.before_prepare, &f.root, "crash-winner");
        winner.scan_verified(&f.crypto, &f.ledger).unwrap();
        let destination = f.recipient.receiver().unwrap();
        let request =
            PaymentRequest::from_address(&destination, &f.ledger.context().network, 59).unwrap();
        let winning = winner.prepare_payment(&f.crypto, &request).unwrap();
        let winning_final = receipt(&f.ledger, winning.bytes(), &f.keys);
        let seal = Seal {
            context: f.ledger.context(),
            payment: old_bytes.clone(),
        };
        let old_seal = seal.id().unwrap();
        commit_crash_entry(&mut f, &mut entries, seal.encode_entry().unwrap());
        commit_crash_entry(
            &mut f,
            &mut entries,
            framed_ordinary_receipt(&winning_final),
        );
        f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
        let retire = empty_v2_resolution(&f.ledger, old_seal, &f.keys, Disposition::Superseded);
        commit_crash_entry(&mut f, &mut entries, retire);
        f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
        let survivor = f.wallet.prepare_recovery(&f.crypto, &original).unwrap();
        let survivor_bytes = survivor.bytes().to_vec();
        let survivor_tx = *survivor.tx_id();
        let owned_subset = f
            .wallet
            .disk
            .operations
            .iter()
            .find(|op| op.tx == survivor_tx)
            .unwrap()
            .inputs
            .clone();
        assert!(
            owned_subset.len() == 1 && f.wallet.notes[&owned_subset[0]].note.value().inner() == 40
        );
        let counter = f.wallet.disk.next_change;
        let retained_prefix = f.wallet.disk.observed.clone();
        let seal = Seal {
            context: f.ledger.context(),
            payment: survivor_bytes.clone(),
        };
        let survivor_seal = seal.id().unwrap();
        commit_crash_entry(&mut f, &mut entries, seal.encode_entry().unwrap());
        let finish = empty_v2_resolution(
            &f.ledger,
            survivor_seal,
            &f.keys,
            Disposition::RecoverySelected,
        );
        commit_crash_entry(&mut f, &mut entries, finish);
        // No terminal scan occurs in the parent before the child. The original
        // journal still locks the last real survivor; only public committed
        // component replay has the terminal monetary effect at this point.
        assert!(f.wallet.disk.observed == retained_prefix);
        assert!(
            f.wallet.balances().unwrap().pending == 40
                && f.wallet.balances().unwrap().spendable == 0
        );
        crash_replay_files(&f, &entries);
        drop(f.wallet);
        run_v2_crash_child(&f.root, "terminal", boundary);
        if boundary == "ciphertext" {
            assert!(
                matches!(
                    Wallet::open(&f.root.join("sender"), &f.root.join("sender-keyring")),
                    Err(WalletError::JournalRollback)
                ),
                "TERMINAL_SCAN_FAILS_CLOSED"
            );
            continue;
        }
        f.wallet = Wallet::open(&f.root.join("sender"), &f.root.join("sender-keyring")).unwrap();
        assert!(
            f.wallet
                .disk
                .operations
                .iter()
                .find(|op| op.tx == original)
                .unwrap()
                .state
                == OperationState::Recovered
        );
        assert!(
            f.wallet
                .disk
                .operations
                .iter()
                .find(|op| op.tx == survivor_tx)
                .unwrap()
                .state
                == OperationState::Checkpointed
        );
        assert!(
            f.wallet
                .disk
                .operations
                .iter()
                .find(|op| op.tx == original)
                .unwrap()
                .bytes
                == original_bytes
        );
        assert!(
            f.wallet
                .disk
                .operations
                .iter()
                .find(|op| op.tx == *old.tx_id())
                .unwrap()
                .bytes
                == old_bytes
        );
        let child = f
            .wallet
            .disk
            .operations
            .iter()
            .find(|op| op.tx == survivor_tx)
            .unwrap();
        assert!(child.bytes == survivor_bytes && child.inputs == owned_subset);
        assert!(
            f.wallet.disk.next_change == counter,
            "TERMINAL_SCAN_ADDRESS_COUNTER_EXACT"
        );
        assert!(
            matches!(f.wallet.balances(), Err(WalletError::NotSynchronized)),
            "REOPEN_REQUIRES_VERIFIED_NOTE_REBUILD"
        );
        f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
        assert!(
            f.wallet.balances().unwrap().spendable == 39
                && f.wallet.balances().unwrap().pending == 0
        );
        assert!(matches!(
            f.wallet.retry(&original),
            Err(WalletError::TerminalOperation)
        ));
        assert!(matches!(
            f.wallet.retry(old.tx_id()),
            Err(WalletError::TerminalOperation)
        ));
        let successor = f
            .wallet
            .notes
            .values()
            .find(|note| note.origin == survivor_tx)
            .unwrap();
        let position = successor.position.unwrap();
        let commitment = ExtractedNoteCommitment::from(successor.note.commitment());
        assert!(
            f.ledger.tree().witness(position).unwrap().root(commitment) == f.ledger.tree().root()
        );
        let onward_request =
            PaymentRequest::from_address(&destination, &f.ledger.context().network, 38).unwrap();
        let onward = f
            .wallet
            .prepare_payment(&f.crypto, &onward_request)
            .unwrap();
        let onward_final = receipt(&f.ledger, onward.bytes(), &f.keys);
        commit_component(&f.crypto, &mut f.ledger, &onward_final);
        f.wallet.scan_verified(&f.crypto, &f.ledger).unwrap();
        f.recipient.scan_verified(&f.crypto, &f.ledger).unwrap();
        assert!(f.recipient.balances().unwrap().spendable == 97 && f.ledger.burned() == 3);
    }
}
