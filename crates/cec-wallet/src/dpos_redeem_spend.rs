//! Redeemed-note spends for S06-P3/P4. Block and delivery inputs are COMPONENT DATA.
//! No native replay, contact authentication, protection or release authority is made here.
use super::*;
use cec_crypto::{NativeCrypto, pndr_nd1 as nd1};
use cec_nam::{
    note::{NATIVE, Opening},
    private::{Association, KeyPurpose, Payload},
    proof::{NoteTree, Prover, SpendWitness, TransferKind},
};
use pndr_send_store::{
    ExposurePresumption, RecipientData, RetainedOutput, SendLegData, SendRequestData,
    SignedOutboxData,
};

pub(super) struct SpendSummary {
    pub tx: Id,
    pub payout_nullifier: Id,
    pub change: NamNoteData,
    pub recipient_commitment: Id,
    pub recipient_atoms: u64,
    pub fee_atoms: u64,
    pub seconds: u64,
    pub genuine_proofs: usize,
}

/// Exact one-atom spend: no owner output is constructed or imported.
pub(super) struct ExactSpendSummary {
    pub tx: Id,
    pub payout_nullifier: Id,
    pub recipient_commitment: Id,
    pub recipient_atoms: u64,
    pub fee_atoms: u64,
    pub seconds: u64,
    pub genuine_proofs: usize,
}

pub(super) struct SharedSpendSummary {
    pub tx: Id,
    pub payout_nullifier: Id,
    pub change: Option<NamNoteData>,
    pub recipient_commitment: Id,
    pub recipient_atoms: u64,
    pub fee_atoms: u64,
    pub seconds: u64,
    pub genuine_proofs: usize,
}

// Deliberately syntactic delivery DATA for the private retained-output codec.
// These bytes are never passed to a live contact, release or HPKE interface.
fn component_policy(owner: Id) -> Vec<u8> {
    let mut policy = vec![0; cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64];
    let end = cec_crypto::pndr_contacts::BUNDLE_DELIVERY_GENERATION_OFFSET;
    policy[end - 32..end].copy_from_slice(&owner);
    policy
}
fn component_context(core: &Core, role: u8) -> nd1::Context {
    let c = core.ledger.context();
    nd1::Context::new(
        c.network,
        c.config,
        c.profile,
        core.ledger.genesis_hash(),
        nd1::Purpose::Delivery,
        role,
        1,
    )
    .unwrap()
}
fn retained_output(
    context: Id,
    tx: Id,
    index: u16,
    opening: &Opening,
    key: &[u8],
    recovery: &[u8],
    role: u8,
) -> RetainedOutput {
    let payload = Payload {
        request: None,
        context,
        transaction: tx,
        output_index: index,
        opening: opening.clone(),
        association: Association {
            recipient: opening.owner.bytes(),
            delivery_key: nd1::key_id(key).unwrap(),
            recovery_key: nd1::key_id(recovery).unwrap(),
            generation: 1,
            purpose: KeyPurpose::Delivery,
        },
    };
    RetainedOutput {
        payload: payload.encode().unwrap().to_vec(),
        role,
        leg: (role == 1).then_some(0),
    }
}

pub(super) fn run(
    root: &Path,
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    payout: &NamNoteData,
) -> SpendSummary {
    let result = run_shared(root, core, store, secret, payout, 100, 7);
    SpendSummary {
        tx: result.tx,
        payout_nullifier: result.payout_nullifier,
        change: result.change.unwrap(),
        recipient_commitment: result.recipient_commitment,
        recipient_atoms: result.recipient_atoms,
        fee_atoms: result.fee_atoms,
        seconds: result.seconds,
        genuine_proofs: result.genuine_proofs,
    }
}

pub(super) fn run_exact(
    root: &Path,
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    payout: &NamNoteData,
) -> ExactSpendSummary {
    assert_eq!(payout.opening().unwrap().amount, 1);
    let result = run_shared(root, core, store, secret, payout, 1, 0);
    assert!(result.change.is_none());
    ExactSpendSummary {
        tx: result.tx,
        payout_nullifier: result.payout_nullifier,
        recipient_commitment: result.recipient_commitment,
        recipient_atoms: result.recipient_atoms,
        fee_atoms: result.fee_atoms,
        seconds: result.seconds,
        genuine_proofs: result.genuine_proofs,
    }
}

/// Spend the selected Reserve-derived payout only, preserving ordinary zero-fee policy.
pub(super) fn run_reserve(
    root: &Path,
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    payout: &NamNoteData,
) -> SharedSpendSummary {
    run_shared(root, core, store, secret, payout, 1, 0)
}

fn run_shared(
    root: &Path,
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    payout: &NamNoteData,
    recipient_atoms: u64,
    fee_atoms: u64,
) -> SharedSpendSummary {
    assert!(root.is_dir());
    let exact = payout.opening().unwrap().amount == recipient_atoms + fee_atoms;
    let crypto = NativeCrypto::new();
    let opening = payout.opening().unwrap();
    let owner = FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap());
    assert_eq!(opening.asset, NATIVE);
    assert!(opening.owner == owner);
    assert_eq!(
        opening.nullifier(secret.field()).unwrap().bytes(),
        payout.nullifier
    );
    assert_eq!(
        crate::nam_owner_from_seed(&store.metadata.seed).unwrap(),
        owner.bytes()
    );
    assert!(store.nam_note(&payout.nullifier).unwrap().as_ref() == Some(payout));
    assert!(!core.ledger.spends().contains_key(&payout.nullifier));
    let payout_association = store.pndr_association(&payout.nullifier).unwrap().unwrap();
    assert_eq!(payout_association.tid, payout.origin);
    assert_eq!(payout_association.position, payout.position);
    assert_eq!(payout_association.commitment, payout.commitment);
    assert_eq!(payout_association.output_index, payout.output_index);
    assert_eq!(payout_association.nullifier, payout.nullifier);
    assert_eq!(payout_association.network, core.ledger.context().network);
    assert_eq!(payout_association.genesis, core.ledger.genesis_hash());
    assert_eq!(payout_association.profile, core.ledger.context().profile);
    assert_eq!(
        payout_association.accepted_height,
        core.ledger.applied().get(&payout.origin).unwrap().0
    );

    let commitments = core
        .ledger
        .commitments()
        .iter()
        .map(|cm| FieldBytes::new(*cm).unwrap())
        .collect::<Vec<_>>();
    let position = u32::try_from(payout.position).unwrap();
    assert_eq!(commitments[position as usize].bytes(), payout.commitment);
    let tree = NoteTree::new(&commitments).unwrap();
    assert_eq!(tree.root().bytes(), core.ledger.root());
    let membership = tree.membership(position).unwrap();
    assert_eq!(
        membership.root(opening.commitment().unwrap()).bytes(),
        core.ledger.root()
    );

    let seconds = u64::try_from(
        core.writers[0]
            .checkpoint_record(core.ledger.height())
            .unwrap()
            .unwrap()
            .time
            .unwrap()
            .seconds,
    )
    .unwrap()
    .checked_add(1)
    .unwrap();
    let change_amount = opening
        .amount
        .checked_sub(recipient_atoms + fee_atoms)
        .unwrap();
    if exact {
        assert_eq!(opening.amount, 1);
        assert_eq!(change_amount, 0);
    } else {
        assert!(change_amount > 0);
    }
    let recipient_owner =
        FieldBytes::from_field(cec_nam::note::owner(fixture::field(609).field()).unwrap());
    assert!(recipient_owner != owner);
    let make_outputs = || {
        let mut outputs = vec![Opening::new(NATIVE, recipient_atoms, recipient_owner).unwrap()];
        if change_amount > 0 {
            outputs.push(Opening::new(NATIVE, change_amount, owner).unwrap());
        }
        outputs
    };
    let outputs = make_outputs();
    assert_eq!(
        outputs.iter().map(|output| output.amount).sum::<u64>() + fee_atoms,
        opening.amount
    );
    let mut command = [0; 32];
    rand_core::OsRng.fill_bytes(&mut command);
    let recipient_key = vec![21; 1216];
    let recipient_recovery = vec![22; 1216];
    let sender_key = vec![23; 1216];
    let sender_recovery = vec![24; 1216];
    let request = SendRequestData {
        admission: None,
        swap: None,
        command,
        local_command: [61; 16],
        legs: vec![SendLegData {
            asset: NATIVE,
            amount: recipient_atoms,
            recipient: RecipientData {
                policy: component_policy(recipient_owner.bytes()),
                context: component_context(core, 1).encode().to_vec(),
                key: recipient_key.clone(),
                recovery_key: recipient_recovery.clone(),
                until: seconds + 3600,
                directory: [71; 32],
                arrangement: [72; 32],
                receiving_policy: [73; 32],
                recovery_locator: [74; 32],
            },
        }],
        supply: None,
        contribution: None,
        reserve_only: false,
        sender_policy: component_policy(owner.bytes()),
        change_context: component_context(core, 2).encode().to_vec(),
        sender_key: sender_key.clone(),
        sender_recovery_key: sender_recovery.clone(),
        changes: if change_amount > 0 {
            vec![(NATIVE, change_amount)]
        } else {
            vec![]
        },
        memo: if exact {
            b"S06-P4 COMPONENT DELIVERY DATA: no PNDR qualification".to_vec()
        } else {
            b"S06-P3 COMPONENT DELIVERY DATA: no PNDR qualification".to_vec()
        },
        fee: fee_atoms,
        checked_at: seconds,
        sender_until: seconds + 3600,
        sender_directory: [75; 32],
        sender_arrangement: [76; 32],
        sender_receiving_policy: [77; 32],
        sender_recovery_locator: [78; 32],
        completion_reserve: 32768,
    };
    let intent = IntentData {
        id: command,
        snapshot: CursorData {
            height: core.ledger.height(),
            state_hash: core.ledger.state_hash(),
        },
        anchor: core.ledger.root(),
        inputs: vec![payout.nullifier],
        receiver: request.intent_commitment().unwrap().to_vec(),
        sequence: 0,
        witnesses: vec![WitnessData {
            position,
            siblings: membership.siblings.iter().map(|s| s.bytes()).collect(),
        }],
        selection_hash: cec_nam::digest(
            if exact {
                b"S06-P4 component selection DATA"
            } else {
                b"S06-P3 component selection DATA"
            },
            &[&core.ledger.state_hash()],
        ),
    };
    let receipt_limit = receipt_parser_max(core.ledger.descriptor().roster()).unwrap();
    store
        .pndr_reserve_send(intent, &request, receipt_limit as u64)
        .unwrap();
    assert_eq!(
        store
            .lock_data(&payout.nullifier)
            .unwrap()
            .unwrap()
            .original,
        command
    );
    assert_eq!(
        store.intent_data(&command).unwrap().inputs,
        vec![payout.nullifier]
    );

    // Both proofs use the one already-durable intent/lock and the exact payout
    // opening. The competing proof changes only the new note randomness.
    let prover = Prover::new(core.ledger.descriptor().nam_artifacts()).unwrap();
    let build = |outputs: &[Opening]| {
        prover
            .build(
                core.ledger.descriptor().nam_context(),
                TransferKind::Payment,
                vec![
                    SpendWitness::new(opening.clone(), secret.field(), membership.clone()).unwrap(),
                ],
                outputs,
                fee_atoms,
            )
            .unwrap()
    };
    let bytes = build(&outputs);
    let candidate = Candidate::decode(&bytes).unwrap();
    assert!(matches!(
        &candidate.body.kind,
        cec_nam::operation::Kind::Transfer
    ));
    assert_eq!(candidate.body.fee, fee_atoms);
    assert_eq!(
        candidate
            .body
            .outputs
            .iter()
            .map(|cm| cm.bytes())
            .collect::<Vec<_>>(),
        outputs
            .iter()
            .map(|output| output.commitment().unwrap().bytes())
            .collect::<Vec<_>>()
    );
    core.ledger.verify_payment(&crypto, &bytes).unwrap();
    let alternate_outputs = make_outputs();
    let alternate_bytes = build(&alternate_outputs);
    let alternate = Candidate::decode(&alternate_bytes).unwrap();
    assert!(matches!(
        &alternate.body.kind,
        cec_nam::operation::Kind::Transfer
    ));
    assert_eq!(alternate.body.fee, fee_atoms);
    assert_eq!(alternate.body.outputs.len(), outputs.len());
    core.ledger
        .verify_payment(&crypto, &alternate_bytes)
        .unwrap();
    assert_ne!(candidate.identity().unwrap(), alternate.identity().unwrap());
    assert!(candidate.body.nullifiers == alternate.body.nullifiers);
    assert_eq!(candidate.body.nullifiers.len(), 1);
    assert_eq!(candidate.body.nullifiers[0].bytes(), payout.nullifier);
    assert_eq!(candidate.body.root.bytes(), tree.root().bytes());
    core.ledger
        .validate_retained_payment(&crypto, &candidate.encode().unwrap())
        .unwrap();
    core.ledger
        .validate_retained_payment(&crypto, &alternate_bytes)
        .unwrap();
    let tx = candidate.identity().unwrap();
    let outbox = SignedOutboxData {
        command,
        tx,
        bytes,
        outputs: outputs
            .iter()
            .enumerate()
            .map(|(index, opening)| {
                let (key, recovery, role) = if index == 0 {
                    (&recipient_key, &recipient_recovery, 1)
                } else {
                    (&sender_key, &sender_recovery, 2)
                };
                retained_output(
                    candidate.body.context.identity(),
                    tx,
                    u16::try_from(index).unwrap(),
                    opening,
                    key,
                    recovery,
                    role,
                )
            })
            .collect(),
        exposure: ExposurePresumption::PotentialExternalExposure,
    };
    store
        .pndr_finish_send(&outbox, vec![payout.nullifier])
        .unwrap();
    let entries = core.certified_entries(Some(&candidate));
    assert_eq!(entries.len(), 1);
    let mut reader = cec_core::wire::Reader::new(&entries[0], entries[0].len()).unwrap();
    let receipt = reader.bytes(receipt_limit).unwrap();
    reader.finish().unwrap();
    store
        .retain_receipt_data(tx, receipt, [payout.nullifier])
        .unwrap();
    // Real original writer journals, never forked keys, exclude the other valid proof.
    for writer in &core.writers {
        assert!(!matches!(
            writer.reserve(&alternate_bytes),
            Ok(cec_store::VoteOutcome::Vote(_))
        ));
        assert!(!writer.status().unwrap().signing_halted);
    }

    let size_before = core.ledger.tree_size();
    let issued_before = core.ledger.issued();
    let fee_before = core.ledger.staking().unwrap().funded_fee_atoms();
    let pools_before = core
        .ledger
        .staking()
        .unwrap()
        .pool_ids()
        .into_iter()
        .map(|p| {
            (
                p,
                core.ledger.staking().unwrap().diagnostics_for(p).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    core.apply_at(Some(&candidate), seconds, 0, vec![]);
    let inclusion = *core.ledger.applied().get(&tx).unwrap();
    assert_eq!(core.ledger.spends().get(&payout.nullifier), Some(&tx));
    assert!(
        !core
            .ledger
            .applied()
            .contains_key(&alternate.identity().unwrap())
    );
    assert!(
        core.ledger
            .validate_retained_payment(&crypto, &alternate_bytes)
            .is_err()
    );
    assert_eq!(core.ledger.tree_size(), size_before + outputs.len() as u64);
    for (i, output) in outputs.iter().enumerate() {
        assert_eq!(
            core.ledger.commitments()[(size_before as usize) + i],
            output.commitment().unwrap().bytes()
        );
    }
    let state = core.ledger.staking().unwrap();
    let funding = state.funding_record(inclusion.0).unwrap();
    assert_eq!(funding.fee_atoms, fee_atoms);
    assert_eq!(state.funded_fee_atoms(), fee_before + u128::from(fee_atoms));
    assert_eq!(
        core.ledger.issued(),
        issued_before + u128::from(funding.reward_atoms)
    );
    assert_eq!(
        funding
            .allocations
            .values()
            .map(|a| u128::from(a.allocation_atoms))
            .sum::<u128>(),
        u128::from(funding.reward_atoms) + u128::from(fee_atoms)
    );
    let assets = |d: cec_ledger::staking::Diagnostics| {
        u128::from(d.backing.get())
            + u128::from(d.commission_reserve.get())
            + u128::from(d.held_reserve.get())
            + d.paid_native
    };
    for (pool, before) in pools_before {
        let after = state.diagnostics_for(pool).unwrap();
        let atoms = funding
            .allocations
            .get(&pool)
            .map_or(0, |a| a.allocation_atoms);
        assert_eq!(assets(after), assets(before) + u128::from(atoms) * 4096);
        assert_eq!(after.paid_native, before.paid_native);
        assert_eq!(after.held_reserve, before.held_reserve);
    }
    public_positions(store, core);
    let change = outputs.get(1).map(|output| NamNoteData {
        origin: tx,
        output_index: 1,
        nullifier: output.nullifier(secret.field()).unwrap().bytes(),
        commitment: output.commitment().unwrap().bytes(),
        opening: output.encode().unwrap().to_vec(),
        internal: true,
        position: size_before + 1,
    });
    let c = core.ledger.context();
    let imports = change
        .as_ref()
        .map(|change| {
            let association = pndr_import::ImportAssociation {
                request: None,
                network: c.network,
                genesis: core.ledger.genesis_hash(),
                profile: c.profile,
                tid: tx,
                output_index: 1,
                commitment: change.commitment,
                nullifier: change.nullifier,
                position: change.position,
                accepted_height: inclusion.0,
                accepted_state: core.ledger.state_hash(),
            };
            (change.clone(), association)
        })
        .into_iter()
        .collect::<Vec<_>>();
    assert_eq!(imports.len(), usize::from(change_amount > 0));
    store
        .pndr_complete_nam_imports(tx, &[payout.nullifier], &imports)
        .unwrap();
    assert!(store.state_data(&tx).unwrap().unwrap().state == CurrentState::Checkpointed);
    assert!(store.lock_data(&payout.nullifier).unwrap().is_none());
    assert!(store.nam_note(&payout.nullifier).unwrap().as_ref() == Some(payout));
    if let Some(change) = &change {
        assert!(store.nam_note(&change.nullifier).unwrap().as_ref() == Some(change));
        assert!(!core.ledger.spends().contains_key(&change.nullifier));
    }
    assert!(store.pndr_outbox(&command).unwrap().is_some());
    SharedSpendSummary {
        tx,
        payout_nullifier: payout.nullifier,
        change,
        recipient_commitment: outputs[0].commitment().unwrap().bytes(),
        recipient_atoms,
        fee_atoms,
        seconds,
        genuine_proofs: 2,
    }
}
