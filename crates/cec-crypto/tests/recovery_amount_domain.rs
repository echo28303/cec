//! Amount-domain evidence for Recovery Convergence C12.
//!
//! These are native cryptographic transition tests, not signed-checkpoint,
//! validator-admission, or durable-wallet acceptance. All keys are disposable
//! and kept in memory. The ignored cases generate and verify genuine proofs.

use cec_crypto::{
    CommitmentTree, CryptoError, FullViewingKey, NativeCrypto, Note, PaymentContext, PaymentKind,
    PaymentOutput, Scope, SpendInput, SpendingKey, generate_spending_key, reference_profile_id,
};
use orchard::value::{MAX_NOTE_VALUE, NoteValue, VALUE_SUM_RANGE};
use rand_core::{OsRng, RngCore};

const M: u64 = u64::MAX;
// A genesis entry has no real spends and serializes a signed i64 balance.
// Its greatest possible issuance is the magnitude of i64::MIN, not i64::MAX.
const MAX_GENESIS_ENTRY: u64 = 1_u64 << 63;

#[test]
fn pinned_note_and_net_value_domains_are_distinct() {
    assert_eq!(MAX_NOTE_VALUE, M);
    assert_eq!(NoteValue::from_raw(M).inner(), M);
    assert_eq!(*VALUE_SUM_RANGE.start(), -i128::from(M));
    assert_eq!(*VALUE_SUM_RANGE.end(), i128::from(M));

    let positive = NoteValue::from_raw(M) - NoteValue::ZERO;
    let negative = NoteValue::ZERO - NoteValue::from_raw(M);
    assert!((positive + positive).is_none(), "NET_SUM_OUTSIDE_DOMAIN");
    assert_eq!(i64::try_from((positive + negative).unwrap()).unwrap(), 0);
    // Two large gross sides are permitted when action differences balance.
    let fee = NoteValue::from_raw(M) - NoteValue::from_raw(M - 1);
    assert_eq!(i64::try_from(fee).unwrap(), 1);
    let genesis_edge = NoteValue::ZERO - NoteValue::from_raw(MAX_GENESIS_ENTRY);
    assert_eq!(i64::try_from(genesis_edge).unwrap(), i64::MIN);
    let too_large = NoteValue::ZERO - NoteValue::from_raw(MAX_GENESIS_ENTRY + 1);
    assert!(
        i64::try_from(too_large).is_err(),
        "GENESIS_BALANCE_OUTSIDE_I64"
    );
}

struct OwnedNote {
    note: Note,
    position: u64,
}

struct Fixture {
    crypto: NativeCrypto,
    key: SpendingKey,
    viewing: FullViewingKey,
    tree: CommitmentTree,
    context: PaymentContext,
    boot: [u8; 32],
    next_genesis: u32,
    next_address: u32,
    issued: u128,
}

impl Fixture {
    fn new() -> Self {
        let key = generate_spending_key();
        let viewing = FullViewingKey::from(&key);
        let mut boot = [0; 32];
        let mut network_id = [0; 32];
        let mut config_hash = [0; 32];
        OsRng.fill_bytes(&mut boot);
        OsRng.fill_bytes(&mut network_id);
        OsRng.fill_bytes(&mut config_hash);
        Self {
            crypto: NativeCrypto::new(),
            key,
            viewing,
            tree: CommitmentTree::default(),
            context: PaymentContext {
                network_id,
                config_hash,
                profile_id: reference_profile_id(),
                fee: 1,
            },
            boot,
            next_genesis: 0,
            next_address: 0,
            issued: 0,
        }
    }

    fn outputs(&mut self, values: &[u64], scope: Scope) -> Vec<PaymentOutput> {
        values
            .iter()
            .map(|&value| {
                let address = self.viewing.address_at(self.next_address, scope);
                self.next_address += 1;
                PaymentOutput::new(address, value)
            })
            .collect()
    }

    fn inputs(&self, notes: &[OwnedNote]) -> Vec<SpendInput> {
        notes
            .iter()
            .map(|owned| SpendInput {
                spending_key: self.key.clone(),
                note: owned.note,
                path: self.tree.witness(owned.position).unwrap(),
            })
            .collect()
    }

    fn genesis_note(&mut self, value: u64) -> OwnedNote {
        assert!(value <= MAX_GENESIS_ENTRY, "GENESIS_ENTRY_RANGE");
        let outputs = self.outputs(&[value], Scope::External);
        let bytes = self
            .crypto
            .build_genesis(&self.boot, self.next_genesis, &outputs)
            .unwrap();
        let genesis = self
            .crypto
            .verify_genesis(&bytes, &self.boot, self.next_genesis, value)
            .unwrap();
        self.next_genesis += 1;
        self.issued += u128::from(value);
        let first = self.tree.len();
        self.tree.append(genesis.commitments()).unwrap();
        let received = genesis.trial_decrypt(&self.viewing.to_ivk(Scope::External));
        assert!(received.len() == 1, "GENESIS_OWNED_OUTPUT_COUNT");
        assert!(
            received[0].note.value().inner() == value,
            "GENESIS_OWNED_VALUE"
        );
        assert!(
            received[0].address == outputs[0].address,
            "GENESIS_OWNED_ADDRESS"
        );
        let position = first + received[0].action_index as u64;
        self.tree.witness(position).unwrap();
        OwnedNote {
            note: received[0].note,
            position,
        }
    }

    fn fund_note(&mut self, value: u64) -> OwnedNote {
        if value <= MAX_GENESIS_ENTRY {
            return self.genesis_note(value);
        }
        // A full-range note cannot be minted directly in one CEC genesis
        // entry. Reach it by a real ordinary merge of separately valid entries.
        let left = self.genesis_note(MAX_GENESIS_ENTRY);
        let right = self.genesis_note(value - MAX_GENESIS_ENTRY + 1);
        self.transfer(&[left, right], &[value], PaymentKind::Ordinary)
            .remove(0)
    }

    fn transfer(
        &mut self,
        notes: &[OwnedNote],
        values: &[u64],
        kind: PaymentKind,
    ) -> Vec<OwnedNote> {
        let inputs = self.inputs(notes);
        let outputs = self.outputs(values, Scope::Internal);
        let total_input: u128 = notes
            .iter()
            .map(|owned| u128::from(owned.note.value().inner()))
            .sum();
        let total_output: u128 = values.iter().map(|&v| u128::from(v)).sum();
        assert!(
            total_input == total_output + u128::from(self.context.fee),
            "EXACT_CONSERVATION"
        );
        let bytes = match kind {
            PaymentKind::Ordinary => {
                self.crypto
                    .build_payment(&self.context, &inputs, &outputs, self.tree.root())
            }
            PaymentKind::Recovery => self.crypto.build_recovery_payment(
                &self.context,
                &inputs,
                &outputs,
                self.tree.root(),
            ),
        }
        .unwrap();
        let verified = self
            .crypto
            .verify_payment(&bytes, &self.context, &[self.tree.root().to_bytes()])
            .unwrap();
        assert_eq!(verified.kind(), kind);
        assert_eq!(verified.fee(), self.context.fee);
        let received = verified.trial_decrypt(&self.viewing.to_ivk(Scope::Internal));
        assert!(received.len() == values.len(), "ALL_OWNED_OUTPUTS_DECRYPT");
        for output in &outputs {
            assert!(
                received.iter().any(|owned| owned.address == output.address
                    && owned.note.value().inner() == output.value),
                "OWNED_OUTPUT_ADDRESS_AND_VALUE"
            );
        }
        let first = self.tree.len();
        self.tree.append(verified.commitments()).unwrap();
        received
            .into_iter()
            .map(|owned| {
                let position = first + owned.action_index as u64;
                self.tree.witness(position).unwrap();
                OwnedNote {
                    note: owned.note,
                    position,
                }
            })
            .collect()
    }
}

#[test]
#[ignore = "six genuine proofs: valid separate genesis funding, merge, recovery and two-input re-spend"]
fn native_above_single_output_limit_is_reachable_and_conserved() {
    let mut f = Fixture::new();
    // Direct funding is rejected before proof generation; separate entries do
    // not remove the i64 bound on an individual genesis entry.
    let direct = f.outputs(&[M - 10], Scope::External);
    assert_eq!(
        f.crypto.build_genesis(&f.boot, 0, &direct).err(),
        Some(CryptoError::Build)
    );
    let large = f.fund_note(M - 10);
    let small = f.fund_note(20);
    assert!(f.issued == u128::from(M) + 11, "SEPARATE_GENESIS_SUPPLY");
    let inputs = [large, small];
    let total: u128 = inputs
        .iter()
        .map(|n| u128::from(n.note.value().inner()))
        .sum();
    let remainder = total - 1;
    assert!(remainder == u128::from(M) + 9, "C12_CANDIDATE_REMAINDER");
    // This is the exact narrowing expression at baseline Wallet::recover,
    // not execution of the durable wallet's recovery entry point.
    assert!(
        u64::try_from(remainder).is_err(),
        "BASELINE_WALLET_NARROWING"
    );
    let recovered = f.transfer(&inputs, &[M, 9], PaymentKind::Recovery);
    let spent = f.transfer(&recovered, &[M, 8], PaymentKind::Ordinary);
    assert!(spent.len() == 2, "BOTH_SUCCESSORS_RESPENT");
}

#[test]
#[ignore = "eight genuine proofs: full-range two-note funding, recovery and re-spend"]
fn native_two_note_upper_boundary_needs_two_owned_outputs() {
    let mut f = Fixture::new();
    let left = f.fund_note(M);
    let right = f.fund_note(M);
    let inputs = [left, right];
    assert!(f.issued == 2 * u128::from(M) + 2, "U128_GENESIS_SUPPLY");
    let recovered = f.transfer(&inputs, &[M, M - 1], PaymentKind::Recovery);
    f.transfer(&recovered, &[M, M - 2], PaymentKind::Ordinary);
}

#[test]
#[ignore = "eight genuine proofs: independent below-M and exactly-M two-input recoveries and re-spends"]
fn native_below_and_exact_single_output_boundary_remain_supported() {
    for fee in [2_u64, 1] {
        let mut f = Fixture::new();
        let left = f.genesis_note(MAX_GENESIS_ENTRY);
        let right = f.genesis_note(MAX_GENESIS_ENTRY);
        f.context.fee = fee;
        let remainder = M - (fee - 1);
        let recovered = f.transfer(&[left, right], &[remainder], PaymentKind::Recovery);
        f.transfer(&recovered, &[remainder - fee], PaymentKind::Ordinary);
    }
}
