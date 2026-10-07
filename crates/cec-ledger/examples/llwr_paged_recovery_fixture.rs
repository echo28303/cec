//! Genuine native differential component fixture. Requires the staged common
//! evaluator/paged modules to be integrated. No network, consensus campaign,
//! wallet state or persisted signing identity is created. All proof/key material
//! belongs to this disposable local test and is never logged or serialized.
//! Hand-signed reports test verifier/selection rules; they do not establish
//! reachability/completeness of independent honest durable report writers.
//! A dummy-only conflicting proof cannot be built by the public fresh-RNG API;
//! the one-real-input case below tests genuine retained dummy behavior and does
//! not claim that missing collision scenario passed.
fn main() {
    println!("Run the ignored native differential test in a coordinated optimized test slot.");
}

#[cfg(test)]
mod tests {
    use cec_core::{
        certificate::{Certificate, Receipt, Vote},
        cj,
        recovery_v2::{Candidate, Disposition, Report, Seal},
        wire::{put_bytes, Phase},
        Id,
    };
    use cec_crypto::{
        generate_spending_key, FullViewingKey, NativeCrypto, PaymentOutput, Scope, SpendInput,
        SpendingKey, VerifiedPayment,
    };
    use cec_ledger::{
        generate_genesis,
        paged_state::{PagedLedger, PagedStateDescriptor},
        state_view::StateView,
        Ledger, LedgerError, NetworkDescriptor, RECOVERY_V2_CONTRACT,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use libp2p_identity::Keypair;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "cec-llwr-v2-differential-{}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                DIRECTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }
    // Preserve failed native/corruption evidence; remove only successful fixture
    // state explicitly at the end, never during unwinding.
    impl Directory {
        fn finish(self) {
            fs::remove_dir_all(self.0).unwrap();
        }
    }

    fn certificate(ledger: &Ledger, payment: &[u8], phase: Phase) -> Certificate {
        let tx = cec_crypto::transaction_id(payment);
        let votes = (0..ledger.descriptor().roster().quorum())
            .map(|i| Vote {
                phase,
                tx,
                signer: i as u32,
                signature: SigningKey::from_bytes(&[i as u8 + 1; 32])
                    .sign(&ledger.context().statement(phase, tx))
                    .to_bytes(),
            })
            .collect::<Vec<_>>();
        Certificate::collect(
            &ledger.context(),
            ledger.descriptor().roster(),
            phase,
            tx,
            &votes,
        )
        .unwrap()
    }
    fn ordinary(ledger: &Ledger, payment: &[u8]) -> Vec<u8> {
        let mut entry = Vec::new();
        put_bytes(
            &mut entry,
            &Receipt::encode(
                payment,
                &certificate(ledger, payment, Phase::Reserve),
                &certificate(ledger, payment, Phase::Publish),
            )
            .unwrap(),
        )
        .unwrap();
        entry
    }
    fn reports(
        ledger: &Ledger,
        seal_id: Id,
        candidates: &[Candidate],
        signers: &[u32],
    ) -> Vec<Report> {
        let seal = ledger.recovery_seal(&seal_id).unwrap();
        signers
            .iter()
            .map(|&signer| {
                let mut report = Report {
                    context: ledger.context(),
                    seal_id,
                    seal_height: seal.first_height(),
                    scope: *seal.scope(),
                    signer,
                    candidates: if signer == signers[0] {
                        candidates.iter().map(|c| c.id).collect()
                    } else {
                        vec![]
                    },
                    signature: [0; 64],
                };
                report.signature = SigningKey::from_bytes(&[signer as u8 + 1; 32])
                    .sign(&report.statement().unwrap())
                    .to_bytes();
                report
            })
            .collect()
    }
    fn equal_payments(a: &[VerifiedPayment], b: &[VerifiedPayment]) {
        assert_eq!(a.len(), b.len());
        for (a, b) in a.iter().zip(b) {
            assert_eq!(a.bytes(), b.bytes());
            assert_eq!(a.tx_id(), b.tx_id());
            assert_eq!(a.nullifiers(), b.nullifiers());
            assert_eq!(a.commitments(), b.commitments());
            assert_eq!(a.anchor(), b.anchor());
            assert_eq!(a.fee(), b.fee());
            assert_eq!(a.kind(), b.kind());
        }
    }
    struct Fixture {
        crypto: NativeCrypto,
        initial: Ledger,
        key: SpendingKey,
        view: FullViewingKey,
        ordinary: [Vec<u8>; 2],
        ordinary_payments: [Vec<u8>; 2],
        ordinary_both: Vec<u8>,
        recovery_both: Vec<u8>,
        replacement_same_scope: Vec<u8>,
        recovery_one: Vec<u8>,
        recovery_survivor: Vec<u8>,
    }
    impl Fixture {
        fn new() -> Self {
            let crypto = NativeCrypto::checked_new().unwrap();
            let key = generate_spending_key();
            let view = FullViewingKey::from(&key);
            let members = (0..4u8).map(|i| json!({
                "cec_public_key_hex":hex::encode(SigningKey::from_bytes(&[i+1;32]).verifying_key().to_bytes()),
                "comet_public_key_hex":hex::encode(SigningKey::from_bytes(&[i+60;32]).verifying_key().to_bytes()),
                "transport_peer_id":Keypair::ed25519_from_bytes([i+120;32]).unwrap().public().to_peer_id().to_string(),
            })).collect::<Vec<_>>();
            let raw = cj::encode(&json!({"schema_version":"cec-network-descriptor-v2",
                "protocol_version":0,"epoch":0,"recovery_contract":RECOVERY_V2_CONTRACT,
                "network_nonce_hex":hex::encode(Sha256::digest(key.to_bytes())),"mode":"cec",
                "profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),"roster":members,
                "fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,
                "max_frame_bytes":1048576,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}})).unwrap();
            let descriptor = NetworkDescriptor::parse(&raw).unwrap();
            let genesis = generate_genesis(
                &crypto,
                &descriptor,
                &[
                    PaymentOutput::new(view.address_at(0u32, Scope::External), 100),
                    PaymentOutput::new(view.address_at(1u32, Scope::External), 100),
                ],
            )
            .unwrap();
            let initial =
                Ledger::initialize(&crypto, &raw, &genesis.metadata, &genesis.bundles).unwrap();
            let notes = initial.genesis_entries()[0].trial_decrypt(&view.to_ivk(Scope::External));
            assert_eq!(notes.len(), 2);
            let input = |i: usize| SpendInput {
                spending_key: SpendingKey::from_bytes(*key.to_bytes()).unwrap(),
                note: notes[i].note.clone(),
                path: initial
                    .tree()
                    .witness(notes[i].action_index as u64)
                    .unwrap(),
            };
            let build = |indices: &[usize], recovery: bool, address: u32| {
                let inputs = indices.iter().map(|&i| input(i)).collect::<Vec<_>>();
                let outputs = [PaymentOutput::new(
                    view.address_at(address, Scope::Internal),
                    100 * indices.len() as u64 - 1,
                )];
                if recovery {
                    crypto
                        .build_recovery_payment(
                            &initial.payment_context(),
                            &inputs,
                            &outputs,
                            initial.tree().root(),
                        )
                        .unwrap()
                } else {
                    crypto
                        .build_payment(
                            &initial.payment_context(),
                            &inputs,
                            &outputs,
                            initial.tree().root(),
                        )
                        .unwrap()
                }
            };
            let payments = [build(&[0], false, 10), build(&[1], false, 11)];
            let ordinary_entries = [
                ordinary(&initial, &payments[0]),
                ordinary(&initial, &payments[1]),
            ];
            Self {
                ordinary: ordinary_entries,
                ordinary_payments: payments,
                ordinary_both: ordinary(&initial, &build(&[0, 1], false, 12)),
                recovery_both: build(&[0, 1], true, 20),
                replacement_same_scope: build(&[0, 1], true, 21),
                recovery_one: build(&[0], true, 22),
                recovery_survivor: build(&[1], true, 23),
                crypto,
                initial,
                key,
                view,
            }
        }
        fn candidates(&self, ledger: &Ledger) -> Vec<Candidate> {
            // Exact bytes built by the native prover, with genuine reserve
            // certificates. The common evaluator must verify them again.
            let mut out = self
                .ordinary_payments
                .iter()
                .map(|p| Candidate {
                    id: cec_crypto::transaction_id(p),
                    payment: p.to_vec(),
                    reserve: certificate(ledger, p, Phase::Reserve),
                })
                .collect::<Vec<_>>();
            out.sort_by_key(|candidate| candidate.id);
            out
        }
        fn seal(&self, payment: &[u8]) -> (Id, Vec<u8>) {
            let seal = Seal {
                context: self.initial.context(),
                payment: payment.to_vec(),
            };
            (seal.id().unwrap(), seal.encode_entry().unwrap())
        }
        fn successor(&self, ledger: &Ledger) -> Vec<u8> {
            let committed = ledger.committed_payments().last().unwrap();
            let notes = committed
                .payment()
                .trial_decrypt(&self.view.to_ivk(Scope::Internal));
            let received = notes.iter().find(|n| n.note.value().inner() > 0).unwrap();
            let payment = self
                .crypto
                .build_payment(
                    &ledger.payment_context(),
                    &[SpendInput {
                        spending_key: SpendingKey::from_bytes(*self.key.to_bytes()).unwrap(),
                        note: received.note.clone(),
                        path: ledger
                            .tree()
                            .witness(committed.first_position() + received.action_index as u64)
                            .unwrap(),
                    }],
                    &[PaymentOutput::new(
                        self.view.address_at(30u32, Scope::Internal),
                        received.note.value().inner() - 1,
                    )],
                    ledger.tree().root(),
                )
                .unwrap();
            ordinary(ledger, &payment)
        }
    }
    struct Differential {
        directory: Directory,
        memory: Ledger,
        paged: PagedLedger,
        checkpoints: Vec<Vec<Vec<u8>>>,
    }
    impl Differential {
        fn new(initial: &Ledger) -> Self {
            let directory = Directory::new();
            let paged = PagedLedger::import_genesis(&directory.0, initial).unwrap();
            let mut out = Self {
                directory,
                memory: initial.clone(),
                paged,
                checkpoints: vec![],
            };
            out.equal();
            out
        }
        fn equal(&mut self) {
            let a = &self.memory;
            let b = &mut self.paged;
            let summary = b.summary();
            assert_eq!(b.context(), a.context());
            assert_eq!(b.descriptor().genesis(), a.genesis_hash());
            assert_eq!(summary.height, a.height());
            assert_eq!(summary.tree_size, a.tree_size());
            assert_eq!(summary.root, a.root());
            assert_eq!(summary.history, a.history());
            assert_eq!(summary.state_hash, a.state_hash());
            assert_eq!(summary.issued, a.issued());
            assert_eq!(summary.burned, a.burned());
            assert_eq!(summary.spent_count, a.spends().len() as u64);
            assert_eq!(summary.applied_count, a.applied().len() as u64);
            assert_eq!(summary.root_count, a.accepted_roots().len() as u64);
            assert_eq!(summary.ordinary_outcomes, a.ordinary_outcome_count());
            assert_eq!(summary.sealed_count, a.sealed_nullifiers().len() as u64);
            assert_eq!(summary.seal_count, a.recovery_seals().len() as u64);
            assert_eq!(summary.control_count, a.recovery_controls().len() as u64);
            assert_eq!(b.descriptor().recovery_digest(), a.recovery_state_digest());
            for (nf, tx) in a.spends() {
                assert_eq!(b.spend(nf).unwrap(), Some(*tx));
            }
            for (tx, pos) in a.applied() {
                assert_eq!(b.applied(tx).unwrap(), Some(*pos));
            }
            for (id, pos) in a.recovery_controls() {
                assert_eq!(b.control_position(id).unwrap(), Some(*pos));
            }
            for (nf, id) in a.sealed_nullifiers() {
                assert_eq!(b.sealed_by(nf).unwrap(), Some(*id));
            }
            for (id, expected) in a.recovery_seals() {
                let stored = b.seal(id).unwrap().unwrap();
                assert_eq!(stored.seal_id, expected.seal_id());
                assert_eq!(stored.payment, expected.payment());
                assert_eq!(stored.scope, *expected.scope());
                assert_eq!(stored.recovery_id, expected.recovery_id());
                assert_eq!(stored.first_height, expected.first_height());
                assert_eq!(stored.resolve_applied, expected.resolve_applied());
                assert_eq!(stored.disposition, expected.disposition());
                assert_eq!(stored.selected, expected.selected());
            }
            for (position, cm) in a.commitments().iter().enumerate() {
                assert_eq!(b.commitment(position as u64).unwrap(), *cm);
                assert_eq!(
                    b.witness(position as u64).unwrap().auth_path(),
                    a.tree().witness(position as u64).unwrap().auth_path()
                );
            }
            for (index, root) in a.accepted_roots().iter().enumerate() {
                assert_eq!(b.root_at(index as u64).unwrap(), *root);
                assert!(b.accepted_root(root).unwrap());
            }
            for (index, expected) in a.committed_payments().iter().enumerate() {
                let row = b.payment(index as u64).unwrap();
                assert_eq!(row.height, expected.height());
                assert_eq!(row.index, expected.index());
                assert_eq!(row.first_position, expected.first_position());
                assert_eq!(row.tx, *expected.payment().tx_id());
                assert_eq!(row.payment, expected.payment().bytes());
            }
        }
        fn reopen(&mut self) {
            let descriptor =
                PagedStateDescriptor::decode(&self.paged.descriptor().encode().unwrap()).unwrap();
            self.paged = PagedLedger::open(
                &self.directory.0,
                self.memory.descriptor().bytes(),
                &descriptor,
            )
            .unwrap();
            self.equal();
        }
        fn step(&mut self, crypto: &NativeCrypto, mut entries: Vec<Vec<u8>>) -> usize {
            entries.sort_by_key(|entry| self.memory.entry_id(entry).unwrap());
            let before = self.paged.descriptor().encode().unwrap();
            let prior_hash = self.memory.state_hash();
            let a = self
                .memory
                .prepare(crypto, self.memory.height() + 1, &entries)
                .unwrap();
            let b = self
                .paged
                .prepare(crypto, self.paged.height() + 1, &entries)
                .unwrap();
            assert_eq!(a.context(), b.context());
            assert_eq!(a.previous_hash(), b.previous_hash());
            assert_eq!(a.previous_hash(), prior_hash);
            assert_eq!(a.input_hash(), b.input_hash());
            assert_eq!(a.state_hash(), b.state_hash());
            assert_eq!(a.root(), b.root());
            assert_eq!(a.commitments(), b.commitments());
            assert_eq!(a.entries(), b.entries());
            equal_payments(a.payments(), b.payments());
            assert_eq!(self.memory.state_hash(), prior_hash);
            assert_eq!(self.paged.descriptor().encode().unwrap(), before);
            // Prior selected root remains independently openable after staging.
            let old = PagedStateDescriptor::decode(&before).unwrap();
            assert_eq!(
                PagedLedger::open(&self.directory.0, self.memory.descriptor().bytes(), &old)
                    .unwrap()
                    .state_hash(),
                prior_hash
            );
            let effects = a.payments().len();
            self.memory.activate(&a).unwrap();
            self.paged.activate(&b).unwrap();
            self.checkpoints.push(entries);
            self.equal();
            self.reopen();
            effects
        }
        fn reject_raw(&mut self, crypto: &NativeCrypto, entries: &[Vec<u8>]) -> String {
            let before = self.paged.descriptor().encode().unwrap();
            let hash = self.memory.state_hash();
            let Err(a) = self
                .memory
                .prepare(crypto, self.memory.height() + 1, entries)
            else {
                panic!("memory unexpectedly accepted");
            };
            let Err(b) = self.paged.prepare(crypto, self.paged.height() + 1, entries) else {
                panic!("paged unexpectedly accepted");
            };
            assert_eq!(a.to_string(), b.to_string());
            assert_eq!(self.memory.state_hash(), hash);
            assert_eq!(self.paged.descriptor().encode().unwrap(), before);
            self.reopen();
            a.to_string()
        }
        fn resolve(
            &mut self,
            crypto: &NativeCrypto,
            id: Id,
            candidates: Vec<Candidate>,
            expected: Disposition,
        ) -> Vec<u8> {
            let reports = reports(&self.memory, id, &candidates, &[0, 1, 2]);
            let a = self
                .memory
                .build_recovery_resolve(crypto, &id, reports.clone(), candidates.clone())
                .unwrap();
            let b = self
                .paged
                .build_recovery_resolve(crypto, &id, reports, candidates)
                .unwrap();
            assert_eq!(a.disposition, expected);
            assert_eq!(a.encode_entry().unwrap(), b.encode_entry().unwrap());
            a.encode_entry().unwrap()
        }
        fn verify_fetch_partitioning(&self, f: &Fixture) {
            // Fetch/restart partitions retain exact checkpoint boundaries. A
            // different consensus checkpoint partition intentionally changes
            // heights/history and must not be claimed to have the same hash.
            for width in [1, 2, 3] {
                let mut replay = Differential::new(&f.initial);
                for fetched in self.checkpoints.chunks(width) {
                    for entries in fetched {
                        replay.step(&f.crypto, entries.clone());
                    }
                    replay.reopen();
                }
                assert_eq!(replay.memory.state_hash(), self.memory.state_hash());
                assert_eq!(
                    replay.paged.descriptor().encode().unwrap(),
                    self.paged.descriptor().encode().unwrap()
                );
                replay.directory.finish();
            }
        }
        fn missing_noninitial_spend_is_error(&mut self) {
            let descriptor = self.paged.descriptor();
            let root: Value =
                serde_json::from_slice(&descriptor.index_roots()[0].encode()).unwrap();
            let page_hash = root["index"]["hash"].as_str().unwrap();
            let page_path = self.directory.0.join("spends/objects").join(page_hash);
            let page: Value = serde_json::from_slice(&fs::read(&page_path).unwrap()).unwrap();
            let rows = page["body"]["rows"].as_array().unwrap();
            assert!(rows.len() > 1);
            let row = rows.last().unwrap();
            let nf: Id = hex::decode(row["key"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            assert!(self.memory.spends().contains_key(&nf));
            let path = self
                .directory
                .0
                .join("spends/objects")
                .join(row["record"].as_str().unwrap());
            let retained = self.directory.0.join("retained-missing-spend-evidence");
            fs::rename(&path, &retained).unwrap();
            self.paged = PagedLedger::open(
                &self.directory.0,
                self.memory.descriptor().bytes(),
                &descriptor,
            )
            .unwrap();
            assert!(self.paged.spend(&nf).is_err()); // Never an authenticated None.
            assert_eq!(
                self.paged.descriptor().encode().unwrap(),
                descriptor.encode().unwrap()
            );
            fs::rename(&retained, &path).unwrap();
            self.reopen();
            let mut corrupt: Value = serde_json::from_slice(&descriptor.encode().unwrap()).unwrap();
            corrupt["spent_count"] = json!(self.memory.spends().len() as u64 + 1);
            assert!(PagedStateDescriptor::decode(&cj::encode(&corrupt).unwrap()).is_err());
            let mut omitted: Value = serde_json::from_slice(&descriptor.encode().unwrap()).unwrap();
            omitted["indexes"].as_array_mut().unwrap().pop();
            assert!(PagedStateDescriptor::decode(&cj::encode(&omitted).unwrap()).is_err());
        }
    }

    #[test]
    #[ignore = "genuine native proofs and exact common-evaluator differential; run optimized in B0 quiet slot"]
    fn genuine_v2_all_dispositions_retained_invalidations_restart_and_suffix_partitioning() {
        let f = Fixture::new();
        let (seal_id, seal) = f.seal(&f.recovery_both);
        let (_, same_scope_replacement) = f.seal(&f.replacement_same_scope);
        let mut recovered = Differential::new(&f.initial);
        assert_eq!(recovered.step(&f.crypto, vec![seal.clone()]), 0);
        let resolve = recovered.resolve(&f.crypto, seal_id, vec![], Disposition::RecoverySelected);
        assert_eq!(recovered.step(&f.crypto, vec![resolve.clone()]), 1);
        assert_eq!(recovered.memory.burned(), 1);
        assert_eq!(recovered.memory.ordinary_outcome_count(), 0);
        assert_eq!(
            recovered.reject_raw(&f.crypto, &[f.ordinary[0].clone()]),
            LedgerError::Spent.to_string()
        );
        assert_eq!(
            recovered.reject_raw(&f.crypto, &[resolve]),
            LedgerError::Spent.to_string()
        );
        let successor = f.successor(&recovered.memory);
        assert_eq!(recovered.step(&f.crypto, vec![successor]), 1);
        assert_eq!(recovered.memory.burned(), 2);
        assert_eq!(recovered.memory.ordinary_outcome_count(), 1);
        recovered.missing_noninitial_spend_is_error();
        recovered.verify_fetch_partitioning(&f);

        let mut ordinary_selected = Differential::new(&f.initial);
        ordinary_selected.step(&f.crypto, vec![seal.clone()]);
        let candidates = f.candidates(&ordinary_selected.memory);
        let resolve = ordinary_selected.resolve(
            &f.crypto,
            seal_id,
            candidates,
            Disposition::OrdinarySelected,
        );
        assert_eq!(ordinary_selected.step(&f.crypto, vec![resolve]), 2);
        assert_eq!(ordinary_selected.memory.burned(), 2);
        assert_eq!(ordinary_selected.memory.ordinary_outcome_count(), 2);
        assert_eq!(
            ordinary_selected.reject_raw(&f.crypto, &[same_scope_replacement.clone()]),
            LedgerError::Spent.to_string()
        );
        ordinary_selected.verify_fetch_partitioning(&f);

        let mut consumed = Differential::new(&f.initial);
        consumed.step(&f.crypto, vec![seal.clone()]);
        assert_eq!(consumed.step(&f.crypto, vec![f.ordinary_both.clone()]), 1);
        let resolve = consumed.resolve(&f.crypto, seal_id, vec![], Disposition::AlreadyConsumed);
        assert_eq!(consumed.step(&f.crypto, vec![resolve]), 0);
        assert_eq!(consumed.memory.burned(), 1);
        assert_eq!(consumed.memory.ordinary_outcome_count(), 1);
        assert!(consumed
            .memory
            .recovery_seal(&seal_id)
            .unwrap()
            .resolve_applied());
        consumed.verify_fetch_partitioning(&f);

        let mut superseded = Differential::new(&f.initial);
        superseded.step(&f.crypto, vec![seal.clone()]);
        superseded.step(&f.crypto, vec![f.ordinary[0].clone()]);
        assert!(!superseded
            .paged
            .recovery_candidate_live(&f.crypto, &seal_id)
            .unwrap());
        assert!(!superseded
            .memory
            .recovery_seal(&seal_id)
            .unwrap()
            .resolve_applied());
        assert_eq!(
            superseded.reject_raw(&f.crypto, &[same_scope_replacement]),
            LedgerError::Spent.to_string()
        );
        let resolve = superseded.resolve(&f.crypto, seal_id, vec![], Disposition::Superseded);
        assert_eq!(superseded.step(&f.crypto, vec![resolve]), 0);
        assert_eq!(superseded.memory.burned(), 1);
        let (survivor_id, survivor_seal) = f.seal(&f.recovery_survivor);
        assert_eq!(superseded.step(&f.crypto, vec![survivor_seal]), 0);
        let resolve = superseded.resolve(
            &f.crypto,
            survivor_id,
            vec![],
            Disposition::RecoverySelected,
        );
        assert_eq!(superseded.step(&f.crypto, vec![resolve]), 1);
        assert_eq!(superseded.memory.burned(), 2);
        assert_eq!(
            superseded
                .memory
                .recovery_seal(&seal_id)
                .unwrap()
                .disposition(),
            Some(Disposition::Superseded)
        );
        assert_eq!(
            superseded.reject_raw(&f.crypto, &[f.ordinary[1].clone()]),
            LedgerError::Spent.to_string()
        );
        superseded.verify_fetch_partitioning(&f);

        let mut partial = Differential::new(&f.initial);
        partial.step(&f.crypto, vec![seal.clone()]);
        partial.step(&f.crypto, vec![f.ordinary[0].clone()]);
        let candidates = f.candidates(&partial.memory);
        let resolve = partial.resolve(
            &f.crypto,
            seal_id,
            candidates,
            Disposition::OrdinarySelected,
        );
        assert_eq!(partial.step(&f.crypto, vec![resolve]), 1);
        assert_eq!(partial.memory.ordinary_outcome_count(), 2);
        assert_eq!(partial.memory.burned(), 2);
        partial.verify_fetch_partitioning(&f);

        let (one_id, one_seal) = f.seal(&f.recovery_one);
        let mut one_real = Differential::new(&f.initial);
        one_real.step(&f.crypto, vec![one_seal]);
        let scope = *one_real.memory.recovery_seal(&one_id).unwrap().scope();
        one_real.step(&f.crypto, vec![f.ordinary[0].clone()]);
        assert_eq!(
            scope
                .iter()
                .filter(|nf| one_real.memory.spends().contains_key(*nf))
                .count(),
            1
        );
        assert_eq!(
            scope
                .iter()
                .filter(|nf| one_real.memory.sealed_nullifiers().contains_key(*nf))
                .count(),
            2
        );
        let resolve = one_real.resolve(&f.crypto, one_id, vec![], Disposition::Superseded);
        assert_eq!(one_real.step(&f.crypto, vec![resolve]), 0);
        assert_eq!(one_real.memory.burned(), 1);
        // The public scope includes a still-unspent dummy forever; that does not
        // keep the original whole candidate live or select its monetary effects.
        assert!(!one_real
            .paged
            .recovery_candidate_live(&f.crypto, &one_id)
            .unwrap());
        one_real.verify_fetch_partitioning(&f);

        let mut same_block = Differential::new(&f.initial);
        assert_eq!(
            same_block.step(&f.crypto, vec![seal.clone(), f.ordinary[0].clone()]),
            1
        );
        let reports_a = reports(&same_block.memory, seal_id, &[], &[0, 1, 2]);
        let reports_b = reports(&same_block.memory, seal_id, &[], &[1, 2, 3]);
        let a = same_block
            .memory
            .build_recovery_resolve(&f.crypto, &seal_id, reports_a, vec![])
            .unwrap()
            .encode_entry()
            .unwrap();
        let b = same_block
            .memory
            .build_recovery_resolve(&f.crypto, &seal_id, reports_b, vec![])
            .unwrap()
            .encode_entry()
            .unwrap();
        assert_ne!(
            same_block.memory.entry_id(&a).unwrap(),
            same_block.memory.entry_id(&b).unwrap()
        );
        let mut two = vec![a.clone(), b];
        two.sort_by_key(|entry| same_block.memory.entry_id(entry).unwrap());
        assert_eq!(
            same_block.reject_raw(&f.crypto, &two),
            LedgerError::Spent.to_string()
        );
        two.reverse();
        assert_eq!(
            same_block.reject_raw(&f.crypto, &two),
            LedgerError::Order.to_string()
        );
        let mut premature = Differential::new(&f.initial);
        let mut seal_then_resolve = vec![seal.clone(), a];
        seal_then_resolve.sort_by_key(|entry| premature.memory.entry_id(entry).unwrap());
        premature.reject_raw(&f.crypto, &seal_then_resolve); // Only prior committed seals can resolve.
        let spent_first = same_block.reject_raw(&f.crypto, &[seal.clone(), vec![0xff]]);
        assert_eq!(spent_first, LedgerError::Spent.to_string());
        assert_ne!(
            same_block.reject_raw(&f.crypto, &[vec![0xff], seal]),
            spent_first
        );
        same_block.verify_fetch_partitioning(&f);

        recovered.directory.finish();
        ordinary_selected.directory.finish();
        consumed.directory.finish();
        superseded.directory.finish();
        partial.directory.finish();
        one_real.directory.finish();
        same_block.directory.finish();
        premature.directory.finish();
    }
}
