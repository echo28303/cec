//! Boundary summaries stand in for a long history, never for native proofs.
//! All entries, reports, lookups and roots below use the genuine fixture. These
//! are evaluator boundary tests, not a claim of a billion-swap native lifecycle.
use super::*;
use crate::state_view::{Evaluation, Evaluator, MemoryView, SealData, StateSummary, StateView};

#[test]
fn capacity_contract_is_explicit_and_identity_bound() {
    let current = NetworkDescriptor::parse(&descriptor()).unwrap();
    assert!(current.swaps_enabled() && current.swap_capacity_protected());
    let mut legacy: serde_json::Value = serde_json::from_slice(&descriptor()).unwrap();
    legacy["swap_contract"] = json!(descriptor::LEGACY_SWAP_CONTRACT);
    let old = NetworkDescriptor::parse(&cj::encode(&legacy).unwrap()).unwrap();
    assert!(old.swaps_enabled() && !old.swap_capacity_protected());
    assert_ne!(current.boot_id(), old.boot_id());
    legacy["swap_contract"] = json!("unknown-swap-contract");
    assert!(NetworkDescriptor::parse(&cj::encode(&legacy).unwrap()).is_err());
    legacy["schema_version"] = json!("cec-network-descriptor-v2");
    legacy.as_object_mut().unwrap().remove("swap_contract");
    legacy
        .as_object_mut()
        .unwrap()
        .remove("swap_fee_policy_id_hex");
    let ordinary = NetworkDescriptor::parse(&cj::encode(&legacy).unwrap()).unwrap();
    assert!(!ordinary.swaps_enabled() && !ordinary.swap_capacity_protected());
}

struct BoundaryView<'a, V: ?Sized> {
    inner: &'a mut V,
    tree_size: u64,
    ordinary_outcomes: u64,
}
impl<V: StateView + ?Sized> StateView for BoundaryView<'_, V> {
    fn summary(&self) -> StateSummary {
        StateSummary {
            tree_size: self.tree_size,
            ordinary_outcomes: self.ordinary_outcomes,
            ..self.inner.summary()
        }
    }
    fn genesis_hash(&self) -> Id {
        self.inner.genesis_hash()
    }
    fn block_context(&self) -> BlockContext {
        self.inner.block_context()
    }
    fn swap(&mut self, id: &Id) -> Result<Option<SwapRecord>> {
        self.inner.swap(id)
    }
    fn visit_swaps(&mut self, v: &mut dyn FnMut(SwapRecord) -> Result<()>) -> Result<()> {
        self.inner.visit_swaps(v)
    }
    fn spend(&mut self, id: &Id) -> Result<Option<Id>> {
        self.inner.spend(id)
    }
    fn applied(&mut self, id: &Id) -> Result<Option<(u64, u32)>> {
        self.inner.applied(id)
    }
    fn control_position(&mut self, id: &Id) -> Result<Option<(u64, u32)>> {
        self.inner.control_position(id)
    }
    fn sealed_by(&mut self, id: &Id) -> Result<Option<Id>> {
        self.inner.sealed_by(id)
    }
    fn seal(&mut self, id: &Id) -> Result<Option<SealData>> {
        self.inner.seal(id)
    }
    fn accepted_root(&mut self, id: &Id) -> Result<bool> {
        self.inner.accepted_root(id)
    }
    fn visit_sealed(&mut self, v: &mut dyn FnMut(Id, Id) -> Result<()>) -> Result<()> {
        self.inner.visit_sealed(v)
    }
    fn visit_seals(&mut self, v: &mut dyn FnMut(SealData) -> Result<()>) -> Result<()> {
        self.inner.visit_seals(v)
    }
    fn visit_controls(&mut self, v: &mut dyn FnMut(Id, (u64, u32)) -> Result<()>) -> Result<()> {
        self.inner.visit_controls(v)
    }
}

fn evaluate<V: StateView>(
    view: &mut V,
    l: &Ledger,
    c: &NativeCrypto,
    time: BlockContext,
    tree_size: u64,
    ordinary_outcomes: u64,
    entries: &[Vec<u8>],
) -> Result<Evaluation> {
    let mut boundary = BoundaryView {
        inner: view,
        tree_size,
        ordinary_outcomes,
    };
    Evaluator::new(&mut boundary, l.descriptor(), l.context())
        .with_block_context(time)
        .evaluate(c, time.height, entries)
}

#[test]
#[ignore = "genuine disjoint payment and two swap proofs; optimized boundary component"]
fn genuine_swap_capacity_preserves_disjoint_ordinary_entitlement() {
    capacity_case(descriptor(), true);
}

#[test]
#[ignore = "genuine proofs under historical descriptor; optimized replay compatibility component"]
fn legacy_swap_capacity_rule_remains_replayable() {
    let mut value: serde_json::Value = serde_json::from_slice(&descriptor()).unwrap();
    value["swap_contract"] = json!(descriptor::LEGACY_SWAP_CONTRACT);
    capacity_case(cj::encode(&value).unwrap(), false);
}

fn capacity_case(raw: Vec<u8>, protected: bool) {
    let c = NativeCrypto::new();
    let d = NetworkDescriptor::parse(&raw).unwrap();
    let key = generate_spending_key();
    let fvk = FullViewingKey::from(&key);
    let ivk = fvk.to_ivk(Scope::External);
    let outputs = (0..6u32)
        .map(|i| PaymentOutput::new(fvk.address_at(i, Scope::External), 100))
        .collect::<Vec<_>>();
    let genesis = generate_genesis(&c, &d, &outputs).unwrap();
    let initial = Ledger::initialize(&c, &raw, &genesis.metadata, &genesis.bundles).unwrap();
    let inputs = |bundle: usize| {
        initial.genesis_entries()[bundle]
            .trial_decrypt(&ivk)
            .into_iter()
            .map(|n| SpendInput {
                spending_key: SpendingKey::from_bytes(*key.to_bytes()).unwrap(),
                path: initial
                    .tree()
                    .witness(2 * bundle as u64 + n.action_index as u64)
                    .unwrap(),
                note: n.note,
            })
            .collect::<Vec<_>>()
    };
    // A complete legitimate ordinary receipt exists before either swap seal,
    // on a third disjoint input pair. No report may cancel this entitlement.
    let payment = c
        .build_payment(
            &initial.payment_context(),
            &inputs(2),
            &[PaymentOutput::new(
                fvk.address_at(10u32, Scope::External),
                199,
            )],
            initial.tree().root(),
        )
        .unwrap();
    let ordinary = entry(&initial, &payment);
    let ordinary_verified = initial.validate_entry(&c, &ordinary).unwrap();
    let mut seals = Vec::new();
    let mut lock_ids = Vec::new();
    for i in 0..2usize {
        let terms = SwapPublicTerms {
            context: initial.payment_context(),
            genesis_hash: initial.genesis_hash(),
            capability_version: 1,
            nonce: [i as u8 + 5; 32],
            secret_hash: cec_crypto::swap::secret_hash(&[7; 32]),
            expiry_unix_seconds: 200,
            activation_cutoff_unix_seconds: 150,
            minimum_remaining_seconds: 50,
            fee_policy_id: [9; 32],
            private_terms_commitment: [6; 32],
        };
        let branch = [
            PaymentOutput::new(fvk.address_at(20 + 2 * i as u32, Scope::External), 99),
            PaymentOutput::new(fvk.address_at(21 + 2 * i as u32, Scope::External), 100),
        ];
        let lock = c
            .build_swap_lock(&terms, &inputs(i), &branch, &branch, initial.tree().root())
            .unwrap();
        let verified = c
            .verify_swap_lock(
                &lock,
                &initial.payment_context(),
                &initial.genesis_hash(),
                initial.accepted_roots(),
            )
            .unwrap();
        assert!(
            verified
                .nullifiers()
                .iter()
                .all(|nf| !ordinary_verified.nullifiers().contains(nf))
        );
        lock_ids.push(*verified.lock_id());
        seals.push(Control::Seal { lock });
    }
    let mut l = initial.clone();
    let mut entries = seals
        .iter()
        .map(|s| s.encode_entry().unwrap())
        .collect::<Vec<_>>();
    entries.sort_by_key(|e| l.entry_id(e).unwrap());
    apply(&mut l, &c, block(1, 100, 0), &entries);
    let funding = |l: &Ledger, i: usize, height| {
        l.build_swap_funding(
            &c,
            block(height, 120, 0),
            seals[i].id().unwrap(),
            reports(l, seals[i].id().unwrap(), &[]),
            vec![],
        )
        .unwrap()
        .encode_entry()
        .unwrap()
    };
    let first = funding(&l, 0, 2);
    apply(&mut l, &c, block(2, 120, 0), &[first.clone()]);
    assert_eq!(l.reserved_swap_leaves(), 2);
    let fund = funding(&l, 1, 3);
    assert!(
        l.validate_checkpoint_entry_with_context(&c, block(3, 120, 0), &fund)
            .is_ok()
    );
    assert!(
        l.validate_checkpoint_entry_with_context(&c, block(3, 120, 0), &ordinary)
            .is_ok()
    );

    let limit = crate::recovery_v2::ordinary_limit(initial.tree_size(), d.roster()).unwrap();
    let path = std::env::temp_dir().join(format!(
        "cec-swap-capacity-{}-{protected}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    // Import a real prefix, reopen it, then evaluate boundary summaries over
    // each storage view. The physical tree and genuine checks stay unchanged.
    let mut paged = paged_state::PagedLedger::import_genesis(&path, &initial).unwrap();
    for (height, entries) in [(1, entries), (2, vec![first])] {
        let p = paged
            .prepare_with_context(
                &c,
                block(height, if height == 1 { 100 } else { 120 }, 0),
                &entries,
            )
            .unwrap();
        paged.activate(&p).unwrap();
    }
    let head = paged.descriptor();
    paged = paged_state::PagedLedger::open(&path, &raw, &head).unwrap();
    assert_eq!(paged.state_hash(), l.state_hash());
    let before = l.state_hash();
    for terminal in [false, true] {
        for mixed in [false, true] {
            let mut entries = vec![fund.clone()];
            if terminal {
                entries.push(
                    Control::Claim {
                        lock_id: lock_ids[0],
                        secret: [7; 32],
                    }
                    .encode_entry()
                    .unwrap(),
                );
            }
            if mixed {
                entries.push(ordinary.clone());
            }
            entries.sort_by_key(|e| l.entry_id(e).unwrap());
            for tree_size in [TREE_CAPACITY - 6, TREE_CAPACITY - 4] {
                let mut memory = MemoryView { ledger: &l };
                let a = evaluate(
                    &mut memory,
                    &l,
                    &c,
                    block(3, 120, 0),
                    tree_size,
                    limit - 1,
                    &entries,
                );
                let b = evaluate(
                    &mut paged,
                    &l,
                    &c,
                    block(3, 120, 0),
                    tree_size,
                    limit - 1,
                    &entries,
                );
                if tree_size == TREE_CAPACITY - 6 {
                    for result in [a, b] {
                        let e = result.unwrap().effects;
                        assert_eq!(e.ordinary_outcomes, limit - 1 + u64::from(mixed));
                        assert_eq!(
                            e.commitments.len(),
                            2 * (usize::from(mixed) + usize::from(terminal))
                        );
                        assert_eq!(e.swaps[&seals[1].id().unwrap()].reserved_leaves(), 2);
                        assert_eq!(e.burned, 2 + u128::from(mixed));
                    }
                } else if !protected && !mixed {
                    // Historical v1 accepts the funding that v1.1 rejects. Its
                    // interpretation must remain stable during replay.
                    assert!(a.is_ok());
                    assert!(b.is_ok());
                } else {
                    assert!(matches!(a, Err(LedgerError::Capacity)));
                    assert!(matches!(b, Err(LedgerError::Capacity)));
                }
            }
        }
    }
    // With unsafe funding excluded, the prior disjoint receipt still settles
    // at the exact physical boundary, consuming its protected headroom once.
    for view in [
        &mut MemoryView { ledger: &l } as &mut dyn StateView,
        &mut paged,
    ] {
        let mut boundary = BoundaryView {
            inner: view,
            tree_size: TREE_CAPACITY - 4,
            ordinary_outcomes: limit - 1,
        };
        let e = Evaluator::new(&mut boundary, &d, l.context())
            .with_block_context(block(3, 120, 0))
            .evaluate(&c, 3, &[ordinary.clone()])
            .unwrap()
            .effects;
        assert_eq!(e.ordinary_outcomes, limit);
        assert_eq!(e.commitments.len(), 2);
    }
    // Claim and refund replace the outstanding reservation, including when
    // every physical slot is committed. They charge no second funding fee.
    for (control, time) in [
        (
            Control::Claim {
                lock_id: lock_ids[0],
                secret: [7; 32],
            },
            block(3, 199, 0),
        ),
        (
            Control::Refund {
                lock_id: lock_ids[0],
            },
            block(3, 200, 0),
        ),
    ] {
        for (size, count) in [(TREE_CAPACITY - 4, limit - 1), (TREE_CAPACITY - 2, limit)] {
            for result in [
                evaluate(
                    &mut MemoryView { ledger: &l },
                    &l,
                    &c,
                    time,
                    size,
                    count,
                    &[control.encode_entry().unwrap()],
                ),
                evaluate(
                    &mut paged,
                    &l,
                    &c,
                    time,
                    size,
                    count,
                    &[control.encode_entry().unwrap()],
                ),
            ] {
                let e = result.unwrap().effects;
                assert_eq!(e.commitments.len(), 2);
                assert_eq!(e.swaps[&seals[0].id().unwrap()].reserved_leaves(), 0);
                assert_eq!(e.ordinary_outcomes, count);
                assert_eq!(e.burned, 1);
                assert!(e.spends.is_empty());
            }
        }
    }
    // Proposal admission uses the same aggregate, with terminal outputs left
    // inside their existing reservation (zero net growth). Check the exact
    // safe number of new locks, then the nearest unsafe reservation increase.
    let safe =
        ((TREE_CAPACITY - l.tree_size() - l.reserved_swap_leaves() - 2 * limit) / 2) as usize;
    assert!(
        l.checkpoint_capacity_with_swap_locks(0, 0, false, safe)
            .is_ok()
    );
    assert_eq!(
        l.checkpoint_capacity_with_swap_locks(0, 0, false, safe + 1)
            .is_err(),
        protected,
    );
    assert!(
        l.checkpoint_capacity_with_swap_locks(1, 1, false, safe)
            .is_ok()
    );
    assert_eq!(
        l.checkpoint_capacity_with_swap_locks(1, 1, false, safe + 1)
            .is_err(),
        protected,
    );

    assert_eq!(l.state_hash(), before);
    assert_eq!(paged.state_hash(), before);
    assert_eq!(l.burned(), 1);
    assert_eq!(
        l.swap_record(&lock_ids[1]).unwrap().status,
        SwapStatus::Sealed
    );
    drop(paged);
    std::fs::remove_dir_all(path).unwrap();
}
