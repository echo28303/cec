//! COMPONENT DATA: actual registry, joined proofs, issuer signatures and the
//! common memory/paged/guarded writer. No native-consensus claim is made here.
use super::*;
fn sign(mut candidate: Candidate, key: &SigningKey) -> Vec<u8> {
    candidate.signature = Some(
        key.sign(&candidate.authorization_message().unwrap())
            .to_bytes(),
    );
    candidate.encode().unwrap()
}
#[test]
#[ignore = "S10 two genuine funded Rotate/Burn proofs and common durable supply writer"]
fn genuine_funded_rotate_burn_and_zero_control_common_writer() {
    let directory = Directory::new();
    let config = WriterConfig {
        database: directory.0.join("db"),
        identity: directory.0.join("identity"),
    };
    let identity = ProvisionedIdentity::provision(&config.identity).unwrap();
    let f = Fixture::new(identity.public_key());
    let crypto = NativeCrypto::new();
    let mut memory = f.ledger(&crypto);
    let mut pages = PagedLedger::import_genesis(&directory.0.join("pages"), &memory).unwrap();
    let writer = DurableWriter::create_nam(config.clone(), identity, f.ledger(&crypto)).unwrap();
    let issuer = SigningKey::from_bytes(&[41; 32]);
    let next = SigningKey::from_bytes(&[42; 32]);
    let apply = |bytes: &[u8], memory: &mut Ledger, pages: &mut PagedLedger| {
        let h = memory.height() + 1;
        let framed = entry(memory, bytes);
        let prepared = memory
            .prepare_with_context(&crypto, block(h), &[framed.clone()])
            .unwrap();
        let paged = pages
            .prepare_with_context(&crypto, block(h), &[framed])
            .unwrap();
        assert_eq!(prepared.state_hash(), paged.state_hash());
        let stage = writer
            .stage_checkpoint(prepared.clone(), block(h).engine_hash.unwrap())
            .unwrap();
        writer.commit_checkpoint(h, stage.input_hash).unwrap();
        memory.activate(&prepared).unwrap();
        pages.activate(&paged).unwrap();
        assert_same(memory, pages);
        assert_same(&writer.snapshot().unwrap(), pages);
    };
    let refuse = |bytes: &[u8], memory: &Ledger, pages: &mut PagedLedger| {
        let h = memory.height() + 1;
        let framed = entry(memory, bytes);
        let before = writer.snapshot().unwrap().state_hash();
        assert!(
            memory
                .prepare_with_context(&crypto, block(h), &[framed.clone()])
                .is_err()
        );
        assert!(
            pages
                .prepare_with_context(&crypto, block(h), &[framed.clone()])
                .is_err()
        );
        assert!(
            writer
                .prepare_checkpoint_with_context(block(h), &[framed], block(h).engine_hash.unwrap())
                .is_err()
        );
        assert_eq!(writer.snapshot().unwrap().state_hash(), before);
    };
    let change = output(NATIVE, 998, 11);
    let rotate = f
        .prover
        .funded(
            f.genesis.context(),
            Kind::Rotate {
                asset: A,
                new_issuer: next.verifying_key().to_bytes(),
                nonce: 1,
            },
            installed_spends(&memory, &f.genesis, &[0]),
            &[change.clone()],
            2,
            FieldBytes::new(memory.root()).unwrap(),
        )
        .unwrap();
    assert_eq!(rotate.body.nullifiers.len(), 1);
    assert_eq!(rotate.body.outputs.len(), 1);
    refuse(&sign(rotate.clone(), &next), &memory, &mut pages);
    let mut changed = rotate.clone();
    changed.body.fee = 3;
    refuse(&sign(changed, &issuer), &memory, &mut pages);
    apply(&sign(rotate, &issuer), &mut memory, &mut pages);
    assert_eq!(
        memory.registry().tokens().get(&A).unwrap().issuer,
        next.verifying_key().to_bytes()
    );
    assert_eq!(
        memory.registry().tokens().get(&A).unwrap().authority_nonce,
        1
    );
    let position = memory.tree_size() - 1;
    let funding = SpendWitness::new(
        change,
        field(11).field(),
        memory.tree().nam_witness(position).unwrap(),
    )
    .unwrap();
    let mut inputs = installed_spends(&memory, &f.genesis, &[3]);
    inputs.push(funding);
    let burned = f
        .prover
        .funded(
            f.genesis.context(),
            Kind::Burn {
                asset: A,
                amount: 20,
                nonce: 2,
            },
            inputs,
            &[output(A, 680, 11), output(NATIVE, 995, 11)],
            3,
            FieldBytes::new(memory.root()).unwrap(),
        )
        .unwrap();
    refuse(&sign(burned.clone(), &issuer), &memory, &mut pages);
    let mut changed = burned.clone();
    changed.body.context.policy = [92; 32];
    refuse(&sign(changed, &next), &memory, &mut pages);
    let mut changed = burned.clone();
    changed.body.fee = 4;
    refuse(&sign(changed, &next), &memory, &mut pages);
    apply(&sign(burned, &next), &mut memory, &mut pages);
    let token = memory.registry().tokens().get(&A).unwrap();
    assert_eq!(token.lifetime_issued, 1400);
    assert_eq!(token.burned, 20);
    assert_eq!(token.authority_nonce, 2);
    assert_eq!(token.policy, SupplyPolicy::LifetimeCap(2000));
    let zero = f
        .prover
        .funded(
            f.genesis.context(),
            Kind::Rotate {
                asset: A,
                new_issuer: issuer.verifying_key().to_bytes(),
                nonce: 3,
            },
            vec![],
            &[],
            0,
            FieldBytes::new(memory.root()).unwrap(),
        )
        .unwrap();
    assert!(zero.proof.is_empty());
    assert!(zero.body.nullifiers.is_empty());
    assert!(zero.body.outputs.is_empty());
    let mut stale = zero.clone();
    if let Kind::Rotate { nonce, .. } = &mut stale.body.kind {
        *nonce = 2;
    }
    refuse(&sign(stale, &next), &memory, &mut pages);
    apply(&sign(zero, &next), &mut memory, &mut pages);
    assert_eq!(
        memory.registry().tokens().get(&A).unwrap().authority_nonce,
        3
    );
    assert_eq!(
        memory.registry().tokens().get(&A).unwrap().issuer,
        issuer.verifying_key().to_bytes()
    );
    assert_eq!(memory.spends().len(), 3);
    assert_eq!(memory.tree_size(), 11);
    assert_eq!(memory.collected_fees(), 5);
    let state = memory.state_hash();
    drop(writer);
    let reopened = DurableWriter::open_nam(config, f.ledger(&crypto)).unwrap();
    assert_eq!(reopened.snapshot().unwrap().state_hash(), state);
    assert_eq!(reopened.snapshot().unwrap().collected_fees(), 5);
    eprintln!(
        "S10 COMPONENT: funded Rotate/Burn2 proofs + zero-control no-proof, issuer/nonce/proof refusals, common writer+reopen fees5 conserved"
    );
}
