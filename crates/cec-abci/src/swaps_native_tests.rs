//! Short genuine signed native history, generated incrementally so actual engine
//! genesis/block identities precede proving and common economic evaluation.
use crate::nam_fixtures::{financial_handover, swaps};
use crate::{
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_crypto::NativeCrypto;
use cec_ledger::{BlockContext, ConsensusTime, Ledger, paged_state::PagedLedger};
use cec_nam::{Id, note::NATIVE, proof::Artifacts, swap};
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        let parent = source.join(".local/swaps-s03");
        fs::create_dir_all(&parent).unwrap();
        let root = parent.join(format!("signed-{}-{stamp}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self(root)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("retained failed S03 signed fixture {}", self.0.display());
        } else {
            // Keep this one bounded native history and original guarded signing
            // stores private for independent readback. No native keys persist.
            eprintln!("retained S03 signed fixture {}", self.0.display());
        }
    }
}
struct Driver {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}
impl Driver {
    fn new(binary: &Path, root: &Path, stderr: &Path) -> Self {
        let mut child = Command::new(binary)
            .args([
                "-test.run",
                "^TestS03SignedSwapFixture$",
                "-test.v=true",
                "-test.timeout=360s",
            ])
            .env("CEC_SWAPS_S03_SIGNED_ROOT", root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(fs::File::create(stderr).unwrap())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            input,
            output,
        }
    }
    fn call(&mut self, request: Value) -> Value {
        let input = self.input.as_mut().unwrap();
        serde_json::to_writer(&mut *input, &request).unwrap();
        input.write_all(b"\n").unwrap();
        input.flush().unwrap();
        loop {
            let mut line = String::new();
            let n = self.output.read_line(&mut line).unwrap();
            assert!(n > 0, "signed native fixture stopped");
            assert!(line.len() < 2 * 1024 * 1024);
            if let Some(raw) = line.strip_prefix("S03:") {
                return serde_json::from_str(raw).unwrap();
            }
        }
    }
    fn finish(&mut self) {
        let r = self.call(json!({"op":"finish"}));
        assert_eq!(r["op"], "finish");
        self.input.take();
        assert!(self.child.wait().unwrap().success());
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn id(v: &Value) -> Id {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn config(root: &Path, i: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{i}")),
        identity: root.join(format!("identity-{i}")),
    }
}
struct ClockView<'a> {
    ledger: &'a Ledger,
    summary: cec_ledger::state_view::StateSummary,
    block: BlockContext,
    native: Option<Id>,
}
impl cec_ledger::state_view::StateView for ClockView<'_> {
    fn staking(&self) -> Option<cec_ledger::staking::State> {
        self.ledger.staking().cloned()
    }
    fn registry(&mut self) -> cec_ledger::Result<cec_nam::registry::Registry> {
        Ok(self.ledger.registry().clone())
    }
    fn block_context(&self) -> BlockContext {
        self.block
    }
    fn native_context_identity(&self) -> Option<Id> {
        self.native
    }
    fn summary(&self) -> cec_ledger::state_view::StateSummary {
        self.summary
    }
    fn spend(&mut self, n: &Id) -> cec_ledger::Result<Option<Id>> {
        Ok(self.ledger.spends().get(n).copied())
    }
    fn applied(&mut self, n: &Id) -> cec_ledger::Result<Option<(u64, u32)>> {
        Ok(self.ledger.applied().get(n).copied())
    }
    fn accepted_root(&mut self, r: &Id) -> cec_ledger::Result<bool> {
        Ok(self.ledger.accepted_roots().contains(r))
    }
}
fn apply_signed(
    driver: &mut Driver,
    genesis: &ApplicationGenesis,
    helper: &Path,
    native_root: &Path,
    writers: &[DurableWriter],
    pages: &mut PagedLedger,
    prior: Option<VerifiedReplay>,
    entries: &[Vec<u8>],
) -> VerifiedReplay {
    let before = writers[0].snapshot().unwrap();
    let height = before.height() + 1;
    let announced=driver.call(json!({"op":"block","height":height,"header_app_hash_hex":hex::encode(before.state_hash()),"entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>()}));
    let deadline = Instant::now() + Duration::from_secs(60);
    let replay = if let Some(prior) = prior {
        prior
            .qualification_extend_until(
                genesis,
                helper,
                &native_root.join("engine-genesis.json"),
                &native_root.join("blocks"),
                height,
                deadline,
            )
            .unwrap()
    } else {
        VerifiedReplay::replay_until(
            genesis,
            helper,
            &native_root.join("engine-genesis.json"),
            &native_root.join("blocks"),
            height,
            deadline,
        )
        .unwrap()
    };
    let ctx = replay.ledger().block_context();
    assert_eq!(ctx.engine_hash.unwrap(), id(&announced["block_hash_hex"]));
    assert_eq!(ctx.time.unwrap().nanos, 123);
    let native = replay
        .ledger()
        .staking()
        .unwrap()
        .finalized_native_input(height)
        .unwrap();
    let prepared = pages
        .prepare_with_native_context(&NativeCrypto::new(), ctx, entries, &native)
        .unwrap();
    assert_eq!(prepared.state_hash(), replay.ledger().state_hash());
    for writer in writers {
        let staged = writer
            .prepare_checkpoint_with_native_context(ctx, entries, ctx.engine_hash.unwrap(), &native)
            .unwrap();
        writer.commit_checkpoint(height, staged.input_hash).unwrap();
        assert_eq!(
            writer.snapshot().unwrap().state_hash(),
            replay.ledger().state_hash()
        );
    }
    pages.activate(&prepared).unwrap();
    replay
}
#[test]
#[ignore = "S03 fresh native signatures, production observer/common replay, real refund clock and guarded settlement"]
fn signed_native_refund_clock_and_successor() {
    signed_native_case(false)
}
#[path = "swaps_native_retained_claim.rs"]
mod retained_claim;
#[test]
#[ignore = "S04 focused core signing history: genuine claim promise blocks mature refund before/after original writer reopen"]
fn retained_claim_blocks_mature_refund_after_reopen() {
    signed_native_case(true)
}
fn signed_native_case(retained_claim_case: bool) {
    let fixture_binary = PathBuf::from(
        std::env::var("CEC_SWAPS_S03_FIXTURE_BIN")
            .expect("explicit compiled test-only fixture binary"),
    );
    let helper =
        PathBuf::from(std::env::var("CEC_SWAPS_S03_OBSERVER").expect("exact production observer"));
    let directory = Directory::new();
    let native_root = directory.0.join("native");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&native_root)
        .unwrap();
    let ids = (0..4)
        .map(|i| ProvisionedIdentity::provision(&config(&directory.0, i).identity).unwrap())
        .collect::<Vec<_>>();
    let public = ids
        .iter()
        .map(ProvisionedIdentity::public_key)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let native_keys: [SigningKey; 4] = std::array::from_fn(|_| {
        let mut seed = [0; 32];
        fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut seed)
            .unwrap();
        let key = SigningKey::from_bytes(&seed);
        seed.fill(0);
        key
    });
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let sa = swap::Artifacts::shared(artifacts.clone()).unwrap();
    let prover = swap::Prover::new(sa.clone()).unwrap();
    let f = swaps::select(financial_handover::fixture_with_native_keys(
        &public,
        artifacts.clone(),
        &native_keys,
    ));
    let unbound = f.ledger(&NativeCrypto::new());
    let app = EngineAppState {
        network_descriptor: f.descriptor.clone(),
        nam_genesis: f.genesis_bytes.clone(),
        config_hash: unbound.context().config,
    };
    let powers = unbound.staking().unwrap().authority_at(1).unwrap();
    let validators=native_keys.iter().map(|key|{let public=key.verifying_key().to_bytes();json!({"seed_hex":hex::encode(key.to_bytes()),"power":powers.iter().find(|p|p.consensus==public).unwrap().power})}).collect::<Vec<_>>();
    let mut driver = Driver::new(
        &fixture_binary,
        &native_root,
        &directory.0.join("fixture-stderr.log"),
    );
    let response=driver.call(json!({"op":"init","chain_id":unbound.chain_id(),"app_state_hex":hex::encode(app.encode().unwrap()),"app_hash_hex":hex::encode(unbound.state_hash()),"validators":validators}));
    drop(native_keys);
    let genesis = ApplicationGenesis::load_nam(
        &helper,
        &native_root.join("engine-genesis.json"),
        id(&response["genesis_sha256"]),
        unbound.context().config,
        artifacts,
        &f.trust,
    )
    .unwrap();
    assert!(!genesis.ledger().descriptor().network_admission_allowed());
    let initial = genesis.ledger().clone();
    let start = initial.tree_size();
    let writers = ids
        .into_iter()
        .enumerate()
        .map(|(i, id)| {
            DurableWriter::create_nam_with_limits(
                config(&directory.0, i),
                id,
                initial.clone(),
                cec_store::WriterResourceLimits {
                    max_journal_bytes: 64 * 1024 * 1024 * 1024,
                    ..Default::default()
                },
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let mut pages = PagedLedger::import_genesis(&directory.0.join("pages"), &initial).unwrap();
    let (boot, outs) = swaps::bootstrap_with_principal(&f, &initial, 100);
    let entry = swaps::certified(&writers, &boot);
    let replay = apply_signed(
        &mut driver,
        &genesis,
        &helper,
        &native_root,
        &writers,
        &mut pages,
        None,
        &[entry],
    );
    let l = replay.ledger();
    let e = swaps::escrow(l, NATIVE, 103, 9);
    let proof_start = Instant::now();
    let fund = swaps::funding(&f, l, &prover, &e, &outs, start);
    let funding_ms = proof_start.elapsed().as_millis();
    assert_eq!(fund.body.outputs.len(), 2);
    assert_eq!(
        cec_nam::fees::candidate_resources(&fund)
            .unwrap()
            .output_appends,
        2
    );
    println!(
        "S03 signed funding_proof={} funding_ms={} outputs=2 omitted_principal_placeholder=true",
        fund.proof.len(),
        funding_ms
    );
    let cpos = l.tree_size();
    let entry = swaps::certified(&writers, &fund.encode().unwrap());
    let replay = apply_signed(
        &mut driver,
        &genesis,
        &helper,
        &native_root,
        &writers,
        &mut pages,
        Some(replay),
        &[entry],
    );
    let early = replay.ledger().clone();
    assert_eq!(early.tree_size(), cpos + 2);
    assert_eq!(early.block_context().time.unwrap().seconds, 101);
    let proof_start = Instant::now();
    let (claim, refund) = swaps::resolutions(&early, &prover, &e, &outs, start, cpos);
    println!(
        "S03 signed resolution_proof={} claim_refund_prove_ms={}",
        refund.proof.len(),
        proof_start.elapsed().as_millis()
    );
    let refund_bytes = refund.encode().unwrap();
    if retained_claim_case {
        retained_claim::run(
            &mut driver,
            &genesis,
            &helper,
            &native_root,
            &directory.0,
            writers,
            pages,
            replay,
            initial,
            claim,
            refund,
        );
        return;
    }
    assert!(writers[0].reserve(&refund_bytes).is_err());
    assert!(
        early
            .verify_payment_admission(&NativeCrypto::new(), &refund_bytes)
            .is_err()
    );
    let checked = early
        .verify_payment(&NativeCrypto::new(), &refund_bytes)
        .unwrap();
    use cec_ledger::state_view::StateView;
    let identity = early
        .staking()
        .unwrap()
        .finalized_native_input(2)
        .unwrap()
        .identity()
        .unwrap();
    for which in 0..7 {
        let mut view = ClockView {
            ledger: &early,
            summary: pages.summary(),
            block: early.block_context(),
            native: Some(identity),
        };
        match which {
            0 => view.block.time = None,
            1 => {
                view.block.time = Some(ConsensusTime {
                    seconds: 1000,
                    nanos: 0,
                })
            }
            2 => {
                view.block.time = Some(ConsensusTime {
                    seconds: -1,
                    nanos: 0,
                })
            }
            3 => {
                view.block.time = Some(ConsensusTime {
                    seconds: 101,
                    nanos: 1_000_000_000,
                })
            }
            4 => view.block.engine_hash = Some([7; 32]),
            5 => view.block.height = 3,
            _ => view.native = None,
        }
        assert!(
            cec_ledger::state_view::check_swap_eligibility(&view, early.descriptor(), &checked)
                .is_err(),
            "forged committed context {which}"
        );
    }
    // A second genuinely funded candidate with independent unspent inputs is
    // still ineligible once its exact protected C already exists. Proof validity
    // never substitutes for that locked mutable fact.
    let duplicate_fund = prover
        .fund(
            cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            &e,
            swaps::spend(&early, &outs[4], 11, start + 4),
            vec![swaps::spend(&early, &outs[3], 33, start + 3)],
            Some(
                cec_nam::note::Opening::new(NATIVE, outs[4].amount - 100, e.intent().refund_owner)
                    .unwrap(),
            ),
            &[cec_nam::note::Opening::new(NATIVE, 12, e.intent().refund_owner).unwrap()],
            5,
        )
        .unwrap();
    let duplicate_raw = duplicate_fund.encode().unwrap();
    early
        .verify_payment(&NativeCrypto::new(), &duplicate_raw)
        .unwrap();
    assert!(matches!(
        early.verify_payment_admission(&NativeCrypto::new(), &duplicate_raw),
        Err(cec_ledger::LedgerError::Spent)
    ));
    let status = writers[0].status().unwrap();
    assert!(writers[0].reserve(&duplicate_raw).is_err());
    assert_eq!(writers[0].status().unwrap(), status);
    // Real proof with a fabricated tree does not appoint backing or allow a
    // funding/payout output to become a same-checkpoint fee source.
    let unbacked = swaps::escrow(&early, NATIVE, 103, 10);
    let fake = cec_nam::proof::NoteTree::new(&[
        unbacked.commitment().unwrap(),
        outs[0].commitment().unwrap(),
    ])
    .unwrap();
    let fake_fee = cec_nam::proof::SpendWitness::new(
        outs[0].clone(),
        {
            let mut bytes = [0; 32];
            bytes[0] = 22;
            cec_nam::note::FieldBytes::new(bytes).unwrap().field()
        },
        fake.membership(1).unwrap(),
    )
    .unwrap();
    let fake_claim = prover
        .resolve(
            cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            &unbacked,
            swap::Branch::Claim,
            fake.membership(0).unwrap(),
            vec![fake_fee],
            &cec_nam::note::Opening::new(NATIVE, 100, unbacked.intent().claim_owner).unwrap(),
            &[cec_nam::note::Opening::new(NATIVE, 12, unbacked.intent().claim_owner).unwrap()],
            5,
            Some([77; 32]),
        )
        .unwrap();
    let fake_raw = fake_claim.encode().unwrap();
    cec_nam::proof::Verifier::new(early.descriptor().nam_context().clone(), sa.nam_artifacts())
        .unwrap()
        .with_swap_bindings(unbacked.intent().native_bindings)
        .verify(&fake_raw)
        .unwrap();
    assert!(matches!(
        early.verify_payment(&NativeCrypto::new(), &fake_raw),
        Err(cec_ledger::LedgerError::Crypto(
            cec_crypto::CryptoError::UnknownAnchor
        ))
    ));
    let later = BlockContext {
        height: 3,
        engine_hash: Some([19; 32]),
        time: Some(ConsensusTime {
            seconds: 1000,
            nanos: 0,
        }),
    };
    assert!(
        cec_ledger::state_view::Evaluator::new(&mut pages, early.descriptor(), early.context())
            .with_block_context(later)
            .validate_candidate(&NativeCrypto::new(), &refund_bytes)
            .is_err()
    );
    let replay = apply_signed(
        &mut driver,
        &genesis,
        &helper,
        &native_root,
        &writers[..3],
        &mut pages,
        Some(replay),
        &[],
    );
    assert_eq!(replay.ledger().block_context().time.unwrap().seconds, 102);
    assert!(writers[0].reserve(&refund_bytes).is_err());
    let replay = apply_signed(
        &mut driver,
        &genesis,
        &helper,
        &native_root,
        &writers[..3],
        &mut pages,
        Some(replay),
        &[],
    );
    assert_eq!(replay.ledger().block_context().time.unwrap().seconds, 103);
    let entry = swaps::certified(&writers[..3], &refund_bytes);
    // A lagging ORIGINAL signer keeps H2 and its original private history. It
    // learns the genuine later refund RC even though fresh refund execution is
    // still unavailable at its prior clock101. No rewind or history reset.
    let lagging = writers[3].snapshot().unwrap();
    assert_eq!(lagging.height(), 2);
    assert!(writers[3].reserve(&refund_bytes).is_err());
    let mut outer = cec_core::wire::Reader::new(&entry, 1024 * 1024).unwrap();
    let receipt = outer.bytes(1024 * 1024).unwrap();
    outer.finish().unwrap();
    let mut reader = cec_core::wire::Reader::new(receipt, 1024 * 1024).unwrap();
    assert_eq!(
        reader.bytes(cec_nam::operation::MAX_CANDIDATE).unwrap(),
        refund_bytes
    );
    let rc = reader.bytes(65536).unwrap();
    writers[3].learn_reservation(&refund_bytes, rc).unwrap();
    assert!(
        writers[3]
            .financial_candidate_status(refund.identity().unwrap())
            .unwrap()
            .restriction_count
            > 0
    );
    assert!(writers[3].reserve(&refund_bytes).is_err());
    assert_eq!(
        writers[3].snapshot().unwrap().state_hash(),
        lagging.state_hash()
    );
    for height in 3..=4 {
        let evidence = replay.blocks().iter().find(|b| b.height == height).unwrap();
        let ctx = BlockContext {
            height,
            engine_hash: Some(evidence.block_hash),
            time: evidence.consensus_time,
        };
        let native = replay
            .ledger()
            .staking()
            .unwrap()
            .finalized_native_input(height)
            .unwrap();
        let staged = writers[3]
            .prepare_checkpoint_with_native_context(ctx, &[], evidence.block_hash, &native)
            .unwrap();
        writers[3]
            .commit_checkpoint(height, staged.input_hash)
            .unwrap();
    }
    assert_eq!(
        writers[3].snapshot().unwrap().state_hash(),
        replay.ledger().state_hash()
    );
    println!(
        "S03 historical genuine refund RC learned at original prior_clock=101; fresh refund still refused; original signer caught up without reset"
    );
    // Real later certificates cannot use a later proposal timestamp to appoint
    // eligibility in the independently authenticated earlier pre-state.
    let native = replay
        .ledger()
        .staking()
        .unwrap()
        .finalized_native_input(3)
        .unwrap();
    assert!(
        early
            .prepare_with_native_context(&NativeCrypto::new(), later, &[entry.clone()], &native)
            .is_err()
    );
    let replay = apply_signed(
        &mut driver,
        &genesis,
        &helper,
        &native_root,
        &writers,
        &mut pages,
        Some(replay),
        &[entry],
    );
    assert_eq!(replay.ledger().height(), 5);
    assert_eq!(
        replay
            .ledger()
            .spends()
            .get(&e.consumption().unwrap().bytes()),
        Some(&refund.identity().unwrap())
    );
    assert_eq!(replay.ledger().staking().unwrap().funded_fee_atoms(), 12);
    driver.call(json!({"op":"block","height":6,"header_app_hash_hex":hex::encode(replay.ledger().state_hash()),"entries_hex":[]}));
    let successor = replay
        .verify_follow_on_until(
            &genesis,
            &helper,
            &native_root.join("engine-genesis.json"),
            &native_root.join("blocks"),
            Instant::now() + Duration::from_secs(60),
        )
        .unwrap();
    assert_eq!(successor.height, 6);
    driver.finish();
    let head = pages.descriptor();
    drop(pages);
    let pages =
        PagedLedger::open_from_genesis(&directory.0.join("pages"), &initial, &head).unwrap();
    assert_eq!(pages.state_hash(), replay.ledger().state_hash());
    drop(writers);
    let original_guard =
        fs::read(config(&directory.0, 0).identity.join("cec-continuity.bin")).unwrap();
    let mut alternate: Value =
        serde_json::from_slice(&fs::read(native_root.join("engine-genesis.json")).unwrap())
            .unwrap();
    alternate["genesis_time"] = json!("1970-01-01T00:01:41.000000123Z");
    let alternate = serde_json::to_vec(&alternate).unwrap();
    let mut wrong = f.ledger(&NativeCrypto::new());
    use sha2::{Digest, Sha256};
    wrong
        .bind_native_genesis(
            cec_ledger::native_context::NativeGenesisBinding::verify_bytes(
                &alternate,
                Sha256::digest(&alternate).into(),
                &wrong,
            )
            .unwrap(),
        )
        .unwrap();
    assert!(PagedLedger::open_from_genesis(&directory.0.join("pages"), &wrong, &head).is_err());
    assert!(
        DurableWriter::open_nam_with_limits(
            config(&directory.0, 0),
            wrong,
            cec_store::WriterResourceLimits {
                max_journal_bytes: 64 * 1024 * 1024 * 1024,
                ..Default::default()
            }
        )
        .is_err()
    );
    assert_eq!(
        fs::read(config(&directory.0, 0).identity.join("cec-continuity.bin")).unwrap(),
        original_guard
    );
    let writer = DurableWriter::open_nam_with_limits(
        config(&directory.0, 0),
        initial,
        cec_store::WriterResourceLimits {
            max_journal_bytes: 64 * 1024 * 1024 * 1024,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        writer.snapshot().unwrap().state_hash(),
        replay.ledger().state_hash()
    );
    println!(
        "S03 SIGNED PASS cut=5 successor=6 prior_refund_clock=(103,123) deadline=(103,0) early_prior=(101,123) later_proposal=1000 F=12 state={} engine_genesis={} NAM={} swap={}",
        hex::encode(replay.ledger().state_hash()),
        hex::encode(genesis.engine_sha256()),
        hex::encode(sa.nam_artifacts().identity()),
        hex::encode(sa.identity())
    );
    println!(
        "S03 artifacts NAM_source={} swap_source={} layout_sha256={} params_sha256={}",
        hex::encode(sa.nam_artifacts().source_identity()),
        hex::encode(sa.source_identity()),
        hex::encode(Sha256::digest(swap::LAYOUT)),
        hex::encode(Sha256::digest(sa.nam_artifacts().parameter_bytes()))
    );
}
