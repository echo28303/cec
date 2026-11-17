//! One fresh signed-offline receipt history. Reuses the maintained registration-
//! free financial helpers and the twelve-second/five-block native component.
//! No listener, provider, external-chain daemon, or historical state is opened.
use crate::wallet_store::swap_owner_store::{ApprovalData, TradeData};
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_crypto::NativeCrypto;
use cec_ledger::{InitializationTrust, Ledger, paged_state::PagedLedger};
use cec_nam::{
    Id,
    note::{FieldBytes, NATIVE, Opening},
    operation::Candidate,
    proof::{Artifacts, SpendWitness, TransferKind},
    swap::{self, Branch, EscrowOpening},
};
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig};
use cec_swap_core::nam_terms::*;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};

#[allow(dead_code, unused_imports)]
#[path = "../../cec-abci/src/nam_fixtures.rs"]
mod fixtures;

const GENESIS_SECONDS: u64 = 1_700_000_000;
const PREIMAGE: Id = [77; 32];

/// Private factors and retained approvals stay in the fixture process and its
/// encrypted wallet setup. They are never part of receipt/export/public files.
pub(crate) struct SelectedPayout {
    pub candidate: Candidate,
    pub opening: Opening,
    pub fee_change: Opening,
    pub funding: Candidate,
    pub approval: ApprovalData,
    pub trade: TradeData,
    pub fee_note: Opening,
    pub fee_position: u64,
    pub fee_nullifier: Id,
    pub escrow_position: u64,
    pub resolution_state: Ledger,
    pub first_position: u64,
    pub height: u64,
    pub transaction_index: u32,
}

pub(crate) struct SignedFixture {
    pub genesis: Arc<ApplicationGenesis>,
    pub replay: VerifiedReplay,
    pub anchor_height: u64,
    pub native_root: PathBuf,
    pub helper: PathBuf,
    pub profile: PathBuf,
    pub trust: InitializationTrust,
    pub claim: SelectedPayout,
    pub refund: SelectedPayout,
    pub onward: Candidate,
    pub bootstrap: Candidate,
    pub bootstrap_position: u64,
    pub wallet_secret: FieldBytes,
}

struct Driver {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}
impl Driver {
    fn new(binary: &Path, root: &Path, stderr: &Path) -> Self {
        let errors = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(stderr)
            .unwrap();
        let mut child = Command::new(binary)
            .args([
                "-test.run",
                "^TestS08FreshnessSignedSwapFixture$",
                "-test.v=true",
                "-test.timeout=360s",
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("CEC_SWAPS_FRESHNESS_SIGNED_ROOT", root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(errors)
            .spawn()
            .expect("fresh signed-offline fixture driver");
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
            assert!(
                self.output.read_line(&mut line).unwrap() > 0,
                "signed-offline fixture stopped"
            );
            assert!(line.len() < 2 * 1024 * 1024);
            if let Some(raw) = line.strip_prefix("S03:") {
                return serde_json::from_str(raw).unwrap();
            }
        }
    }
    fn finish(&mut self) {
        assert_eq!(self.call(json!({"op":"finish"}))["op"], "finish");
        self.input.take();
        assert!(self.child.wait().unwrap().success());
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        self.input.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn id(value: &Value) -> Id {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn config(root: &Path, index: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{index}")),
        identity: root.join(format!("identity-{index}")),
    }
}
fn fresh_key() -> SigningKey {
    let mut seed = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    key
}
fn spend(ledger: &Ledger, opening: &Opening, secret: FieldBytes, position: u64) -> SpendWitness {
    SpendWitness::new(
        opening.clone(),
        secret.field(),
        ledger.tree().nam_witness(position).unwrap(),
    )
    .unwrap()
}
fn committed_location(ledger: &Ledger, candidate: &Candidate) -> (u64, u32, u64) {
    let transaction = candidate.identity().unwrap();
    let committed = ledger
        .committed_payments()
        .iter()
        .find(|committed| committed.payment().tx_id() == &transaction)
        .expect("exact fixture transaction committed through checked replay");
    (
        committed.height(),
        committed.index(),
        committed.first_position(),
    )
}
fn escrow(
    ledger: &Ledger,
    owner: FieldBytes,
    asset: Id,
    nonce: u8,
    role: Role,
) -> (EscrowOpening, ApprovalData, TradeData) {
    let context = crate::swap_owner::native_context_for_descriptor(ledger.descriptor()).unwrap();
    let native = fresh_key();
    let external = fresh_key();
    let terms = Terms {
        format: Format::V1,
        protocol: Protocol::WholeSha256Htlc,
        context: context.clone(),
        native_asset: asset,
        native_atoms: 100,
        external: External::Bitcoin {
            genesis: [9; 32],
            script_template: [10; 32],
        },
        external_atoms: 100_000,
        external_minimum: 100_000,
        native_identity: native.verifying_key().to_bytes(),
        external_identity: external.verifying_key().to_bytes(),
        beneficiaries: Beneficiaries {
            native_claim: owner.bytes(),
            native_refund: owner.bytes(),
            external_claim: ExternalDestination::BitcoinScript(vec![0, 20, 13]),
            external_refund: ExternalDestination::BitcoinScript(vec![0, 20, 14]),
        },
        fees: Fees {
            native_funding: NativeFee {
                ceiling: 9,
                payer: Role::NativeContributor,
            },
            native_claim: NativeFee {
                ceiling: 8,
                payer: Role::ExternalContributor,
            },
            native_refund: NativeFee {
                ceiling: 7,
                payer: Role::NativeContributor,
            },
            external_funding: ExternalFee {
                ceiling: 101,
                payer: Role::ExternalContributor,
            },
            external_claim: ExternalFee {
                ceiling: 102,
                payer: Role::NativeContributor,
            },
            external_refund: ExternalFee {
                ceiling: 103,
                payer: Role::ExternalContributor,
            },
            external_withdrawal: ExternalFee {
                ceiling: 0,
                payer: Role::NativeContributor,
            },
        },
        // Small prospective signed envelope for this offline fixture only. No
        // elapsed financial liveness is claimed by constructing timestamps.
        timing: Timing {
            quote_expiry: GENESIS_SECONDS + 2,
            last_new_exposure: GENESIS_SECONDS + 3,
            native_refund: GENESIS_SECONDS + 26,
            external_refund: GENESIS_SECONDS + 16,
            native_clock_lag: 1,
            external_clock_lag: 1,
            clock_uncertainty: 1,
            max_observation_age: 1,
            external_resolution: 1,
            secret_observation: 1,
            native_claim: 1,
            native_recovery: 1,
            external_claim: 1,
            safety_margin: 1,
        },
        hashlock: Sha256::digest(PREIMAGE).into(),
        nonce: [nonce; 32],
        execution_policy: [17; 32],
        finality_policy: [18; 32],
        asset_behavior_policy: [19; 32],
    };
    let ne = ExpectedTerms::new(
        &terms,
        Role::NativeContributor,
        native.verifying_key().to_bytes(),
    )
    .unwrap();
    let ee = ExpectedTerms::new(
        &terms,
        Role::ExternalContributor,
        external.verifying_key().to_bytes(),
    )
    .unwrap();
    let signed = SignedOffer::create(terms, &native, &ne, GENESIS_SECONDS)
        .unwrap()
        .countersign(&external, &ee, GENESIS_SECONDS)
        .unwrap();
    let expected = if role == Role::NativeContributor {
        &ne
    } else {
        &ee
    };
    let approval =
        ApprovalData::approved(&signed, expected, &context, owner.bytes(), GENESIS_SECONDS)
            .unwrap();
    let opening = EscrowOpening::new(
        approval
            .restore(&context, owner.bytes())
            .unwrap()
            .intent()
            .clone(),
    )
    .unwrap();
    let trade = TradeData::from_approval(&approval, &opening, &context, owner.bytes()).unwrap();
    (opening, approval, trade)
}

/// A single incrementally checked replay owns each immutable native prefix.
/// Durable writers independently verify the same exact native input before
/// their guarded checkpoints; no synthetic certificate or native hash is used.
struct History {
    genesis: Arc<ApplicationGenesis>,
    helper: PathBuf,
    native_root: PathBuf,
    driver: Driver,
    writers: Vec<DurableWriter>,
    pages: PagedLedger,
    replay: Option<VerifiedReplay>,
}
impl History {
    fn ledger(&self) -> &Ledger {
        self.replay.as_ref().unwrap().ledger()
    }
    fn append(&mut self, entries: &[Vec<u8>]) {
        let before = self.writers[0].snapshot().unwrap();
        let height = before.height() + 1;
        assert!(height <= 7, "bounded seven-block S18-P1 fixture");
        let powers = |at| {
            let mut rows = before.staking().unwrap().authority_at(at).unwrap();
            rows.sort_by_key(|row| row.consensus);
            assert_eq!(rows.len(), 4);
            rows.into_iter().map(|row| row.power).collect::<Vec<_>>()
        };
        let announced = self.driver.call(json!({
            "op":"block", "height":height,
            "header_app_hash_hex":hex::encode(before.state_hash()),
            "entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>(),
            "current_powers":powers(height), "next_powers":powers(height + 1)
        }));
        let engine = self.native_root.join("engine-genesis.json");
        let blocks = self.native_root.join("blocks");
        let deadline = Instant::now() + Duration::from_secs(60);
        let replay = match self.replay.as_ref() {
            Some(prior) => prior.qualification_extend_until(
                &self.genesis,
                &self.helper,
                &engine,
                &blocks,
                height,
                deadline,
            ),
            None => VerifiedReplay::replay_until(
                &self.genesis,
                &self.helper,
                &engine,
                &blocks,
                height,
                deadline,
            ),
        }
        .unwrap();
        let context = replay.ledger().block_context();
        assert_eq!(
            context.engine_hash.unwrap(),
            id(&announced["block_hash_hex"])
        );
        assert_eq!(
            context.time.unwrap().seconds as u64,
            GENESIS_SECONDS + (height - 1) * 12
        );
        assert_eq!(context.time.unwrap().nanos, 123);
        let native = replay
            .ledger()
            .staking()
            .unwrap()
            .finalized_native_input(height)
            .unwrap();
        let prepared = self
            .pages
            .prepare_with_native_context(&NativeCrypto::new(), context, entries, &native)
            .unwrap();
        assert_eq!(prepared.state_hash(), replay.ledger().state_hash());
        for writer in &self.writers {
            let staged = writer
                .prepare_checkpoint_with_native_context(
                    context,
                    entries,
                    context.engine_hash.unwrap(),
                    &native,
                )
                .unwrap();
            writer.commit_checkpoint(height, staged.input_hash).unwrap();
            assert_eq!(
                writer.snapshot().unwrap().state_hash(),
                replay.ledger().state_hash()
            );
        }
        self.pages.activate(&prepared).unwrap();
        self.replay = Some(replay);
    }
    fn certify(&self, candidate: &Candidate) -> Vec<u8> {
        fixtures::swaps::certified(&self.writers, &candidate.encode().unwrap())
    }
}

impl SignedFixture {
    /// Inputs are explicit absolute executable paths from the current builds.
    /// The caller owns an outer finite test deadline; the Go child also closes
    /// its stdin after five minutes and has a six-minute hard test timeout.
    /// Driver Drop always kills/reaps it. Fresh private diagnostics/signing
    /// journals are deliberately retained on both success and failure.
    pub(crate) fn build(
        root: &Path,
        fixture_binary: &Path,
        observer: &Path,
        wallet_seed: &[u8; 32],
    ) -> Self {
        assert!(root.is_absolute() && fixture_binary.is_absolute() && observer.is_absolute());
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root)
            .expect("fresh fixture directory");
        let native_root = root.join("native");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&native_root)
            .unwrap();
        let identities = (0..4)
            .map(|i| ProvisionedIdentity::provision(&config(root, i).identity).unwrap())
            .collect::<Vec<_>>();
        let public = identities
            .iter()
            .map(ProvisionedIdentity::public_key)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let native_keys: [SigningKey; 4] = std::array::from_fn(|_| fresh_key());
        let artifacts = Arc::new(Artifacts::derive().unwrap());
        let mut f = fixtures::financial_handover::fixture_with_native_keys(
            &public,
            artifacts.clone(),
            &native_keys,
        );
        let mut descriptor: Value = serde_json::from_slice(&f.descriptor).unwrap();
        descriptor["schema_version"] = json!("cec-network-swaps-freshness-component-v1");
        descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
            cec_core::pndr_s28_capacity::SwapsS08Local::identity()
        ));
        f.descriptor = cec_core::cj::encode(&descriptor).unwrap();
        f.trust.descriptor = cec_ledger::descriptor_digest(&f.descriptor);
        let unbound = f.ledger(&NativeCrypto::new());
        assert_eq!(unbound.staking().unwrap().config().epoch_blocks(), 5);
        let app = cec_abci::genesis::EngineAppState {
            network_descriptor: f.descriptor.clone(),
            nam_genesis: f.genesis_bytes.clone(),
            config_hash: unbound.context().config,
        };
        let powers = unbound.staking().unwrap().authority_at(1).unwrap();
        let validators = native_keys
            .iter()
            .map(|key| {
                let public = key.verifying_key().to_bytes();
                json!({"seed_hex":hex::encode(key.to_bytes()), "power":powers.iter()
                .find(|p| p.consensus == public).unwrap().power})
            })
            .collect::<Vec<_>>();
        let mut driver = Driver::new(fixture_binary, &native_root, &root.join("signer.stderr"));
        let initialized = driver.call(json!({"op":"init", "chain_id":unbound.chain_id(),
            "app_state_hex":hex::encode(app.encode().unwrap()),
            "app_hash_hex":hex::encode(unbound.state_hash()), "validators":validators}));
        drop(native_keys);
        let genesis = Arc::new(
            ApplicationGenesis::load_swaps_freshness_component(
                observer,
                &native_root.join("engine-genesis.json"),
                id(&initialized["genesis_sha256"]),
                unbound.context().config,
                artifacts.clone(),
                &f.trust,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(60),
            )
            .unwrap(),
        );
        assert!(!genesis.ledger().descriptor().network_admission_allowed());
        assert!(
            genesis
                .ledger()
                .descriptor()
                .local_pndr_authorization()
                .is_none()
        );
        assert_eq!(
            genesis.ledger().staking().unwrap().config().epoch_blocks(),
            5
        );
        let initial = genesis.ledger().clone();
        let writers = identities
            .into_iter()
            .enumerate()
            .map(|(i, identity)| {
                DurableWriter::create_nam_with_limits(
                    config(root, i),
                    identity,
                    initial.clone(),
                    cec_store::WriterResourceLimits {
                        max_journal_bytes: 64 * 1024 * 1024 * 1024,
                        ..Default::default()
                    },
                )
                .unwrap()
            })
            .collect();
        let pages = PagedLedger::import_genesis(&root.join("pages"), &initial).unwrap();
        let mut history = History {
            genesis: genesis.clone(),
            helper: observer.to_owned(),
            native_root: native_root.clone(),
            driver,
            writers,
            pages,
            replay: None,
        };
        let wallet_secret = crate::nam_spending_secret(wallet_seed).unwrap();
        let owner = FieldBytes::new(crate::nam_owner_from_seed(wallet_seed).unwrap()).unwrap();
        let output = |asset, amount| Opening::new(asset, amount, owner).unwrap();
        let boot = [
            fixtures::output(NATIVE, 100, 11),
            fixtures::output(NATIVE, 17, 44),
            fixtures::output(NATIVE, 17, 44),
            output(NATIVE, 17),
            output(NATIVE, 17),
            fixtures::output(NATIVE, 830, 11),
        ];
        let bootstrap = f
            .prover
            .build(
                f.genesis.context(),
                TransferKind::Payment,
                fixtures::installed_spends(&initial, &f.genesis, &[0]),
                &boot,
                2,
            )
            .unwrap();
        let start = initial.tree_size();
        let entry = fixtures::swaps::certified(&history.writers, &bootstrap);
        history.append(&[entry]);

        let swap_artifacts = swap::Artifacts::shared(artifacts.clone()).unwrap();
        let prover = swap::Prover::new(swap_artifacts).unwrap();
        let (cec, claim_approval, claim_trade) = escrow(
            history.ledger(),
            owner,
            NATIVE,
            18,
            Role::ExternalContributor,
        );
        let (nam, refund_approval, refund_trade) = escrow(
            history.ledger(),
            owner,
            fixtures::A,
            19,
            Role::NativeContributor,
        );
        let fund_cec = prover
            .fund(
                cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                &cec,
                spend(history.ledger(), &boot[0], fixtures::field(11), start),
                vec![spend(
                    history.ledger(),
                    &boot[1],
                    fixtures::field(44),
                    start + 1,
                )],
                None,
                &[fixtures::output(NATIVE, 12, 44)],
                5,
            )
            .unwrap();
        let token_position = (0..f.genesis.commitments().len())
            .find(|i| f.genesis.opening(*i).unwrap().asset == fixtures::A)
            .unwrap();
        let token = f.genesis.opening(token_position).unwrap();
        assert!(token.owner == fixtures::owner(11));
        let fund_nam = prover
            .fund(
                cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                &nam,
                spend(
                    history.ledger(),
                    &token,
                    fixtures::field(11),
                    token_position as u64,
                ),
                vec![spend(
                    history.ledger(),
                    &boot[2],
                    fixtures::field(44),
                    start + 2,
                )],
                Some(fixtures::output(fixtures::A, token.amount - 100, 11)),
                &[fixtures::output(NATIVE, 12, 44)],
                5,
            )
            .unwrap();
        // The common evaluator orders ordinary certified entries by the exact
        // Candidate transaction identity (CheckedEntry::entry_id). Asset/branch
        // order is unrelated, and fresh proofs change these transaction IDs.
        let mut funding = [&fund_cec, &fund_nam];
        funding.sort_by_key(|candidate| candidate.identity().unwrap());
        let entries = funding.map(|candidate| history.certify(candidate));
        history.append(&entries);
        let cec_position = committed_location(history.ledger(), &fund_cec).2;
        let nam_position = committed_location(history.ledger(), &fund_nam).2;
        assert_eq!(
            history.ledger().commitments()[cec_position as usize],
            cec.commitment().unwrap().bytes()
        );
        assert_eq!(
            history.ledger().commitments()[nam_position as usize],
            nam.commitment().unwrap().bytes()
        );
        // Claim intent can be prepared at the authenticated +12s prior clock,
        // before its signed exclusive reveal cutoff +13s. Inclusion itself is
        // not a bounded-liveness claim. Refund uses a distinct later pre-state.
        let claim_state = history.ledger().clone();
        let claim_opening = output(NATIVE, 100);
        let claim_change = output(NATIVE, 12);
        let refund_opening = output(fixtures::A, 100);
        let refund_change = output(NATIVE, 12);
        let claim = prover
            .resolve(
                cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                &cec,
                Branch::Claim,
                history.ledger().tree().nam_witness(cec_position).unwrap(),
                vec![spend(history.ledger(), &boot[3], wallet_secret, start + 3)],
                &claim_opening,
                &[claim_change.clone()],
                5,
                Some(PREIMAGE),
            )
            .unwrap();
        // A canonical association is weaker than monetary evidence. Exercise
        // the actual production cryptographic verifier on distinct bad bytes.
        let mut bad_proof = claim.clone();
        bad_proof.proof[0] ^= 1;
        assert!(
            claim_state
                .verify_payment(&NativeCrypto::new(), &bad_proof.encode().unwrap())
                .is_err()
        );
        let entry = history.certify(&claim);
        history.append(&[entry]);
        let (claim_height, claim_index, claim_position) =
            committed_location(history.ledger(), &claim);
        // Refund eligibility is established by authenticated prior state, never
        // by asking for an arbitrary later proposal timestamp.
        history.append(&[]);
        let refund_state = history.ledger().clone();
        let refund = prover
            .resolve(
                cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                &nam,
                Branch::Refund,
                history.ledger().tree().nam_witness(nam_position).unwrap(),
                vec![spend(history.ledger(), &boot[4], wallet_secret, start + 4)],
                &refund_opening,
                &[refund_change.clone()],
                5,
                None,
            )
            .unwrap();
        let entry = history.certify(&refund);
        history.append(&[entry]);
        let (refund_height, refund_index, refund_position) =
            committed_location(history.ledger(), &refund);
        let onward_raw = f
            .prover
            .build(
                f.genesis.context(),
                TransferKind::Payment,
                vec![spend(
                    history.ledger(),
                    &claim_opening,
                    wallet_secret,
                    claim_position,
                )],
                &[output(NATIVE, 98)],
                2,
            )
            .unwrap();
        let onward = Candidate::decode(&onward_raw).unwrap();
        let entry = history.certify(&onward);
        history.append(&[entry]);
        assert_eq!(history.ledger().height(), 6);
        // The receipt API consumes replay R itself, deriving cut F=R-1. Reuse
        // this immutable F prefix for distinct missing/altered-successor checks;
        // no monetary history is replayed or proof setup repeated for refusals.
        let prefix = history.replay.take().unwrap();
        let before = history.writers[0].snapshot().unwrap();
        let powers = |at| {
            let mut rows = before.staking().unwrap().authority_at(at).unwrap();
            rows.sort_by_key(|row| row.consensus);
            rows.into_iter().map(|row| row.power).collect::<Vec<_>>()
        };
        let announced = history.driver.call(json!({"op":"block", "height":7,
            "header_app_hash_hex":hex::encode(prefix.ledger().state_hash()), "entries_hex":[],
            "current_powers":powers(7), "next_powers":powers(8)}));
        let blocks = native_root.join("blocks");
        let extend = |source: &Path| {
            prefix.qualification_extend_until(
                &genesis,
                observer,
                &native_root.join("engine-genesis.json"),
                source,
                7,
                Instant::now() + Duration::from_secs(60),
            )
        };
        for variant in ["missing-successor", "altered-successor"] {
            let altered = root.join(variant);
            fs::DirBuilder::new().mode(0o700).create(&altered).unwrap();
            for name in ["commit-7.json", "validators-7.json", "validators-8.json"] {
                fs::copy(blocks.join(name), altered.join(name)).unwrap();
            }
            if variant == "altered-successor" {
                let mut block: Value =
                    serde_json::from_slice(&fs::read(blocks.join("block-7.json")).unwrap())
                        .unwrap();
                block["block"]["header"]["app_hash"] = json!("00".repeat(32));
                fs::write(
                    altered.join("block-7.json"),
                    serde_json::to_vec(&block).unwrap(),
                )
                .unwrap();
            }
            assert!(
                extend(&altered).is_err(),
                "invalid signed successor accepted"
            );
        }
        let replay = extend(&blocks).unwrap();
        assert_eq!(replay.ledger().height(), 7);
        assert_eq!(replay.native_tip(), id(&announced["block_hash_hex"]));
        history.driver.finish();
        let profile = root.join("profile");
        fs::DirBuilder::new().mode(0o700).create(&profile).unwrap();
        fs::write(
            profile.join("nam-parameters.bin"),
            artifacts.parameter_bytes(),
        )
        .unwrap();
        fs::write(profile.join("nam-verifier.bin"), artifacts.verifier_bytes()).unwrap();
        fs::write(
            profile.join("Cargo.lock"),
            include_bytes!("../../../Cargo.lock"),
        )
        .unwrap();
        fs::write(profile.join("initialization-trust.json"), serde_json::to_vec(&json!({
            "schema":"cec-nam-initialization-trust-v1", "genesis_artifact":hex::encode(f.trust.genesis.artifact),
            "proof":hex::encode(f.trust.genesis.proof), "policy":hex::encode(f.trust.genesis.policy),
            "descriptor":hex::encode(f.trust.descriptor)})).unwrap()).unwrap();
        Self {
            genesis,
            replay,
            anchor_height: 7,
            native_root,
            helper: observer.to_owned(),
            profile,
            trust: f.trust,
            claim: SelectedPayout {
                candidate: claim,
                opening: claim_opening,
                fee_change: claim_change,
                funding: fund_cec,
                approval: claim_approval,
                trade: claim_trade,
                fee_note: boot[3].clone(),
                fee_position: start + 3,
                fee_nullifier: FieldBytes::from_field(cec_nam::note::nullifier_hash(
                    wallet_secret.field(),
                    boot[3].commitment().unwrap().field(),
                ))
                .bytes(),
                escrow_position: cec_position,
                resolution_state: claim_state,
                first_position: claim_position,
                height: claim_height,
                transaction_index: claim_index,
            },
            refund: SelectedPayout {
                candidate: refund,
                opening: refund_opening,
                fee_change: refund_change,
                funding: fund_nam,
                approval: refund_approval,
                trade: refund_trade,
                fee_note: boot[4].clone(),
                fee_position: start + 4,
                fee_nullifier: FieldBytes::from_field(cec_nam::note::nullifier_hash(
                    wallet_secret.field(),
                    boot[4].commitment().unwrap().field(),
                ))
                .bytes(),
                escrow_position: nam_position,
                resolution_state: refund_state,
                first_position: refund_position,
                height: refund_height,
                transaction_index: refund_index,
            },
            onward,
            bootstrap: Candidate::decode(&bootstrap).unwrap(),
            bootstrap_position: start,
            wallet_secret,
        }
    }
}
