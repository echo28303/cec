//! Fresh DIAG6 native fixture: genuine monetary proofs, durable CEC certificates,
//! CometBFT-signed blocks/commits and the production observer/ledger replay.
//! Public fixture note witnesses are synthetic; no native hash, signed header,
//! application hash, approved intent or protected-view capability is fabricated.
//! This module is wired only into the explicit local-fault test component.
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_crypto::NativeCrypto;
use cec_ledger::{InitializationTrust, paged_state::PagedLedger};
use cec_nam::{
    Id,
    note::{FieldBytes, NATIVE, Opening},
    proof::{Artifacts, SpendWitness, TransferKind},
    swap::{self, Branch, EscrowOpening},
};
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig};
use cec_swap_core::nam_terms::{
    ExpectedTerms, NativeContext, Role, SignedOffer, SignedTerms, Terms,
};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

#[allow(dead_code, unused_imports)]
#[path = "../../cec-store/tests/nam/fixture.rs"]
mod native_fixture;
#[allow(dead_code, unused_imports)]
mod financial_handover {
    use super::native_fixture::*;
    use cec_core::{certificate::Roster, handover::Capacity};
    use cec_store::VoteOutcome;
    include!("../../cec-store/tests/nam/financial_fixture.rs");
}

pub(crate) const GENESIS_SECONDS: u64 = 1_700_000_000;
pub(crate) const BLOCK_SECONDS: u64 = 12;
pub(crate) const MAX_HEIGHT: u64 = 64;
pub(crate) const PREIMAGE: [u8; 32] = [42; 32];

/// All counters describe only newly created disposable fixture work.
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub(crate) struct Work {
    pub monetary_proofs: u64,
    pub certified_entries: u64,
    pub signed_blocks: u64,
    pub commit_signatures: u64,
    pub bilateral_signatures: u64,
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
            .expect("new private fixture stderr");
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
            .expect("new private signed-history driver");
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().expect("fixture stdout"));
        Self {
            child,
            input,
            output,
        }
    }
    fn call(&mut self, request: Value) -> Value {
        let input = self.input.as_mut().expect("unfinished fixture");
        serde_json::to_writer(&mut *input, &request).expect("fixture protocol encoding");
        input.write_all(b"\n").expect("fixture protocol newline");
        input.flush().expect("fixture protocol flush");
        loop {
            let mut line = String::new();
            let count = self.output.read_line(&mut line).expect("fixture reply");
            assert!(count > 0, "signed fixture exited before reply");
            assert!(line.len() < 2 * 1024 * 1024, "bounded fixture reply");
            if let Some(raw) = line.strip_prefix("S03:") {
                return serde_json::from_str(raw).expect("fixture reply JSON");
            }
        }
    }
    fn finish(&mut self) {
        assert_eq!(self.call(json!({"op":"finish"}))["op"], "finish");
        self.input.take();
        assert!(self.child.wait().expect("reap fixture driver").success());
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        // Closing stdin plus the child's finite test bound are normal ownership
        // guards; kill/wait also reaps the owned child on assertion failure.
        self.input.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn id(value: &Value) -> Id {
    hex::decode(value.as_str().expect("fixture hash text"))
        .expect("fixture hash encoding")
        .try_into()
        .expect("fixture hash length")
}
fn config(root: &Path, i: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{i}")),
        identity: root.join(format!("identity-{i}")),
    }
}
fn fresh_key() -> SigningKey {
    let mut seed = [0; 32];
    fs::File::open("/dev/urandom")
        .expect("fresh identity entropy")
        .read_exact(&mut seed)
        .expect("fresh identity seed");
    let result = SigningKey::from_bytes(&seed);
    seed.fill(0);
    result
}

/// Native source retained in fresh disposable state until every owner assertion
/// has completed. The only external executable is the test-only signer driver;
/// the supplied observer is pinned and used by normal ApplicationGenesis/replay.
pub(crate) struct NativeFixture {
    pub genesis: Arc<ApplicationGenesis>,
    pub helper: PathBuf,
    pub engine_genesis: PathBuf,
    pub history: PathBuf,
    pub signed: SignedTerms,
    pub expected_native: ExpectedTerms,
    pub expected_external: ExpectedTerms,
    pub escrow: EscrowOpening,
    pub funding_transaction: Id,
    pub consumption_winner: Id,
    pub payout: Opening,
    pub work: Work,
    pub setup_seconds: f64,
    pub suffix_seconds: f64,
    driver: Driver,
    writers: Vec<DurableWriter>,
    pages: PagedLedger,
    replay: Option<VerifiedReplay>,
}
impl NativeFixture {
    /// `load` is the narrowly scoped component factory supplied by the actual
    /// caller. It must perform normal observer/genesis/roster/artifact checking;
    /// no raw Ledger or caller-created opaque capability is accepted here.
    pub(crate) fn new(
        root: &Path,
        driver_binary: &Path,
        observer: &Path,
        wallet_seed: &[u8; 32],
        make_terms: impl FnOnce(&NativeContext, &SigningKey, &SigningKey) -> Terms,
        load: impl FnOnce(
            &Path,
            &Path,
            Id,
            Id,
            Arc<Artifacts>,
            &InitializationTrust,
        ) -> ApplicationGenesis,
    ) -> Self {
        let setup = Instant::now();
        assert!(root.is_absolute(), "explicit new component root");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root)
            .expect("fresh native fixture root only");
        let native_root = root.join("native");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&native_root)
            .expect("fresh signed-history root");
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
        let artifacts = Arc::new(Artifacts::derive().expect("real monetary artifacts"));
        let mut f =
            financial_handover::fixture_with_native_keys(&public, artifacts.clone(), &native_keys);
        // Exact authless component profile. The normal descriptor loader still
        // authenticates the 12s/five-block identity; this supplies no live permit.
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
                json!({"seed_hex":hex::encode(key.to_bytes()),"power":powers.iter().find(|p|p.consensus==public).unwrap().power})
            })
            .collect::<Vec<_>>();
        let mut driver = Driver::new(driver_binary, &native_root, &root.join("signer.stderr"));
        let initialized = driver.call(json!({
            "op":"init","chain_id":unbound.chain_id(),
            "app_state_hex":hex::encode(app.encode().unwrap()),
            "app_hash_hex":hex::encode(unbound.state_hash()),"validators":validators
        }));
        drop(native_keys);
        let engine_genesis = native_root.join("engine-genesis.json");
        let genesis = Arc::new(load(
            observer,
            &engine_genesis,
            id(&initialized["genesis_sha256"]),
            unbound.context().config,
            artifacts.clone(),
            &f.trust,
        ));
        assert!(genesis.ledger().descriptor().swaps_s08_local());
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
            .collect::<Vec<_>>();
        let pages = PagedLedger::import_genesis(&root.join("pages"), &initial).unwrap();
        let actual =
            crate::swap_owner::native_context_for_descriptor(initial.descriptor()).unwrap();
        let native = fresh_key();
        let external = fresh_key();
        let terms = make_terms(&actual, &native, &external);
        assert_eq!(terms.context, actual);
        assert_eq!(terms.native_asset, NATIVE);
        assert_eq!(terms.native_atoms, 100);
        assert_eq!(
            terms.beneficiaries.native_claim,
            crate::nam_owner_from_seed(wallet_seed).unwrap()
        );
        assert_eq!(
            terms.beneficiaries.native_refund,
            crate::nam_owner_from_seed(wallet_seed).unwrap()
        );
        assert_eq!(terms.hashlock, {
            use sha2::{Digest, Sha256};
            <[u8; 32]>::from(Sha256::digest(PREIMAGE))
        });
        assert_eq!(terms.timing.max_observation_age, 300);
        assert_eq!(terms.timing.native_clock_lag, 300);
        assert_eq!(terms.timing.clock_uncertainty, 2);
        assert!(terms.fees.native_funding.ceiling >= 5);
        assert!(terms.fees.native_claim.ceiling >= 5);
        let expected_native = ExpectedTerms::new(
            &terms,
            Role::NativeContributor,
            native.verifying_key().to_bytes(),
        )
        .unwrap();
        let expected_external = ExpectedTerms::new(
            &terms,
            Role::ExternalContributor,
            external.verifying_key().to_bytes(),
        )
        .unwrap();
        let signed = SignedOffer::create(terms, &native, &expected_native, GENESIS_SECONDS)
            .unwrap()
            .countersign(&external, &expected_external, GENESIS_SECONDS)
            .unwrap();
        drop(native);
        drop(external);
        let approved = cec_swap_core::nam_intent::ApprovedNativeIntent::restore(
            &signed,
            &expected_external,
            &actual,
            &cec_swap_core::nam_intent::native_intent(&signed.offer.terms).unwrap(),
        )
        .unwrap();
        let escrow = EscrowOpening::new(approved.intent().clone()).unwrap();
        let principal = native_fixture::output(NATIVE, 100, 11);
        let funding_fee = native_fixture::output(NATIVE, 17, 44);
        let claim_fee = Opening::new(
            NATIVE,
            17,
            FieldBytes::new(crate::nam_owner_from_seed(wallet_seed).unwrap()).unwrap(),
        )
        .unwrap();
        let setup_bytes = f
            .prover
            .build(
                f.genesis.context(),
                TransferKind::Payment,
                native_fixture::installed_spends(&initial, &f.genesis, &[0]),
                &[
                    principal.clone(),
                    funding_fee.clone(),
                    claim_fee.clone(),
                    native_fixture::output(NATIVE, 864, 11),
                ],
                2,
            )
            .unwrap();
        let start = initial.tree_size();
        let placeholder = [0; 32];
        let payout = Opening::new(NATIVE, 100, escrow.intent().claim_owner).unwrap();
        let mut fixture = Self {
            genesis,
            helper: observer.to_owned(),
            engine_genesis,
            history: native_root.join("blocks"),
            signed,
            expected_native,
            expected_external,
            escrow,
            funding_transaction: placeholder,
            consumption_winner: placeholder,
            payout,
            work: Work {
                bilateral_signatures: 2,
                ..Default::default()
            },
            setup_seconds: 0.0,
            suffix_seconds: 0.0,
            driver,
            writers,
            pages,
            replay: None,
        };
        fixture.work.monetary_proofs += 1;
        let certified = financial_handover::certified_entry(&fixture.writers, &setup_bytes);
        fixture.work.certified_entries += 1;
        fixture.append_entries(&[certified]);
        let swap_artifacts = swap::Artifacts::shared(artifacts).unwrap();
        let prover = swap::Prover::new(swap_artifacts).unwrap();
        let funded_from = fixture.replay.as_ref().unwrap().ledger();
        let witness = |opening: &Opening, secret, position| {
            SpendWitness::new(
                opening.clone(),
                secret,
                funded_from.tree().nam_witness(position).unwrap(),
            )
            .unwrap()
        };
        let funding = prover
            .fund(
                cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                &fixture.escrow,
                witness(&principal, native_fixture::field(11).field(), start),
                vec![witness(
                    &funding_fee,
                    native_fixture::field(44).field(),
                    start + 1,
                )],
                None,
                &[native_fixture::output(NATIVE, 12, 44)],
                5,
            )
            .unwrap();
        let cpos = funded_from.tree_size();
        fixture.funding_transaction = funding.identity().unwrap();
        fixture.work.monetary_proofs += 1;
        let certified =
            financial_handover::certified_entry(&fixture.writers, &funding.encode().unwrap());
        fixture.work.certified_entries += 1;
        fixture.append_entries(&[certified]);
        let funded = fixture.replay.as_ref().unwrap().ledger();
        assert_eq!(
            funded.commitments()[cpos as usize],
            fixture.escrow.commitment().unwrap().bytes()
        );
        let claim = prover
            .resolve(
                cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                &fixture.escrow,
                Branch::Claim,
                funded.tree().nam_witness(cpos).unwrap(),
                vec![
                    SpendWitness::new(
                        claim_fee,
                        crate::nam_spending_secret(wallet_seed).unwrap().field(),
                        funded.tree().nam_witness(start + 2).unwrap(),
                    )
                    .unwrap(),
                ],
                &fixture.payout,
                &[Opening::new(NATIVE, 12, fixture.escrow.intent().claim_owner).unwrap()],
                5,
                Some(PREIMAGE),
            )
            .unwrap();
        fixture.consumption_winner = claim.identity().unwrap();
        fixture.work.monetary_proofs += 1;
        let certified =
            financial_handover::certified_entry(&fixture.writers, &claim.encode().unwrap());
        fixture.work.certified_entries += 1;
        fixture.append_entries(&[certified]);
        assert_eq!(
            fixture
                .replay
                .as_ref()
                .unwrap()
                .ledger()
                .spends()
                .get(&fixture.escrow.consumption().unwrap().bytes()),
            Some(&fixture.consumption_winner)
        );
        fixture.setup_seconds = setup.elapsed().as_secs_f64();
        fixture
    }

    fn append_entries(&mut self, entries: &[Vec<u8>]) {
        let before = self.writers[0].snapshot().unwrap();
        let height = before.height() + 1;
        assert!(height <= MAX_HEIGHT, "finite native fixture height bound");
        // Canonical genesis-key order, matching the production observer's
        // immutable cohort. Every vector comes from the authenticated prior CEC
        // ledger; the Go driver signs actual current/next hashes and the normal
        // native replay independently checks the resulting authority transition.
        let powers = |at| {
            let mut rows = before.staking().unwrap().authority_at(at).unwrap();
            rows.sort_by_key(|row| row.consensus);
            assert_eq!(rows.len(), 4, "fixed-four component cohort");
            rows.into_iter().map(|row| row.power).collect::<Vec<_>>()
        };
        let current_powers = powers(height);
        let next_powers = powers(height + 1);
        let announced = self.driver.call(json!({
            "op":"block","height":height,"header_app_hash_hex":hex::encode(before.state_hash()),
            "entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>(),
            "current_powers":current_powers,"next_powers":next_powers
        }));
        let deadline = Instant::now() + Duration::from_secs(60);
        let replay = if let Some(prior) = &self.replay {
            prior
                .qualification_extend_until(
                    &self.genesis,
                    &self.helper,
                    &self.engine_genesis,
                    &self.history,
                    height,
                    deadline,
                )
                .unwrap()
        } else {
            VerifiedReplay::replay_until(
                &self.genesis,
                &self.helper,
                &self.engine_genesis,
                &self.history,
                height,
                deadline,
            )
            .unwrap()
        };
        let context = replay.ledger().block_context();
        assert_eq!(
            context.engine_hash.unwrap(),
            id(&announced["block_hash_hex"])
        );
        assert_eq!(
            context.time.unwrap().seconds as u64,
            GENESIS_SECONDS + (height - 1) * BLOCK_SECONDS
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
        self.work.signed_blocks += 1;
        self.work.commit_signatures += 4;
    }
    pub(crate) fn height(&self) -> u64 {
        self.replay.as_ref().unwrap().ledger().height()
    }
    pub(crate) fn native_time(&self) -> u64 {
        self.replay
            .as_ref()
            .unwrap()
            .ledger()
            .block_context()
            .time
            .unwrap()
            .seconds as u64
    }
    /// New headers are actually signed/verified with 12s cadence; this never
    /// edits a retained timestamp or changes the host wall clock. Monetary proof
    /// and certificate counts remain fixed after the three setup transactions.
    pub(crate) fn append_empty_to_time(&mut self, target: u64) -> u64 {
        assert!(target >= self.native_time(), "fixture source cannot rewind");
        let start = Instant::now();
        while self.native_time() < target {
            self.append_entries(&[]);
        }
        self.suffix_seconds += start.elapsed().as_secs_f64();
        self.height()
    }
    pub(crate) fn append_empty(&mut self) -> u64 {
        self.append_entries(&[]);
        self.height()
    }
    pub(crate) fn finish(&mut self) {
        self.driver.finish();
    }
}
