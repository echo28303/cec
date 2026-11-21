//! S03's bounded loopback adapter to the real durable financial writers.
//! This does not construct accepted payments or checkpoint authority. Reserve,
//! Publish, receipt verification, and Stage/Commit use their production owners;
//! a separately signed and independently verified native replay owns finality.
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_api::{Code, Request, Response, checkpoints, http::ServerResponse};
use cec_core::{
    certificate::{Certificate, Receipt, Vote},
    wire::Phase,
};
use cec_ledger::Ledger;
use cec_store::{DurableWriter, ProvisionedIdentity, VoteOutcome, WriterConfig};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    net::SocketAddr,
    os::unix::fs::DirBuilderExt,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

type Id = [u8; 32];

/// Provision before building the descriptor: these persisted public identities
/// must be its CEC roster, and their continuity histories are never reset.
pub fn provision(root: &Path) -> Vec<ProvisionedIdentity> {
    fs::DirBuilder::new().mode(0o700).create(root).unwrap();
    (0..4)
        .map(|index| {
            let directory = root.join(format!("writer-{index}"));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .unwrap();
            ProvisionedIdentity::provision(&directory.join("identity")).unwrap()
        })
        .collect()
}

/// The only accepted finality input carries an unforgeable native replay. Raw
/// export bytes are joined to that replay's signed file digests before use.
pub struct SignedCheckpoint {
    verified: VerifiedReplay,
    block: Vec<u8>,
    commit: Vec<u8>,
}
impl SignedCheckpoint {
    /// Reuse the already verified H ledger; authenticate just its H+1 suffix.
    /// The constructor is private DATA's boundary to checkpoint authority.
    pub fn verify(
        genesis: &ApplicationGenesis,
        verified: VerifiedReplay,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        block: Vec<u8>,
        commit: Vec<u8>,
    ) -> Self {
        assert!(genesis.ledger().staking().is_none());
        let following = verified
            .verify_follow_on_until(
                genesis,
                helper,
                engine,
                blocks,
                Instant::now() + Duration::from_secs(60),
            )
            .unwrap();
        assert_eq!(following.height, verified.ledger().height() + 1);
        // The native Fixed verifier owns original-key binding; the common
        // nonstaking replay guard owns current/next genesis-equal powers.
        // This suffix call adds the distinct H+1 application-hash guarantee.
        Self {
            verified,
            block,
            commit,
        }
    }
}

pub struct FinancialApi {
    genesis: Arc<ApplicationGenesis>,
    writers: Vec<DurableWriter>,
    checkpoints: BTreeMap<u64, checkpoints::Checkpoint>,
    /// HTTP attempts observed in this process only. Reopening cannot infer
    /// historical attempts from monetary receipts or signing journals.
    pub submit_requests: u64,
    observe_only: bool,
    pub blocked_submissions: u64,
}

impl FinancialApi {
    /// Reopen only the original four retained signing stores. Missing private
    /// history is a hard refusal; public replay never creates an identity.
    /// Supplied checkpoints restore response DATA from independently signed
    /// history without another Stage, Commit, Reserve, or Publish callback.
    pub fn open(
        root: &Path,
        genesis: Arc<ApplicationGenesis>,
        checkpoints: Vec<SignedCheckpoint>,
    ) -> Self {
        assert!(genesis.ledger().staking().is_none());
        assert!(genesis.ledger().descriptor().network_admission_allowed());
        let writers: Vec<_> = (0..4)
            .map(|index| {
                let writer = DurableWriter::open_nam(
                    WriterConfig {
                        database: root.join(format!("writer-{index}/database")),
                        identity: root.join(format!("writer-{index}/identity")),
                    },
                    genesis.ledger().clone(),
                )
                .unwrap();
                assert_eq!(
                    writer.public_key().unwrap(),
                    genesis.ledger().descriptor().members()[index].cec_public_key
                );
                assert!(!writer.status().unwrap().signing_halted);
                writer
            })
            .collect();
        let head = writers[0].committed_head().unwrap();
        assert_eq!(checkpoints.len() as u64, head.height);
        for writer in &writers[1..] {
            assert_eq!(writer.committed_head().unwrap(), head);
        }
        let mut restored = BTreeMap::new();
        for (index, signed) in checkpoints.into_iter().enumerate() {
            let checked = signed.verified.ledger();
            let height = index as u64 + 1;
            assert_eq!(checked.height(), height);
            assert_eq!(checked.context(), genesis.ledger().context());
            assert_eq!(
                checked.descriptor().bytes(),
                genesis.ledger().descriptor().bytes()
            );
            assert_eq!(
                signed.verified.engine_genesis_sha256(),
                genesis.engine_sha256()
            );
            let evidence = signed
                .verified
                .blocks()
                .iter()
                .find(|b| b.height == height)
                .unwrap();
            assert_eq!(
                Id::from(Sha256::digest(&signed.block)),
                evidence.block_file_sha256
            );
            assert_eq!(
                Id::from(Sha256::digest(&signed.commit)),
                evidence.commit_file_sha256
            );
            let entries = signed_entries(
                &signed.block,
                genesis.ledger().descriptor().limits().max_checkpoint_bytes,
                height,
            );
            for writer in &writers {
                let record = writer
                    .checkpoint_record(height)
                    .unwrap()
                    .expect("retained committed checkpoint");
                assert!(record.committed && record.native_input.is_none());
                assert_eq!(record.entries, entries);
                assert_eq!(record.engine_block_hash, evidence.block_hash);
                assert_eq!(record.state_hash, checked.state_hash());
                assert_eq!(record.root, checked.root());
                assert_eq!(record.tree_size, checked.tree_size());
            }
            restored.insert(
                height,
                checkpoints::Checkpoint {
                    height,
                    block: signed.block.into(),
                    commit: signed.commit.into(),
                    replay: checkpoints::Replay {
                        state_hash: checked.state_hash(),
                        root: checked.root(),
                        tree_size: checked.tree_size(),
                        engine_block_hash: evidence.block_hash,
                    },
                },
            );
        }
        let api = Self {
            genesis,
            writers,
            checkpoints: restored,
            submit_requests: 0,
            observe_only: false,
            blocked_submissions: 0,
        };
        // Authenticate agreement about the original retained receipt set too.
        let _ = api.pending_entries();
        api
    }

    pub fn create(
        root: &Path,
        genesis: Arc<ApplicationGenesis>,
        identities: Vec<ProvisionedIdentity>,
    ) -> Self {
        assert_eq!(identities.len(), 4);
        assert!(genesis.ledger().staking().is_none());
        assert!(genesis.ledger().descriptor().network_admission_allowed());
        let writers = identities
            .into_iter()
            .enumerate()
            .map(|(index, identity)| {
                assert_eq!(
                    identity.public_key(),
                    genesis.ledger().descriptor().members()[index].cec_public_key
                );
                DurableWriter::create_nam(
                    WriterConfig {
                        database: root.join(format!("writer-{index}/database")),
                        identity: identity.directory().to_owned(),
                    },
                    identity,
                    genesis.ledger().clone(),
                )
                .unwrap()
            })
            .collect();
        Self {
            genesis,
            writers,
            checkpoints: BTreeMap::new(),
            submit_requests: 0,
            observe_only: false,
            blocked_submissions: 0,
        }
    }

    pub fn observe_only(&mut self) {
        self.observe_only = true;
    }

    pub fn ledger(&self) -> Ledger {
        self.writers[0].snapshot().unwrap()
    }

    /// Read existing genuine receipts. Calling this never signs or submits.
    pub fn pending_entries(&self) -> Vec<Vec<u8>> {
        let first = self.writers[0]
            .pending_checkpoint_entries(None, 64)
            .unwrap();
        assert!(first.next.is_none());
        for writer in &self.writers[1..] {
            assert_eq!(
                writer.pending_checkpoint_entries(None, 64).unwrap().entries,
                first.entries
            );
        }
        first.entries.into_iter().map(|(_, entry)| entry).collect()
    }

    /// Unique complete monetary packets, not a reconstructed HTTP attempt
    /// count. Partial signing duties remain retained by each writer journal.
    pub fn retained_packet_count(&self) -> usize {
        self.ledger().committed_payments().len() + self.pending_entries().len()
    }

    /// Persist exactly the checkpoint independently reconstructed from signed
    /// history. An H result requires the separately signed H+1 header in replay.
    pub fn commit_signed(&mut self, entries: &[Vec<u8>], signed: SignedCheckpoint) {
        let checked = signed.verified.ledger();
        let height = checked.height();
        let evidence = signed
            .verified
            .blocks()
            .iter()
            .find(|b| b.height == height)
            .unwrap();
        assert_eq!(
            Id::from(Sha256::digest(&signed.block)),
            evidence.block_file_sha256
        );
        assert_eq!(
            Id::from(Sha256::digest(&signed.commit)),
            evidence.commit_file_sha256
        );
        assert_eq!(
            signed.verified.engine_genesis_sha256(),
            self.genesis.engine_sha256()
        );
        let before = self.ledger();
        assert_eq!(before.height().checked_add(1), Some(height));
        assert_eq!(before.context(), checked.context());
        assert_eq!(before.descriptor().bytes(), checked.descriptor().bytes());
        let block = checked.block_context();
        assert_eq!(block.engine_hash, Some(evidence.block_hash));
        // The raw JSON export was joined to independently signed evidence
        // above. Compare its complete transaction vector, including empties.
        let exact_entries = signed_entries(
            &signed.block,
            before.descriptor().limits().max_checkpoint_bytes,
            height,
        );
        assert_eq!(exact_entries, entries);
        for writer in &self.writers {
            let record = writer
                .prepare_checkpoint_with_context(block, entries, evidence.block_hash)
                .unwrap();
            // Compare before activation: no unverified final state is installed.
            assert_eq!(record.state_hash, checked.state_hash());
            assert_eq!(record.root, checked.root());
            assert_eq!(record.tree_size, checked.tree_size());
            let committed = writer.commit_checkpoint(height, record.input_hash).unwrap();
            assert_eq!(committed.state_hash, checked.state_hash());
        }
        let checkpoint = checkpoints::Checkpoint {
            height,
            block: signed.block.into(),
            commit: signed.commit.into(),
            replay: checkpoints::Replay {
                state_hash: checked.state_hash(),
                root: checked.root(),
                tree_size: checked.tree_size(),
                engine_block_hash: evidence.block_hash,
            },
        };
        assert!(self.checkpoints.insert(height, checkpoint).is_none());
    }

    fn submit(&mut self, payment_b64: &str) -> cec_api::Result<Value> {
        if self.observe_only {
            self.blocked_submissions += 1;
            return Err(Code::WrongProfile);
        }

        self.submit_requests = self
            .submit_requests
            .checked_add(1)
            .ok_or(Code::SafetyHalt)?;
        let ledger = self.ledger();
        let payment = cec_api::decode(
            payment_b64,
            ledger.descriptor().limits().max_transaction_bytes,
        )?;
        let id = ledger
            .descriptor()
            .payment_id(&payment)
            .map_err(ledger_error)?;
        if ledger.applied().contains_key(&id) {
            return self.status(id);
        }
        if let Some(receipt) = self.writers[0]
            .artifacts(cec_store::ArtifactKind::Receipt, id, 1)
            .map_err(store_error)?
            .pop()
        {
            let roster = ledger
                .cec_roster_at(ledger.height() + 1)
                .map_err(ledger_error)?;
            let original = Receipt::decode_selected(
                &receipt,
                &ledger.context(),
                &roster,
                ledger.descriptor().limits().max_transaction_bytes,
                ledger.descriptor().receipt_profile(),
            )
            .map_err(core_error)?;
            if original.payment != payment {
                return Err(Code::SafetyHalt);
            }
            // Exact original observation only: no new vote or packet.
            return self.status(id);
        }
        // Admission verifies the actual candidate proof, signatures, current
        // authenticated roots, fee and transaction kind before any vote.
        let checked = ledger
            .verify_payment_admission(&self.writers[0].crypto(), &payment)
            .map_err(ledger_error)?;
        let candidate = checked.nam_candidate().ok_or(Code::Malformed)?;
        let resources =
            cec_nam::fees::candidate_resources(candidate).map_err(|_| Code::Malformed)?;
        let policy = ledger.descriptor().resource_policy();
        policy.check_capacity(resources).map_err(|_| Code::Busy)?;
        if policy.work(resources).map_err(|_| Code::Busy)? == 0 {
            return Err(Code::Busy);
        }
        for writer in &self.writers {
            let ready = writer
                .with_admission_view(
                    &[cec_store::WriterAdmissionCandidate {
                        tx: id,
                        payment: &payment,
                    }],
                    |view| view.financial_ready && !view.signing_halted,
                )
                .map_err(store_error)?;
            if !ready {
                return Err(Code::NotReady);
            }
        }
        let roster = ledger
            .cec_roster_at(ledger.height() + 1)
            .map_err(ledger_error)?;
        let reserve_votes = self
            .writers
            .iter()
            .map(|writer| writer.reserve(&payment).map_err(store_error).and_then(vote))
            .collect::<cec_api::Result<Vec<_>>>()?;
        let reserve = Certificate::collect(
            &ledger.context(),
            &roster,
            Phase::Reserve,
            id,
            &reserve_votes,
        )
        .map_err(|_| Code::InvalidCertificate)?;
        let reserve_bytes = reserve.encode().map_err(|_| Code::InvalidCertificate)?;
        let publish_votes = self
            .writers
            .iter()
            .map(|writer| {
                writer
                    .publish(&payment, &reserve_bytes)
                    .map_err(store_error)
                    .and_then(vote)
            })
            .collect::<cec_api::Result<Vec<_>>>()?;
        let publish = Certificate::collect(
            &ledger.context(),
            &roster,
            Phase::Publish,
            id,
            &publish_votes,
        )
        .map_err(|_| Code::InvalidCertificate)?;
        let receipt = Receipt::encode_selected(
            &payment,
            &reserve,
            &publish,
            ledger.descriptor().receipt_profile(),
        )
        .map_err(|_| Code::InvalidCertificate)?;
        for writer in &self.writers {
            writer.learn_receipt(&receipt).map_err(store_error)?;
        }
        Ok(json!({"tx_id_hex":hex::encode(id),"status":"PENDING_UNKNOWN"}))
    }

    fn status(&self, id: Id) -> cec_api::Result<Value> {
        let ledger = self.ledger();
        let receipt = self.writers[0]
            .artifacts(cec_store::ArtifactKind::Receipt, id, 1)
            .map_err(store_error)?
            .pop();
        let checkpoint = ledger.applied().get(&id).map(|(height, _)| *height);
        Ok(json!({"tx_id_hex":hex::encode(id),
            "status":if checkpoint.is_some() {"CHECKPOINTED"} else if receipt.is_some() {"FINAL_NOT_YET_SPENDABLE"} else {"UNKNOWN"},
            "receipt_b64":receipt.map(|raw|cec_api::encode(&raw)),"checkpoint_height":checkpoint,"last_error":null}))
    }

    fn page(&self, operation: checkpoints::Operation) -> cec_api::Result<checkpoints::Page> {
        operation.validate()?;
        match operation {
            checkpoints::Operation::Get { height } => Ok(checkpoints::Page::get(
                self.checkpoints
                    .get(&height)
                    .cloned()
                    .ok_or(Code::NotFound)?,
            )),
            checkpoints::Operation::Stream { from_height, limit } => {
                let tip_height = self.ledger().height();
                let mut rows = Vec::new();
                for height in from_height..=tip_height {
                    if rows.len() == usize::from(limit) {
                        break;
                    }
                    rows.push(
                        self.checkpoints
                            .get(&height)
                            .cloned()
                            .ok_or(Code::NotFound)?,
                    );
                }
                Ok(checkpoints::Page {
                    next_height: from_height + rows.len() as u64,
                    checkpoints: rows,
                    tip_height,
                })
            }
        }
    }

    fn operation(&mut self, request: Request) -> cec_api::Result<Value> {
        match request {
            Request::SubmitPayment { payment_b64 } => self.submit(&payment_b64),
            Request::GetPaymentStatus { tx_id_hex } => self.status(cec_api::id(&tx_id_hex)?),
            Request::DryRun { payment_b64 } => {
                let ledger = self.ledger();
                let raw = cec_api::decode(
                    &payment_b64,
                    ledger.descriptor().limits().max_transaction_bytes,
                )?;
                ledger
                    .verify_payment_admission(&self.writers[0].crypto(), &raw)
                    .map_err(ledger_error)?;
                Ok(
                    json!({"tx_id_hex":hex::encode(ledger.descriptor().payment_id(&raw).map_err(ledger_error)?),"status":"VALID_NOT_RESERVED"}),
                )
            }
            Request::GetArtifact { tx_id_hex, kind } => {
                let id = cec_api::id(&tx_id_hex)?;
                let selected = match kind {
                    cec_api::ArtifactKind::Payment => cec_store::ArtifactKind::Payment,
                    cec_api::ArtifactKind::ReservationCertificate => {
                        cec_store::ArtifactKind::ReservationCertificate
                    }
                    cec_api::ArtifactKind::PublishVote => cec_store::ArtifactKind::PublishVote,
                    cec_api::ArtifactKind::Receipt => cec_store::ArtifactKind::Receipt,
                };
                let raw = self.writers[0]
                    .artifacts(selected, id, 1)
                    .map_err(store_error)?
                    .pop()
                    .ok_or(Code::NotFound)?;
                Ok(json!({"tx_id_hex":tx_id_hex,"kind":kind,"artifact_b64":cec_api::encode(&raw)}))
            }
            Request::GetNetwork => {
                let ledger = self.ledger();
                let context = ledger.context();
                Ok(
                    json!({"network_descriptor_b64":cec_api::encode(ledger.descriptor().bytes()),
                    "network_id_hex":hex::encode(context.network),"config_hash_hex":hex::encode(context.config),
                    "profile_id_hex":hex::encode(context.profile),"genesis_hash_hex":hex::encode(ledger.genesis_hash()),
                    "engine_genesis_sha256_hex":hex::encode(self.genesis.engine_sha256()),"mode":"cec"}),
                )
            }
            _ => Err(Code::WrongProfile),
        }
    }
}

pub struct ApiServer {
    runtime: tokio::runtime::Runtime,
    server: Option<cec_api::http::Server>,
}
impl ApiServer {
    pub fn start(address: SocketAddr, state: Arc<Mutex<FinancialApi>>) -> Self {
        assert!(address.ip().is_loopback() && address.port() != 0);
        let ledger = state.lock().unwrap().ledger();
        let permit = ledger
            .descriptor()
            .local_pndr_authorization()
            .expect("independently admitted local API");
        assert_eq!(
            permit.manifest()["nodes"][0]["api_address"]
                .as_str()
                .unwrap(),
            address.to_string()
        );
        let maximum = state
            .lock()
            .unwrap()
            .ledger()
            .descriptor()
            .limits()
            .max_frame_bytes;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let server = runtime
            .block_on(cec_api::http::serve_guarded_local(
                address,
                maximum * 2,
                4,
                move |request, _| {
                    let state = state.clone();
                    async move {
                        let checkpoints = checkpoints::Operation::from_request(&request);
                        tokio::task::spawn_blocking(move || {
                            let mut state = state.lock().unwrap();
                            if let Some(operation) = checkpoints {
                                ServerResponse::Checkpoints {
                                    operation,
                                    result: state.page(operation),
                                }
                            } else {
                                ServerResponse::Json(match state.operation(request) {
                                    Ok(value) => Response::success(value),
                                    Err(code) => Response::error(code),
                                })
                            }
                        })
                        .await
                        .unwrap()
                    }
                },
            ))
            .unwrap();
        Self {
            runtime,
            server: Some(server),
        }
    }
}
impl Drop for ApiServer {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            self.runtime.block_on(server.shutdown());
        }
    }
}

pub(super) fn signed_entries(raw: &[u8], maximum: usize, height: u64) -> Vec<Vec<u8>> {
    let exported: Value = serde_json::from_slice(raw).unwrap();
    let exported = exported.get("result").unwrap_or(&exported);
    assert_eq!(
        exported["block"]["header"]["height"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap(),
        height
    );
    let transactions = &exported["block"]["data"]["txs"];
    if transactions.is_null() {
        Vec::new()
    } else {
        transactions
            .as_array()
            .unwrap()
            .iter()
            .map(|tx| cec_api::decode(tx.as_str().unwrap(), maximum).unwrap())
            .collect()
    }
}

fn vote(outcome: VoteOutcome) -> cec_api::Result<Vote> {
    match outcome {
        VoteOutcome::Vote(pending) => Ok(pending.vote),
        VoteOutcome::AlreadyCheckpointed => Err(Code::AlreadyCheckpointed),
        VoteOutcome::SafetyHalt => Err(Code::SafetyHalt),
    }
}
fn ledger_error(error: cec_ledger::LedgerError) -> Code {
    match error {
        cec_ledger::LedgerError::Crypto(error) => crypto_error(error),
        cec_ledger::LedgerError::Nam(error) => crypto_error(cec_crypto::CryptoError::Nam(error)),
        cec_ledger::LedgerError::Core(error) => core_error(error),
        cec_ledger::LedgerError::Spent => Code::AlreadyCheckpointed,
        cec_ledger::LedgerError::Capacity => Code::CapacityExhausted,
        cec_ledger::LedgerError::ResourceLimit => Code::Busy,
        cec_ledger::LedgerError::AdmissionRequired => Code::NotReady,
        cec_ledger::LedgerError::AdmissionExpired => Code::InvalidAuthorization,
        _ => Code::Malformed,
    }
}
fn store_error(error: cec_store::StoreError) -> Code {
    match error {
        cec_store::StoreError::Ledger(error) => ledger_error(error),
        cec_store::StoreError::Crypto(error) => crypto_error(error),
        cec_store::StoreError::Core(error) => core_error(error),
        cec_store::StoreError::Busy | cec_store::StoreError::Limit => Code::Busy,
        cec_store::StoreError::FastPathDisabled => Code::FastPathDisabled,
        cec_store::StoreError::NotFound => Code::NotFound,
        cec_store::StoreError::SigningHalted
        | cec_store::StoreError::HistoryUnavailable
        | cec_store::StoreError::Integrity
        | cec_store::StoreError::ReplayMismatch => Code::SafetyHalt,
        _ => Code::StorageFailure,
    }
}
fn crypto_error(error: cec_crypto::CryptoError) -> Code {
    match error {
        cec_crypto::CryptoError::Nam(cec_nam::Reject::Proof) => Code::InvalidProof,
        cec_crypto::CryptoError::Nam(cec_nam::Reject::Authorization) => Code::InvalidAuthorization,
        cec_crypto::CryptoError::WrongContext
        | cec_crypto::CryptoError::Nam(cec_nam::Reject::Context) => Code::WrongNetwork,
        cec_crypto::CryptoError::Nam(cec_nam::Reject::Artifact)
        | cec_crypto::CryptoError::VerificationExecution => Code::SafetyHalt,
        cec_crypto::CryptoError::UnknownAnchor => Code::UnknownAnchor,
        cec_crypto::CryptoError::TreeFull => Code::CapacityExhausted,
        cec_crypto::CryptoError::VerificationBusy => Code::Busy,
        _ => Code::Malformed,
    }
}
fn core_error(error: cec_core::Error) -> Code {
    match error {
        cec_core::Error::WrongNetwork => Code::WrongNetwork,
        cec_core::Error::WrongProfile => Code::WrongProfile,
        cec_core::Error::WrongEpoch => Code::WrongEpoch,
        cec_core::Error::InvalidAuthorization => Code::InvalidAuthorization,
        cec_core::Error::InvalidFee => Code::InvalidFee,
        cec_core::Error::DuplicateNullifier => Code::DuplicateNullifier,
        cec_core::Error::UnknownAnchor => Code::UnknownAnchor,
        cec_core::Error::AlreadyCheckpointed => Code::AlreadyCheckpointed,
        cec_core::Error::ReservationConflict => Code::ReservationConflict,
        cec_core::Error::CertifiedConflict => Code::CertifiedConflict,
        cec_core::Error::RecoveryGuarded => Code::RecoveryGuarded,
        cec_core::Error::CapacityExhausted => Code::CapacityExhausted,
        cec_core::Error::SafetyHalt => Code::SafetyHalt,
        cec_core::Error::InvalidCertificate => Code::InvalidCertificate,
        _ => Code::Malformed,
    }
}
