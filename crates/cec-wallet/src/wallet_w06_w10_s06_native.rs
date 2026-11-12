//! Exact one-payment S06 test chain. Chain signer lifetime is independent of
//! cold wallet processes; every committed candidate uses production verification.
use crate::wallet_w04_w05_s01b_native::{self as base, NativeFixture};
use cec_abci::observer::VerifiedReplay;
use cec_api::{Code, Request, Response, http::ServerResponse};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
// Four signed checkpoints only. The ordinary checkpoint codec serves exact
// pinned bytes; production native replay establishes all signature/state facts.
struct SignedCorpus {
    rows: Vec<cec_api::checkpoints::Checkpoint>,
}
impl SignedCorpus {
    fn load(manifest: &Path) -> cec_api::Result<Self> {
        let value: Value =
            serde_json::from_slice(&fs::read(manifest).map_err(|_| Code::Unavailable)?)
                .map_err(|_| Code::Malformed)?;
        let height = value["archived_height"].as_u64().ok_or(Code::Malformed)?;
        if !matches!(height, 2 | 4)
            || value["schema"] != "cec-retained-checkpoint-history-v3"
            || value["checkpoints"]
                .as_array()
                .is_none_or(|r| r.len() != height as usize)
        {
            return Err(Code::Malformed);
        }
        let root = manifest.parent().ok_or(Code::Malformed)?;
        let mut rows = Vec::new();
        for (index, row) in value["checkpoints"].as_array().unwrap().iter().enumerate() {
            let at = index as u64 + 1;
            if row["height"] != at {
                return Err(Code::Malformed);
            }
            let bytes = |kind: &str| -> cec_api::Result<Vec<u8>> {
                let raw = fs::read(root.join(format!("{kind}-{at}.json")))
                    .map_err(|_| Code::Unavailable)?;
                if raw.len() > 2 * 1024 * 1024
                    || row[format!("{kind}_bytes")].as_u64() != Some(raw.len() as u64)
                    || row[format!("{kind}_sha256")].as_str()
                        != Some(hex::encode(Sha256::digest(&raw)).as_str())
                {
                    return Err(Code::InvalidProof);
                }
                Ok(raw)
            };
            let replay = &row["replay"];
            let id = |field: &str| cec_api::id(replay[field].as_str().ok_or(Code::Malformed)?);
            rows.push(cec_api::checkpoints::Checkpoint {
                height: at,
                block: bytes("block")?.into(),
                commit: bytes("commit")?.into(),
                replay: cec_api::checkpoints::Replay {
                    state_hash: id("state_hash_hex")?,
                    root: id("root_hex")?,
                    tree_size: replay["tree_size"].as_u64().ok_or(Code::Malformed)?,
                    engine_block_hash: id("engine_block_hash_hex")?,
                },
            });
        }
        Ok(Self { rows })
    }
    fn archived_height(&self) -> u64 {
        self.rows.len() as u64
    }
    fn handle(&self, request: Request) -> ServerResponse {
        use cec_api::checkpoints::{Operation, Page};
        let Some(operation) = Operation::from_request(&request) else {
            return ServerResponse::Json(Response::error(Code::InvalidAuthorization));
        };
        let result = operation.validate().and_then(|()| match operation {
            Operation::Get { height } => self
                .rows
                .get((height - 1) as usize)
                .cloned()
                .map(Page::get)
                .ok_or(Code::NotFound),
            Operation::Stream { from_height, limit } => {
                let checkpoints = self
                    .rows
                    .iter()
                    .filter(|r| r.height >= from_height)
                    .take(limit as usize)
                    .cloned()
                    .collect::<Vec<_>>();
                Ok(Page {
                    next_height: from_height + checkpoints.len() as u64,
                    tip_height: self.archived_height(),
                    checkpoints,
                })
            }
        });
        ServerResponse::Checkpoints { operation, result }
    }
}

pub(crate) const R4_ROLES_SCHEMA: &str = "cec-wallet-w06-w10-s06-r4-artifacts-v1";
pub(crate) const R3_ROLES_SCHEMA: &str = "cec-wallet-w06-w10-s06-r3-artifacts-v1";
pub(crate) const R2_ROLES_SCHEMA: &str = "cec-wallet-w06-w10-s06-r2-artifacts-v1";
pub(crate) const ROLES_SCHEMA: &str = "cec-wallet-w06-w10-s06-artifacts-v1";
pub(crate) fn is_r3() -> bool {
    std::env::var("CEC_W06_W10_S06_R3").as_deref() == Ok("1")
}
pub(crate) fn is_r4() -> bool {
    std::env::var("CEC_W06_W10_S06_R4").as_deref() == Ok("1")
}
pub(crate) fn is_review_followup() -> bool {
    is_r3() || is_r4()
}
pub(crate) const R4_STAGE_HEADROOM: [(&str, u64); 6] = [
    ("fresh_launch", 4500),
    ("before_original_confirm", 2700),
    ("before_explicit_hold", 2700),
    ("before_fresh_observation", 2400),
    ("before_approved_completion", 2100),
    ("before_terminal_child", 600),
];
pub(crate) fn r4_required_remaining(stage: &str) -> Duration {
    Duration::from_secs(
        R4_STAGE_HEADROOM
            .iter()
            .find(|(name, _)| *name == stage)
            .expect("closed R4 stage")
            .1,
    )
}

/// Finite fixture owner. Fallible bootstrap stages and wallet children borrow
/// this owner; neither can unwind its signer. A failed uncertain bootstrap is
/// retained for diagnosis/stop, never blindly rerun.
#[derive(Default)]
pub(crate) struct BootstrapCarrier {
    pub(crate) driver: Option<base::signed_fixture::Driver>,
    pub(crate) funded: bool,
    signed: Option<SignedChain>,
}
impl BootstrapCarrier {
    pub(crate) fn stage<T>(
        &mut self,
        stage: &str,
        action: impl FnOnce(&mut Self) -> T,
    ) -> std::thread::Result<T> {
        assert!(matches!(
            stage,
            "source-fresh" | "provider-and-history-services" | "original-financial-protection"
        ));
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| action(self)))
    }
    pub(crate) fn start_services(&mut self, fixture: &NativeFixture) {
        assert!(self.signed.is_none());
        // Prepare every fallible public input before transferring the driver.
        let corpus = SignedCorpus::load(&fixture.history.join("manifest.json")).unwrap();
        self.signed = Some(SignedChain::prepare(
            fixture,
            self.driver.take().unwrap(),
            corpus,
        ));
        self.signed.as_mut().unwrap().start_services();
    }
    pub(crate) fn bootstrap<T>(&mut self, stage: &str, action: impl FnOnce(&mut Self) -> T) -> T {
        match self.stage(stage, action) {
            Ok(value) => value,
            Err(error) => {
                let root = crate::wallet_w06_w10_s05b_native::root();
                let event = root.join("control/bootstrap-failure.json");
                // This boundary is before ALL source-denied wallet children,
                // payment actors, Confirm and Continue callsites. The structural
                // provenance is affirmative; absent files/counters are not it.
                base::save(
                    &event,
                    &json!({"schema":"cec-wallet-s06-r4-bootstrap-failure-v1",
                    "root":root,"stage":stage,"callsite":"supported_derived_recovery/bootstrap-before-any-source-denied-peer",
                    "payment_path_entered":false,"original_confirm_retained":false,
                    "payment_attempt_retained":false,"payment_intent_retained":false,
                    "payment_reservation_retained":false,"possible_payment_dispatch":false,
                    "signer_retained":self.driver.is_some() || self.signed.is_some(),
                    "automatic_retry":false}),
                );
                let event_hash = hex::encode(Sha256::digest(fs::read(&event).unwrap()));
                let decision = root.join("control/bootstrap-decision.json");
                while !decision.exists() && action_is_open() {
                    std::thread::sleep(Duration::from_millis(200));
                }
                if decision.exists() {
                    let raw = crate::secret_store::read_private(&decision, 4096).unwrap();
                    let value: Value = serde_json::from_slice(&raw).unwrap();
                    assert_eq!(value["schema"], "cec-wallet-s06-r4-bootstrap-decision-v1");
                    assert_eq!(value["event_sha256"], event_hash);
                    assert_eq!(
                        value["action"], "stop",
                        "uncertain bootstrap cannot blindly repeat"
                    );
                    assert!(value["diagnosis"].as_str().is_some_and(|s| !s.is_empty()));
                }
                std::panic::resume_unwind(error)
            }
        }
    }
}
impl Drop for BootstrapCarrier {
    fn drop(&mut self) {
        if let Some(signed) = self.signed.take() {
            drop(signed);
        } else if self.funded {
            // No native submission server was constructed on this path.
            base::save(
                &crate::wallet_w06_w10_s05b_native::root()
                    .join("public-retained/s06-r4-final-native-counts"),
                &json!({"submission_calls":0,"committed_transactions":0,"candidate_selected":false,"charged_fee":0,"basis":"bootstrap-before-native-server"}),
            );
        }
        if let Some(mut driver) = self.driver.take() {
            let finished =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| driver.finish()));
            assert!(
                finished.is_ok() || std::thread::panicking(),
                "bootstrap signer finish failed"
            );
        }
    }
}
// Reuse the finite carrier implementation, preserving every historical selector.
// R3 requires both explicit selections; neither can reinterpret an R2 attempt.
pub(crate) fn r2_route() -> Option<cec_core::pndr_wallet_w06_s06_r2_binding::Route> {
    use cec_core::pndr_wallet_w06_s06_r2_binding::{
        PRIMARY, R3, R4_FINAL, R4_PRIMARY, R4_REPLACEMENT, REPLACEMENT,
    };
    match (
        std::env::var("CEC_W06_W10_S06_R2_ATTEMPT").as_deref(),
        std::env::var("CEC_W06_W10_S06_R3").as_deref(),
        std::env::var("CEC_W06_W10_S06_R4").as_deref(),
    ) {
        (
            Ok("primary"),
            Err(std::env::VarError::NotPresent),
            Err(std::env::VarError::NotPresent),
        ) => Some(PRIMARY),
        (
            Ok("replacement"),
            Err(std::env::VarError::NotPresent),
            Err(std::env::VarError::NotPresent),
        ) => Some(REPLACEMENT),
        (Ok("r3"), Ok("1"), Err(std::env::VarError::NotPresent)) => Some(R3),
        (Ok("r4-primary"), Err(std::env::VarError::NotPresent), Ok("1")) => Some(R4_PRIMARY),
        (Ok("r4-replacement"), Err(std::env::VarError::NotPresent), Ok("1")) => {
            Some(R4_REPLACEMENT)
        }
        (Ok("r4-final"), Err(std::env::VarError::NotPresent), Ok("1")) => Some(R4_FINAL),
        (
            Err(std::env::VarError::NotPresent),
            Err(std::env::VarError::NotPresent),
            Err(std::env::VarError::NotPresent),
        ) => None,
        _ => panic!("exact uncrossed S06 route selection required"),
    }
}
pub(crate) fn selected() -> bool {
    r2_route().is_some() || std::env::var("CEC_W06_W10_S06").as_deref() == Ok("1")
}
fn action_remaining() -> Option<Duration> {
    let end: u64 = std::env::var("CEC_W06_W10_S06_DEADLINE_NS")
        .ok()?
        .parse()
        .ok()?;
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 {
        return None;
    }
    let now = now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64;
    let left = end.checked_sub(now)?;
    (left > 0 && left <= 7200 * 1_000_000_000).then(|| Duration::from_nanos(left))
}
pub(crate) fn remaining() -> Duration {
    action_remaining().expect("unchanged action deadline required")
}
pub(crate) fn action_is_open() -> bool {
    action_remaining().is_some()
}
pub(crate) fn signer_remaining() -> Duration {
    if r2_route().is_none() {
        return Duration::from_secs(remaining().as_secs());
    }
    let raw: u64 = std::env::var("CEC_W06_W10_S06_R2_CLEANUP_DEADLINE_NS")
        .unwrap()
        .parse()
        .unwrap();
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) },
        0
    );
    let now = now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64;
    assert!(raw > now && raw - now <= 7800 * 1_000_000_000);
    Duration::from_secs((raw - now) / 1_000_000_000)
}
struct Chain {
    driver: base::signed_fixture::Driver,
    genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
    helper: std::path::PathBuf,
    engine: std::path::PathBuf,
    history: std::path::PathBuf,
    run: std::path::PathBuf,
    corpus: SignedCorpus,
    candidate: Option<Vec<u8>>,
    transaction: Option<[u8; 32]>,
    submission_calls: u64,
}
impl Chain {
    fn submit(&mut self, raw: Vec<u8>) -> cec_api::Result<Value> {
        if !action_is_open() {
            return Err(Code::Unavailable);
        }
        self.submission_calls += 1;
        let candidate = cec_nam::operation::Candidate::decode(&raw).map_err(|_| Code::Malformed)?;
        let id = candidate.identity().map_err(|_| Code::Malformed)?;
        if candidate.body.kind != cec_nam::operation::Kind::Transfer
            || candidate.body.fee != 1
            || candidate.body.nullifiers.len() != 1
            || candidate.body.outputs.len() != 2
            || candidate.proof.is_empty()
        {
            return Err(Code::RecoveryGuarded);
        }
        if let Some(original) = &self.candidate {
            if original != &raw {
                return Err(Code::RecoveryGuarded);
            }
            return Ok(json!({"tx_id_hex":hex::encode(id),"status":"PENDING_UNKNOWN"}));
        }
        let mut replay =
            VerifiedReplay::replay(&self.genesis, &self.helper, &self.engine, &self.history, 2)
                .map_err(|_| Code::Unavailable)?;
        let prior_fees = replay.ledger().fees();
        let prior_spends = replay.ledger().spends().len();
        replay
            .ledger()
            .verify_payment_admission(&cec_crypto::NativeCrypto::new(), &raw)
            .map_err(|_| Code::Malformed)?;
        // Retain exact original bytes before the first signing effect. A failed
        // later stage remains guarded and cannot select another transaction.
        if !action_is_open() {
            return Err(Code::Unavailable);
        }
        base::write(&self.run.join("native/original-candidate"), &raw);
        self.candidate = Some(raw.clone());
        self.transaction = Some(id);
        let mut manifest: Value =
            serde_json::from_slice(&fs::read(self.history.join("manifest.json")).unwrap()).unwrap();
        for height in 3..=4 {
            let entries = if height == 3 {
                vec![raw.clone()]
            } else {
                vec![]
            };
            let mut request = base::signed_fixture::BlockRequest::new(
                height,
                replay.ledger().state_hash(),
                &entries,
            );
            request.time = Some((100 + (height - 1) * 12, 123));
            self.driver.block(request);
            replay = VerifiedReplay::replay(
                &self.genesis,
                &self.helper,
                &self.engine,
                &self.history,
                height,
            )
            .map_err(|_| Code::Unavailable)?;
            let ledger = replay.ledger();
            let mut entry = json!({"height":height,"replay":{"state_hash_hex":hex::encode(ledger.state_hash()),"root_hex":hex::encode(ledger.root()),"tree_size":ledger.tree_size(),"engine_block_hash_hex":hex::encode(replay.native_tip())}});
            for kind in ["block", "commit"] {
                let path = self.history.join(format!("{kind}-{height}.json"));
                let bytes = fs::read(&path).unwrap();
                entry[format!("{kind}_sha256")] = json!(hex::encode(Sha256::digest(&bytes)));
                entry[format!("{kind}_bytes")] = json!(bytes.len());
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
            }
            manifest["checkpoints"].as_array_mut().unwrap().push(entry);
        }
        assert_eq!(replay.ledger().applied().get(&id).map(|v| v.0), Some(3));
        assert_eq!(replay.ledger().fees() - prior_fees, 1);
        assert_eq!(replay.ledger().spends().len() - prior_spends, 1);
        manifest["archived_height"] = json!(4);
        let terminal = self.history.join("manifest-s06-terminal.json");
        base::save(&terminal, &manifest);
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&terminal, fs::Permissions::from_mode(0o400)).unwrap();
        self.corpus = SignedCorpus::load(&terminal)?;
        // The fixture's trusted logical clock follows the authenticated signed
        // successor. This advances the original clock; it never renews a quote,
        // provider horizon or the independent monotonic parent allowance.
        let clock = self.run.join("clock");
        assert_eq!(fs::read(&clock).unwrap(), 112u64.to_be_bytes());
        use std::os::unix::fs::{FileExt, OpenOptionsExt};
        let clock = fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(clock)
            .unwrap();
        clock.write_all_at(&136u64.to_be_bytes(), 0).unwrap();
        clock.sync_all().unwrap();
        base::save(
            &self.run.join("native/monetary-inclusion"),
            &json!({"transaction":hex::encode(id),"candidate_sha256":hex::encode(Sha256::digest(&raw)),"inclusion_height":3,"authenticated_successor":4,"transactions":1,"submission_calls":self.submission_calls,"state_hash":hex::encode(replay.ledger().state_hash()),"tree_size":replay.ledger().tree_size(),"spent_count":replay.ledger().spends().len(),"fee":candidate.body.fee,"fee_delta":(replay.ledger().fees()-prior_fees).to_string(),"nullifiers":candidate.body.nullifiers.iter().map(|n|hex::encode(n.bytes())).collect::<Vec<_>>(),"output_commitments":candidate.body.outputs.iter().map(|n|hex::encode(n.bytes())).collect::<Vec<_>>()}),
        );
        // Preserve signed public terminal history beyond the private tmpfs
        // service lifetime, retaining the original height-two manifest as well.
        let retained = self.run.join("public-retained/history");
        for name in [
            "block-3.json",
            "commit-3.json",
            "block-4.json",
            "commit-4.json",
            "manifest-s06-terminal.json",
        ] {
            let destination = retained.join(name);
            base::write(&destination, &fs::read(self.history.join(name)).unwrap());
            fs::set_permissions(destination, fs::Permissions::from_mode(0o400)).unwrap();
        }
        base::write(
            &self.run.join("public-retained/s06-monetary-inclusion"),
            &fs::read(self.run.join("native/monetary-inclusion")).unwrap(),
        );
        Ok(json!({"tx_id_hex":hex::encode(id),"status":"PENDING_UNKNOWN"}))
    }
}
pub(crate) struct SignedChain {
    native: Option<cec_api::http::LocalFaultServer>,
    history_server: Option<cec_api::http::LocalFaultServer>,
    state: Arc<Mutex<Chain>>,
}
impl SignedChain {
    pub(crate) fn start(fixture: &NativeFixture, driver: base::signed_fixture::Driver) -> Self {
        let manifest = fixture.history.join("manifest.json");
        let corpus = SignedCorpus::load(&manifest).unwrap();
        let mut owner = Self::prepare(fixture, driver, corpus);
        owner.start_services();
        owner
    }
    fn prepare(
        fixture: &NativeFixture,
        driver: base::signed_fixture::Driver,
        corpus: SignedCorpus,
    ) -> Self {
        let state = Arc::new(Mutex::new(Chain {
            driver,
            genesis: fixture.genesis.clone(),
            helper: fixture.roles["helper"].path.clone(),
            engine: fixture.engine.clone(),
            history: fixture.history.clone(),
            run: fixture.run.clone(),
            corpus,
            candidate: None,
            transaction: None,
            submission_calls: 0,
        }));
        Self {
            native: None,
            history_server: None,
            state,
        }
    }
    fn start_services(&mut self) {
        let service = self.state.clone();
        let native = cec_api::http::serve_blocking_for_local_fault(
            "127.0.0.1:29300".parse().unwrap(),
            2 * cec_nam::operation::MAX_CANDIDATE,
            2,
            move |request, _| {
                let mut chain = service.lock().unwrap();
                let reply = match request {
                    Request::SubmitPayment { payment_b64 } => {
                        cec_api::decode(&payment_b64, cec_nam::operation::MAX_CANDIDATE)
                            .and_then(|raw| chain.submit(raw))
                    }
                    Request::GetPaymentStatus { tx_id_hex } => {
                        cec_api::id(&tx_id_hex).and_then(|id| {
                            if chain.transaction == Some(id) && chain.corpus.archived_height() == 4
                            {
                                Ok(json!({"tx_id_hex":tx_id_hex,"status":"CHECKPOINTED"}))
                            } else {
                                Err(Code::Unavailable)
                            }
                        })
                    }
                    _ => Err(Code::Malformed),
                };
                async move {
                    ServerResponse::Json(match reply {
                        Ok(value) => Response::success(value),
                        Err(code) => Response::error(code),
                    })
                }
            },
        )
        .unwrap();
        self.native = Some(native);
        let service = self.state.clone();
        let history = cec_api::http::serve_blocking_for_local_fault(
            "127.0.0.1:29201".parse().unwrap(),
            4096,
            8,
            move |request, _| {
                let reply = service.lock().unwrap().corpus.handle(request);
                async move { reply }
            },
        )
        .unwrap();
        self.history_server = Some(history);
    }
}
impl Drop for SignedChain {
    fn drop(&mut self) {
        drop(self.native.take());
        drop(self.history_server.take());
        if let Ok(mut state) = self.state.lock() {
            if r2_route().is_some() {
                base::save(
                    &state.run.join(if is_r4() {
                        "public-retained/s06-r4-final-native-counts"
                    } else if is_r3() {
                        "public-retained/s06-r3-final-native-counts"
                    } else {
                        "public-retained/s06-r2-final-native-counts"
                    }),
                    &json!({"submission_calls":state.submission_calls,"committed_transactions":u64::from(state.corpus.archived_height()==4),"candidate_selected":state.candidate.is_some(),"charged_fee":u64::from(state.corpus.archived_height()==4)}),
                );
                let finished = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    state.driver.finish()
                }));
                assert!(
                    finished.is_ok() || std::thread::panicking(),
                    "R2 signer healthy finish failed"
                );
            } else if !std::thread::panicking() {
                state.driver.finish();
            }
        }
    }
}
#[test]
#[ignore = "one fresh exact recovered Derived payment and cold external-library review"]
fn supported_recovered_original() {
    assert!(selected() && r2_route().is_none());
    crate::wallet_w06_w10_s05b_native::journey::supported_derived_recovery();
}

#[test]
#[ignore = "one exact S06-R2 finite campaign; no automatic replacement"]
fn supported_recovered_original_r2() {
    assert!(r2_route().is_some() && !is_r3());
    crate::wallet_w06_w10_s05b_native::journey::supported_derived_recovery();
}

#[test]
#[ignore = "one exact S06-R3 finite campaign; no replacement fixture"]
fn supported_recovered_original_r3() {
    assert_eq!(
        r2_route().unwrap().root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R3.root
    );
    assert!(is_r3());
    crate::wallet_w06_w10_s05b_native::journey::supported_derived_recovery();
}

#[test]
#[ignore = "exact fresh S06-R4 fixture under the shared finite clock"]
fn supported_recovered_original_r4() {
    assert!(is_r4() && !is_r3());
    let route = r2_route().unwrap();
    assert!(
        cec_core::pndr_wallet_w06_s06_r2_binding::R4_ROUTES
            .iter()
            .any(|r| r.root == route.root)
    );
    crate::wallet_w06_w10_s05b_native::journey::supported_derived_recovery();
}

/// Execute one corrected caller against the already-held replacement fixture.
/// The original parent outcome stays FAIL; this selector reports only the real
/// delegated child result and never initializes custody, services or a signer.
#[test]
#[ignore = "exact held S06-R2 replacement, corrected caller and unchanged parent authority"]
fn supplementary_original_child() {
    let route = r2_route().expect("exact retained finite route required");
    assert_eq!(
        route.root,
        if is_r4() {
            assert!(
                cec_core::pndr_wallet_w06_s06_r2_binding::R4_ROUTES
                    .iter()
                    .any(|r| r.root == route.root)
            );
            route.root
        } else if is_r3() {
            cec_core::pndr_wallet_w06_s06_r2_binding::R3.root
        } else {
            cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT.root
        }
    );
    let root = Path::new(route.root);
    crate::protected_worker::require_tmpfs(root).unwrap();
    assert!(!root.join("a").exists() && !root.join("b").exists());
    assert!(
        !Path::new("/inputs/a").exists()
            && !Path::new("/inputs/b").exists()
            && !Path::new("/inputs/package").exists()
    );
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    assert!(action_is_open());
    let failed_phase = if is_review_followup() {
        std::env::var("CEC_W06_W10_S06_R2_SUPPLEMENT_FAILED_PHASE").unwrap()
    } else {
        "recover".to_owned()
    };
    assert!(matches!(
        failed_phase.as_str(),
        "outage" | "recover" | "cold" | "observe" | "continue" | "terminal" | "hold-original"
    ));
    let failed_attempt: u32 = if is_review_followup() {
        std::env::var("CEC_W06_W10_S06_R2_SUPPLEMENT_FAILED_ATTEMPT")
            .unwrap()
            .parse()
            .unwrap()
    } else {
        1
    };
    assert!(failed_attempt > 0);
    let event = root.join(format!(
        "control/failed-{failed_phase}-{failed_attempt}.json"
    ));
    let raw = crate::secret_store::read_private(&event, 4096).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&raw)),
        std::env::var("CEC_W06_W10_S06_R2_SUPPLEMENT_EVENT_SHA256").unwrap()
    );
    let value: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(value["schema"], "cec-wallet-s06-r2-child-failure-v1");
    assert_eq!(value["phase"], failed_phase);
    assert_eq!(value["attempt"], failed_attempt);
    assert_eq!(value["signer_retained"], true);
    let phase = std::env::var("CEC_W06_W10_S06_R2_SUPPLEMENT_PHASE").unwrap();
    assert!(matches!(
        phase.as_str(),
        "recover"
            | "cold"
            | "observe"
            | "continue"
            | "terminal"
            | "inspect-original"
            | "hold-original"
            | "accounting"
    ));
    let attempt: u32 = std::env::var("CEC_W06_W10_S06_R2_SUPPLEMENT_ATTEMPT")
        .unwrap()
        .parse()
        .unwrap();
    assert!(attempt > 0 && (phase != "recover" || attempt >= 2));
    if is_review_followup() {
        assert!(
            !matches!(phase.as_str(), "recover" | "cold"),
            "R3 supplement resumes the same original; RECOVER/FENCE/Confirm cannot repeat"
        );
        assert!(root.join("c/original-creation-boundary.json").is_file());
    }
    if matches!(phase.as_str(), "recover" | "cold") {
        assert!(
            !root.join("c/original-creation-boundary.json").exists(),
            "a technical recovery/cold creation phase cannot recreate an existing original"
        );
    }
    if phase == "cold" {
        assert!(remaining() >= Duration::from_secs(4200));
    }
    if phase == "hold-original" {
        assert!(
            remaining()
                >= Duration::from_secs(if is_r4() {
                    2700
                } else if is_review_followup() {
                    5100
                } else {
                    3000
                })
        );
    }
    if is_review_followup() && phase == "observe" {
        assert!(remaining() >= Duration::from_secs(if is_r4() { 2400 } else { 4800 }));
    }
    if phase == "continue" {
        // The retained runtime config caps proof at 300 seconds. Price the
        // prepared original: startup 300 + proof 300 + protection/finality 600
        // + measured cold tail 300. Remaining margin is additional; the
        // original separate 600-second cleanup reserve is untouched.
        assert!(
            remaining()
                >= Duration::from_secs(if is_r4() {
                    2100
                } else if is_review_followup() {
                    4200
                } else {
                    1500
                })
        );
    }
    if phase == "accounting" {
        assert!(is_r4() && remaining() >= r4_required_remaining("before_terminal_child"));
    }
    if phase == "terminal" {
        assert!(
            remaining()
                >= Duration::from_secs(if is_r4() {
                    600
                } else if is_review_followup() {
                    900
                } else {
                    300
                })
        );
    }
    let fixture = crate::wallet_w06_w10_s05b_native::recovered_fixture();
    assert_eq!(
        std::env::current_exe().unwrap(),
        fixture.roles["wallet_test"].path
    );
    let (_, healthy) =
        crate::wallet_w06_w10_s05b_native::source_denied_peer_attempt(&fixture, &phase, attempt);
    assert!(
        healthy,
        "corrected supplementary child failed; original parent is not a PASS"
    );
    let marker = if is_review_followup() {
        "CEC_S06_R3_SUPPLEMENT_CHILD_PASS"
    } else {
        "CEC_S06_R2_SUPPLEMENT_CHILD_PASS"
    };
    eprintln!("{marker} phase={phase} attempt={attempt} no_new_fixture=true");
}
