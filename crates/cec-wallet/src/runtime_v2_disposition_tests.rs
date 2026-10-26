//! Genuine retained-n4 current WalletV2 qualification.
//!
//! This cfg(test) child of wallet_v2 retains the original owner lease.
//! Child visibility is needed for the narrowly isolated contender builder. It
//! builds public counterexample proofs from a genuine selected owner witness
//! under ONE original writer lease. It never copies a seed, wallet, keyring,
//! head, signing history or decoded replay authority into a second wallet.
//!
//! The executable regression below uses the untouched `withheld` role. Both
//! independent ordinary winners obtain actual native admission/checkpoints.
//! The target original and its genuine child remain unsubmitted. Its decisive
//! assertion detects terminal completion/admission debt after EVERY original
//! REAL input has an independently replayed winner. Included winners consume
//! their padding too; this two-real original does NOT qualify unspent original
//! padding or dummy-only invalidation. Failures retain state and evidence.
//! M6 automatic Seal/Resolve, hidden/late ordinary, partial-survivor top-up and
//! other-driver Seal are explicitly NOT qualified by this single regression.
//! There is no implicit initializer, retry, reset, source wiring or mock crypto.
//! Individual native/proof calls are nonpreemptible here: the root must retain
//! its finite outer owned-process watchdog in addition to the phase deadline.
use super::*;
use crate::{
    cli::Config,
    current_wallet::CurrentWallet as Wallet,
    runtime_client::RuntimeClient,
    runtime_daemon::{RuntimeEnvironment, RuntimeOpenOptions},
    runtime_history::{self, HistoryConfig},
    wallet_store::{CurrentState, Metadata, OperationRecord},
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::{self, VerifiedIncremental},
    joint_head::{Context, OpenedJointHead},
    observer::VerifiedReplay,
};
use cec_api::{Request, http::post_blocking};
use cec_ledger::paged_state::{PagedLedger, PagedStateDescriptor};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    thread,
    time::{Duration, Instant},
};

const PLAN_ENV: &str = "CEC_LLWR_B1_V2_DISPOSITION_PLAN600";
const ORIGINAL: Id = [0xa1; 32];
const CHILD: Id = [0xa2; 32];
const NEXT: Id = [0xa3; 32];
const MAX_JSON: usize = 64 * 1024 * 1024;

fn need(ok: bool, code: &'static str) {
    assert!(ok, "{code}");
}
fn checked<T, E>(r: std::result::Result<T, E>, code: &'static str) -> T {
    match r {
        Ok(v) => v,
        Err(_) => panic!("{code}"),
    }
}
fn id(s: &str) -> Id {
    need(
        s.len() == 64
            && s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "V2_ID_CODEC",
    );
    checked(
        checked(hex::decode(s), "V2_ID_CODEC").try_into(),
        "V2_ID_CODEC",
    )
}
fn owner(path: &Path, directory: bool, exact600: bool) {
    let m = checked(fs::symlink_metadata(path), "V2_PATH_METADATA");
    need(
        path.is_absolute()
            && checked(path.canonicalize(), "V2_PATH_CANONICAL") == path
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0
            && (!exact600 || m.mode() & 0o777 == 0o600 && m.nlink() == 1)
            && if directory { m.is_dir() } else { m.is_file() },
        "V2_OWNER_PATH",
    );
}
fn read(path: &Path, max: usize, exact600: bool) -> Vec<u8> {
    owner(path, false, exact600);
    let mut f = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
        "V2_READ_OPEN",
    );
    let before = checked(f.metadata(), "V2_READ_METADATA");
    need(before.len() <= max as u64, "V2_READ_BOUND");
    let mut raw = Vec::new();
    checked(
        (&mut f).take(max as u64 + 1).read_to_end(&mut raw),
        "V2_READ_IO",
    );
    let after = checked(f.metadata(), "V2_READ_METADATA");
    let named = checked(fs::symlink_metadata(path), "V2_READ_METADATA");
    need(
        raw.len() as u64 == before.len()
            && (
                before.dev(),
                before.ino(),
                before.len(),
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec(),
            ) == (
                after.dev(),
                after.ino(),
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            )
            && (named.dev(), named.ino()) == (after.dev(), after.ino()),
        "V2_READ_CHANGED",
    );
    raw
}
fn new_dir(path: &Path) {
    owner(
        checked(path.parent().ok_or(()), "V2_DIRECTORY_PARENT"),
        true,
        false,
    );
    checked(
        fs::DirBuilder::new().mode(0o700).create(path),
        "V2_NEW_DIRECTORY",
    );
    checked(
        File::open(path.parent().unwrap()).and_then(|f| f.sync_all()),
        "V2_DIRECTORY_SYNC",
    );
}
fn write(path: &Path, raw: &[u8]) {
    owner(
        checked(path.parent().ok_or(()), "V2_OUTPUT_PARENT"),
        true,
        false,
    );
    let mut f = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
        "V2_OUTPUT_NEW",
    );
    checked(
        f.write_all(raw).and_then(|_| f.sync_all()),
        "V2_OUTPUT_SYNC",
    );
    checked(
        File::open(path.parent().unwrap()).and_then(|f| f.sync_all()),
        "V2_OUTPUT_DIRECTORY_SYNC",
    );
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    sha256: String,
}
fn pin(p: &Pin) {
    // Source normally0644; immutable executable roles normally0500. Public
    // reads are allowed, foreign writes and symlink input are refused.
    let named = checked(fs::symlink_metadata(&p.path), "V2_PIN_METADATA");
    need(
        p.path.is_absolute()
            && checked(p.path.canonicalize(), "V2_PIN_CANONICAL") == p.path
            && named.is_file()
            && named.uid() == unsafe { libc::geteuid() }
            && named.mode() & 0o022 == 0,
        "V2_PIN_OWNER_PATH",
    );
    let mut f = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&p.path),
        "V2_PIN_OPEN",
    );
    let m = checked(f.metadata(), "V2_PIN_METADATA");
    need(m.len() <= 1024 * 1024 * 1024, "V2_PIN_BOUND");
    let mut h = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = [0u8; 65536];
    loop {
        let n = checked(f.read(&mut buffer), "V2_PIN_IO");
        if n == 0 {
            break;
        }
        bytes = checked(
            bytes.checked_add(n as u64).ok_or(()),
            "V2_PIN_BYTE_OVERFLOW",
        );
        need(bytes <= m.len(), "V2_PIN_GREW_DURING_READ");
        h.update(&buffer[..n]);
    }
    let after = checked(f.metadata(), "V2_PIN_METADATA");
    let named = checked(fs::symlink_metadata(&p.path), "V2_PIN_METADATA");
    need(
        bytes == m.len()
            && Id::from(h.finalize()) == id(&p.sha256)
            && (
                m.dev(),
                m.ino(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            ) == (
                after.dev(),
                after.ino(),
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            )
            && (named.dev(), named.ino()) == (after.dev(), after.ino()),
        "V2_PIN_CHANGED",
    );
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Oracle {
    address: SocketAddr,
    cache: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    continuation_label: String,
    continuation_receipt: Pin,
    run_directory: PathBuf,
    original_manifest: Pin,
    generated_public: Pin,
    source_repository: PathBuf,
    source_files: Vec<Pin>,
    test_binary: Pin,
    sender_config: Pin,
    recipient_config: Pin,
    native_observer: Pin,
    engine_genesis: Pin,
    crypto_profile: Pin,
    crypto_lock: Pin,
    verification_key: Pin,
    cargo_lock: Pin,
    public_directory: PathBuf,
    evidence_directory: PathBuf,
    socket_parent: PathBuf,
    original_sender_head_sha256: String,
    original_recipient_head_sha256: String,
    initial_height: u64,
    initial_native_tip_sha256: String,
    initial_state_hash_hex: String,
    genesis_hash_hex: String,
    network_id_hex: String,
    deadline_seconds: u64,
    oracles: Vec<Oracle>,
    expected_monetary_effects: u64,
    expected_fee_atomic: u64,
    #[serde(default = "withheld_role", rename = "role")]
    sender_role: String,
    #[serde(default)]
    phase_directory: Option<PathBuf>,
}
fn withheld_role() -> String {
    "withheld".into()
}
impl Plan {
    fn load() -> Self {
        Self::load_for("withheld")
    }
    fn load_for(role: &str) -> Self {
        let path = PathBuf::from(checked(
            std::env::var_os(PLAN_ENV).ok_or(()),
            "V2_PLAN600_REQUIRED",
        ));
        let p: Self = checked(
            serde_json::from_slice(&read(&path, 65536, true)),
            "V2_PLAN_CODEC",
        );
        need(
            matches!(role, "withheld" | "hidden" | "continuation" | "extension")
                && p.sender_role == role
                && p.schema == format!("cec-llwr-retained-b1-n4-v2-{role}-plan-v2")
                && p.expected_monetary_effects == (if role == "withheld" { 5 } else { 3 })
                && p.expected_fee_atomic == p.expected_monetary_effects
                && (1..=1920).contains(&p.initial_height)
                && (60..=1800).contains(&p.deadline_seconds)
                && p.continuation_label.starts_with("B1-N4-")
                && p.continuation_label.len() <= 128
                && p.continuation_label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                && p.oracles.len() == 4,
            "V2_PLAN_SCOPE",
        );
        owner(&p.run_directory, true, false);
        owner(&p.socket_parent, true, false);
        need(
            p.evidence_directory == p.run_directory.join(format!("llwr-v2-{role}-v1"))
                && p.public_directory.starts_with(p.sender_wallet()),
            "V2_OUTPUT_SCOPE",
        );
        let required = [
            "crates/cec-wallet/src/runtime_v2_disposition_tests.rs",
            "crates/cec-wallet/src/lib.rs",
            "crates/cec-wallet/src/wallet_v2.rs",
            "crates/cec-wallet/src/wallet_store.rs",
            "crates/cec-wallet/src/indexed_store.rs",
            "crates/cec-wallet/src/current_wallet.rs",
            "crates/cec-wallet/src/pndr_import_history.rs",
            "crates/cec-wallet/src/runtime_daemon.rs",
            "crates/cec-wallet/src/runtime_actor.rs",
            "crates/cec-wallet/src/runtime_backend.rs",
            "crates/cec-wallet/src/runtime_history.rs",
            "crates/cec-wallet/src/runtime_client.rs",
            "crates/cec-wallet/src/runtime_ipc.rs",
            "crates/cec-abci/src/incremental.rs",
            "crates/cec-abci/src/joint_head.rs",
            "crates/cec-abci/src/observer.rs",
            "crates/cec-abci/src/native.rs",
            "crates/cec-ledger/src/lib.rs",
            "crates/cec-ledger/src/state_view.rs",
            "crates/cec-ledger/src/paged_state.rs",
            "tools/engine-observer/main.go",
        ];
        let mut expected: BTreeSet<_> = required
            .iter()
            .map(|r| p.source_repository.join(r))
            .collect();
        if role != "withheld" {
            expected.insert(
                p.source_repository
                    .join("crates/cec-wallet/src/runtime_v2_additional_tests.rs"),
            );
        }
        need(
            p.source_files.len() == expected.len()
                && p.source_files
                    .iter()
                    .map(|f| f.path.clone())
                    .collect::<BTreeSet<_>>()
                    == expected,
            "V2_SOURCE_PIN_SET",
        );
        for f in p.source_files.iter().chain([
            &p.continuation_receipt,
            &p.original_manifest,
            &p.generated_public,
            &p.test_binary,
            &p.sender_config,
            &p.recipient_config,
            &p.native_observer,
            &p.engine_genesis,
            &p.crypto_profile,
            &p.crypto_lock,
            &p.verification_key,
            &p.cargo_lock,
        ]) {
            pin(f);
        }
        need(
            checked(std::env::current_exe(), "V2_EXECUTABLE") == p.test_binary.path,
            "V2_EXECUTABLE_PIN",
        );
        need(
            p.original_manifest.path == p.run_directory.join("manifest.json")
                && p.generated_public.path == p.run_directory.join("generated-public.json"),
            "V2_ORIGINAL_RUN_PINS",
        );
        let receipt: Value = checked(
            serde_json::from_slice(&read(&p.continuation_receipt.path, 65536, true)),
            "V2_CONTINUATION_RECEIPT",
        );
        need(
            receipt["status"] == "LAUNCH_RECORDED"
                && receipt["no_initializer"] == true
                && receipt["continuation_label"] == p.continuation_label
                && receipt["run_directory"] == p.run_directory.to_string_lossy().as_ref(),
            "V2_PROSPECTIVE_CHARGE_REQUIRED",
        );
        let addresses: BTreeSet<_> = p.oracles.iter().map(|o| o.address).collect();
        let caches: BTreeSet<_> = p.oracles.iter().map(|o| o.cache.clone()).collect();
        need(addresses.len() == 4 && caches.len() == 4, "V2_ORACLE_SET");
        for o in &p.oracles {
            need(
                o.address.ip().is_loopback()
                    && o.address.port() != 0
                    && o.cache.starts_with(&p.run_directory),
                "V2_ORACLE_SCOPE",
            );
            owner(&o.cache, true, false);
        }
        let manifest: Value = checked(
            serde_json::from_slice(&read(&p.original_manifest.path, 1024 * 1024, false)),
            "V2_MANIFEST_CODEC",
        );
        let rows = checked(
            manifest["validators"].as_array().ok_or(()),
            "V2_MANIFEST_ROSTER",
        );
        let declared: BTreeSet<SocketAddr> = rows
            .iter()
            .map(|v| {
                checked(
                    checked(v["api_address"].as_str().ok_or(()), "V2_MANIFEST_API").parse(),
                    "V2_MANIFEST_API",
                )
            })
            .collect();
        need(
            rows.len() == 4 && declared == addresses,
            "V2_NATIVE_ORIGINAL_ROSTER",
        );
        for h in [
            &p.original_sender_head_sha256,
            &p.original_recipient_head_sha256,
            &p.initial_native_tip_sha256,
            &p.initial_state_hash_hex,
            &p.genesis_hash_hex,
            &p.network_id_hex,
        ] {
            let _ = id(h);
        }
        let c = p.config(false);
        let r = p.config(true);
        for (c, wallet, keyring) in [
            (&c, p.sender_wallet(), p.sender_keyring()),
            (&r, p.recipient_wallet(), p.recipient_keyring()),
        ] {
            need(
                c.wallet_dir == wallet
                    && c.keyring_dir == keyring
                    && c.history_cache.starts_with(&p.run_directory)
                    && addresses.contains(&c.api_address)
                    && c.native_observer == p.native_observer.path
                    && c.engine_genesis_file == p.engine_genesis.path
                    && c.expected_engine_sha256 == p.engine_genesis.sha256
                    && c.crypto_profile == p.crypto_profile.path
                    && c.crypto_lock == p.crypto_lock.path
                    && c.verification_key == p.verification_key.path
                    && c.cargo_lock == p.cargo_lock.path,
                "V2_CONFIG_CONTEXT_PINS",
            );
        }
        need(
            c.public_pages_v2.as_ref() == Some(&p.public_directory),
            "V2_SELECTED_PUBLIC_DIRECTORY",
        );
        if role != "withheld" {
            let bridge = checked(
                p.phase_directory.as_ref().ok_or(()),
                "V2_PHASE_BRIDGE_REQUIRED",
            );
            need(
                *bridge == p.run_directory.join(format!("llwr-v2-{role}-bridge-v1")),
                "V2_PHASE_BRIDGE_SCOPE",
            );
            owner(bridge, true, false);
        }
        p
    }
    fn sender_wallet(&self) -> PathBuf {
        self.run_directory.join("wallets").join(&self.sender_role)
    }
    fn sender_keyring(&self) -> PathBuf {
        self.run_directory.join("keyrings").join(&self.sender_role)
    }
    fn recipient_wallet(&self) -> PathBuf {
        self.run_directory
            .join("wallets")
            .join(format!("{}-recipient", self.sender_role))
    }
    fn recipient_keyring(&self) -> PathBuf {
        self.run_directory
            .join("keyrings")
            .join(format!("{}-recipient", self.sender_role))
    }
    fn config(&self, recipient: bool) -> Config {
        checked(
            Config::read(if recipient {
                &self.recipient_config.path
            } else {
                &self.sender_config.path
            }),
            "V2_CONFIG_CODEC",
        )
    }
    fn wallet(&self, g: &ApplicationGenesis) -> (WalletV2, VerifiedIncremental) {
        let wallet = checked(
            read(&self.sender_keyring().join("llwr-wallet-id"), 32, true).try_into(),
            "V2_WALLET_ID",
        );
        let root = self.sender_wallet().join("indexed-objects-v2");
        let head = checked(
            OpenedJointHead::open(
                &self.sender_keyring(),
                &root.join("objects"),
                Context {
                    network: g.ledger().context().network,
                    config: g.ledger().context().config,
                    profile: g.ledger().context().profile,
                    genesis: g.ledger().genesis_hash(),
                },
                wallet,
            ),
            "V2_REAL_SOLE_WRITER",
        );
        let store = checked(
            WalletStore::open_joint(&root, head),
            "V2_PRIVATE_ROOTED_OPEN",
        );
        let view = checked(
            VerifiedIncremental::restore(
                g,
                checked(store.joint_head(), "V2_PROTECTED_HEAD"),
                &self.public_directory,
            ),
            "V2_PROTECTED_RESTORE",
        );
        (WalletV2::from_store(store), view)
    }
    fn event(&self, phase: &str, value: Value) {
        write(
            &self.evidence_directory.join(format!("{phase}.json")),
            &checked(serde_json::to_vec(&value), "V2_EVENT_CODEC"),
        );
    }
    fn recheck_inputs(&self) {
        for f in self.source_files.iter().chain([
            &self.continuation_receipt,
            &self.original_manifest,
            &self.generated_public,
            &self.test_binary,
            &self.sender_config,
            &self.recipient_config,
            &self.native_observer,
            &self.engine_genesis,
            &self.crypto_profile,
            &self.crypto_lock,
            &self.verification_key,
            &self.cargo_lock,
        ]) {
            pin(f);
        }
    }
}

// Additional child-module inclusion is intentionally deferred until the new
// additional source freezes; root owns final wiring/artifact qualification.
fn control(deadline: Instant) {
    need(Instant::now() < deadline, "V2_FINITE_SCENARIO_DEADLINE");
}
fn api(c: &Config, request: &Request, deadline: Instant) -> Value {
    control(deadline);
    let r = checked(
        post_blocking(
            c.api_address,
            request,
            MAX_JSON,
            Duration::from_secs(30).min(deadline.saturating_duration_since(Instant::now())),
        ),
        "V2_NATIVE_RPC",
    );
    control(deadline);
    checked(r.into_result(), "V2_NATIVE_REPORTED_REFUSAL")
}
fn require_retained_current_heads(p: &Plan) {
    for keyring in [p.sender_keyring(), p.recipient_keyring()] {
        need(
            read(&keyring.join("current-head"), 4096, true)
                .starts_with(b"CEC-WALLET-JOINT-HEAD-v2\n"),
            "V2_RETAINED_CURRENT_HEAD_REQUIRED_NO_CONVERSION",
        );
    }
}
fn head(p: &Plan) -> Id {
    Sha256::digest(read(&p.sender_keyring().join("current-head"), 4096, true)).into()
}
fn metadata(p: &Plan, g: &ApplicationGenesis) -> Metadata {
    let (mut w, v) = p.wallet(g);
    drop(v);
    checked(w.store.metadata(), "V2_PRIVATE_METADATA").clone()
}
fn bytes(w: &mut WalletV2, op: &OperationRecord) -> Vec<u8> {
    let mut b = Vec::new();
    checked(w.store.stream_blob(&op.bytes, &mut b), "V2_IMMUTABLE_BYTES");
    b
}

/// Test-only adversarial payment DATA, never a ProofResult/CheckedProof or
/// serialized VerifiedReplay. The original Store remains the only writable
/// owner. Honest native validators must validate these proofs and enumerate
/// their own retained receipt histories; this test does not sign a Report.
fn disjoint_contenders(
    w: &mut WalletV2,
    view: &mut VerifiedIncremental,
    selected: &SelectedIntent,
    g: &ApplicationGenesis,
    deadline: Instant,
    expected_values: [u64; 2],
    receiver_override: Option<[u8; 43]>,
) -> Vec<(Id, Vec<u8>, Id)> {
    need(
        selected.inputs.len() == 2
            && selected.request.inputs.len() == 2
            && selected.request.original.is_none()
            && selected.request.amount + 1 == expected_values.iter().sum::<u64>()
            && selected.request.change == 0,
        "V2_TWO_ORIGINAL_REAL_INPUTS",
    );
    let before = checked(
        w.store.generation().checked_add(0).ok_or(()),
        "V2_GENERATION",
    );
    let anchor = checked(
        Option::<Anchor>::from(Anchor::from_bytes(selected.request.anchor)).ok_or(()),
        "V2_GENUINE_ANCHOR",
    );
    let raw = receiver_override.unwrap_or_else(|| {
        checked(
            selected.request.receiver.as_slice().try_into(),
            "V2_RECEIVER",
        )
    });
    let receiver = checked(
        Option::<cec_crypto::Address>::from(cec_crypto::Address::from_raw_address_bytes(&raw))
            .ok_or(()),
        "V2_RECEIVER",
    );
    let mut values = BTreeSet::new();
    let mut result = Vec::new();
    let mut scopes = BTreeSet::new();
    for (input, real) in selected.inputs.iter().zip(&selected.request.inputs) {
        control(deadline);
        values.insert(input.note.value().inner());
        let payment = checked(
            g.crypto().build_payment(
                &selected.context,
                std::slice::from_ref(input),
                &[PaymentOutput::new(
                    receiver.clone(),
                    input.note.value().inner() - 1,
                )],
                anchor,
            ),
            "V2_GENUINE_CONTENDER_PROOF",
        );
        control(deadline);
        let verified = checked(
            verify_payment(&g.crypto(), view, &selected.context, &payment),
            "V2_CONTENDER_NATIVE_RECHECK",
        );
        need(
            verified.kind() == PaymentKind::Ordinary && verified.nullifiers().contains(real),
            "V2_CONTENDER_REAL_BINDING",
        );
        for nf in verified.nullifiers() {
            need(scopes.insert(*nf), "V2_DISJOINT_CONTENDER_SCOPES");
        }
        let dummy = *checked(
            verified
                .nullifiers()
                .iter()
                .find(|nf| **nf != *real)
                .ok_or(()),
            "V2_CONTENDER_PADDING",
        );
        result.push((*verified.tx_id(), payment, dummy));
    }
    need(
        values == BTreeSet::from(expected_values) && w.store.generation() == before,
        "V2_SINGLE_OWNER_PROOF_ONLY_NO_COMMIT",
    );
    result
}
fn publish(
    p: &Plan,
    g: &ApplicationGenesis,
    w: WalletV2,
    selected: SelectedIntent,
    deadline: Instant,
) -> Submission {
    let mut w = w;
    let proof = match checked(
        w.reserve_selected(selected),
        "V2_DURABLE_RESERVATION_BEFORE_PROOF",
    ) {
        ReservedSend::Proof(v) => v,
        _ => panic!("V2_NEW_PROOF_REQUIRED"),
    };
    control(deadline);
    let proof = checked(proof.prove(&g.crypto()), "V2_NATIVE_PROOF");
    control(deadline);
    drop(w);
    let (mut w, mut view) = p.wallet(g);
    let proof = checked(
        w.check_proof(&g.crypto(), &mut view, proof),
        "V2_REAL_PROOF_RECHECK",
    );
    drop(view);
    checked(w.publish_checked(proof), "V2_DURABLE_EXACT_OUTBOX")
}
fn scan(p: &Plan, g: &ApplicationGenesis, deadline: Instant) -> u64 {
    let c = p.config(false);
    let (mut w, view) = p.wallet(g);
    let from = view.height();
    drop(view);
    let download = match runtime_history::download_suffix(
        &HistoryConfig {
            private_network: None,
            address: c.api_address,
            cache: c.history_cache.clone(),
            request_timeout: Duration::from_secs(30),
        },
        from,
        128,
        Arc::new(AtomicBool::new(false)),
        deadline,
    ) {
        Ok(v) => v,
        Err(_) => panic!("V2_REAL_SIGNED_DOWNLOAD"),
    };
    need(
        download.target_height > from && download.target_height <= p.initial_height + 128,
        "V2_BOUNDED_CHANGED_SUFFIX_REQUIRED",
    );
    let complete = checked(
        incremental::replay_suffix(
            g,
            checked(w.store.joint_head(), "V2_REAL_HEAD"),
            &p.public_directory,
            &p.native_observer.path,
            &p.engine_genesis.path,
            &c.history_cache,
            download.target_height,
        ),
        "V2_GENUINE_NATIVE_COMPLETED_SUFFIX",
    );
    control(deadline);
    let mut pending = checked(
        w.begin_runtime_scan(complete),
        "V2_COHERENT_PRIVATE_SCAN_START",
    );
    let mut pages = 0;
    loop {
        control(deadline);
        pages += 1;
        need(pages <= 4096, "V2_FINITE_SCAN_PAGE_BOUND");
        if checked(
            w.scan_runtime_chunk(&g.crypto(), &mut pending, 1),
            "V2_ACTUAL_CHANGED_SCAN",
        ) {
            break;
        }
    }
    let view = checked(
        w.commit_runtime_replay(pending, g, &p.public_directory),
        "V2_ATOMIC_PUBLIC_PRIVATE_SCAN_SELECT",
    );
    need(
        view.height() == download.target_height,
        "V2_SELECTED_NATIVE_TARGET",
    );
    download.target_height
}

/// Advance an existing protected current wallet using its exact signed cache.
/// No setup, initializer, copied private state, or admission fallback is allowed.
fn advance_retained_current(
    configuration: &Path,
    g: &ApplicationGenesis,
    height: u64,
    deadline: Instant,
) {
    let config = checked(Config::read(configuration), "V2_CURRENT_CONFIG");
    let history = checked(
        VerifiedReplay::replay(
            g,
            &config.native_observer,
            &config.engine_genesis_file,
            &config.history_cache,
            height,
        ),
        "V2_CURRENT_NATIVE_SIGNED_PREFIX",
    );
    control(deadline);
    let mut wallet = checked(Wallet::open(configuration), "V2_CURRENT_PROTECTED_OWNER");
    checked(
        wallet.scan(&g.crypto(), &history),
        "V2_CURRENT_SUFFIX_ACTIVATION",
    );
    control(deadline);
}

fn compare(p: &Plan, g: &ApplicationGenesis, height: u64, deadline: Instant) -> VerifiedReplay {
    let c = p.config(false);
    let full = checked(
        VerifiedReplay::replay(
            g,
            &p.native_observer.path,
            &p.engine_genesis.path,
            &c.history_cache,
            height,
        ),
        "V2_CURRENT_FULL_MEMORY_ORACLE",
    );
    control(deadline);
    let l = full.ledger();
    let (mut w, mut v) = p.wallet(g);
    need(
        v.height() == l.height()
            && v.state_hash() == l.state_hash()
            && v.root() == l.root()
            && v.tree_size() == l.tree_size()
            && v.context() == l.context()
            && v.genesis_hash() == l.genesis_hash(),
        "V2_MEMORY_PAGED_SELECTED_MISMATCH",
    );
    for (nf, tx) in l.spends() {
        need(
            checked(v.spend(nf), "V2_SPEND_QUERY") == Some(*tx),
            "V2_SPEND_MISMATCH",
        );
    }
    for (tx, position) in l.applied() {
        need(
            checked(v.applied(tx), "V2_APPLIED_QUERY") == Some(*position),
            "V2_APPLIED_MISMATCH",
        );
    }
    for (i, cm) in l.commitments().iter().enumerate() {
        need(
            checked(v.commitment(i as u64), "V2_COMMITMENT_QUERY") == *cm,
            "V2_COMMITMENT_MISMATCH",
        );
        let a = checked(v.witness(i as u64), "V2_PAGED_WITNESS");
        let b = checked(l.tree().witness(i as u64), "V2_MEMORY_WITNESS");
        need(
            a.position() == b.position() && a.auth_path() == b.auth_path(),
            "V2_WITNESS_MISMATCH",
        );
    }
    for (nf, seal) in l.sealed_nullifiers() {
        need(
            checked(v.sealed_by(nf), "V2_SEALED_QUERY") == Some(*seal),
            "V2_SEALED_MISMATCH",
        );
    }
    for (sid, s) in l.recovery_seals() {
        let a = checked(
            checked(v.seal(sid), "V2_SEAL_QUERY").ok_or(()),
            "V2_SEAL_MISSING",
        );
        need(
            a.payment == s.payment
                && a.scope == s.scope
                && a.recovery_id == s.recovery_id
                && a.first_height == s.first_height
                && a.resolve_applied == s.resolve_applied
                && a.disposition == s.disposition
                && a.selected == s.selected,
            "V2_SEAL_MISMATCH",
        );
    }
    for (control_id, pos) in l.recovery_controls() {
        need(
            checked(v.control_position(control_id), "V2_CONTROL_QUERY") == Some(*pos),
            "V2_CONTROL_MISMATCH",
        );
    }
    let mut descriptor = None;
    for (_, raw) in checked(
        checked(w.store.joint_head(), "V2_PROTECTED_HEAD").selected_backup_objects(),
        "V2_SELECTED_DESCRIPTOR_OBJECTS",
    ) {
        if let Ok(d) = PagedStateDescriptor::decode(&raw) {
            need(descriptor.is_none(), "V2_DUPLICATE_DESCRIPTOR");
            descriptor = Some(d);
        }
    }
    let d = checked(descriptor.ok_or(()), "V2_DESCRIPTOR_REQUIRED");
    let mut data = checked(
        PagedLedger::open(&p.public_directory, l.descriptor().bytes(), &d),
        "V2_DATA_ORACLE_ONLY",
    );
    for (i, root) in l.accepted_roots().iter().enumerate() {
        need(
            checked(data.root_at(i as u64), "V2_ORDERED_ROOT_QUERY") == *root
                && checked(v.accepted_root(root), "V2_ACCEPTED_ROOT_QUERY"),
            "V2_HISTORICAL_ROOT_MISMATCH",
        );
    }
    for block in full.blocks() {
        need(
            checked(v.state_hash_at(block.height), "V2_BLOCK_HASH_QUERY") == block.state_hash,
            "V2_BLOCK_EVIDENCE_MISMATCH",
        );
    }
    let counts = d
        .index_roots()
        .iter()
        .map(|r| r.count())
        .collect::<Vec<_>>();
    let unique: BTreeSet<_> = l.accepted_roots().iter().copied().collect();
    let unresolved = l
        .recovery_seals()
        .iter()
        .filter(|(_, s)| !s.resolve_applied)
        .count() as u64;
    need(
        counts
            == vec![
                l.spends().len() as u64,
                l.applied().len() as u64,
                l.sealed_nullifiers().len() as u64,
                l.recovery_seals().len() as u64,
                l.recovery_controls().len() as u64,
                unique.len() as u64,
                l.tree_size(),
                l.accepted_roots().len() as u64,
                l.committed_payments().len() as u64,
                l.recovery_seals().len() as u64,
                unresolved * 2,
                unresolved,
            ]
            && d.recovery_digest() == l.recovery_state_digest(),
        "V2_COMPLETE_INDEX_COUNTS_DIGEST",
    );
    let encoded: Value = checked(
        serde_json::from_slice(&checked(d.encode(), "V2_DESCRIPTOR_CODEC")),
        "V2_DESCRIPTOR_CODEC",
    );
    need(
        encoded["issued"] == l.issued().to_string()
            && encoded["fees"] == l.collected_fees().to_string(),
        "V2_SUPPLY_FEE_MISMATCH",
    );
    let m = checked(w.store.metadata(), "V2_SELECTED_METADATA");
    need(
        m.private_floor == m.observed_floor
            && m.private_floor
                .as_ref()
                .is_some_and(|f| f.height == height && f.state_hash == l.state_hash())
            && !m.seed_only_guard
            && !m.contradiction_guard
            && m.public_scan_count == l.committed_payments().len() as u64,
        "V2_MIXED_PRIVATE_PUBLIC_PREFIX",
    );
    checked(w.store.audit(), "V2_COMPLETE_PRIVATE_AUDIT");
    drop(v);
    drop(w);
    full
}

/// This must fail until the genuine terminal-conflict production transition is
/// integrated: current pre-fix stage_conflict leaves ordinary_open/locks/active
/// debt when external winners consume every real input without included child.
#[test]
#[ignore = "root-only prospectively charged retained B1 n4; genuine native/proof/IO; untouched withheld role; no initializer; currently detects confirmed terminal debt"]
fn retained_withheld_disjoint_native_winners_retire_all_real_episode_without_refund() {
    let p = Plan::load();
    let deadline = Instant::now() + Duration::from_secs(p.deadline_seconds);
    need(
        head(&p) == id(&p.original_sender_head_sha256)
            && Id::from(Sha256::digest(read(
                &p.recipient_keyring().join("current-head"),
                4096,
                true,
            ))) == id(&p.original_recipient_head_sha256),
        "V2_ORIGINAL_HEAD_NO_RESET",
    );
    require_retained_current_heads(&p);
    new_dir(&p.evidence_directory);
    let mut recipient = checked(
        Wallet::open(&p.recipient_config.path),
        "V2_ORIGINAL_RECIPIENT_LEASE",
    );
    need(
        {
            let metadata = checked(recipient.wallet.store.metadata(), "V2_RECIPIENT_METADATA");
            !metadata.seed_only_guard && metadata.operation_count == 0
        },
        "V2_UNTOUCHED_RECIPIENT",
    );
    let address = checked(recipient.receiver(), "V2_REAL_RECIPIENT_RECEIVER");
    drop(recipient);
    let mut sender = checked(
        Wallet::open(&p.sender_config.path),
        "V2_ORIGINAL_SENDER_LEASE",
    );
    need(
        sender.view.height() == p.initial_height,
        "V2_RETAINED_CURRENT_PREFIX_REQUIRED",
    );
    need(
        {
            let metadata = checked(sender.wallet.store.metadata(), "V2_SENDER_METADATA");
            !metadata.seed_only_guard && metadata.operation_count == 0
        },
        "V2_UNTOUCHED_SENDER",
    );
    drop(sender);
    let c = p.config(false);
    let g = Arc::new(checked(
        c.bootstrap_with_cancel(Arc::new(AtomicBool::new(false)), deadline),
        "V2_CURRENT_PINNED_NATIVE_GENESIS",
    ));
    need(
        g.ledger().descriptor().recovery_v2_enabled()
            && g.ledger().payment_context().fee == 1
            && g.ledger().genesis_hash() == id(&p.genesis_hash_hex)
            && g.ledger().context().network == id(&p.network_id_hex),
        "V2_NATIVE_CONTEXT",
    );
    let environment = checked(
        RuntimeEnvironment::load_until(&p.sender_config.path, deadline),
        "V2_ACTUAL_RUNTIME_ENVIRONMENT",
    );
    let sockets = p
        .socket_parent
        .join(format!("llwr-v2-{}", std::process::id()));
    new_dir(&sockets);
    need(sockets.as_os_str().len() + 13 < 104, "V2_SOCKET_PATH_BOUND");
    let clients = sockets.join("client");
    new_dir(&clients);
    let socket = sockets.join("runtime.sock");
    let daemon = checked(
        environment.start_until(
            &p.sender_config.path,
            &socket,
            RuntimeOpenOptions::default(),
            deadline,
        ),
        "V2_ACTUAL_CURRENT_OWNER_ADMISSION",
    );
    let client = checked(
        RuntimeClient::open(&socket, &clients),
        "V2_ACTUAL_IPC_CLIENT",
    );
    let status = checked(client.status_details(), "V2_ACTUAL_RUNTIME_STATUS");
    need(
        status.verified_height == p.initial_height
            && status.private_scan_height == p.initial_height
            && !status.policy_enabled
            && !status.seed_only_guard
            && !status.contradiction_guard,
        "V2_RUNTIME_INITIAL_GUARDS",
    );
    checked(daemon.shutdown(), "V2_ACTUAL_ACTOR_STOP");
    drop(client);
    let initial = compare(&p, &g, p.initial_height, deadline);
    need(
        initial.native_tip() == id(&p.initial_native_tip_sha256)
            && initial.ledger().state_hash() == id(&p.initial_state_hash_hex),
        "V2_INITIAL_SIGNED_BINDING",
    );
    let initial_collected_fees = initial.ledger().collected_fees();
    let initial_issued = initial.ledger().issued();
    drop(initial);
    let (mut w, v) = p.wallet(&g);
    drop(v);
    checked(
        w.store.configure_small_admission_for_test(),
        "V2_SMALL_REAL_ADMISSION",
    );
    drop(w);
    let (mut w, v) = p.wallet(&g);
    drop(v);
    let self_address = checked(w.receiver(), "V2_DURABLE_SELF_RETURN_RECEIVER");
    drop(w);
    let self_receiver = checked(
        PaymentRequest::from_address(&self_address, &g.ledger().context().network, 1),
        "V2_SELF_RETURN_ADDRESS",
    )
    .receiver
    .to_raw_address_bytes();
    let before = metadata(&p, &g);
    let (mut w, mut v) = p.wallet(&g);
    let request = checked(
        PaymentRequest::from_address(&address, &v.context().network, 99),
        "V2_ORIGINAL_REQUEST",
    );
    let selected = checked(
        w.select_payment(&mut v, ORIGINAL, &request),
        "V2_ORIGINAL_OWNED_SELECTION",
    );
    let real = selected.request.inputs.clone();
    let contenders = disjoint_contenders(
        &mut w,
        &mut v,
        &selected,
        &g,
        deadline,
        [60, 40],
        Some(self_receiver),
    );
    drop(v);
    let original = publish(&p, &g, w, selected, deadline);
    let (mut w, mut v) = p.wallet(&g);
    checked(
        w.ensure_recovery_budget(&g.crypto(), &mut v, *original.tx_id(), 1),
        "V2_DURABLE_CHILD_BACKING",
    );
    drop(v);
    drop(w);
    let (mut w, mut v) = p.wallet(&g);
    let selected = checked(
        w.select_recovery(&g.crypto(), &mut v, CHILD, *original.tx_id()),
        "V2_GENUINE_CHILD_SELECTION",
    );
    drop(v);
    let child = publish(&p, &g, w, selected, deadline);
    let (mut w, mut v) = p.wallet(&g);
    need(
        checked(v.applied(original.tx_id()), "V2_ORIGINAL_PUBLIC_ABSENCE").is_none()
            && checked(v.applied(child.tx_id()), "V2_CHILD_PUBLIC_ABSENCE").is_none(),
        "V2_UNSUBMITTED_SCOPE",
    );
    for nf in &real {
        need(
            checked(v.spend(nf), "V2_INITIAL_REAL_UNSPENT").is_none()
                && checked(v.sealed_by(nf), "V2_INITIAL_REAL_UNSEALED").is_none(),
            "V2_PRISTINE_REAL_SCOPE",
        );
        let lock = checked(
            checked(w.store.lock_data(nf), "V2_REAL_PARENT_CHILD_LOCK").ok_or(()),
            "V2_REAL_LOCK_MISSING",
        );
        need(
            lock.original == *original.tx_id() && lock.current_child == Some(*child.tx_id()),
            "V2_REAL_LOCK_LINEAGE",
        );
    }
    drop(v);
    drop(w);
    let authorized = metadata(&p, &g);
    need(
        authorized.active_ordinary == 1
            && authorized.active_recovery == 1
            && authorized.intent_count == before.intent_count + 2
            && authorized.operation_count == before.operation_count + 2,
        "V2_EXACT_AUTHORIZED_COUNTS",
    );
    p.event("00-authorized",json!({"original_tx_id_hex":hex::encode(original.tx_id()),"child_tx_id_hex":hex::encode(child.tx_id()),"contender_ids":contenders.iter().map(|(id,_,_)|hex::encode(id)).collect::<Vec<_>>(),"candidate_bytes_retained":true,"private_clones":0,"original_and_child_dispatched":false}));
    for (i, (tx, payment, _)) in contenders.iter().enumerate() {
        write(
            &p.evidence_directory.join(format!("contender-{i}.payment")),
            payment,
        );
        let admission = api(
            &c,
            &Request::SubmitPayment {
                payment_b64: cec_api::encode(payment),
            },
            deadline,
        );
        need(
            admission["tx_id_hex"].as_str() == Some(hex::encode(tx).as_str()),
            "V2_ACTUAL_CONTENDER_ADMISSION_ID",
        );
        p.event(
            &format!("01-admission-{i}"),
            json!({"api_response":admission,"monetary_authority":false}),
        );
    }
    for (tx, _, _) in &contenders {
        let mut polls = 0;
        loop {
            control(deadline);
            polls += 1;
            need(polls <= 300, "V2_FINITE_NATIVE_OBSERVATION");
            let hint = api(
                &c,
                &Request::GetPaymentStatus {
                    tx_id_hex: hex::encode(tx),
                },
                deadline,
            );
            if hint["status"] == "CHECKPOINTED" {
                break;
            }
            thread::sleep(
                Duration::from_millis(1000).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    }
    let target = scan(&p, &g, deadline);
    let full = compare(&p, &g, target, deadline);
    let ledger = full.ledger();
    need(
        ledger.applied().get(original.tx_id()).is_none()
            && ledger.applied().get(child.tx_id()).is_none()
            && ledger.collected_fees() == initial_collected_fees + 2
            && ledger.issued() == initial_issued,
        "V2_NATIVE_DISTINCT_EFFECTS_FEES",
    );
    for ((tx, _, dummy), nf) in contenders.iter().zip(&real) {
        need(
            ledger.applied().contains_key(tx)
                && ledger.spends().get(nf) == Some(tx)
                && ledger.spends().get(dummy) == Some(tx),
            "V2_REAL_TERMINAL_AND_INCLUDED_WINNER_PADDING",
        );
    }
    let full_tip = full.native_tip();
    let full_hash = ledger.state_hash();
    drop(full);
    let (mut w, mut v) = p.wallet(&g);
    let parent = checked(
        checked(w.store.operation(original.tx_id()), "V2_PARENT_DATA").ok_or(()),
        "V2_PARENT_MISSING",
    );
    let retained_child = checked(
        checked(w.store.operation(child.tx_id()), "V2_CHILD_DATA").ok_or(()),
        "V2_CHILD_MISSING",
    );
    need(
        bytes(&mut w, &parent) == original.bytes()
            && bytes(&mut w, &retained_child) == child.bytes()
            && checked(w.store.live_child(original.tx_id()), "V2_LIVE_CHILD").is_none()
            && checked(
                w.store.child_invalidation(child.tx_id()),
                "V2_DURABLE_INVALIDATION",
            )
            .is_some(),
        "V2_EXACT_RETAINED_CHILD_INVALIDATION",
    );
    need(
        w.selected_outbox(&g.crypto(), &mut v, CHILD).is_err()
            && w.select_recovery(&g.crypto(), &mut v, NEXT, *original.tx_id())
                .is_err(),
        "V2_NO_INVALIDATED_DISPATCH_OR_REPLACEMENT",
    );
    let m = checked(w.store.metadata(), "V2_AFTER_METADATA").clone();
    p.event("02-authenticated-terminal-before-regression",json!({"height":target,"native_tip_hex":hex::encode(full_tip),"state_hash_hex":hex::encode(full_hash),"active_ordinary":m.active_ordinary,"active_recovery":m.active_recovery,"ordinary_open":m.completion.ordinary_open,"recovery_open":m.completion.recovery_open,"all_real_inputs_independently_spent":true,"included_winner_padding_consumed":true,"immutable_parent_and_child":true}));
    // The decisive expected behavior; retained evidence precedes the assertion.
    need(
        m.active_ordinary == 0
            && m.active_recovery == 0
            && m.completion.ordinary_open == 0
            && m.completion.recovery_open == 0
            && m.completion.object_remaining == 0
            && m.completion.head_remaining == 0
            && m.completion.future_object_remaining == 0
            && m.completion.future_head_remaining == 0,
        "V2_TERMINAL_EPISODE_DEBT_NOT_RETIRED",
    );
    for nf in &real {
        need(
            checked(w.store.lock_data(nf), "V2_TERMINAL_LOCK_QUERY").is_none(),
            "V2_TERMINAL_REAL_LOCK_NOT_RETIRED",
        );
    }
    need(
        checked(
            w.runtime_command_retired(&g.crypto(), &mut v, ORIGINAL),
            "V2_PARENT_RUNTIME_RETIRED",
        ) && checked(
            w.runtime_command_retired(&g.crypto(), &mut v, CHILD),
            "V2_CHILD_RUNTIME_RETIRED",
        ),
        "V2_TERMINAL_RUNTIME_WORK_NOT_RETIRED",
    );
    need(
        checked(w.store.state_data(original.tx_id()), "V2_PARENT_STATE")
            .is_some_and(|s| s.state == CurrentState::Conflicted)
            && m.next_change == authorized.next_change
            && m.next_receiver == authorized.next_receiver
            && m.intent_count == authorized.intent_count
            && m.operation_count == authorized.operation_count
            && m.completion.future_object_drawn_highwater
                == authorized.completion.future_object_drawn_highwater
            && m.completion.future_head_drawn_highwater
                == authorized.completion.future_head_drawn_highwater
            && m.completion.object_assigned_highwater
                == authorized.completion.object_assigned_highwater
            && m.completion.head_assigned_highwater
                == authorized.completion.head_assigned_highwater
            && m.completion.future_object_assigned_highwater
                == authorized.completion.future_object_assigned_highwater
            && m.completion.future_head_assigned_highwater
                == authorized.completion.future_head_assigned_highwater,
        "V2_NO_REFUND_NO_NEW_COUNTER_OR_REWRITTEN_HISTORY",
    );
    checked(w.store.audit(), "V2_TERMINAL_PRIVATE_AUDIT");
    drop(v);
    drop(w);
    // Reopen the SAME original head and test cleanup idempotency, no refresh
    // to a different checkpoint and no initialization reset.
    let selected_head = head(&p);
    let (mut w, mut v) = p.wallet(&g);
    need(
        v.height() == target
            && head(&p) == selected_head
            && checked(
                w.runtime_command_retired(&g.crypto(), &mut v, ORIGINAL),
                "V2_REOPEN_TERMINAL_REVALIDATION",
            ),
        "V2_REOPEN_TERMINAL_REGRESSION",
    );
    drop(v);
    drop(w);
    // The SAME owner has59+39. Build fixture-only competing proofs while
    // retaining its sole lease, then enqueue a REAL actor Prepare97 row. The
    // real worker job/result stays in flight across both native checkpoints.
    use crate::runtime_actor::{Apply, Backend, Pool, WorkJob, WorkerResult};
    use crate::runtime_backend::{RuntimeBackend, RuntimeBackendConfig};
    use crate::runtime_ipc::{RuntimeRequest, TypedRuntimeCommand};
    let (mut w, mut v) = p.wallet(&g);
    let (_, wallet_id, _) = checked(w.runtime_status(), "V2_ACTOR_REAL_WALLET_ID");
    let local = [0xa4; 16];
    let mut command_hash = Sha256::new();
    command_hash.update(b"CEC-WALLET-RUNTIME-COMMAND-v1\0");
    command_hash.update(v.context().network);
    command_hash.update(v.context().profile);
    command_hash.update(wallet_id);
    command_hash.update(local);
    let prepared: Id = command_hash.finalize().into();
    let request = checked(
        PaymentRequest::from_address(&address, &v.context().network, 97),
        "V2_PREPARED_ORDINARY_REQUEST",
    );
    let selected = checked(
        w.select_payment(&mut v, prepared, &request),
        "V2_PREPARED_REAL_SELECTION",
    );
    let prepared_real = selected.request.inputs.clone();
    let second = disjoint_contenders(
        &mut w,
        &mut v,
        &selected,
        &g,
        deadline,
        [59, 39],
        Some(self_receiver),
    );
    drop(selected);
    let mut backend = checked(
        RuntimeBackend::new(
            w,
            v,
            RuntimeBackendConfig {
                private_network: None,
                endpoints: p.oracles.iter().map(|o| o.address).collect(),
                rpc_timeout: Duration::from_secs(30),
                job_timeout: Duration::from_secs(p.deadline_seconds),
                max_response: MAX_JSON,
                max_sync_blocks: 128,
                genesis: g.clone(),
                observer: p.native_observer.path.clone(),
                engine_genesis: p.engine_genesis.path.clone(),
                block_cache: c.history_cache.clone(),
                public_pages: p.public_directory.clone(),
            },
            g.crypto(),
        ),
        "V2_REAL_BACKEND_OWNS_SINGLE_LEASE",
    );
    let response = checked(
        backend.execute(RuntimeRequest {
            schema: "cec-wallet-runtime-ipc-v1".into(),
            command: TypedRuntimeCommand::Prepare {
                command_id: hex::encode(local),
                address: address.clone(),
                amount: 97,
            },
        }),
        "V2_REAL_BACKEND_PREPARE97",
    );
    need(
        !matches!(response.status, crate::runtime_ipc::ResponseStatus::Refused),
        "V2_ACTOR_PREPARE_ADMISSION",
    );
    let (ticket, job) = loop {
        control(deadline);
        match checked(
            backend.select_work(Pool::Proof),
            "V2_ACTOR_SELECT_REAL_PROOF",
        ) {
            Some(WorkJob::Proof { ticket, job }) => break (ticket, job),
            Some(_) => panic!("V2_ACTOR_PROOF_POOL_MISMATCH"),
            None => thread::sleep(Duration::from_millis(20)),
        }
    };
    need(ticket.id == prepared, "V2_ACTOR_REAL_TICKET_ID");
    let late = RuntimeBackend::prove(job);
    control(deadline);
    need(late.is_ok(), "V2_HELD_REAL_WORKER_PROOF");
    let prepared_metadata = {
        let (w, _) = backend.protected_fixture_wallet_view();
        let m = checked(w.store.metadata(), "V2_ACTOR_PREPARED_METADATA").clone();
        need(
            matches!(
                checked(w.command_status(&prepared), "V2_ACTOR_PREPARED_STATE"),
                CommandStatus::Reserved
            ) && checked(w.store.intent_data(&prepared), "V2_ACTOR_PREPARED_BINDING").inputs
                == prepared_real
                && m.active_ordinary == 1
                && m.operation_count == authorized.operation_count
                && m.intent_count == authorized.intent_count + 1,
            "V2_ACTOR_PREPARED_NO_TX",
        );
        m
    };
    for (i, (tx, payment, _)) in second.iter().enumerate() {
        write(
            &p.evidence_directory
                .join(format!("prepared-contender-{i}.payment")),
            payment,
        );
        let admission = api(
            &c,
            &Request::SubmitPayment {
                payment_b64: cec_api::encode(payment),
            },
            deadline,
        );
        need(
            admission["tx_id_hex"].as_str() == Some(hex::encode(tx).as_str()),
            "V2_PREPARED_WINNER_ADMISSION",
        );
        // Only actual Backend Network jobs obtain native suffix completion and
        // activate coherent private/public state. Availability hints grant none.
        let mut staged_history_cursor: Option<(String, u64)> = None;
        let height = loop {
            control(deadline);
            if let Some(WorkJob::Network { ticket, job }) = checked(
                backend.select_work(Pool::Network),
                "V2_ACTOR_NATIVE_SYNC_SELECTION",
            ) {
                let result = RuntimeBackend::network(job);
                // Capture a real guarded cursor from selected history BEFORE
                // the genuine CompletedReplay creates unselected scan state.
                let history_cursor = if matches!(
                    &result,
                    Ok(crate::runtime_backend::NativeNetworkResult::Sync { .. })
                ) {
                    let response = checked(
                        backend.execute(RuntimeRequest {
                            schema: "cec-wallet-runtime-ipc-v1".into(),
                            command: TypedRuntimeCommand::History {
                                kind: crate::runtime_ipc::HistoryKind::Events,
                                cursor: None,
                                limit: 1,
                            },
                        }),
                        "V2_HISTORY_SELECTED_CURSOR",
                    );
                    need(
                        response.status == crate::runtime_ipc::ResponseStatus::Observed,
                        "V2_HISTORY_SELECTED_NOT_OBSERVED",
                    );
                    let page = checked(response.history_page.ok_or(()), "V2_HISTORY_SELECTED_PAGE");
                    Some((
                        checked(page.next_cursor.ok_or(()), "V2_HISTORY_REAL_CURSOR_MISSING"),
                        page.generation,
                    ))
                } else {
                    None
                };
                checked(
                    backend.apply_result(ticket, WorkerResult::Network(result)),
                    "V2_ACTOR_NATIVE_SYNC_APPLY",
                );
                if let Some((cursor, generation)) = history_cursor {
                    need(
                        backend.protected_fixture_history_cursor_retained(&cursor),
                        "V2_HISTORY_CURSOR_NOT_RETAINED_BEFORE_QUERY",
                    );
                    let response = checked(
                        backend.execute(RuntimeRequest {
                            schema: "cec-wallet-runtime-ipc-v1".into(),
                            command: TypedRuntimeCommand::History {
                                kind: crate::runtime_ipc::HistoryKind::Events,
                                cursor: Some(cursor.clone()),
                                limit: 1,
                            },
                        }),
                        "V2_HISTORY_DURING_GENUINE_SCAN",
                    );
                    need(
                        response.status == crate::runtime_ipc::ResponseStatus::Deferred
                            && response.history_page.is_none()
                            && backend.protected_fixture_history_cursor_retained(&cursor),
                        "V2_HISTORY_SCAN_NOT_DEFERRED_OR_CURSOR_CONSUMED",
                    );
                    staged_history_cursor = Some((cursor, generation));
                }
            }
            need(
                checked(
                    backend.select_work(Pool::Proof),
                    "V2_ACTOR_NATIVE_RECONCILE_SELECT",
                )
                .is_none(),
                "V2_HELD_PREPARED_UNEXPECTED_NEW_PROOF",
            );
            let (w, v) = backend.protected_fixture_wallet_view();
            if checked(v.applied(tx), "V2_ACTOR_NATIVE_WINNER_QUERY").is_some()
                && checked(w.store.metadata(), "V2_ACTOR_COHERENT_FLOOR")
                    .private_floor
                    .as_ref()
                    .is_some_and(|f| f.height == v.height())
            {
                break v.height();
            }
            thread::sleep(Duration::from_millis(100));
        };
        let (cursor, before_generation) = checked(
            staged_history_cursor.ok_or(()),
            "V2_HISTORY_GENUINE_SCAN_NOT_EXERCISED",
        );
        let response = checked(
            backend.execute(RuntimeRequest {
                schema: "cec-wallet-runtime-ipc-v1".into(),
                command: TypedRuntimeCommand::History {
                    kind: crate::runtime_ipc::HistoryKind::Operations,
                    cursor: None,
                    limit: 32,
                },
            }),
            "V2_HISTORY_AFTER_REAL_JOINT_COMMIT",
        );
        need(
            response.status == crate::runtime_ipc::ResponseStatus::Observed,
            "V2_HISTORY_COMMITTED_NOT_OBSERVED",
        );
        let page = checked(response.history_page.ok_or(()), "V2_HISTORY_COMMITTED_PAGE");
        need(
            !page.items.is_empty() && page.generation > before_generation,
            "V2_HISTORY_NO_AUTHENTICATED_GENERATION_ADVANCE",
        );
        let stale = checked(
            backend.execute(RuntimeRequest {
                schema: "cec-wallet-runtime-ipc-v1".into(),
                command: TypedRuntimeCommand::History {
                    kind: crate::runtime_ipc::HistoryKind::Events,
                    cursor: Some(cursor),
                    limit: 1,
                },
            }),
            "V2_HISTORY_PREVIOUS_GENERATION_CURSOR",
        );
        need(
            stale.status == crate::runtime_ipc::ResponseStatus::Refused
                && stale.history_page.is_none(),
            "V2_HISTORY_STALE_CURSOR_ACCEPTED",
        );
        // advance_scan may commit during the previous select turn and return
        // before next_row reconciliation. Give the real scheduler its next
        // bounded turn before inspecting actor/financial retirement.
        for _ in 0..2 {
            // First turn may only wrap the strictly-after persisted cursor;
            // second turn visits this fixture's sole active financial row.
            need(
                checked(
                    backend.select_work(Pool::Proof),
                    "V2_POST_COHERENT_ACTOR_RECONCILE",
                )
                .is_none(),
                "V2_HELD_WORKER_UNEXPECTED_REPLACEMENT",
            );
        }
        let (w, v) = backend.protected_fixture_wallet_view();
        need(
            checked(v.spend(&prepared_real[i]), "V2_ACTOR_NATIVE_REAL_WINNER") == Some(*tx),
            "V2_ACTOR_REAL_SPEND_MISMATCH",
        );
        let now = checked(w.store.metadata(), "V2_ACTOR_CURRENT_METADATA").clone();
        need(
            now.operation_count == prepared_metadata.operation_count
                && now.intent_count == prepared_metadata.intent_count
                && now.next_change == prepared_metadata.next_change
                && now.next_receiver == prepared_metadata.next_receiver
                && now.completion.object_assigned_highwater
                    == prepared_metadata.completion.object_assigned_highwater
                && now.completion.head_assigned_highwater
                    == prepared_metadata.completion.head_assigned_highwater
                && now.completion.future_object_drawn_highwater
                    == prepared_metadata.completion.future_object_drawn_highwater
                && now.completion.future_head_drawn_highwater
                    == prepared_metadata.completion.future_head_drawn_highwater,
            "V2_ACTOR_PREPARED_NO_REFUND_COUNTER_OR_TX",
        );
        if i == 0 {
            need(
                now.active_ordinary == 1
                    && now.completion.ordinary_open == 1
                    && !checked(
                        w.runtime_command_retired(&g.crypto(), v, prepared),
                        "V2_ACTOR_PARTIAL_RETIREMENT",
                    ),
                "V2_ACTOR_PARTIAL_PREPARED_RELEASED",
            );
            let lock = checked(
                checked(
                    w.store.lock_data(&prepared_real[1]),
                    "V2_ACTOR_SURVIVOR_LOCK",
                )
                .ok_or(()),
                "V2_ACTOR_SURVIVOR_UNLOCKED",
            );
            need(
                lock.original == prepared && lock.current_child.is_none(),
                "V2_ACTOR_SURVIVOR_OWNER",
            );
        } else {
            let mut active_key = b"active/".to_vec();
            active_key.extend(prepared);
            let mut command_key = b"command/".to_vec();
            command_key.extend(prepared);
            need(
                checked(
                    w.runtime_record(&active_key),
                    "V2_ACTOR_RETIRED_ACTIVE_QUERY",
                )
                .is_none(),
                "V2_ACTOR_ACTIVE_DEBT_RETAINED",
            );
            let row: Value = checked(
                serde_json::from_slice(&checked(
                    checked(w.runtime_record(&command_key), "V2_ACTOR_RETAINED_ROW").ok_or(()),
                    "V2_ACTOR_RETAINED_ROW_MISSING",
                )),
                "V2_ACTOR_RETAINED_ROW_CODEC",
            );
            let scheduler: Value = checked(
                serde_json::from_slice(&checked(
                    checked(w.runtime_record(b"meta"), "V2_ACTOR_SCHEDULER_META").ok_or(()),
                    "V2_ACTOR_SCHEDULER_MISSING",
                )),
                "V2_ACTOR_SCHEDULER_CODEC",
            );
            need(
                row["generation"]
                    .as_u64()
                    .is_some_and(|n| n > ticket.generation)
                    && scheduler["active"] == 0
                    && scheduler["next_generation"]
                        .as_u64()
                        .is_some_and(|n| n > ticket.generation),
                "V2_ACTOR_RETIRED_GENERATION_OR_CAPACITY",
            );
            need(
                now.active_ordinary == 0
                    && now.completion.ordinary_open == 0
                    && now.completion.object_remaining == 0
                    && now.completion.head_remaining == 0
                    && now.completion.future_object_remaining == 0
                    && now.completion.future_head_remaining == 0
                    && checked(
                        w.runtime_command_retired(&g.crypto(), v, prepared),
                        "V2_ACTOR_TERMINAL_RETIREMENT",
                    ),
                "V2_ACTOR_TERMINAL_DEBT",
            );
            for nf in &prepared_real {
                need(
                    checked(w.store.lock_data(nf), "V2_ACTOR_TERMINAL_LOCK").is_none(),
                    "V2_ACTOR_TERMINAL_LOCK_RETAINED",
                );
            }
        }
        checked(w.store.audit(), "V2_ACTOR_PREPARED_PRIVATE_AUDIT");
        p.event(&format!("prepared-native-phase-{i}"),json!({"height":height,"included_winner_hex":hex::encode(tx),"remaining_real_inputs":1-i,"prepared_tx_created":false,"real_actor_held_flight":true}));
    }
    need(
        checked(
            backend.apply_result(ticket, WorkerResult::Proof(late)),
            "V2_LATE_ACTOR_PROOF_RESULT",
        ) == Apply::StaleRetained,
        "V2_LATE_REAL_WORKER_NOT_STALE_RETAINED",
    );
    drop(backend);
    let (mut w, mut v) = p.wallet(&g);
    need(
        matches!(
            checked(w.command_status(&prepared), "V2_ACTOR_REOPEN_PREPARED"),
            CommandStatus::Reserved
        ) && checked(
            w.runtime_command_retired(&g.crypto(), &mut v, prepared),
            "V2_ACTOR_REOPEN_TERMINAL",
        ),
        "V2_ACTOR_NO_CHANGE_REOPEN",
    );
    let prepared_height = v.height();
    drop(v);
    drop(w);
    let prepared_full = compare(&p, &g, prepared_height, deadline);
    need(
        prepared_full.ledger().collected_fees() == initial_collected_fees + 4,
        "V2_FOUR_REAL_WINNER_FEES",
    );
    drop(prepared_full);
    // Actual owner actor uses its58+38 inputs for95 and owns the original small
    // admission capacity. No recipient claim or client count creates a witness.
    let owner_socket = sockets.join("owner-final.sock");
    let owner_clients = sockets.join("owner-final-client");
    new_dir(&owner_clients);
    let owner_daemon = checked(
        environment.start_until(
            &p.sender_config.path,
            &owner_socket,
            RuntimeOpenOptions::default(),
            deadline,
        ),
        "V2_RETIRED_OWNER_REOPEN",
    );
    let owner_client = checked(
        RuntimeClient::open(&owner_socket, &owner_clients),
        "V2_OWNER_REAL_CLIENT",
    );
    for (tx, _, _) in &second {
        let observed = checked(
            owner_client.received_spendability(&hex::encode(tx)),
            "V2_SELF_RETURN_OWNED_WITNESS",
        );
        need(observed.spendable(), "V2_SELF_RETURN_NOT_SPENDABLE");
    }
    let onward = checked(
        owner_client.retain_send(address, 95),
        "V2_GENUINE_OWNER95_SUCCESSOR",
    );
    let delivery = checked(
        owner_client.deliver_once(&onward),
        "V2_ACTUAL_SUCCESSOR_DELIVERY",
    );
    p.event("successor-delivery",json!({"command_id":onward.command_id(),"response_status":delivery.status,"monetary_authority":false}));
    let mut successor = None;
    for _ in 0..300 {
        control(deadline);
        let response = checked(
            owner_client.query_original(&onward),
            "V2_ORIGINAL_SUCCESSOR_QUERY",
        );
        if matches!(
            response.command_progress,
            Some(
                crate::runtime_ipc::CommandProgress::CheckpointIncluded
                    | crate::runtime_ipc::CommandProgress::Spendable
            )
        ) {
            successor = response.transaction_id_hex;
            break;
        }
        thread::sleep(
            Duration::from_millis(1000).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
    let successor = id(&checked(
        successor.ok_or(()),
        "V2_GENUINE_SUCCESSOR_NOT_CHECKPOINTED",
    ));
    let actual_report = owner_daemon.report_snapshot();
    checked(owner_daemon.shutdown(), "V2_OWNER_ACTOR_STOP");
    drop(owner_client);
    let (w, v) = p.wallet(&g);
    let terminal = v.height();
    drop(v);
    drop(w);
    let full = compare(&p, &g, terminal, deadline);
    need(
        full.ledger().applied().contains_key(&successor)
            && full.ledger().collected_fees() == initial_collected_fees + 5
            && full.ledger().issued() == initial_issued,
        "V2_SUCCESSOR_NATIVE_EFFECTS_FEES",
    );
    let final_tip = full.native_tip();
    let final_hash = full.ledger().state_hash();
    // Four genuine independently served signed corpora to the EXACT selected
    // prefix, with finite current helper/full oracle; no cached JSON trust.
    for (i, o) in p.oracles.iter().enumerate() {
        control(deadline);
        let download = match runtime_history::download_suffix(
            &HistoryConfig {
                private_network: None,
                address: o.address,
                cache: o.cache.clone(),
                request_timeout: Duration::from_secs(30),
            },
            0,
            2048,
            Arc::new(AtomicBool::new(false)),
            deadline,
        ) {
            Ok(v) => v,
            Err(_) => panic!("V2_FOUR_NATIVE_CORPORA_DOWNLOAD"),
        };
        need(
            download.target_height >= terminal,
            "V2_FOUR_NATIVE_PREFIX_ABSENT",
        );
        let other = checked(
            VerifiedReplay::replay(
                &g,
                &p.native_observer.path,
                &p.engine_genesis.path,
                &o.cache,
                terminal,
            ),
            "V2_FOUR_GENUINE_FULL_REPLAYS",
        );
        control(deadline);
        need(
            other.native_tip() == final_tip
                && other.ledger().state_hash() == final_hash
                && other.ledger().root() == full.ledger().root()
                && other.ledger().collected_fees() == full.ledger().collected_fees()
                && other.ledger().issued() == full.ledger().issued(),
            "V2_FOUR_REPLAY_DIVERGENCE",
        );
        p.event(&format!("03-signed-oracle-{i}"),json!({"height":terminal,"native_tip_hex":hex::encode(other.native_tip()),"state_hash_hex":hex::encode(other.ledger().state_hash()),"collected_fees_atomic":other.ledger().collected_fees().to_string()}));
    }
    // Owning recipient activates the SAME actual signed final prefix before
    // reporting spendability. A checkpoint alone never substitutes for its
    // native decrypted note, commitment/nullifier and current witness checks.
    let rc = p.config(true);
    let _recipient_download = checked(
        runtime_history::download_suffix(
            &HistoryConfig {
                private_network: None,
                address: rc.api_address,
                cache: rc.history_cache.clone(),
                request_timeout: Duration::from_secs(30),
            },
            0,
            2048,
            Arc::new(AtomicBool::new(false)),
            deadline,
        ),
        "V2_RECIPIENT_ACTUAL_SIGNED_CACHE",
    );
    drop(_recipient_download);
    advance_retained_current(&p.recipient_config.path, &g, terminal, deadline);
    let recipient_environment = checked(
        RuntimeEnvironment::load_until(&p.recipient_config.path, deadline),
        "V2_RECIPIENT_NATIVE_ENVIRONMENT",
    );
    let recipient_socket = sockets.join("recipient.sock");
    let recipient_clients = sockets.join("recipient-client");
    new_dir(&recipient_clients);
    let recipient_daemon = checked(
        recipient_environment.start_until(
            &p.recipient_config.path,
            &recipient_socket,
            RuntimeOpenOptions::default(),
            deadline,
        ),
        "V2_RECIPIENT_COHERENT_CURRENT_ADMISSION",
    );
    let recipient_client = checked(
        RuntimeClient::open(&recipient_socket, &recipient_clients),
        "V2_RECIPIENT_REAL_IPC",
    );
    let recipient_owned = checked(
        recipient_client.received_spendability(&hex::encode(successor)),
        "V2_RECIPIENT_NATIVE_CURRENT_WITNESS",
    );
    need(
        recipient_owned.spendable(),
        "V2_SUCCESSOR_RECIPIENT_NOT_SPENDABLE",
    );
    let recipient_report = recipient_daemon.report_snapshot();
    checked(recipient_daemon.shutdown(), "V2_RECIPIENT_STOP");
    drop(recipient_client);
    p.event("result",json!({"schema":"cec-llwr-retained-v2-withheld-result-v2","status":"PASS","continuation":p.continuation_label,"same_original_state":true,"initializers":0,"private_clones":0,"distinct_native_payments":5,"fees_atomic":"5","prepared_partial_and_all_real_terminal":"PASS","late_prepared_native_worker_rejected":"PASS","actor_ticket_stale_routing":"PASS_ACTUAL_BACKEND","actual_target":"WalletV2","terminal_real_subset":"PASS","included_winner_padding_consumed":"PASS","unspent_original_padding":"NOT_COVERED","dummy_only_invalidation":"NOT_COVERED","full_incremental_oracle":"PASS","four_signed_corpora":"PASS","recipient_successor":"PASS","actual_owner_backend_report":actual_report,"actual_recipient_backend_report":recipient_report,"hidden_late_original":"NOT_COVERED","partial_survivor_topup":"NOT_COVERED","other_driver_seal":"NOT_COVERED","automatic_m6":"SEPARATE_DRIVER_REQUIRED"}));
    p.recheck_inputs();
}

#[path = "runtime_v2_additional_tests.rs"]
mod additional;
