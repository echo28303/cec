//! Retained B1 n4 CHILD STORE qualification, before submission only.
//! Never run during regular qualification. Root prospectively binds/charges a
//! continuation and supplies the exact owner600 plan. Same original hidden
//! wallet/keyring throughout; no snapshot import, copied wallet or head reset.
//! This does not qualify M6 automatic recovery or T06 after-submit/before-reply.
use crate::{
    PaymentRequest,
    cli::Config,
    indexed_store::{Failpoint, IndexedStore},
    runtime_client::RuntimeClient,
    runtime_daemon::{RuntimeEnvironment, RuntimeOpenOptions},
    wallet_store::{Metadata, WalletStore},
    wallet_v2::{CommandStatus, ReservedSend, WalletV2},
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    joint_head::{Context, OpenedJointHead},
    observer::VerifiedReplay,
};
use cec_core::Id;
use cec_ledger::paged_state::{PagedLedger, PagedStateDescriptor};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
    thread,
    time::{Duration, Instant},
};

const PLAN_ENV: &str = "CEC_LLWR_B1_CHILD_PLAN600";
const MODE_ENV: &str = "CEC_LLWR_B1_CHILD_MODE";
const RECEIPT_ENV: &str = "CEC_LLWR_B1_CHILD_RECEIPT_FD";
const CHILD_TEST: &str = "runtime_child_persistence_tests::retained_b1_n4_child_sigkill_child";
const ORIGINAL_REQUEST: Id = [0x61; 32];
const CHILD_REQUEST: Id = [0x62; 32];
const TIMEOUT: Duration = Duration::from_secs(1800);

fn checked<T, E>(r: std::result::Result<T, E>, code: &'static str) -> T {
    r.unwrap_or_else(|_| panic!("{code}"))
}
fn need(condition: bool, code: &'static str) {
    assert!(condition, "{code}");
}
fn deadline() -> Instant {
    Instant::now() + TIMEOUT
}
fn canonical(path: &Path) {
    need(
        path.is_absolute()
            && path
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "CHILD_PLAN_PATH",
    );
    need(
        checked(path.canonicalize(), "CHILD_PATH_IO") == path,
        "CHILD_SYMLINK_REFUSED",
    );
}
fn owner_dir(path: &Path) {
    canonical(path);
    let m = checked(fs::symlink_metadata(path), "CHILD_DIRECTORY_IO");
    need(
        m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0,
        "CHILD_OWNER_DIRECTORY_REQUIRED",
    );
}
fn new_dir(path: &Path) {
    owner_dir(checked(path.parent().ok_or(()), "CHILD_DIRECTORY_PARENT"));
    checked(
        fs::DirBuilder::new().mode(0o700).create(path),
        "CHILD_NEW_DIRECTORY_REQUIRED",
    );
    owner_dir(path);
}
fn read600(path: &Path, bound: u64) -> Vec<u8> {
    canonical(path);
    let mut f = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
        "CHILD_PRIVATE_FILE_IO",
    );
    let m = checked(f.metadata(), "CHILD_PRIVATE_FILE_IO");
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o777 == 0o600
            && m.len() <= bound,
        "CHILD_OWNER600_REQUIRED",
    );
    let mut raw = Vec::new();
    checked(
        (&mut f).take(bound + 1).read_to_end(&mut raw),
        "CHILD_PRIVATE_FILE_IO",
    );
    need(raw.len() as u64 <= bound, "CHILD_PRIVATE_FILE_BOUND");
    raw
}
fn create600(path: &Path) -> File {
    owner_dir(checked(path.parent().ok_or(()), "CHILD_OUTPUT_PARENT"));
    checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
        "CHILD_NEW_OUTPUT_REQUIRED",
    )
}
fn write600(path: &Path, bytes: &[u8]) {
    let mut f = create600(path);
    checked(f.write_all(bytes), "CHILD_OUTPUT_IO");
    checked(f.sync_all(), "CHILD_OUTPUT_SYNC");
    checked(
        File::open(path.parent().unwrap()).and_then(|f| f.sync_all()),
        "CHILD_OUTPUT_SYNC",
    );
}
fn id(text: &str) -> Id {
    need(
        text.len() == 64
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "CHILD_PLAN_HASH_CODEC",
    );
    checked(
        checked(hex::decode(text), "CHILD_PLAN_HASH_CODEC").try_into(),
        "CHILD_PLAN_HASH_CODEC",
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    sha256: String,
}
fn pin(p: &Pin) {
    canonical(&p.path);
    let mut f = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&p.path),
        "CHILD_PIN_IO",
    );
    let m = checked(f.metadata(), "CHILD_PIN_IO");
    need(
        m.is_file() && m.uid() == unsafe { libc::geteuid() } && m.len() <= 1024 * 1024 * 1024,
        "CHILD_PIN_BOUND",
    );
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    let mut input = (&mut f).take(m.len() + 1);
    let mut length = 0u64;
    loop {
        let n = checked(input.read(&mut buffer), "CHILD_PIN_IO");
        if n == 0 {
            break;
        }
        length += n as u64;
        hash.update(&buffer[..n]);
    }
    need(
        length == m.len() && Id::from(hash.finalize()) == id(&p.sha256),
        "CHILD_PIN_MISMATCH",
    );
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    continuation_label: String,
    continuation_receipt: Pin,
    run_directory: PathBuf,
    source_repository: PathBuf,
    source_files: Vec<Pin>,
    test_binary: Pin,
    sender_config: Pin,
    native_observer: Pin,
    engine_genesis: Pin,
    crypto_profile: Pin,
    crypto_lock: Pin,
    verification_key: Pin,
    cargo_lock: Pin,
    sender_role: String,
    recipient_role: String,
    public_directory: PathBuf,
    history_cache: PathBuf,
    evidence_directory: PathBuf,
    socket_parent: PathBuf,
    original_sender_head_sha256: String,
    original_recipient_head_sha256: String,
    height: u64,
    native_tip_sha256: String,
    state_hash_hex: String,
    genesis_hash_hex: String,
    network_id_hex: String,
    expected_sender_atomic: u64,
    expected_recipient_atomic: u64,
    fee_atomic: u64,
}
impl Plan {
    fn load() -> Self {
        let path = PathBuf::from(checked(
            std::env::var_os(PLAN_ENV).ok_or(()),
            "CEC_LLWR_B1_CHILD_PLAN600_REQUIRED",
        ));
        let p: Self = checked(
            serde_json::from_slice(&read600(&path, 65536)),
            "CHILD_PLAN_CODEC",
        );
        need(
            p.schema == "cec-llwr-retained-b1-n4-child-plan-v1"
                && p.sender_role == "hidden"
                && p.recipient_role == "hidden-recipient"
                && p.expected_sender_atomic == 101
                && p.expected_recipient_atomic == 0
                && p.fee_atomic == 1
                && (1..=2048).contains(&p.height)
                && p.continuation_label.starts_with("B1-N4-")
                && p.continuation_label.len() <= 128
                && p.continuation_label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "CHILD_PLAN_SCOPE",
        );
        owner_dir(&p.run_directory);
        canonical(&p.source_repository);
        owner_dir(&p.socket_parent);
        for d in [
            p.sender_wallet(),
            p.sender_keyring(),
            p.recipient_wallet(),
            p.recipient_keyring(),
            p.history_cache.clone(),
        ] {
            owner_dir(&d);
            need(d.starts_with(&p.run_directory), "CHILD_RUN_SCOPE");
        }
        need(
            p.evidence_directory
                == p.run_directory
                    .join(format!("llwr-child-persistence-{}", p.continuation_label))
                && p.public_directory.starts_with(&p.sender_wallet()),
            "CHILD_OUTPUT_SCOPE",
        );
        let required = [
            "crates/cec-wallet/src/runtime_child_persistence_tests.rs",
            "crates/cec-wallet/src/wallet_store.rs",
            "crates/cec-wallet/src/wallet_v2.rs",
            "crates/cec-wallet/src/indexed_store.rs",
            "crates/cec-wallet/src/runtime_daemon.rs",
            "crates/cec-abci/src/incremental.rs",
            "crates/cec-abci/src/joint_head.rs",
            "crates/cec-abci/src/native.rs",
            "crates/cec-abci/src/observer.rs",
            "crates/cec-ledger/src/paged_state.rs",
            "tools/engine-observer/main.go",
        ];
        let expected: BTreeSet<_> = required
            .iter()
            .map(|r| p.source_repository.join(r))
            .collect();
        need(
            p.source_files.len() == required.len()
                && p.source_files
                    .iter()
                    .map(|f| f.path.clone())
                    .collect::<BTreeSet<_>>()
                    == expected,
            "CHILD_SOURCE_PIN_SET",
        );
        for f in p.source_files.iter().chain([
            &p.continuation_receipt,
            &p.test_binary,
            &p.sender_config,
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
            checked(std::env::current_exe(), "CHILD_EXECUTABLE") == p.test_binary.path,
            "CHILD_EXECUTABLE_PIN_REQUIRED",
        );
        let c = p.config();
        need(
            c.wallet_dir == p.sender_wallet()
                && c.keyring_dir == p.sender_keyring()
                && c.history_cache == p.history_cache
                && c.public_pages_v2.as_ref() == Some(&p.public_directory)
                && c.native_observer == p.native_observer.path
                && c.engine_genesis_file == p.engine_genesis.path
                && c.crypto_profile == p.crypto_profile.path
                && c.crypto_lock == p.crypto_lock.path
                && c.verification_key == p.verification_key.path
                && c.cargo_lock == p.cargo_lock.path
                && c.expected_engine_sha256 == p.engine_genesis.sha256,
            "CHILD_CONFIG_BINDING",
        );
        for h in [
            &p.original_sender_head_sha256,
            &p.original_recipient_head_sha256,
            &p.native_tip_sha256,
            &p.state_hash_hex,
            &p.genesis_hash_hex,
            &p.network_id_hex,
        ] {
            let _ = id(h);
        }
        p
    }
    fn sender_wallet(&self) -> PathBuf {
        self.run_directory.join("wallets/hidden")
    }
    fn sender_keyring(&self) -> PathBuf {
        self.run_directory.join("keyrings/hidden")
    }
    fn recipient_wallet(&self) -> PathBuf {
        self.run_directory.join("wallets/hidden-recipient")
    }
    fn recipient_keyring(&self) -> PathBuf {
        self.run_directory.join("keyrings/hidden-recipient")
    }
    fn config(&self) -> Config {
        checked(Config::read(&self.sender_config.path), "CHILD_CONFIG_CODEC")
    }
    fn genesis(&self) -> ApplicationGenesis {
        checked(
            self.config()
                .bootstrap_with_cancel(Arc::new(AtomicBool::new(false)), deadline()),
            "CHILD_GENUINE_BOOTSTRAP",
        )
    }
    fn selected(&self) -> Vec<u8> {
        read600(&self.sender_keyring().join("current-head"), 4096)
    }
    fn store(&self, g: &ApplicationGenesis) -> WalletStore {
        self.store_role(g, &self.sender_wallet(), &self.sender_keyring())
    }
    fn store_role(
        &self,
        g: &ApplicationGenesis,
        wallet_dir: &Path,
        keyring_dir: &Path,
    ) -> WalletStore {
        let wallet = checked(
            read600(&keyring_dir.join("llwr-wallet-id"), 32).try_into(),
            "CHILD_WALLET_ID",
        );
        let context = Context {
            network: g.ledger().context().network,
            config: g.ledger().context().config,
            profile: g.ledger().context().profile,
            genesis: g.ledger().genesis_hash(),
        };
        let root = wallet_dir.join("indexed-objects-v2");
        let head = checked(
            OpenedJointHead::open(keyring_dir, &root.join("objects"), context, wallet),
            "CHILD_REAL_SOLE_WRITER_REQUIRED",
        );
        checked(
            WalletStore::open_joint(&root, head),
            "CHILD_REAL_PRIVATE_REOPEN",
        )
    }
    fn wallet(&self, g: &ApplicationGenesis) -> (WalletV2, VerifiedIncremental) {
        let store = self.store(g);
        let view = checked(
            VerifiedIncremental::restore(
                g,
                checked(store.joint_head(), "CHILD_REAL_HEAD"),
                &self.public_directory,
            ),
            "CHILD_REAL_PROTECTED_VIEW",
        );
        (WalletV2::from_store(store), view)
    }
    fn original(&self) -> Id {
        checked(
            read600(&self.evidence_directory.join("original-id"), 32).try_into(),
            "CHILD_ORIGINAL_ID",
        )
    }
}
fn metadata(p: &Plan, g: &ApplicationGenesis) -> Metadata {
    checked(p.store(g).metadata(), "CHILD_AUTHENTICATED_METADATA").clone()
}
fn increment(mut value: [u8; 11]) -> [u8; 11] {
    for b in &mut value {
        if *b == 255 {
            *b = 0;
        } else {
            *b += 1;
            return value;
        }
    }
    panic!("CHILD_COUNTER_OVERFLOW")
}

fn compare(p: &Plan, g: &ApplicationGenesis) {
    let full = checked(
        VerifiedReplay::replay(
            g,
            &p.native_observer.path,
            &p.engine_genesis.path,
            &p.history_cache,
            p.height,
        ),
        "CHILD_GENUINE_FULL_ORACLE",
    );
    let l = full.ledger();
    need(
        full.native_tip() == id(&p.native_tip_sha256)
            && l.state_hash() == id(&p.state_hash_hex)
            && l.genesis_hash() == id(&p.genesis_hash_hex)
            && l.context().network == id(&p.network_id_hex)
            && l.payment_context().fee == p.fee_atomic
            && l.tree_size() <= 2048
            && l.descriptor().recovery_v2_enabled(),
        "CHILD_FULL_PLAN_BINDING",
    );
    let before = p.selected();
    let mut s = p.store(g);
    let mut v = checked(
        VerifiedIncremental::restore(
            g,
            checked(s.joint_head(), "CHILD_REAL_HEAD"),
            &p.public_directory,
        ),
        "CHILD_PROTECTED_ORACLE_VIEW",
    );
    need(
        v.height() == l.height()
            && v.state_hash() == l.state_hash()
            && v.root() == l.root()
            && v.tree_size() == l.tree_size()
            && v.context() == l.context()
            && v.genesis_hash() == l.genesis_hash(),
        "CHILD_FULL_INCREMENTAL_MISMATCH",
    );
    for (i, r) in l.accepted_roots().iter().enumerate() {
        need(
            checked(v.accepted_root(r), "CHILD_ROOT_QUERY"),
            "CHILD_ROOT_HISTORY_MISMATCH",
        );
        if i > 0 {
            need(
                checked(v.state_hash_at(i as u64), "CHILD_HISTORY_QUERY")
                    == full.blocks()[i - 1].state_hash,
                "CHILD_STATE_HISTORY_MISMATCH",
            );
        }
    }
    for (i, cm) in l.commitments().iter().enumerate() {
        need(
            checked(v.commitment(i as u64), "CHILD_COMMITMENT_QUERY") == *cm,
            "CHILD_COMMITMENT_MISMATCH",
        );
        let w = checked(v.witness(i as u64), "CHILD_WITNESS_QUERY");
        let old = checked(l.tree().witness(i as u64), "CHILD_FULL_WITNESS");
        need(
            w.auth_path() == old.auth_path() && w.position() == old.position(),
            "CHILD_WITNESS_MISMATCH",
        );
    }
    for (nf, tx) in l.spends() {
        need(
            checked(v.spend(nf), "CHILD_SPEND_QUERY") == Some(*tx),
            "CHILD_SPEND_MISMATCH",
        );
    }
    for (tx, position) in l.applied() {
        need(
            checked(v.applied(tx), "CHILD_APPLIED_QUERY") == Some(*position),
            "CHILD_APPLIED_MISMATCH",
        );
    }
    for (nf, seal) in l.sealed_nullifiers() {
        need(
            checked(v.sealed_by(nf), "CHILD_SEALED_QUERY") == Some(*seal),
            "CHILD_SEALED_MISMATCH",
        );
    }
    for (seal_id, seal) in l.recovery_seals() {
        let row = checked(
            checked(v.seal(seal_id), "CHILD_SEAL_QUERY").ok_or(()),
            "CHILD_SEAL_MISSING",
        );
        need(
            row.seal_id == seal.seal_id
                && row.payment == seal.payment
                && row.recovery_id == seal.recovery_id
                && row.scope == seal.scope
                && row.first_height == seal.first_height
                && row.resolve_applied == seal.resolve_applied
                && row.disposition == seal.disposition
                && row.selected == seal.selected,
            "CHILD_SEAL_MISMATCH",
        );
    }
    for (control, position) in l.recovery_controls() {
        need(
            checked(v.control_position(control), "CHILD_CONTROL_QUERY") == Some(*position),
            "CHILD_CONTROL_MISMATCH",
        );
    }
    let mut descriptor = None;
    for (_, raw) in checked(
        checked(s.joint_head(), "CHILD_REAL_HEAD").selected_backup_objects(),
        "CHILD_ROOTED_OBJECTS",
    ) {
        if let Ok(d) = PagedStateDescriptor::decode(&raw) {
            need(descriptor.is_none(), "CHILD_DUPLICATE_DESCRIPTOR");
            descriptor = Some(d);
        }
    }
    let d = checked(descriptor.ok_or(()), "CHILD_DESCRIPTOR_MISSING");
    let mut data = checked(
        PagedLedger::open(&p.public_directory, l.descriptor().bytes(), &d),
        "CHILD_DATA_ORACLE_OPEN",
    );
    for (i, root) in l.accepted_roots().iter().enumerate() {
        need(
            checked(data.root_at(i as u64), "CHILD_ORDERED_ROOT_QUERY") == *root,
            "CHILD_ORDERED_ROOT_MISMATCH",
        );
    }
    let unresolved: BTreeSet<_> = l
        .recovery_seals()
        .iter()
        .filter(|(_, seal)| !seal.resolve_applied)
        .map(|(id, _)| *id)
        .collect();
    let mut found = BTreeSet::new();
    let mut after = None;
    loop {
        let page = checked(
            v.unresolved_seals(after.as_ref(), 16),
            "CHILD_UNRESOLVED_QUERY",
        );
        for row in page.rows {
            need(found.insert(row), "CHILD_UNRESOLVED_DUPLICATE");
        }
        match page.next {
            Some(next) => {
                need(
                    after.is_none_or(|old| old < next),
                    "CHILD_UNRESOLVED_CURSOR",
                );
                after = Some(next);
            }
            None => break,
        }
        need(
            found.len() <= l.recovery_seals().len(),
            "CHILD_UNRESOLVED_BOUND",
        );
    }
    need(found == unresolved, "CHILD_UNRESOLVED_COMPLETENESS");
    let counts = d
        .index_roots()
        .iter()
        .map(|r| r.count())
        .collect::<Vec<_>>();
    let roots = l.accepted_roots().iter().copied().collect::<BTreeSet<_>>();
    need(
        counts
            == vec![
                l.spends().len() as u64,
                l.applied().len() as u64,
                l.sealed_nullifiers().len() as u64,
                l.recovery_seals().len() as u64,
                l.recovery_controls().len() as u64,
                roots.len() as u64,
                l.tree_size(),
                l.accepted_roots().len() as u64,
                l.committed_payments().len() as u64,
                l.recovery_seals().len() as u64,
                (unresolved.len() as u64) * 2,
                unresolved.len() as u64,
            ]
            && d.recovery_digest() == l.recovery_state_digest(),
        "CHILD_ALL_INDEX_COUNTS_MISMATCH",
    );
    let encoded: serde_json::Value = checked(
        serde_json::from_slice(&checked(d.encode(), "CHILD_DESCRIPTOR_CODEC")),
        "CHILD_DESCRIPTOR_CODEC",
    );
    need(
        encoded["issued"] == l.issued().to_string()
            && encoded["fees"] == l.collected_fees().to_string(),
        "CHILD_SUPPLY_FEE_MISMATCH",
    );
    let m = checked(s.metadata(), "CHILD_METADATA");
    need(
        !m.seed_only_guard
            && !m.contradiction_guard
            && m.recovery_v2
            && m.private_floor == m.observed_floor
            && m.private_floor
                .as_ref()
                .is_some_and(|f| f.height == l.height() && f.state_hash == l.state_hash())
            && m.public_scan_count == l.committed_payments().len() as u64,
        "CHILD_PRIVATE_FLOOR_MISMATCH",
    );
    checked(s.audit(), "CHILD_COMPLETE_PRIVATE_AUDIT");
    drop(data);
    drop(v);
    drop(s);
    need(
        p.selected() == before,
        "CHILD_READONLY_ORACLE_CHANGED_SELECTION",
    );
}

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn kill_child(p: &Plan, mode: &str) {
    // No owning wallet/head/view is live in the parent at this point.
    let mut fds = [-1; 2];
    need(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } == 0,
        "CHILD_RECEIPT_PIPE",
    );
    let mut input = unsafe { File::from_raw_fd(fds[0]) };
    let writer = unsafe { File::from_raw_fd(fds[1]) };
    let fd = writer.as_raw_fd();
    let mut command = Command::new(&p.test_binary.path);
    command
        .args(["--exact", CHILD_TEST, "--ignored", "--test-threads=1"])
        .env(MODE_ENV, mode)
        .env(RECEIPT_ENV, fd.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = OwnedChild(checked(command.spawn(), "CHILD_EXEC_START"));
    drop(writer);
    let end = deadline();
    loop {
        if let Some(status) = checked(child.0.try_wait(), "CHILD_EXEC_WAIT") {
            need(
                status.signal() == Some(libc::SIGKILL),
                "CHILD_ACTUAL_SIGKILL_REQUIRED",
            );
            let mut receipt = Vec::new();
            checked(
                (&mut input).take(128).read_to_end(&mut receipt),
                "CHILD_RECEIPT_IO",
            );
            let boundary = checked(mode.rsplit('-').next().ok_or(()), "CHILD_MODE");
            need(
                receipt
                    == format!("LLWR_KILL_{}_DURABLE\n", boundary.to_ascii_uppercase()).as_bytes(),
                "CHILD_ACTUAL_PHASE_RECEIPT_REQUIRED",
            );
            write600(
                &p.evidence_directory.join(format!("{mode}-kill-receipt")),
                &receipt,
            );
            return;
        }
        need(Instant::now() < end, "CHILD_TIMEOUT_IS_NOT_QUALIFICATION");
        thread::sleep(Duration::from_millis(25));
    }
}

#[test]
#[ignore = "root-only prospectively charged retained B1 n4; genuine native/proof/private IO and six SIGKILLs; CHILD BEFORE SUBMISSION only"]
fn retained_b1_n4_child_store_six_sigkill_boundaries() {
    let p = Plan::load();
    need(
        Id::from(Sha256::digest(p.selected())) == id(&p.original_sender_head_sha256)
            && Id::from(Sha256::digest(read600(
                &p.recipient_keyring().join("current-head"),
                4096,
            ))) == id(&p.original_recipient_head_sha256),
        "CHILD_ORIGINAL_HEAD_BINDING_NO_RESET",
    );
    new_dir(&p.evidence_directory);
    let g = p.genesis();
    // Each current Joint store acquires its real protected sole-writer lease.
    // No caller assertion substitutes for this ownership boundary.
    let mut recipient =
        WalletV2::from_store(p.store_role(&g, &p.recipient_wallet(), &p.recipient_keyring()));
    let recipient_metadata = checked(recipient.store.metadata(), "CHILD_RECIPIENT_METADATA");
    need(
        !recipient_metadata.seed_only_guard && recipient_metadata.operation_count == 0,
        "CHILD_UNTOUCHED_RECIPIENT_REQUIRED",
    );
    let address = checked(recipient.receiver(), "CHILD_ORIGINAL_RECIPIENT_ADDRESS");
    drop(recipient);
    let mut sender = p.store(&g);
    let sender_metadata = checked(sender.metadata(), "CHILD_SENDER_METADATA");
    need(
        !sender_metadata.seed_only_guard && sender_metadata.operation_count == 0,
        "CHILD_UNTOUCHED_SENDER_REQUIRED",
    );
    drop(sender);
    need(
        g.ledger().descriptor().recovery_v2_enabled() && g.ledger().payment_context().fee == 1,
        "CHILD_V2_NETWORK_REQUIRED",
    );
    {
        let (_, view) = p.wallet(&g);
        need(
            view.height() == p.height,
            "CHILD_CURRENT_SELECTED_HEIGHT_REQUIRED",
        );
    }
    let environment = checked(
        RuntimeEnvironment::load_until(&p.sender_config.path, deadline()),
        "CHILD_RUNTIME_ENVIRONMENT",
    );
    let socket_dir = p
        .socket_parent
        .join(format!("llwr-child-{}", std::process::id()));
    need(
        socket_dir.as_os_str().len() + 13 < 104,
        "CHILD_SOCKET_PATH_BOUND",
    );
    new_dir(&socket_dir);
    let client_dir = socket_dir.join("client");
    new_dir(&client_dir);
    let socket = socket_dir.join("runtime.sock");
    let daemon = checked(
        environment.start_until(
            &p.sender_config.path,
            &socket,
            RuntimeOpenOptions::default(),
            deadline(),
        ),
        "CHILD_ACTUAL_CURRENT_RUNTIME_REOPEN",
    );
    let client = checked(
        RuntimeClient::open(&socket, &client_dir),
        "CHILD_REAL_RUNTIME_CLIENT",
    );
    let status = checked(client.status_details(), "CHILD_REAL_RUNTIME_STATUS");
    need(
        status.verified_height == p.height
            && status.private_scan_height == p.height
            && !status.seed_only_guard
            && !status.contradiction_guard,
        "CHILD_CURRENT_FLOOR",
    );
    checked(daemon.shutdown(), "CHILD_ACTOR_STOP");
    drop(client);
    need(!socket.exists(), "CHILD_ACTOR_SOCKET_CLEANUP");
    compare(&p, &g);
    {
        let mut store = p.store(&g);
        checked(
            store.configure_small_admission_for_test(),
            "CHILD_SELECTED_SMALL_ADMISSION",
        );
    }
    let small = metadata(&p, &g);
    need(
        small.admission.ordinary_active == 1 && small.admission.recovery_reserve == 1,
        "CHILD_SMALL_ADMISSION_NOT_SELECTED",
    );
    let (mut wallet, mut view) = p.wallet(&g);
    let request = checked(
        PaymentRequest::from_address(&address, &view.context().network, 1),
        "CHILD_ORIGINAL_PAYMENT_REQUEST",
    );
    let selected = checked(
        wallet.select_payment(&mut view, ORIGINAL_REQUEST, &request),
        "CHILD_ORIGINAL_GENUINE_SELECTION",
    );
    drop(view);
    let proof = match checked(
        wallet.reserve_selected(selected),
        "CHILD_ORIGINAL_RESERVATION",
    ) {
        ReservedSend::Proof(proof) => proof,
        _ => panic!("CHILD_ORIGINAL_NEW_PROOF_REQUIRED"),
    };
    let proof = checked(proof.prove(&g.crypto()), "CHILD_ORIGINAL_NATIVE_PROOF");
    drop(wallet);
    let (mut wallet, mut view) = p.wallet(&g);
    let proof = checked(
        wallet.check_proof(&g.crypto(), &mut view, proof),
        "CHILD_ORIGINAL_NATIVE_RECHECK",
    );
    drop(view);
    let original = checked(wallet.publish_checked(proof), "CHILD_ORIGINAL_REAL_OUTBOX");
    write600(&p.evidence_directory.join("original-id"), original.tx_id());
    write600(
        &p.evidence_directory.join("original-payment-private.bin"),
        original.bytes(),
    );
    drop(wallet);
    let baseline = metadata(&p, &g);
    let reserved_head = p.selected();
    let parent = {
        let mut s = p.store(&g);
        checked(
            checked(s.operation(original.tx_id()), "CHILD_PARENT_DATA").ok_or(()),
            "CHILD_PARENT_MISSING",
        )
    };
    need(
        parent.owned_real_inputs.len() == 1,
        "CHILD_ONE_FUNDED_INPUT_REQUIRED",
    );
    {
        let mut s = p.store(&g);
        let owned = checked(
            checked(
                s.note_data(&parent.owned_real_inputs[0]),
                "CHILD_ORIGINAL_OWNED_NOTE",
            )
            .ok_or(()),
            "CHILD_ORIGINAL_NOTE_MISSING",
        );
        need(
            owned.value == p.expected_sender_atomic,
            "CHILD_ORIGINAL_FUNDING_SCOPE",
        );
    }
    for boundary in ["object", "manifest", "head"] {
        kill_child(&p, &format!("reserve-{boundary}"));
        let (mut wallet, mut view) = p.wallet(&g);
        let state = checked(
            wallet.command_status(&CHILD_REQUEST),
            "CHILD_RESERVATION_STATUS",
        );
        need(
            if boundary == "head" {
                matches!(state, CommandStatus::Reserved)
            } else {
                matches!(state, CommandStatus::Unknown)
            },
            "CHILD_RESERVATION_MIXED_STATE",
        );
        need(
            checked(
                view.applied(original.tx_id()),
                "CHILD_ORIGINAL_PUBLIC_ABSENCE",
            )
            .is_none(),
            "CHILD_ORIGINAL_WAS_SUBMITTED",
        );
        drop(view);
        drop(wallet);
        let m = metadata(&p, &g);
        need(
            m.next_change
                == if boundary == "head" {
                    increment(baseline.next_change)
                } else {
                    baseline.next_change
                }
                && m.next_receiver == baseline.next_receiver
                && m.operation_count == baseline.operation_count
                && m.intent_count == baseline.intent_count + u64::from(boundary == "head")
                && m.active_recovery == u16::from(boundary == "head"),
            "CHILD_RESERVATION_COUNTER_OR_ADMISSION_MIXED",
        );
        need(
            m.completion.future_object_assigned_highwater
                == baseline.completion.future_object_assigned_highwater
                && m.completion.future_head_assigned_highwater
                    == baseline.completion.future_head_assigned_highwater
                && m.completion.future_object_released_highwater
                    == baseline.completion.future_object_released_highwater
                && m.completion.future_head_released_highwater
                    == baseline.completion.future_head_released_highwater,
            "CHILD_RESERVATION_REFILLED_OR_RELEASED_BACKING",
        );
        if boundary != "head" {
            need(
                p.selected() == reserved_head,
                "CHILD_RESERVATION_PRESELECT_CHANGED_HEAD",
            );
        }
        let mut s = p.store(&g);
        for nf in &parent.owned_real_inputs {
            let lock = checked(
                checked(s.lock_data(nf), "CHILD_PARENT_LOCK").ok_or(()),
                "CHILD_PARENT_UNLOCKED",
            );
            need(
                lock.original == *original.tx_id()
                    && lock.current_child == (boundary == "head").then_some(CHILD_REQUEST),
                "CHILD_RESERVATION_LOCK_MIXED",
            );
        }
        if boundary == "head" {
            need(
                m.completion.future_object_drawn_highwater
                    > baseline.completion.future_object_drawn_highwater
                    && m.completion.future_head_drawn_highwater
                        > baseline.completion.future_head_drawn_highwater
                    && m.completion.future_object_remaining == 0
                    && m.completion.future_head_remaining == 0,
                "CHILD_ONE_BACKED_DRAW_REQUIRED",
            );
        } else {
            need(
                m.completion.future_object_drawn_highwater
                    == baseline.completion.future_object_drawn_highwater
                    && m.completion.future_head_drawn_highwater
                        == baseline.completion.future_head_drawn_highwater,
                "CHILD_UNSELECTED_RESERVATION_DEBITED_BACKING",
            );
        }
    }
    let reserved = metadata(&p, &g);
    for boundary in ["object", "manifest", "head"] {
        kill_child(&p, &format!("publish-{boundary}"));
        let (mut wallet, mut view) = p.wallet(&g);
        let state = checked(
            wallet.command_status(&CHILD_REQUEST),
            "CHILD_PUBLICATION_STATUS",
        );
        need(
            if boundary == "head" {
                matches!(state, CommandStatus::Outbox { .. })
            } else {
                matches!(state, CommandStatus::Reserved)
            },
            "CHILD_PUBLICATION_MIXED_STATE",
        );
        let basis = read600(
            &p.evidence_directory
                .join(format!("publish-{boundary}-selection-basis")),
            4096,
        );
        need(
            (p.selected() == basis) == (boundary != "head"),
            "CHILD_FINAL_SELECTION_WRONG_GENERATION",
        );
        need(
            checked(
                view.applied(original.tx_id()),
                "CHILD_PUBLIC_ORIGINAL_QUERY",
            )
            .is_none(),
            "CHILD_ORIGINAL_PUBLIC_EFFECT",
        );
        drop(view);
        drop(wallet);
        let m = metadata(&p, &g);
        need(
            m.next_change == reserved.next_change
                && m.next_receiver == reserved.next_receiver
                && m.completion.future_object_drawn_highwater
                    == reserved.completion.future_object_drawn_highwater
                && m.completion.future_head_drawn_highwater
                    == reserved.completion.future_head_drawn_highwater
                && m.completion.future_object_remaining
                    == reserved.completion.future_object_remaining
                && m.completion.future_head_remaining == reserved.completion.future_head_remaining
                && m.operation_count == baseline.operation_count + u64::from(boundary == "head"),
            "CHILD_PUBLICATION_DOUBLE_DEBIT",
        );
        need(
            m.active_ordinary == 1
                && m.active_recovery == 1
                && m.intent_count == reserved.intent_count
                && m.completion.future_object_assigned_highwater
                    == reserved.completion.future_object_assigned_highwater
                && m.completion.future_head_assigned_highwater
                    == reserved.completion.future_head_assigned_highwater
                && m.completion.future_object_released_highwater
                    == reserved.completion.future_object_released_highwater
                && m.completion.future_head_released_highwater
                    == reserved.completion.future_head_released_highwater,
            "CHILD_PUBLICATION_CHANGED_CAPACITY_OR_REFILLED_ALLOWANCE",
        );
    }
    let (mut wallet, mut view) = p.wallet(&g);
    let child = checked(
        wallet.selected_outbox(&g.crypto(), &mut view, CHILD_REQUEST),
        "CHILD_SELECTED_GENUINE_OUTBOX",
    );
    let again = checked(
        wallet.selected_outbox(&g.crypto(), &mut view, CHILD_REQUEST),
        "CHILD_EXACT_OUTBOX_RETRY",
    );
    need(
        child.tx_id() == again.tx_id() && child.bytes() == again.bytes(),
        "CHILD_RETRY_CHANGED_BYTES",
    );
    need(
        checked(view.applied(child.tx_id()), "CHILD_PUBLIC_CHILD_QUERY").is_none(),
        "CHILD_BEFORE_SUBMISSION_SCOPE_VIOLATED",
    );
    need(
        wallet
            .selected_outbox(&g.crypto(), &mut view, ORIGINAL_REQUEST)
            .is_err(),
        "CHILD_PARENT_DISPATCH_STILL_AUTHORIZED",
    );
    drop(view);
    drop(wallet);
    let selected = p.selected();
    let mut s = p.store(&g);
    let retained_parent = checked(
        checked(s.operation(original.tx_id()), "CHILD_PARENT_REOPEN").ok_or(()),
        "CHILD_PARENT_MISSING",
    );
    let retained_child = checked(
        checked(s.operation(child.tx_id()), "CHILD_CHILD_REOPEN").ok_or(()),
        "CHILD_CHILD_MISSING",
    );
    let mut raw = Vec::new();
    checked(
        s.stream_blob(&retained_parent.bytes, &mut raw),
        "CHILD_PARENT_BYTES",
    );
    need(
        raw == original.bytes()
            && retained_parent.original.is_none()
            && retained_child.original == Some(*original.tx_id())
            && checked(s.live_child(original.tx_id()), "CHILD_LINEAGE_QUERY")
                == Some(*child.tx_id()),
        "CHILD_IMMUTABLE_PARENT_OR_LINEAGE_CHANGED",
    );
    for nf in &parent.owned_real_inputs {
        let lock = checked(
            checked(s.lock_data(nf), "CHILD_FINAL_LOCK").ok_or(()),
            "CHILD_FINAL_UNLOCKED",
        );
        need(
            lock.original == *original.tx_id() && lock.current_child == Some(*child.tx_id()),
            "CHILD_FINAL_LOCK_LINEAGE_MISMATCH",
        );
    }
    checked(s.audit(), "CHILD_FINAL_COMPLETE_AUDIT");
    drop(s);
    compare(&p, &g);
    need(
        p.selected() == selected && metadata(&p, &g).next_change == reserved.next_change,
        "CHILD_REOPEN_REFILLED_OR_RESET",
    );
    write600(
        &p.evidence_directory.join("child-payment-private.bin"),
        child.bytes(),
    );
    write600(
        &p.evidence_directory.join("result.json"),
        &checked(
            serde_json::to_vec(&json!({
                "schema":"cec-llwr-retained-child-store-result-v1", "continuation":p.continuation_label,
                "actual_sigkill_groups":6, "retained_original_wallet":true, "before_submission_only":true,
                "automatic_m6":"NOT_COVERED", "after_submit_before_reply":"NOT_COVERED",
                "genuine_full_incremental_oracle":"PASS", "child_store_boundaries":"PASS"
            })),
            "CHILD_RESULT_CODEC",
        ),
    );
}

#[test]
#[ignore = "parent-owned retained B1 child SIGKILL subprocess only; never invoke directly"]
fn retained_b1_n4_child_sigkill_child() {
    let p = Plan::load();
    let mode = checked(std::env::var(MODE_ENV), "CHILD_PARENT_MODE_REQUIRED");
    need(
        [
            "reserve-object",
            "reserve-manifest",
            "reserve-head",
            "publish-object",
            "publish-manifest",
            "publish-head",
        ]
        .contains(&mode.as_str()),
        "CHILD_PARENT_MODE_REFUSED",
    );
    let fd: i32 = checked(
        checked(std::env::var(RECEIPT_ENV), "CHILD_RECEIPT_FD_REQUIRED").parse(),
        "CHILD_RECEIPT_FD_CODEC",
    );
    need(fd >= 3, "CHILD_RECEIPT_FD_REQUIRED");
    let writer = unsafe { File::from_raw_fd(fd) };
    let m = checked(writer.metadata(), "CHILD_RECEIPT_PIPE_IO");
    need(
        m.mode() & libc::S_IFMT == libc::S_IFIFO && m.uid() == unsafe { libc::geteuid() },
        "CHILD_OWNED_RECEIPT_PIPE_REQUIRED",
    );
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    need(
        flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == 0,
        "CHILD_RECEIPT_PIPE_FLAGS",
    );
    IndexedStore::set_crash_receipt(writer);
    let point = if mode.ends_with("object") {
        Failpoint::KillObjectDurable
    } else if mode.ends_with("manifest") {
        Failpoint::KillManifestDurable
    } else {
        Failpoint::KillHeadDurable
    };
    let g = p.genesis();
    let original = p.original();
    let (mut wallet, mut view) = p.wallet(&g);
    if mode.starts_with("reserve-") {
        let selected = checked(
            wallet.select_recovery(&g.crypto(), &mut view, CHILD_REQUEST, original),
            "CHILD_GENUINE_RECOVERY_SELECTION",
        );
        drop(view);
        wallet.fail_once(point);
        let _ = checked(wallet.reserve_selected(selected), "CHILD_REAL_RESERVATION");
    } else {
        let proof = checked(
            wallet.retry_reserved(&mut view, CHILD_REQUEST),
            "CHILD_EXACT_RETAINED_RESERVATION",
        );
        let proof = checked(proof.prove(&g.crypto()), "CHILD_NATIVE_RECOVERY_PROOF");
        let proof = checked(
            wallet.check_proof(&g.crypto(), &mut view, proof),
            "CHILD_NATIVE_RECOVERY_RECHECK",
        );
        drop(view);
        let receipt = create600(&p.evidence_directory.join(format!("{mode}-selection-basis")));
        wallet.fail_next_operation_selection(CHILD_REQUEST, point, Some(receipt));
        let _ = checked(
            wallet.publish_checked(proof),
            "CHILD_REAL_FINAL_PUBLICATION",
        );
    }
    panic!("CHILD_ACTUAL_BOUNDARY_NOT_REACHED");
}
