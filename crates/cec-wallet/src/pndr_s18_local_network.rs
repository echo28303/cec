//! Thin, default-off process phases for the genuine local-network scenario.
//! This module owns no consensus, discovery catalog, payment or history substitute.
use crate::{
    pndr_envelope::PinnedWorker,
    pndr_import_history::{self, HistoryPaths},
    pndr_s17_fixture::{
        Check, EnrollmentRefs, Fixture, Receiver, need, new_dir, private_dir, read_private,
        write_private_new,
    },
    pndr_send_contact::CheckedReceivingPolicy,
    pndr_send_protection::{
        self as protect, Dependency, Obligation, ProtectionSource, Role, Scope,
        SocketProtectionSource,
    },
    wallet_store::pndr_recovery::{self, Original, PinnedArchiveWorker},
    wallet_v2::pndr_send::PndrBegin,
};
use cec_abci::genesis::ApplicationGenesis;
use cec_crypto::{
    FullViewingKey, Scope as KeyScope,
    pndr_nd1::{Context, Purpose},
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[path = "pndr_s18_public_inspection.rs"]
pub(super) mod public_inspection;

fn wallet_error(stage: &'static str, error: crate::WalletError) -> &'static str {
    // WalletError is a closed, payload-free enum with fixed Display labels.
    eprintln!("S18_WALLET_ERROR {stage} {error}");
    stage
}

/// Bound each selected-tail replay to the existing verifier turn limit and the
/// same phase deadline. A stopped prefix can resume only from its selected view.
fn selected_recipient_history_turns(
    start: u64,
    target: u64,
    deadline: Instant,
    mut advance: impl FnMut(u64, Instant) -> Check<u64>,
) -> Check {
    need(start <= target, "S23_REENTRY_RECIPIENT_HISTORY_CHANGED")?;
    need(Instant::now() < deadline, "S23_RECIPIENT_HISTORY_DEADLINE")?;
    let mut current = start;
    while current < target {
        need(Instant::now() < deadline, "S23_RECIPIENT_HISTORY_DEADLINE")?;
        let next = current
            .checked_add((target - current).min(crate::runtime_history::MAX_TURN))
            .ok_or("S23_RECIPIENT_HISTORY_HEIGHT")?;
        let selected = advance(next, deadline)?;
        need(selected == next, "S23_RECIPIENT_HISTORY_PROGRESS")?;
        need(Instant::now() < deadline, "S23_RECIPIENT_HISTORY_DEADLINE")?;
        current = selected;
    }
    Ok(())
}

/// Retained phase artifacts are immutable evidence. Re-entry may consume exact
/// bytes again, but neither a missing marker nor a partial file permits reset.
pub(super) fn retain_exact(path: &Path, bytes: &[u8]) -> Check {
    if path.try_exists().map_err(|_| "S23_REENTRY_METADATA")? {
        need(
            read_private(path, bytes.len())?.as_slice() == bytes,
            "S23_REENTRY_CONFLICT",
        )
    } else {
        write_private_new(path, bytes)
    }
}

/// A recovery replay creates its public cache exclusively. Each stopped-phase
/// attempt gets fresh cache DATA while retaining the same recovered quarantine.
/// Return an absent child: verify_history owns creation of public-pages itself.
pub(crate) fn fresh_cold_replay_path(parent: &Path) -> Check<PathBuf> {
    private_dir(parent)?;
    let mut nonce = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| "S23_COLD_REPLAY_NONCE")?;
    let work = parent.join(format!("cold-replay-{}", hex::encode(nonce)));
    new_dir(&work)?;
    Ok(work.join("public-pages"))
}

pub(super) fn retained_worker_capture(captures: &Path, expected_stdout: &[u8]) -> Check {
    private_dir(captures)?;
    let wait: serde_json::Value =
        serde_json::from_slice(&read_private(&captures.join("wait.json"), 4096)?)
            .map_err(|_| "S23_REENTRY_WORKER_WAIT")?;
    need(
        wait.as_object().is_some_and(|fields| fields.len() == 2)
            && wait["actual_exit"] == 0
            && wait.get("actual_signal") == Some(&serde_json::Value::Null)
            && read_private(&captures.join("stderr"), 4096)?.is_empty()
            && read_private(&captures.join("stdout"), 4096)?.as_slice() == expected_stdout,
        "S23_REENTRY_WORKER_RESULT",
    )
}

fn env_path(name: &str) -> Check<PathBuf> {
    std::env::var_os(name)
        .or_else(|| std::env::var_os(name.replace("_S18_", "_S19_")))
        .map(PathBuf::from)
        .ok_or("S18_ENVIRONMENT")
}
fn env_hash(name: &str) -> Check<[u8; 32]> {
    hex::decode(
        std::env::var(name)
            .or_else(|_| std::env::var(name.replace("_S18_", "_S19_")))
            .map_err(|_| "S18_ENVIRONMENT")?,
    )
    .map_err(|_| "S18_HASH")?
    .try_into()
    .map_err(|_| "S18_HASH")
}
fn role(name: &str) -> Check<(PathBuf, [u8; 32])> {
    Ok((env_path(name)?, env_hash(&format!("{name}_SHA256"))?))
}
fn context(f: &Fixture, purpose: Purpose, role: u8) -> Check<Context> {
    let c = f.genesis.ledger().context();
    Context::new(
        c.network,
        c.config,
        c.profile,
        f.genesis.ledger().genesis_hash(),
        purpose,
        role,
        1,
    )
    .map_err(|_| "S18_CONTEXT")
}
pub(super) struct Adapter {
    pub(super) f: Fixture,
    pub(super) lab: PathBuf,
    pub(super) providers: PathBuf,
    pub(super) blocks: PathBuf,
    pub(super) engine: PathBuf,
    pub(super) archive: PinnedArchiveWorker,
    pub(super) initial_height: u64,
    pub(super) factors: Option<PathBuf>,
}

/// Owned preparation ends before the common financial escape boundary.
/// This value is never a portable recovery kit or input to a cold restorer.
pub(super) struct PreparedSender {
    pub(super) receiver: Receiver,
    pub(super) command: [u8; 32],
    pub(super) native: Arc<cec_abci::pndr_publication::Authority>,
    pub(super) archive: pndr_recovery::CheckedSenderArchive,
    pub(super) source: SocketProtectionSource,
}
/// Exact signed/sealed state retained before publication and release. There is
/// no constructor for a new proof in the continuation that consumes this value.
pub(super) struct SignedSender {
    pub(super) receiver: Receiver,
    pub(super) command: [u8; 32],
}
/// Read-only construction of the same archive obligation. It deliberately has
/// no native publication authority and cannot release or upload a payment.
pub(super) struct ExistingProtection {
    pub(super) receiver: Receiver,
    pub(super) command: [u8; 32],
    pub(super) archive: pndr_recovery::CheckedSenderArchive,
    pub(super) source: SocketProtectionSource,
}
/// Exact finite probe selections. Compare raw paths so aliases never fall
/// through to a different transport/deadline or share another probe's output.
pub(super) fn complete_probe_work(root: &Path, endpoint: &Path) -> Check<PathBuf> {
    let selected =
        Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01/rescue-01");
    need(
        root.as_os_str() == selected.as_os_str(),
        "S23_COMPLETE_PROBE_LAYOUT",
    )?;
    for (socket, output) in [
        ("j2/c.sock", "control/rescue-protection-probe-02"),
        ("j3/c.sock", "control/rescue-protection-probe-03"),
    ] {
        if endpoint.as_os_str() == root.join(socket).as_os_str() {
            return Ok(root.join(output));
        }
    }
    Err("S23_COMPLETE_PROBE_LAYOUT")
}
fn complete_protection_pair(root: &Path, flow: &Path, endpoint: &Path, scratch: &Path) -> bool {
    let fixed =
        Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01/rescue-01");
    let selected = root.join("s23-flow-17");
    root.as_os_str() == fixed.as_os_str()
        && flow.as_os_str() == selected.as_os_str()
        && ((endpoint.as_os_str() == root.join("p/c.sock").as_os_str()
            && scratch.as_os_str() == selected.as_os_str())
            || complete_probe_work(root, endpoint)
                .is_ok_and(|work| scratch.as_os_str() == work.as_os_str()))
}
/// The maintained common checked financial gate, shared by S18 and S19 phases.
pub(super) fn release_checked(
    f: &Fixture,
    receiver: &mut Receiver,
    command: [u8; 32],
    native: &cec_abci::pndr_publication::Authority,
    archive: &pndr_recovery::CheckedSenderArchive,
    checked: &protect::CheckedProtection,
    sink: &mut dyn Write,
) -> Check {
    let mut authority = protect::NativeEscapeAuthority { authority: native };
    receiver
        .wallet
        .pndr_release_to(
            &mut receiver.view,
            &f.genesis.crypto(),
            command,
            checked,
            archive,
            native,
            &mut authority,
            sink,
        )
        .map_err(|e| wallet_error("S18_POST_GATE_RELEASE", e))
}
impl Adapter {
    pub(super) fn inspect_sender_loss(&self, controls: Vec<Vec<u8>>) -> Check {
        public_inspection::inspect_selected(self, 2, 1, controls)
    }
    fn load() -> Check<Self> {
        let root = env_path("CEC_PNDR_S18_ROOT")?;
        need(
            root.is_absolute()
                && [
                    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-01",
                    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-02",
                ]
                .iter()
                .any(|allowed| root.starts_with(allowed))
                && root.canonicalize().map_err(|_| "S18_SCOPE")? == root,
            "S18_SCOPE",
        )?;
        private_dir(&root)?;
        let helper = env_path("CEC_PNDR_S18_HISTORY_HELPER")?;
        let engine = env_path("CEC_PNDR_S18_ENGINE_GENESIS")?;
        let engine_bytes = read_private(&engine, 32 * 1024 * 1024)?;
        let genesis = ApplicationGenesis::load_pndr_evaluation(
            &helper,
            &engine,
            Sha256::digest(&*engine_bytes).into(),
            env_hash("CEC_PNDR_S18_CONFIG_SHA256")?,
            cec_crypto::ProfileArtifacts::embedded(),
        )
        .map_err(|_| "S18_AUTHENTIC_GENESIS")?;
        let (worker, hash) = role("CEC_PNDR_S18_ENVELOPE_WORKER")?;
        let (archive, ah) = role("CEC_PNDR_S18_ARCHIVE_WORKER")?;
        let initial_height = std::env::var("CEC_PNDR_S18_INITIAL_HEIGHT")
            .map_err(|_| "S18_INITIAL_HEIGHT")?
            .parse::<u64>()
            .map_err(|_| "S18_INITIAL_HEIGHT")?;
        need(initial_height > 0, "S18_INITIAL_HEIGHT")?;
        Ok(Self {
            f: Fixture {
                source: engine.parent().ok_or("S18_ENGINE")?.to_path_buf(),
                cases: root,
                helper,
                genesis,
                worker: PinnedWorker::pin(&worker, hash).map_err(|_| "S18_ENVELOPE_PIN")?,
            },
            lab: env_path("CEC_PNDR_S18_LAB_RUN")?,
            providers: env_path("CEC_PNDR_S18_PROVIDERS")?,
            blocks: env_path("CEC_PNDR_S18_BLOCKS")?,
            engine,
            archive: PinnedArchiveWorker::pin(&archive, ah).map_err(|_| "S18_ARCHIVE_PIN")?,
            initial_height,
            factors: None,
        })
    }
    pub(super) fn owner(&self, n: usize) -> PathBuf {
        self.f.cases.join(format!("owner-{n}"))
    }
    pub(super) fn hop(&self, h: usize) -> PathBuf {
        if [
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-01",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-02",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-03",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-04",
        ]
        .iter()
        .any(|root| self.providers == Path::new(root))
        {
            return self.providers.join(if h == 0 { "p" } else { "q" });
        }
        if h == 0
            && self
                .providers
                .starts_with("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01")
        {
            return self.providers.clone();
        }
        self.providers.join(format!("hop-{h}"))
    }
    pub(super) fn original(&self, n: usize) -> Check<Original> {
        Ok(Original(
            read_private(
                &self
                    .factors
                    .as_ref()
                    .map_or_else(|| self.owner(n), |p| p.join(format!("owner-{n}")))
                    .join("original"),
                160,
            )?
            .as_slice()
            .try_into()
            .map_err(|_| "S18_ORIGINAL")?,
        ))
    }
    pub(super) fn backend(&self, n: usize) -> PathBuf {
        self.factors
            .as_ref()
            .map_or_else(
                || self.owner(n).join("recovery"),
                |p| p.join(format!("owner-{n}")),
            )
            .join("original-recovery-backend")
    }
    pub(super) fn open(&self, n: usize) -> Check<Receiver> {
        let root = self.owner(n);
        let (wallet, view) = pndr_import_history::reopen(
            &root.join("wallet"),
            &root.join("keyring"),
            &self.f.genesis,
            &root.join("public-pages"),
        )
        .map_err(|_| "S18_ORIGINAL_REOPEN")?;
        Ok(Receiver { wallet, view, root })
    }
    pub(super) fn advance(&self, r: &mut Receiver, height: u64) -> Check {
        r.view = pndr_import_history::advance(
            &mut r.wallet,
            &self.f.genesis,
            &HistoryPaths {
                helper: &self.f.helper,
                engine_genesis: &self.engine,
                blocks: &self.blocks,
                pages: &r.root.join("public-pages"),
            },
            height,
        )
        .map_err(|_| "S18_VERIFIED_HISTORY")?;
        Ok(())
    }
    fn enroll(&self) -> Check {
        self.enroll_selected(3, false)
    }
    pub(super) fn enroll_selected(&self, owners: usize, offline: bool) -> Check {
        need((2..=3).contains(&owners), "S18_ENROLLMENT_OWNER_COUNT")?;
        for (n, name) in [(1, "alice"), (2, "bob"), (3, "carol")]
            .into_iter()
            .take(owners)
        {
            let root = self.owner(n);
            let mut r = if offline {
                if n == 1 {
                    self.f.fresh_sender("owner-1")?
                } else {
                    self.f
                        .fresh(&format!("owner-{n}"), n, self.initial_height)?
                }
            } else {
                new_dir(&root)?;
                // Only the purpose-tagged pre-genesis setup supplies the lab seed.
                let setup = crate::wallet_setup::WalletSetup::read_data(
                    &self.lab.join("wallets").join(name),
                    &self.lab.join("keyrings").join(name),
                )
                .map_err(|_| "S18_LAB_SEED_OPEN")?;
                need(
                    setup.network == self.f.genesis.ledger().context().network
                        && setup.profile == self.f.genesis.ledger().descriptor().base_profile_id(),
                    "S18_LAB_NETWORK",
                )?;
                let seed = Zeroizing::new(setup.seed);
                drop(setup);
                let (wallet, view) = pndr_import_history::create_fresh_local_network(
                    &root.join("wallet"),
                    &root.join("keyring"),
                    seed,
                    &self.f.genesis,
                    &HistoryPaths {
                        helper: &self.f.helper,
                        engine_genesis: &self.engine,
                        blocks: &self.blocks,
                        pages: &root.join("public-pages"),
                    },
                    self.initial_height,
                )
                .map_err(|_| "S18_FRESH_V2")?;
                Receiver {
                    wallet,
                    view,
                    root: root.clone(),
                }
            };
            let mut privacy_values = vec![
                r.wallet
                    .store
                    .seed_copy()
                    .map_err(|_| "S18_PRIVACY_OWNER_SEED")?
                    .as_slice()
                    .to_vec(),
            ];
            let original = pndr_recovery::joint_enrollment(&mut r.wallet.store)
                .map_err(|e| wallet_error("S18_ORIGINAL_ENROLLMENT", e))?;
            r.wallet
                .refresh_view(&mut r.view)
                .map_err(|e| wallet_error("S18_ORIGINAL_ENROLLMENT_REFRESH", e))?;
            write_private_new(&root.join("original"), &original.0)?;
            let recovery = self
                .backend(n)
                .parent()
                .ok_or("S18_RECOVERY_ROOT")?
                .to_path_buf();
            new_dir(&recovery)?;
            if self.factors.is_some() {
                write_private_new(&recovery.join("original"), &original.0)?;
            }
            self.archive
                .enroll_original(&original, &self.backend(n), &recovery)
                .map_err(|_| "S18_ORIGINAL_RECOVERY_ENROLLMENT")?;
            for role in if n == 1 {
                vec![2]
            } else if n == 2 && owners == 3 {
                vec![1, 2]
            } else {
                vec![1]
            } {
                let keyroot = root.join(format!("role-{role}"));
                new_dir(&keyroot)?;
                let mut seed = Zeroizing::new([0u8; 32]);
                OsRng.fill_bytes(seed.as_mut());
                let key = self
                    .archive
                    .protect_delivery_key(
                        &original,
                        &self.backend(n),
                        &context(&self.f, Purpose::Note, role)?,
                        &context(&self.f, Purpose::LaterReference, role)?,
                        &seed,
                        &keyroot,
                    )
                    .map_err(|_| "S18_ORIGINAL_DELIVERY_PROTECTION")?;
                write_private_new(&keyroot.join("key.cipher"), key.ciphertext())?;
                write_private_new(&keyroot.join("delivery.public"), key.delivery_public())?;
                write_private_new(&keyroot.join("recovery.public"), key.recovery_public())?;
                // Original receiver-side grants are enrolled before any sender proof.
                for purpose in [Purpose::Note, Purpose::LaterReference] {
                    let grant = crate::pndr_envelope::DeliveryGrant::new(
                        *seed,
                        context(&self.f, purpose, role)?,
                    );
                    r.wallet
                        .pndr_enroll_delivery(&mut r.view, &grant)
                        .map_err(|e| wallet_error("S18_ORIGINAL_GRANT_ENROLLMENT", e))?;
                    let generation = r.wallet.store.generation();
                    let selection = r.view.selection_hash();
                    r.wallet
                        .pndr_enroll_delivery(&mut r.view, &grant)
                        .map_err(|e| wallet_error("S18_ORIGINAL_GRANT_REPEAT", e))?;
                    need(
                        r.wallet.store.generation() == generation
                            && r.view.selection_hash() == selection,
                        "S18_ORIGINAL_GRANT_IDEMPOTENT",
                    )?;
                }

                privacy_values.extend([
                    seed.as_slice().to_vec(),
                    context(&self.f, Purpose::Note, role)?.encode().to_vec(),
                    context(&self.f, Purpose::LaterReference, role)?
                        .encode()
                        .to_vec(),
                    key.ciphertext().to_vec(),
                    key.delivery_public().to_vec(),
                    key.recovery_public().to_vec(),
                ]);
            }
            public_inspection::capture_enrollment(
                &root.join("privacy-enrollment.json"),
                privacy_values,
            )?;
            let notes = r
                .wallet
                .store
                .inspection_notes_and_locks()
                .map_err(|_| "S18_NOTE_INSPECTION")?
                .0;
            need(
                if n == 1 {
                    !notes.is_empty()
                } else {
                    notes.is_empty()
                },
                "S18_GENESIS_FUNDING",
            )?;
        }
        Ok(())
    }
    fn contacts(&self) -> Check {
        self.contacts_selected(2, false)
    }
    pub(super) fn contacts_selected(&self, hops: usize, offline: bool) -> Check {
        self.contacts_selected_inner(hops, offline, false)
    }
    /// S23 no longer needs the lab's seed containers after original enrollment.
    /// The same protected owner store supplies its own original contact material.
    pub(super) fn contacts_selected_private(&self, hops: usize) -> Check {
        self.contacts_selected_inner(hops, false, true)
    }
    fn contacts_selected_inner(&self, hops: usize, offline: bool, enrolled: bool) -> Check {
        need((1..=2).contains(&hops), "S18_CONTACT_HOP_COUNT")?;
        for h in 0..hops {
            let hop = self.hop(h);
            let enrollment = read_private(&hop.join("enrollment"), 16384)?;
            let (_, recipient, sender) = protect::enrollment_context(&enrollment)
                .map_err(|_| "S18_ORIGINAL_SERVICE_ENROLLMENT")?;
            for (owner, role, refs, name) in [
                (h + 1, 2, sender, "sender-contact"),
                (h + 2, 1, recipient, "recipient-contact"),
            ] {
                // This enrollment-only phase signs originals before any send process.
                let root = self.owner(owner).join(format!("role-{role}"));
                let seed = if enrolled {
                    self.open(owner)?
                        .wallet
                        .store
                        .seed_copy()
                        .map_err(|_| "S23_ENROLLED_CONTACT_SEED")?
                } else if offline {
                    let bytes =
                        read_private(&self.f.source.join(format!("owner-{owner}-seed.bin")), 32)?;
                    Zeroizing::new(
                        <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "S18_CONTACT_SEED")?,
                    )
                } else {
                    let setup = crate::wallet_setup::WalletSetup::read_data(
                        &self
                            .lab
                            .join("wallets")
                            .join(["alice", "bob", "carol"][owner - 1]),
                        &self
                            .lab
                            .join("keyrings")
                            .join(["alice", "bob", "carol"][owner - 1]),
                    )
                    .map_err(|_| "S18_CONTACT_OWNER_OPEN")?;
                    need(
                        setup.network == self.f.genesis.ledger().context().network
                            && setup.profile
                                == self.f.genesis.ledger().descriptor().base_profile_id(),
                        "S18_CONTACT_SETUP_CONTEXT",
                    )?;
                    Zeroizing::new(setup.seed)
                };
                let refs = EnrollmentRefs {
                    recovery_key: read_private(&root.join("recovery.public"), 1216)?
                        .as_slice()
                        .try_into()
                        .map_err(|_| "S18_RECOVERY_KEY")?,
                    directory: refs.directory,
                    arrangement: refs.arrangement,
                    policy: refs.policy,
                    locator: Sha256::digest(
                        read_private(&root.join("key.cipher"), 65536)?.as_slice(),
                    )
                    .into(),
                };
                // Original enrollment signs the exact public destination and service refs.
                let domain = self.f.genesis.ledger().context();
                let sk = cec_crypto::SpendingKey::from_zip32_seed(
                    seed.as_ref(),
                    1,
                    zip32::AccountId::ZERO,
                )
                .map_err(|_| "S18_CONTACT_OWNER")?;
                drop(seed);
                let destination = FullViewingKey::from(&sk)
                    .address_at(
                        0u32,
                        if role == 2 {
                            KeyScope::Internal
                        } else {
                            KeyScope::External
                        },
                    )
                    .to_raw_address_bytes();
                let issuer = cec_crypto::pndr_contacts::ContactIssuer::generate()
                    .map_err(|_| "S18_CONTACT_ISSUER")?;
                let pk = issuer.public_key().contact_exchange_bytes();
                let mut body = b"PNDRS08B\x01".to_vec();
                body.extend(1u16.to_be_bytes());
                body.extend(pk);
                for d in [
                    domain.network,
                    domain.config,
                    domain.profile,
                    self.f.genesis.ledger().genesis_hash(),
                ] {
                    body.extend(d)
                }
                body.extend(1u64.to_be_bytes());
                body.extend([0u8; 32]);
                body.extend(100u64.to_be_bytes());
                body.extend(900u64.to_be_bytes());
                body.push(3);
                body.extend(destination);
                body.extend(1u64.to_be_bytes());
                body.extend(read_private(&root.join("delivery.public"), 1216)?.as_slice());
                body.extend(1u64.to_be_bytes());
                body.extend(refs.recovery_key);
                body.push(0);
                for s in [0x647au16, 1, 3] {
                    body.extend(s.to_be_bytes())
                }
                for r in [refs.directory, refs.arrangement, refs.policy, refs.locator] {
                    body.extend(r)
                }
                body.push(1);
                need(
                    body.len() == cec_crypto::pndr_contacts::BUNDLE_BODY_LEN,
                    "S18_CONTACT_BODY",
                )?;
                body.extend(issuer.sign_bundle(&body).map_err(|_| "S18_CONTACT_SIGN")?);
                let target = hop.join(name);
                new_dir(&target)?;
                write_private_new(&target.join("independent-root.bin"), &pk)?;
                write_private_new(&target.join("signed-original-bundle.bin"), &body)?;
            }
        }
        Ok(())
    }
    fn policy(&self, h: usize, sender: bool) -> Check<CheckedReceivingPolicy> {
        let root = self.hop(h).join(if sender {
            "sender-contact"
        } else {
            "recipient-contact"
        });
        CheckedReceivingPolicy::verify(
            &read_private(&root.join("signed-original-bundle.bin"), 8192)?,
            read_private(&root.join("independent-root.bin"), 32)?
                .as_slice()
                .try_into()
                .map_err(|_| "S18_CONTACT_ROOT")?,
            &context(&self.f, Purpose::Note, if sender { 2 } else { 1 })?,
            100,
        )
        .map_err(|_| "S18_ORIGINAL_CONTACT_VERIFY")
    }
    fn bootstrap(
        &self,
        r: &mut Receiver,
        h: usize,
    ) -> Check<Arc<cec_abci::pndr_publication::Authority>> {
        use cec_abci::pndr_publication::{Authority, Floor};
        let hop = self.hop(h);
        let enrollment = read_private(&hop.join("enrollment"), 16384)?;
        let (pair, _, _) =
            protect::enrollment_context(&enrollment).map_err(|_| "S18_ENROLLMENT")?;
        let writer = read_private(&hop.join("writer-context"), 40)?;
        need(writer.len() == 40, "S18_WRITER_CONTEXT")?;
        let root = r.root.join("native-verifier");
        new_dir(&root)?;
        let (path, hash) = role("CEC_PNDR_S18_ARCHIVE_VERIFIER")?;
        let verifier = Arc::new(
            cec_abci::pndr_archive::Verifier::pin(&path, hash, &root, 60)
                .map_err(|_| "S18_VERIFIER_PIN")?,
        );
        let floor = Floor::genesis(&pair).map_err(|_| "S18_FLOOR")?;
        let capacity = pair.capacity;
        let authority = Arc::new(
            Authority::connect(
                pair,
                u64::from_be_bytes(writer[..8].try_into().map_err(|_| "S18_WRITER_CONTEXT")?),
                writer[8..].try_into().map_err(|_| "S18_WRITER_CONTEXT")?,
                [floor; 2],
                Arc::new(
                    cec_abci::pndr_transport::UnixTransport::new_for_capacity(
                        &hop.join("c.sock"),
                        capacity,
                    )
                    .map_err(|_| "S18_NATIVE_TRANSPORT")?,
                ),
                verifier,
            )
            .map_err(|_| "S18_NATIVE_AUTHORITY")?,
        );
        let archive = r.root.join("initial-native.archive");
        pndr_recovery::export_joint(&mut r.wallet.store, &self.original(h + 1)?, &archive)
            .map_err(|_| "S18_BOOTSTRAP_ARCHIVE")?;
        r.wallet
            .store
            .bootstrap_pndr_publication(
                authority.clone(),
                read_private(&archive, 1_300_000)?.to_vec(),
            )
            .map_err(|e| wallet_error("S18_NATIVE_BOOTSTRAP", e))?;
        r.wallet
            .refresh_view(&mut r.view)
            .map_err(|_| "S18_REFRESH")?;
        Ok(authority)
    }
    // Retained-state diagnosis only: no proof generation, release or network.
    fn inspect_failed_send(&self) -> Check {
        let mut r = self.open(1)?;
        let (_, locks) = r
            .wallet
            .store
            .inspection_notes_and_locks()
            .map_err(|_| "S18_RETAINED_LOCK_INSPECTION")?;
        need(locks.len() == 1, "S18_RETAINED_LOCK_COUNT")?;
        for (_, lock) in &locks {
            need(lock.current_child.is_none(), "S18_RETAINED_CHILD")?;
            let intent = r
                .wallet
                .store
                .intent_data(&lock.original)
                .map_err(|_| "S18_RETAINED_INTENT")?;
            need(intent.original.is_none(), "S18_RETAINED_UNSIGNED_INTENT")?;
            need(
                r.wallet
                    .store
                    .pndr_send_request(&lock.original)
                    .map_err(|_| "S18_RETAINED_REQUEST")?
                    .is_some(),
                "S18_RETAINED_REQUEST",
            )?;
            need(
                r.wallet
                    .store
                    .pndr_outbox(&lock.original)
                    .map_err(|_| "S18_RETAINED_OUTBOX")?
                    .is_none(),
                "S18_RETAINED_OUTBOX_PRESENT",
            )?;
        }
        write_private_new(&self.f.cases.join("failed-send-inspection.json"),
            br#"{"schema":"cec-pndr-s18-failed-send-v1","retained_reservations":1,"signed_outboxes":0,"proof_regenerated":false,"release_attempted":false}"#)?;
        Ok(())
    }
    pub(super) fn prepare_sender(&self, h: usize) -> Check<PreparedSender> {
        let recipient = self.policy(h, false)?;
        let sender = self.policy(h, true)?;
        let signed = self.prepare_sender_signed(h, &recipient, &sender, None)?;
        self.protect_signed_sender(h, signed)
    }
    /// S23 first pins freshly enrolled stores before any original native archive
    /// export or financial intent. It never changes an existing route policy.
    pub(super) fn pin_private_owners(
        &self,
        owners: usize,
        selection: &crate::private_network::CheckedSelection,
    ) -> Check {
        need(
            (2..=3).contains(&owners) && selection.matches_genesis(&self.f.genesis),
            "S23_PRIVATE_ENROLLMENT_CONTEXT",
        )?;
        for owner in 1..=owners {
            let mut r = self.open(owner)?;
            r.wallet
                .store
                .private_transport_pin(Some(selection.durable_pin()))
                .map_err(|_| "S23_PRIVATE_ENROLLMENT_PIN")?;
            r.wallet
                .refresh_view(&mut r.view)
                .map_err(|_| "S23_PRIVATE_ENROLLMENT_VIEW")?;
        }
        Ok(())
    }
    pub(super) fn prepare_sender_signed(
        &self,
        h: usize,
        recipient: &CheckedReceivingPolicy,
        sender: &CheckedReceivingPolicy,
        selection: Option<&crate::private_network::CheckedSelection>,
    ) -> Check<SignedSender> {
        let mut r = self.open(h + 1)?;
        if let Some(selection) = selection {
            need(
                selection.matches_genesis(&self.f.genesis),
                "S23_PRIVATE_SEND_CONTEXT",
            )?;
            r.wallet
                .store
                .private_transport_pin(Some(selection.durable_pin()))
                .map_err(|_| "S23_PRIVATE_SEND_PIN")?;
        } else {
            r.wallet
                .store
                .private_transport_pin(None)
                .map_err(|_| "S23_PRIVATE_SEND_DOWNGRADE")?;
        }
        let initial_notes = r
            .wallet
            .store
            .inspection_notes_and_locks()
            .map_err(|_| "S18_INITIAL_ACCOUNTING")?
            .0;
        let initial_balance = initial_notes.iter().try_fold(0u64, |sum, note| {
            sum.checked_add(note.value).ok_or("S18_ACCOUNTING_OVERFLOW")
        })?;

        let mut command = [0u8; 32];
        OsRng.fill_bytes(&mut command);
        let amount = if h == 0 { 500 } else { 300 };
        let request = crate::PaymentRequest {
            network: self.f.genesis.ledger().context().network,
            receiver: Option::<cec_crypto::Address>::from(
                cec_crypto::Address::from_raw_address_bytes(&recipient.destination()),
            )
            .ok_or("S18_DESTINATION")?,
            amount,
        };
        let proof = match r
            .wallet
            .pndr_begin_send(
                &mut r.view,
                command,
                &request,
                &recipient,
                &sender,
                recipient.trusted_now().max(sender.trusted_now()),
            )
            .map_err(|e| wallet_error("S18_BEGIN_SEND", e))?
        {
            PndrBegin::Proof(p) => p,
            PndrBegin::Retained => return Err("S18_FRESH_COMMAND_REQUIRED"),
        };
        r.wallet
            .refresh_view(&mut r.view)
            .map_err(|_| "S18_RESERVATION_REFRESH")?;
        let intent = r
            .wallet
            .store
            .intent_data(&command)
            .map_err(|_| "S18_INTENT")?;
        let fee = self.f.genesis.ledger().descriptor().fee();
        need(
            intent.amount == amount
                && intent
                    .change
                    .checked_add(amount)
                    .and_then(|v| v.checked_add(fee))
                    == Some(initial_balance),
            "S18_INPUT_OUTPUT_FEE_ACCOUNTING",
        )?;
        if h == 1 {
            let nf = read_private(&r.root.join("received-nullifier"), 32)?;
            let nf: [u8; 32] = nf.as_slice().try_into().map_err(|_| "S18_RECEIVED_NF")?;
            need(
                intent.inputs == vec![nf],
                "S18_EXACT_RECEIVED_NOTE_CONSUMPTION",
            )?;
        }
        println!("S18_OPERATION PROOF START");
        let signed = r
            .wallet
            .pndr_prove_current(
                &mut r.view,
                &self.f.genesis.crypto(),
                proof,
                recipient.trusted_now().max(sender.trusted_now()),
            )
            .map_err(|_| "S18_NATIVE_PROOF")?;
        println!("S18_OPERATION PROOF PASS");
        r.wallet
            .pndr_commit_signed(&mut r.view, &self.f.genesis.crypto(), signed)
            .map_err(|e| wallet_error("S18_COMMIT_SIGNED", e))?;
        r.wallet
            .refresh_view(&mut r.view)
            .map_err(|_| "S18_SIGNED_REFRESH")?;
        let (seal, hash) = role("CEC_PNDR_S18_SEAL_WORKER")?;
        let seal =
            crate::pndr_seal::PinnedSealWorker::pin(&seal, hash).map_err(|_| "S18_SEAL_PIN")?;
        r.wallet
            .pndr_seal_outbox(
                &mut r.view,
                command,
                &seal,
                Duration::from_secs(30),
                recipient.trusted_now().max(sender.trusted_now()),
            )
            .map_err(|e| wallet_error("S18_SEAL_OUTBOX", e))?;
        Ok(SignedSender {
            receiver: r,
            command,
        })
    }
    /// Continue the exact persisted signed/sealed candidate, without building,
    /// signing or generating another command. The original legacy path shares it.
    pub(super) fn protect_signed_sender(
        &self,
        h: usize,
        signed: SignedSender,
    ) -> Check<PreparedSender> {
        let mut signed = signed;
        let native = self.bootstrap(&mut signed.receiver, h)?;
        self.protect_signed_sender_inner(h, signed, native, None, false)
    }
    /// The separately enrolled S23 rescue keeps genuine fresh bootstrap, then
    /// requests only the upload ACK before the unchanged challenged evidence.
    pub(super) fn protect_fresh_private_signed_sender_upload_only(
        &self,
        h: usize,
        mut signed: SignedSender,
        selected_flow: &Path,
    ) -> Check<PreparedSender> {
        let root = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01/rescue-01",
        );
        need(
            h == 0
                && self.f.cases == root.join("devices")
                && self.providers == root.join("p")
                && selected_flow == root.join("s23-flow-15"),
            "S23_FRESH_UPLOAD_ACK_LAYOUT",
        )?;
        let native = self.bootstrap(&mut signed.receiver, h)?;
        self.protect_signed_sender_inner(h, signed, native, None, true)
    }
    /// The same protection tail after an independently reconciled retained
    /// bootstrap. This never constructs, signs, seals or bootstraps a candidate.
    pub(super) fn protect_retained_signed_sender(
        &self,
        h: usize,
        signed: SignedSender,
        native: Arc<cec_abci::pndr_publication::Authority>,
        ordered_archive: &[Vec<u8>],
    ) -> Check<PreparedSender> {
        need(
            (2..=24).contains(&ordered_archive.len()),
            "S18_ORDERED_ARCHIVE_BOUND",
        )?;
        self.protect_signed_sender_inner(h, signed, native, Some(ordered_archive), false)
    }
    /// Explicit S23 continuation only. The common tail still requires freshly
    /// challenged protection evidence after this upload acknowledgement.
    pub(super) fn protect_retained_signed_sender_upload_only(
        &self,
        h: usize,
        signed: SignedSender,
        native: Arc<cec_abci::pndr_publication::Authority>,
        ordered_archive: &[Vec<u8>],
    ) -> Check<PreparedSender> {
        need(
            public_inspection::retained_sender_scope(&self.f.cases, &self.providers, h)
                && (2..=24).contains(&ordered_archive.len()),
            "S23_UPLOAD_ONLY_SCOPE",
        )?;
        self.protect_signed_sender_inner(h, signed, native, Some(ordered_archive), true)
    }
    fn protect_signed_sender_inner(
        &self,
        h: usize,
        signed: SignedSender,
        native: Arc<cec_abci::pndr_publication::Authority>,
        ordered_archive: Option<&[Vec<u8>]>,
        upload_only: bool,
    ) -> Check<PreparedSender> {
        let ExistingProtection {
            receiver,
            command,
            archive,
            mut source,
        } = self.sender_protection_source(h, signed, ordered_archive, upload_only, None)?;
        source.refresh().map_err(|_| "S18_COMPLETE_PROTECTION")?;
        Ok(PreparedSender {
            receiver,
            command,
            native,
            archive,
            source,
        })
    }
    /// Exact rescue continuation two only: no upload, signing or bootstrap.
    /// Caller first authenticates the frozen pin, manifest and existing corpus.
    pub(super) fn existing_complete_sender_protection(
        &self,
        signed: SignedSender,
        ordered_archive: &[Vec<u8>],
        selected_flow: &Path,
        endpoint: &Path,
        scratch: &Path,
    ) -> Check<ExistingProtection> {
        let root = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01/rescue-01",
        );
        need(
            self.f.cases == root.join("devices")
                && self.providers == root.join("p")
                && complete_protection_pair(root, selected_flow, endpoint, scratch)
                && (2..=24).contains(&ordered_archive.len()),
            "S23_COMPLETE_PROTECTION_SCOPE",
        )?;
        self.sender_protection_source(
            0,
            signed,
            Some(ordered_archive),
            false,
            Some((endpoint, scratch)),
        )
    }
    fn sender_protection_source(
        &self,
        h: usize,
        signed: SignedSender,
        ordered_archive: Option<&[Vec<u8>]>,
        upload_only: bool,
        complete_existing: Option<(&Path, &Path)>,
    ) -> Check<ExistingProtection> {
        let SignedSender {
            receiver: mut r,
            command,
        } = signed;
        let hop = self.hop(h);
        let endpoint = complete_existing.map_or_else(
            || hop.join("c.sock"),
            |(endpoint, _)| endpoint.to_path_buf(),
        );
        let enrollment = read_private(&hop.join("enrollment"), 16384)?;
        let (pair, _, _) =
            protect::enrollment_context(&enrollment).map_err(|_| "S18_ENROLLMENT")?;
        let capacity = pair.capacity;
        let copies = protect::coordinator_request_for_capacity(&endpoint, 24, &[], capacity)
            .map_err(|_| "S18_NATIVE_COPIES")?;
        let mut cursor = Cursor::new(&copies);
        let count = cursor.byte()? as usize;
        need(
            count > 0 && count <= capacity.max_members(),
            "S18_NATIVE_COPY_BOUND",
        )?;
        let mut native_copies = Vec::new();
        for _ in 0..count {
            let kind = cursor.byte()?;
            need(kind <= 2, "S18_NATIVE_COPY_KIND")?;
            native_copies.push((kind, cursor.blob(65536)?.to_vec()));
        }
        cursor.end()?;
        if complete_existing.is_some() {
            let ordered = ordered_archive.ok_or("S23_COMPLETE_ARCHIVE_REQUIRED")?;
            need(
                native_copies.len() == ordered.len() + 1
                    && native_copies.iter().enumerate().all(|(index, (kind, _))| {
                        *kind
                            == if index == 0 {
                                0
                            } else if index == ordered.len() {
                                2
                            } else {
                                1
                            }
                    }),
                "S23_COMPLETE_NATIVE_COPIES",
            )?;
        }
        // Retained discovery returns an object lookup, whose iteration order
        // is not stream order. Its caller must supply the authenticated signed
        // closure order. Keep all op24 copies below for OwnerControl coverage.
        let fresh_archive;
        let ordered_archive = match ordered_archive {
            Some(objects) => {
                for (index, object) in objects.iter().enumerate() {
                    let kind = u8::from(index != 0);
                    need(
                        native_copies
                            .iter()
                            .filter(|(k, bytes)| *k == kind && bytes == object)
                            .count()
                            == 1,
                        "S18_ORDERED_ARCHIVE_COPY",
                    )?;
                }
                objects
            }
            None => {
                let latest = native_copies
                    .iter()
                    .rposition(|(k, _)| *k == 0)
                    .ok_or("S18_CAPSULE")?;
                fresh_archive = std::iter::once(native_copies[latest].1.clone())
                    .chain(
                        native_copies
                            .iter()
                            .skip(latest + 1)
                            .take_while(|(k, _)| *k == 1)
                            .map(|(_, bytes)| bytes.clone()),
                    )
                    .collect::<Vec<_>>();
                need(fresh_archive.len() >= 2, "S18_ARCHIVE_STREAM")?;
                fresh_archive.as_slice()
            }
        };
        let archive = self
            .archive
            .audit_existing_sender_archive(
                &mut r.wallet.store,
                &self.original(h + 1)?,
                &self.backend(h + 1),
                command,
                &ordered_archive[0],
                &ordered_archive[1..],
                complete_existing.map_or(r.root.as_path(), |(_, scratch)| scratch),
            )
            .map_err(|e| wallet_error("S18_NATIVE_ARCHIVE_AUDIT", e))?;
        let outbox = r
            .wallet
            .store
            .pndr_outbox(&command)
            .map_err(|_| "S18_OUTBOX")?
            .ok_or("S18_OUTBOX")?;
        let frames = r
            .wallet
            .store
            .pndr_frames(&command)
            .map_err(|_| "S18_FRAMES")?
            .ok_or("S18_FRAMES")?;
        if complete_existing.is_some() {
            self.audit_retained_sender_corpus(&mut r.wallet.store, command)?;
        } else {
            public_inspection::capture_sender(self, &mut r, h, command)?;
        }
        let mut nodes = Vec::new();
        let mut objects = Vec::new();
        let mut add = |scope: Scope, role: Role, bytes: &[u8], ancestors: Vec<usize>| {
            let i = nodes.len();
            nodes.push(Dependency {
                scope,
                role,
                digest: Sha256::digest(bytes).into(),
                length: bytes.len() as u32,
                generation: 1,
                ancestors,
            });
            objects.push((scope, bytes.to_vec()));
            i
        };
        for (i, owner, role, scope) in [
            (0, h + 2, 1, Scope::Recipient),
            (1, h + 1, 2, Scope::Sender),
        ] {
            let cipher = read_private(
                &self.owner(owner).join(format!("role-{role}/key.cipher")),
                65536,
            )?;
            let key = add(scope, Role::RecoveryKey, &cipher, vec![]);
            add(scope, Role::Note, &frames[i].note, vec![key]);
            add(scope, Role::FinalReference, &frames[i].reference, vec![key]);
        }
        for (kind, bytes) in &native_copies {
            add(
                Scope::Sender,
                match kind {
                    0 => Role::OwnerCapsule,
                    1 => Role::FinancialArchive,
                    2 => Role::OwnerControl,
                    _ => return Err("S18_COPY_KIND"),
                },
                bytes,
                vec![],
            );
        }
        let obligation = Obligation {
            command,
            candidate: Sha256::digest(&outbox.bytes).into(),
            local_state: archive.local_state(),
            nodes,
        };
        obligation
            .identity_for_capacity(capacity)
            .map_err(|_| "S18_OBLIGATION")?;
        let mut upload = vec![objects.len() as u8];
        let mut slots = [0u8; 2];
        for (scope, bytes) in &objects {
            let owner = if *scope == Scope::Recipient { 0 } else { 1 };
            upload.extend([owner as u8, slots[owner]]);
            slots[owner] += 1;
            upload.extend((bytes.len() as u32).to_be_bytes());
            upload.extend(bytes);
        }
        if complete_existing.is_some() {
            // Existing fully protected objects are never sent through upload
            // operations 18/34. Fresh evidence below still challenges all four
            // namespaces and executes the unchanged CheckedProtection verifier.
        } else if upload_only {
            protect::coordinator_upload_only(&endpoint, &upload, capacity)
                .map_err(|_| "S18_PROVIDER_UPLOAD")?;
        } else {
            protect::coordinator_request_for_capacity(&endpoint, 18, &upload, capacity)
                .map_err(|_| "S18_PROVIDER_UPLOAD")?;
        }
        let enrollment = read_private(&hop.join("enrollment"), 16384)?;
        let source = SocketProtectionSource::enrolled(
            endpoint,
            &enrollment,
            obligation,
            archive.clone(),
            env_path("CEC_PNDR_S18_CLOCK")?,
            180,
        )
        .map_err(|_| "S18_PROTECTION_SOURCE")?;
        Ok(ExistingProtection {
            receiver: r,
            command,
            archive,
            source,
        })
    }
    fn send(&self, h: usize) -> Check {
        let mut prepared = self.prepare_sender(h)?;
        let checked = prepared
            .source
            .refresh()
            .map_err(|_| "S18_COMPLETE_PROTECTION")?;
        let PreparedSender {
            receiver: mut r,
            command,
            native,
            archive,
            source: _,
        } = prepared;
        let hop = self.hop(h);
        let outbox = r
            .wallet
            .store
            .pndr_outbox(&command)
            .map_err(|_| "S18_OUTBOX")?
            .ok_or("S18_OUTBOX")?;
        let tx = outbox.tx;
        let intent = r
            .wallet
            .store
            .intent_data(&command)
            .map_err(|_| "S18_INTENT")?;
        let sink_path = env_path("CEC_PNDR_S18_RELEASE_SINK")?;
        let mut sink = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&sink_path)
            .map_err(|_| "S18_POST_GATE_SINK")?;
        release_checked(
            &self.f, &mut r, command, &native, &archive, &checked, &mut sink,
        )?;
        sink.sync_all().map_err(|_| "S18_RELEASE_SYNC")?;
        drop(sink);
        need(
            read_private(&sink_path, 32768)?.as_slice() == outbox.bytes.as_slice(),
            "S18_EXACT_RELEASED_BYTES",
        )?;
        write_private_new(&hop.join("released-complete"), b"S18_RELEASE_COMPLETE\n")?;
        println!("S18_PHASE RELEASE PASS");
        // The relay writes this only after exporting the real network's signed
        // blocks. Height is DATA; advance independently authenticates every block.
        let ready = hop.join("final-height");
        let deadline = Instant::now() + Duration::from_secs(240);
        while !ready.exists() {
            need(Instant::now() < deadline, "S18_FINAL_HISTORY_TIMEOUT")?;
            std::thread::sleep(Duration::from_millis(50));
        }
        let raw = read_private(&ready, 8)?;
        let height = u64::from_be_bytes(raw.as_slice().try_into().map_err(|_| "S18_FINAL_HEIGHT")?);
        need(height > r.view.height(), "S18_FINAL_ADVANCE")?;
        self.advance(&mut r, height)?;
        let included = r
            .wallet
            .pndr_inspect_inclusion(&mut r.view, &self.f.genesis.crypto(), command)
            .map_err(|e| wallet_error("S18_AUTHENTIC_INCLUSION", e))?;
        r.wallet
            .apply_inclusion(included)
            .map_err(|e| wallet_error("S18_TERMINAL_RETIREMENT", e))?;
        r.wallet
            .refresh_view(&mut r.view)
            .map_err(|_| "S18_TERMINAL_REFRESH")?;
        need(
            r.view
                .applied(&tx)
                .map_err(|_| "S18_APPLIED_QUERY")?
                .is_some(),
            "S18_NETWORK_CHECKPOINTED",
        )?;
        if h == 1 {
            need(
                r.view
                    .spend(&intent.inputs[0])
                    .map_err(|_| "S18_SPEND_QUERY")?
                    == Some(tx),
                "S18_RECEIVED_NOTE_GENUINELY_SPENT",
            )?;
        }
        self.finish_sender_change(&mut r, h, command)
    }
    /// Resume only the already checkpointed Alice operation selected from the
    /// authenticated native history. No transaction or command is caller input.
    fn resume_alice_terminal_change(&self) -> Check {
        use crate::{
            wallet_store::{EventData, HistoryItem, HistoryKind, WalletStore},
            wallet_v2::WalletV2,
        };
        use cec_abci::{
            incremental::VerifiedIncremental,
            joint_head::{Context as JointContext, OpenedJointHead},
            pndr_publication::{Authority, Floor},
        };
        let root = self.owner(1);
        let hop = self.hop(0);
        need(
            !hop.join("sender-complete")
                .try_exists()
                .map_err(|_| "S18_RETAINED_COMPLETION_METADATA")?,
            "S18_RETAINED_ALREADY_COMPLETE",
        )?;
        private_dir(&root)?;
        let enrollment = read_private(&hop.join("enrollment"), 16384)?;
        let (pair, _, _) =
            protect::enrollment_context(&enrollment).map_err(|_| "S18_RETAINED_ENROLLMENT")?;
        let writer = read_private(&hop.join("writer-context"), 40)?;
        need(writer.len() == 40, "S18_RETAINED_WRITER_CONTEXT")?;
        let verifier_root = root.join("native-verifier");
        private_dir(&verifier_root)?;
        let (path, hash) = role("CEC_PNDR_S18_ARCHIVE_VERIFIER")?;
        let verifier = Arc::new(
            cec_abci::pndr_archive::Verifier::pin(&path, hash, &verifier_root, 60)
                .map_err(|_| "S18_RETAINED_VERIFIER_PIN")?,
        );
        let floor = Floor::genesis(&pair).map_err(|_| "S18_RETAINED_FLOOR")?;
        let capacity = pair.capacity;
        let native = Arc::new(
            Authority::connect(
                pair,
                u64::from_be_bytes(
                    writer[..8]
                        .try_into()
                        .map_err(|_| "S18_RETAINED_WRITER_CONTEXT")?,
                ),
                writer[8..]
                    .try_into()
                    .map_err(|_| "S18_RETAINED_WRITER_CONTEXT")?,
                [floor; 2],
                Arc::new(
                    cec_abci::pndr_transport::UnixTransport::new_for_capacity(
                        &hop.join("c.sock"),
                        capacity,
                    )
                    .map_err(|_| "S18_RETAINED_TRANSPORT")?,
                ),
                verifier,
            )
            .map_err(|_| "S18_RETAINED_AUTHORITY")?,
        );
        let keyring = root.join("keyring");
        native
            .check_retained_epoch(&keyring)
            .map_err(|_| "S18_RETAINED_EXACT_EPOCH")?;
        let identity = read_private(&keyring.join("llwr-wallet-id"), 32)?;
        let c = self.f.genesis.ledger().context();
        let indexed = root.join("wallet/indexed-objects-v2");
        // Same maintained publication-aware open, index and view restore calls
        // used by the existing S17 reopen_with_authority path. The enrolled
        // marker restores its retained anti-rewind floors during native attach.
        let head = OpenedJointHead::open_publication(
            &keyring,
            &indexed.join("objects"),
            JointContext {
                network: c.network,
                config: c.config,
                genesis: self.f.genesis.ledger().genesis_hash(),
                profile: c.profile,
            },
            identity
                .as_slice()
                .try_into()
                .map_err(|_| "S18_RETAINED_IDENTITY")?,
            native,
        )
        .map_err(|_| "S18_RETAINED_NATIVE_REOPEN")?;
        let mut store = WalletStore::open_joint(&indexed, head)
            .map_err(|e| wallet_error("S18_RETAINED_INDEX_REOPEN", e))?;
        let metadata = store
            .metadata()
            .map_err(|e| wallet_error("S18_RETAINED_METADATA", e))?;
        need(
            metadata.operation_count == 1
                && metadata.intent_count == 1
                && metadata.event_count <= 256,
            "S18_RETAINED_SINGLE_OPERATION_INVENTORY",
        )?;
        let operations = store
            .history(HistoryKind::Operations, None, 2)
            .map_err(|e| wallet_error("S18_RETAINED_OPERATION_INVENTORY", e))?;
        need(
            operations.items.len() == 1 && operations.next.is_none(),
            "S18_RETAINED_SINGLE_OPERATION",
        )?;
        let tx = match &operations.items[0] {
            HistoryItem::Operation(op) if op.original.is_none() => op.tx,
            _ => return Err("S18_RETAINED_ORDINARY_OPERATION"),
        };
        let mut cursor = None;
        let mut commands = Vec::new();
        let mut seen = 0usize;
        loop {
            let page = store
                .history(HistoryKind::Events, cursor.as_ref(), 32)
                .map_err(|e| wallet_error("S18_RETAINED_EVENT_INVENTORY", e))?;
            seen += page.items.len();
            need(seen <= 256, "S18_RETAINED_EVENT_BOUND")?;
            for item in page.items {
                if let HistoryItem::Event(event) = item {
                    if let EventData::IntentProved { intent, tx: proved } = event.data {
                        need(proved == tx, "S18_RETAINED_EVENT_TRANSACTION")?;
                        commands.push(intent);
                    }
                } else {
                    return Err("S18_RETAINED_EVENT_KIND");
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        need(commands.len() == 1, "S18_RETAINED_SINGLE_SIGNED_INTENT")?;
        let command = commands[0];
        let outbox = store
            .pndr_outbox(&command)
            .map_err(|e| wallet_error("S18_RETAINED_SIGNED_OUTBOX", e))?
            .ok_or("S18_RETAINED_SIGNED_OUTBOX")?;
        need(outbox.tx == tx, "S18_RETAINED_OUTBOX_TRANSACTION")?;
        let view = VerifiedIncremental::restore(
            &self.f.genesis,
            store
                .joint_head()
                .map_err(|e| wallet_error("S18_RETAINED_HEAD", e))?,
            &root.join("public-pages"),
        )
        .map_err(|_| "S18_RETAINED_VIEW_RESTORE")?;
        let mut r = Receiver {
            wallet: WalletV2::from_store(store),
            view,
            root,
        };
        let sink = read_private(&env_path("CEC_PNDR_S18_RELEASE_SINK")?, 32768)?;
        need(
            sink.as_slice() == outbox.bytes.as_slice(),
            "S18_RETAINED_EXACT_RELEASED_BYTES",
        )?;
        let height = u64::from_be_bytes(
            read_private(&hop.join("final-height"), 8)?
                .as_slice()
                .try_into()
                .map_err(|_| "S18_RETAINED_FINAL_HEIGHT")?,
        );
        need(
            r.view.height() >= height && height > self.initial_height,
            "S18_RETAINED_TERMINAL_HISTORY",
        )?;
        self.finish_sender_change(&mut r, 0, command)
    }
    fn finish_sender_change(&self, r: &mut Receiver, h: usize, command: [u8; 32]) -> Check {
        let key = read_private(&r.root.join("role-2/key.cipher"), 65536)?;
        let recovered = self
            .archive
            .recover_delivery_key(&self.original(h + 1)?, &self.backend(h + 1), &key, &r.root)
            .map_err(|_| "S18_CHANGE_KEY_RECOVERY")?;
        for purpose in [Purpose::Note, Purpose::LaterReference] {
            r.wallet
                .pndr_enroll_delivery(&mut r.view, &recovered.grant(purpose))
                .map_err(|e| wallet_error("S18_CHANGE_KEY_ENROLLMENT", e))?;
        }
        self.finish_sender_change_enrolled(r, h, command, h as u64)
    }
    pub(super) fn finish_sender_change_enrolled(
        &self,
        r: &mut Receiver,
        h: usize,
        command: [u8; 32],
        predecessor_count: u64,
    ) -> Check {
        let hop = self.hop(h);
        let outbox = r
            .wallet
            .store
            .pndr_outbox(&command)
            .map_err(|e| wallet_error("S18_RETAINED_OUTBOX", e))?
            .ok_or("S18_RETAINED_OUTBOX")?;
        let intent = r
            .wallet
            .store
            .intent_data(&command)
            .map_err(|e| wallet_error("S18_RETAINED_INTENT", e))?;
        let frames = r
            .wallet
            .store
            .pndr_frames(&command)
            .map_err(|e| wallet_error("S18_RETAINED_FRAMES", e))?
            .ok_or("S18_RETAINED_FRAMES")?;
        need(
            frames.len() == 2 && intent.original.is_none(),
            "S18_RETAINED_EXACT_ORDINARY",
        )?;
        let tx = outbox.tx;
        let fee = self.f.genesis.ledger().descriptor().fee();
        need(
            r.wallet
                .store
                .state_data(&tx)
                .map_err(|e| wallet_error("S18_RETAINED_STATE", e))?
                .is_some_and(|s| s.state == crate::wallet_store::CurrentState::Checkpointed),
            "S18_RETAINED_CHECKPOINTED_STATE",
        )?;
        need(
            r.view
                .applied(&tx)
                .map_err(|_| "S18_RETAINED_APPLIED")?
                .is_some(),
            "S18_RETAINED_AUTHENTIC_INCLUSION",
        )?;
        for input in &intent.inputs {
            need(
                r.view.spend(input).map_err(|_| "S18_RETAINED_SPEND")? == Some(tx),
                "S18_RETAINED_EXACT_SPENT_INPUTS",
            )?;
        }
        // Import the actual native change using the original sender key and the
        // ordinary S16 intake/prepare/commit path, after real checkpoint finality.
        let progress = r
            .wallet
            .store
            .pndr_progress()
            .map_err(|e| wallet_error("S18_RETAINED_DELIVERY_PROGRESS", e))?;
        need(
            progress.delivered >= predecessor_count && progress.delivered <= predecessor_count + 1,
            "S18_RETAINED_DELIVERY_COUNT",
        )?;
        if h == 1 {
            let predecessor = r
                .wallet
                .store
                .pndr_delivery_state(1)
                .map_err(|e| wallet_error("S18_RETAINED_PREDECESSOR", e))?;
            let received: [u8; 32] = read_private(&r.root.join("received-nullifier"), 32)?
                .as_slice()
                .try_into()
                .map_err(|_| "S18_RETAINED_PREDECESSOR_NF")?;
            need(
                predecessor.disposition
                    == crate::wallet_store::pndr_import::ImportDisposition::Imported
                    && predecessor.nullifier == Some(received),
                "S18_RETAINED_ORIGINAL_PREDECESSOR",
            )?;
        }
        let sequence = predecessor_count + 1;
        let delivery = if progress.delivered == sequence {
            let retained = r
                .wallet
                .store
                .pndr_delivery(sequence)
                .map_err(|e| wallet_error("S18_RETAINED_DELIVERY", e))?;
            need(
                retained.cursor == b"s18-original-sender-change"
                    && retained.frame == frames[1].note
                    && retained.reference.as_ref() == Some(&frames[1].reference),
                "S18_RETAINED_EXACT_CHANGE_DELIVERY",
            )?;
            let state = r
                .wallet
                .store
                .pndr_delivery_state(sequence)
                .map_err(|e| wallet_error("S18_RETAINED_DELIVERY_STATE", e))?;
            need(
                matches!(
                    state.disposition,
                    crate::wallet_store::pndr_import::ImportDisposition::Pending
                        | crate::wallet_store::pndr_import::ImportDisposition::Imported
                ),
                "S18_RETAINED_DELIVERY_DISPOSITION",
            )?;
            sequence
        } else {
            r.wallet
                .pndr_intake(
                    &mut r.view,
                    b"s18-original-sender-change",
                    &frames[1].note,
                    Some(&frames[1].reference),
                    &self.f.worker,
                )
                .map_err(|e| wallet_error("S18_CHANGE_INTAKE", e))?
        };
        let disposition = r
            .wallet
            .store
            .pndr_delivery_state(delivery)
            .map_err(|e| wallet_error("S18_CHANGE_STATE_BEFORE_COMMIT", e))?
            .disposition;
        if disposition != crate::wallet_store::pndr_import::ImportDisposition::Imported {
            let plan = r
                .wallet
                .pndr_prepare(
                    &mut r.view,
                    delivery,
                    &self.f.worker,
                    &self.f.genesis.crypto(),
                )
                .map_err(|e| wallet_error("S18_CHANGE_PREPARE", e))?;
            need(
                r.wallet
                    .pndr_commit(plan)
                    .map_err(|e| wallet_error("S18_CHANGE_COMMIT", e))?
                    == crate::wallet_store::pndr_import::ImportDisposition::Imported,
                "S18_CHANGE_IMPORTED",
            )?;
            r.wallet
                .refresh_view(&mut r.view)
                .map_err(|_| "S18_CHANGE_REFRESH")?;
        }
        let nf = r
            .wallet
            .store
            .pndr_delivery_state(delivery)
            .map_err(|_| "S18_CHANGE_STATE")?
            .nullifier
            .ok_or("S18_CHANGE_NF")?;
        let note = r
            .wallet
            .store
            .note_data(&nf)
            .map_err(|_| "S18_CHANGE_NOTE")?
            .ok_or("S18_CHANGE_NOTE")?;
        need(
            note.origin == tx && note.internal && note.value == intent.change,
            "S18_EXACT_NATIVE_CHANGE",
        )?;
        r.wallet
            .pndr_eligible(&mut r.view, nf)
            .map_err(|_| "S18_CHANGE_SPENDABILITY")?;
        for input in &intent.inputs {
            need(
                r.view.spend(input).map_err(|_| "S18_INPUT_FINAL_SPEND")? == Some(tx),
                "S18_ALL_INPUTS_CONSUMED",
            )?;
        }
        let public =
            cec_crypto::pndr_public::parse(&outbox.bytes).map_err(|_| "S18_ACCOUNTING_PARSE")?;
        need(
            public.effects.balance == fee as i64,
            "S18_ACTUAL_NETWORK_FEE",
        )?;
        let accounting = serde_json::json!({"schema":"cec-pndr-s18-wallet-accounting-v1","recipient_credit_matches":true,"change_value_matches":true,"fee_matches":true,"input_count":intent.inputs.len(),"all_inputs_checkpoint_spent":true,"change_native_eligible":true});
        let accounting = serde_json::to_vec(&accounting).map_err(|_| "S18_ACCOUNTING_ENCODE")?;
        for (path, bytes) in [
            (hop.join("wallet-accounting.json"), accounting.as_slice()),
            (
                hop.join("sender-complete"),
                b"S18_SENDER_COMPLETE\n".as_slice(),
            ),
        ] {
            if path.try_exists().map_err(|_| "S18_COMPLETION_METADATA")? {
                need(
                    read_private(&path, 4096)?.as_slice() == bytes,
                    "S18_COMPLETION_CONFLICT",
                )?;
            } else {
                write_private_new(&path, bytes)?;
            }
        }
        Ok(())
    }
    pub(super) fn receive(&self, h: usize) -> Check {
        let hop = self.hop(h);
        need(
            read_private(&hop.join("sender-complete"), 64)?.as_slice() == b"S18_SENDER_COMPLETE\n",
            "S18_SENDER_PHASE_COMPLETE",
        )?;
        self.receive_inner(h, false)
    }
    /// S23 isolates each phase's provider-facing filesystem view. Its recipient
    /// authenticates delivery and finality below, without relying on the legacy
    /// sender process's local orchestration marker.
    pub(super) fn receive_private(&self, h: usize, selected_completion_tail: bool) -> Check {
        need(
            h == 0
                && self.providers.starts_with(
                    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01",
                ),
            "S23_RECIPIENT_SCOPE",
        )?;
        if selected_completion_tail {
            let root = Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01/rescue-01",
            );
            need(
                self.providers.as_os_str() == root.join("p").as_os_str()
                    && self.lab.as_os_str() == root.join("n").as_os_str()
                    && self.f.cases.as_os_str() == root.join("devices").as_os_str(),
                "S23_SELECTED_RECIPIENT_SCOPE",
            )?;
        }
        self.receive_inner(h, selected_completion_tail)
    }
    fn receive_inner(&self, h: usize, selected_completion_tail: bool) -> Check {
        let hop = self.hop(h);
        let owner = h + 2;
        let mut r = self.open(owner)?;
        let (initial_notes, initial_locks) = r
            .wallet
            .store
            .inspection_notes_and_locks()
            .map_err(|_| "S18_RECIPIENT_NOTES")?;
        need(
            initial_notes.is_empty()
                || (selected_completion_tail
                    && initial_notes.len() == 1
                    && initial_locks.is_empty()),
            "S18_ORIGINAL_RECIPIENT_EMPTY",
        )?;
        let initial_progress = r
            .wallet
            .store
            .pndr_progress()
            .map_err(|_| "S18_RECIPIENT_PROGRESS")?;
        if selected_completion_tail {
            need(
                initial_progress.delivered <= 1 && initial_progress.completed <= 1,
                "S23_REENTRY_RECIPIENT_PROGRESS",
            )?;
            need(
                initial_progress.delivered == 0
                    || initial_progress.cursor == b"s18-original-provider-discovery",
                "S23_REENTRY_RECIPIENT_CURSOR",
            )?;
            if let Some(note) = initial_notes.first() {
                let state = r
                    .wallet
                    .store
                    .pndr_delivery_state(1)
                    .map_err(|_| "S23_REENTRY_RECIPIENT_STATE")?;
                need(
                    initial_progress.delivered == 1
                        && initial_progress.completed == 1
                        && state.disposition
                            == crate::wallet_store::pndr_import::ImportDisposition::Imported
                        && state.nullifier == Some(note.nullifier),
                    "S23_REENTRY_RECIPIENT_STATE",
                )?;
            }
        }
        let captures = r.root.join("original-discovery");
        let retained_capture = selected_completion_tail
            && captures.try_exists().map_err(|_| "S23_REENTRY_METADATA")?;
        if retained_capture {
            private_dir(&captures)?;
        } else {
            new_dir(&captures)?;
        }
        let output = captures.join("objects");
        let mut request = b"PNDRS17D\x01".to_vec();
        request.push(3);
        for p in [hop.join("recipient-original"), output.clone()] {
            let b = p.to_str().ok_or("S18_DISCOVERY_PATH")?.as_bytes();
            request.extend((b.len() as u32).to_be_bytes());
            request.extend(b)
        }
        let request_path = captures.join("request");
        if retained_capture {
            need(
                read_private(&request_path, request.len())?.as_slice() == request,
                "S23_REENTRY_DISCOVERY_REQUEST",
            )?;
            retained_worker_capture(&captures, b"S17_MAILBOX_DRIVER PASS\n")?;
        } else if selected_completion_tail {
            write_private_new(&request_path, &request)?;
            // Only the S23 caller's validated revision09 recipient tail selects
            // this allowance. Original local/legacy worker calls stay at 120s.
            let (path, expected) = role("CEC_PNDR_S18_PROVIDER_WORKER")?;
            invoke_pinned_worker_with_budget(
                &path,
                expected,
                &request_path,
                &captures,
                b"S17_MAILBOX_DRIVER PASS\n",
                recipient_worker_budget(true),
            )?;
        } else {
            write_private_new(&request_path, &request)?;
            invoke_provider(&request_path, &captures)?;
        }
        let bytes = read_private(&output, 8 * 1024 * 1024)?;
        let mut c = Cursor::new(&bytes);
        need(
            c.take(10)? == b"PNDRS17RD\x01",
            "S18_ORIGINAL_DISCOVERY_TAG",
        )?;
        let mut copies = Vec::new();
        for _ in 0..2 {
            let n = c.byte()? as usize;
            need(n == 3, "S18_RECIPIENT_COPY_COUNT")?;
            let mut values = Vec::new();
            for _ in 0..n {
                c.take(140)?;
                values.push(c.blob(65536)?.to_vec());
            }
            copies.push(values)
        }
        c.end()?;
        need(
            copies[0].len() == copies[1].len()
                && copies[0]
                    .iter()
                    .all(|v| copies[1].iter().filter(|w| *w == v).count() == 1),
            "S18_TWO_COMPLETE_ORIGINAL_COPIES",
        )?;
        // The original key locator identifies only the enrolled key dependency.
        // Both payment frames themselves arrive exclusively from original discovery.
        let key = read_private(&r.root.join("role-1/key.cipher"), 65536)?;
        let index = copies[0]
            .iter()
            .position(|v| v.as_slice() == key.as_slice())
            .ok_or("S18_ORIGINAL_KEY_DEPENDENCY")?;
        if selected_completion_tail && initial_progress.delivered == 1 {
            let delivery = r
                .wallet
                .store
                .pndr_delivery(1)
                .map_err(|_| "S23_REENTRY_RECIPIENT_DELIVERY")?;
            need(
                delivery.cursor == b"s18-original-provider-discovery"
                    && copies[0]
                        .iter()
                        .enumerate()
                        .any(|(i, frame)| i != index && *frame == delivery.frame)
                    && delivery.reference.as_ref().is_some_and(|reference| {
                        copies[0]
                            .iter()
                            .enumerate()
                            .any(|(i, frame)| i != index && frame == reference)
                    }),
                "S23_REENTRY_RECIPIENT_DELIVERY",
            )?;
        }
        let recovered = self
            .archive
            .recover_delivery_key(
                &self.original(owner)?,
                &self.backend(owner),
                &copies[0][index],
                &r.root,
            )
            .map_err(|_| "S18_ORIGINAL_DELIVERY_RECOVERY")?;
        for purpose in [Purpose::Note, Purpose::LaterReference] {
            r.wallet
                .pndr_enroll_delivery(&mut r.view, &recovered.grant(purpose))
                .map_err(|e| wallet_error("S18_ORIGINAL_KEY_ENROLLMENT", e))?;
        }
        let remaining = copies[0]
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != index)
            .map(|(_, v)| v)
            .collect::<Vec<_>>();
        let mut note = None;
        let mut reference = None;
        for frame in remaining {
            if let Ok(opened) = crate::pndr_envelope::open(
                &self.f.worker,
                &recovered.grant(Purpose::Note),
                frame,
                Duration::from_secs(30),
            ) {
                need(
                    opened.package().map_err(|_| "S18_NOTE_PACKAGE")?.role == 1,
                    "S18_RECIPIENT_ROLE",
                )?;
                note = Some(frame);
            } else if crate::pndr_envelope::open(
                &self.f.worker,
                &recovered.grant(Purpose::LaterReference),
                frame,
                Duration::from_secs(30),
            )
            .is_ok()
            {
                reference = Some(frame)
            } else {
                return Err("S18_ORIGINAL_DISCOVERY_FRAME");
            }
        }
        let note = note.ok_or("S18_DISCOVERED_NOTE")?;
        let reference = reference.ok_or("S18_DISCOVERED_REFERENCE")?;
        let height = u64::from_be_bytes(
            read_private(&hop.join("final-height"), 8)?
                .as_slice()
                .try_into()
                .map_err(|_| "S18_FINAL_HEIGHT")?,
        );
        if !selected_completion_tail {
            self.advance(&mut r, height)?;
        } else {
            let deadline = protect::coordinator_parent_deadline()
                .ok_or("S23_RECIPIENT_HISTORY_DEADLINE_REQUIRED")?;
            selected_recipient_history_turns(r.view.height(), height, deadline, |next, end| {
                r.view = pndr_import_history::advance_until(
                    &mut r.wallet,
                    &self.f.genesis,
                    &HistoryPaths {
                        helper: &self.f.helper,
                        engine_genesis: &self.engine,
                        blocks: &self.blocks,
                        pages: &r.root.join("public-pages"),
                    },
                    next,
                    end,
                )
                .map_err(|_| "S18_VERIFIED_HISTORY")?;
                Ok(r.view.height())
            })?;
        }
        let id = r
            .wallet
            .pndr_intake(
                &mut r.view,
                b"s18-original-provider-discovery",
                note,
                Some(reference),
                &self.f.worker,
            )
            .map_err(|e| wallet_error("S18_S16_INTAKE", e))?;
        let plan = r
            .wallet
            .pndr_prepare(&mut r.view, id, &self.f.worker, &self.f.genesis.crypto())
            .map_err(|e| wallet_error("S18_S16_PREPARE", e))?;
        need(
            r.wallet
                .pndr_commit(plan)
                .map_err(|e| wallet_error("S18_S16_COMMIT", e))?
                == crate::wallet_store::pndr_import::ImportDisposition::Imported,
            "S18_S16_IMPORTED",
        )?;
        r.wallet
            .refresh_view(&mut r.view)
            .map_err(|_| "S18_RECIPIENT_REFRESH")?;
        let state = r
            .wallet
            .store
            .pndr_delivery_state(id)
            .map_err(|_| "S18_DELIVERY_STATE")?;
        let nf = state.nullifier.ok_or("S18_DELIVERY_NULLIFIER")?;
        let notes = r
            .wallet
            .store
            .inspection_notes_and_locks()
            .map_err(|_| "S18_IMPORTED_NOTES")?
            .0;
        need(notes.len() == 1, "S18_EXACTLY_ONE_RECEIVED_NOTE")?;
        r.wallet
            .pndr_eligible(&mut r.view, nf)
            .map_err(|_| "S18_EXACT_RECEIVED_NOTE_ELIGIBLE")?;
        let association = r
            .wallet
            .store
            .pndr_association(&nf)
            .map_err(|_| "S18_ASSOCIATION")?
            .ok_or("S18_ASSOCIATION")?;
        let owned = r
            .wallet
            .store
            .note_data(&nf)
            .map_err(|_| "S18_OWNED_NOTE")?
            .ok_or("S18_OWNED_NOTE")?;
        need(
            owned.origin == association.tid
                && !owned.internal
                && association.nullifier == nf
                && owned.value == if h == 0 { 500 } else { 300 },
            "S18_RECEIVED_VALUE_AND_ORIGIN",
        )?;
        let accounting = serde_json::to_vec(&serde_json::json!({"schema":"cec-pndr-s18-recipient-accounting-v1","received_note_count":1,"value_matches":true,"origin_matches":true,"native_eligible":true})).map_err(|_| "S18_RECEIVE_ACCOUNTING")?;
        if selected_completion_tail {
            retain_exact(&r.root.join("received-nullifier"), &nf)?;
            retain_exact(&r.root.join("receive-accounting.json"), &accounting)?;
        } else {
            write_private_new(&r.root.join("received-nullifier"), &nf)?;
            write_private_new(&r.root.join("receive-accounting.json"), &accounting)?;
        }

        Ok(())
    }
}
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }
    fn take(&mut self, n: usize) -> Check<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or("S18_WIRE_BOUND")?;
        let v = self.bytes.get(self.at..end).ok_or("S18_WIRE_BOUND")?;
        self.at = end;
        Ok(v)
    }
    fn byte(&mut self) -> Check<u8> {
        Ok(self.take(1)?[0])
    }
    fn blob(&mut self, max: usize) -> Check<&'a [u8]> {
        let n =
            u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| "S18_WIRE_BOUND")?) as usize;
        need(n <= max, "S18_WIRE_BOUND")?;
        self.take(n)
    }
    fn end(&self) -> Check {
        need(self.at == self.bytes.len(), "S18_WIRE_TRAILING")
    }
}
fn invoke_provider(request: &Path, captures: &Path) -> Check {
    let (path, expected) = role("CEC_PNDR_S18_PROVIDER_WORKER")?;
    invoke_pinned_worker(
        &path,
        expected,
        request,
        captures,
        b"S17_MAILBOX_DRIVER PASS\n",
    )
}
/// Shared bounded local worker invocation. The path/hash are reviewed role pins,
/// never a provider response or executable selector supplied over the network.
pub(super) fn invoke_pinned_worker(
    path: &Path,
    expected: [u8; 32],
    request: &Path,
    captures: &Path,
    expected_stdout: &[u8],
) -> Check {
    invoke_pinned_worker_with_budget(
        path,
        expected,
        request,
        captures,
        expected_stdout,
        recipient_worker_budget(false),
    )
}
fn recipient_worker_budget(selected_completion_tail: bool) -> Duration {
    Duration::from_secs(if selected_completion_tail { 1800 } else { 120 })
}
fn invoke_pinned_worker_with_budget(
    path: &Path,
    expected: [u8; 32],
    request: &Path,
    captures: &Path,
    expected_stdout: &[u8],
    budget: Duration,
) -> Check {
    use std::{
        os::{
            fd::AsRawFd,
            unix::process::{CommandExt, ExitStatusExt},
        },
        process::{Command, Stdio},
    };
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "S18_PROVIDER_PIN")?;
    let m = file.metadata().map_err(|_| "S18_PROVIDER_PIN")?;
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o222 == 0
            && m.mode() & 0o111 != 0,
        "S18_PROVIDER_PIN",
    )?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer).map_err(|_| "S18_PROVIDER_PIN")?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    need(
        <[u8; 32]>::from(hash.finalize()) == expected,
        "S18_PROVIDER_HASH",
    )?;
    let capture = |name: &str| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(captures.join(name))
            .map_err(|_| "S18_DISCOVERY_CAPTURE")
    };
    let fd = file.as_raw_fd();
    let mut command = Command::new(format!("/proc/self/fd/{fd}"));
    command
        .arg(request)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(capture("stdout")?)
        .stderr(capture("stderr")?);
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0
                || libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) != 0
                || libc::fcntl(fd, libc::F_SETFD, 0) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            libc::umask(0o077);
            Ok(())
        });
    }
    let phase_deadline = Instant::now() + budget;
    let deadline = cec_abci::pndr_transport::current_request_deadline()
        .map_or(phase_deadline, |parent| parent.min(phase_deadline));
    if Instant::now() >= deadline {
        return Err("S23_OWNER_PARENT_DEADLINE");
    }
    let mut child = command.spawn().map_err(|_| "S18_DISCOVERY_SPAWN")?;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                let _ = child.kill();
                let _ = child.wait();
                return Err("S18_DISCOVERY_TIMEOUT");
            }
        }
    };
    write_private_new(
        &captures.join("wait.json"),
        &serde_json::to_vec(
            &serde_json::json!({"actual_exit":status.code(),"actual_signal":status.signal()}),
        )
        .map_err(|_| "S18_DISCOVERY_WAIT")?,
    )?;
    need(
        status.code() == Some(0)
            && read_private(&captures.join("stderr"), 4096)?.is_empty()
            && read_private(&captures.join("stdout"), 4096)?.as_slice() == expected_stdout,
        "S18_ORIGINAL_DISCOVERY_RESULT",
    )
}
#[test]
fn selected_recipient_history_turns_bound_progress_resume_and_deadline() {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut selected = 0;
    let mut turns = Vec::new();
    let failed = selected_recipient_history_turns(selected, 3866, deadline, |next, end| {
        assert_eq!(end, deadline);
        turns.push(next);
        if next == 3866 {
            return Err("FIXTURE_SECOND_TURN_FAILED");
        }
        selected = next;
        Ok(selected)
    });
    assert_eq!(failed, Err("FIXTURE_SECOND_TURN_FAILED"));
    assert_eq!(turns, [2048, 3866]);
    assert_eq!(selected, 2048);
    turns.clear();
    selected_recipient_history_turns(selected, 3866, deadline, |next, end| {
        assert_eq!(end, deadline);
        turns.push(next);
        selected = next;
        Ok(selected)
    })
    .unwrap();
    assert_eq!(turns, [3866]);
    assert_eq!(selected, 3866);
    // Neither a rewind nor a callback returning an unselected/nonprogressing
    // height can satisfy the captured target. An expired scope starts no turn.
    assert!(
        selected_recipient_history_turns(3866, 2048, deadline, |_, _| {
            panic!("rewind must not dispatch")
        })
        .is_err()
    );
    assert!(selected_recipient_history_turns(0, 3866, deadline, |_, _| Ok(0)).is_err());
    assert!(selected_recipient_history_turns(0, 3866, deadline, |next, _| Ok(next - 1)).is_err());
    assert!(
        selected_recipient_history_turns(0, 3866, Instant::now(), |_, _| {
            panic!("expired deadline must not dispatch")
        })
        .is_err()
    );
}

#[test]
fn retained_phase_artifacts_require_exact_bytes_and_closed_worker_capture() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!(
        "cec-retained-phase-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let artifact = root.join("artifact");
    retain_exact(&artifact, b"retained-public-fixture").unwrap();
    retain_exact(&artifact, b"retained-public-fixture").unwrap();
    assert!(retain_exact(&artifact, b"replacement").is_err());
    assert_eq!(
        read_private(&artifact, 128).unwrap().as_slice(),
        b"retained-public-fixture"
    );
    write_private_new(&root.join("stdout"), b"S17_MAILBOX_DRIVER PASS\n").unwrap();
    write_private_new(&root.join("stderr"), b"").unwrap();
    let wait = root.join("wait.json");
    write_private_new(&wait, b"{\"actual_exit\":0,\"actual_signal\":null}").unwrap();
    retained_worker_capture(&root, b"S17_MAILBOX_DRIVER PASS\n").unwrap();
    assert!(retained_worker_capture(&root, b"different expected result\n").is_err());
    fs::write(&wait, b"{\"actual_exit\":0,\"missing_signal\":null}").unwrap();
    assert!(retained_worker_capture(&root, b"S17_MAILBOX_DRIVER PASS\n").is_err());
    let first = fresh_cold_replay_path(&root).unwrap();
    assert!(!first.exists());
    new_dir(&first).unwrap();
    write_private_new(&first.join("retained-fixture"), b"first replay preserved").unwrap();
    let second = fresh_cold_replay_path(&root).unwrap();
    assert_ne!(first.parent(), second.parent());
    assert!(!second.exists());
    assert_eq!(
        read_private(&first.join("retained-fixture"), 128)
            .unwrap()
            .as_slice(),
        b"first replay preserved"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn selected_recipient_provider_worker_still_obeys_parent_deadline() {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(recipient_worker_budget(false), Duration::from_secs(120));
    assert_eq!(recipient_worker_budget(true), Duration::from_secs(1800));
    let root = std::env::temp_dir().join(format!(
        "cec-selected-tail-worker-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let worker = root.join("worker");
    fs::copy("/bin/sh", &worker).unwrap();
    fs::set_permissions(&worker, fs::Permissions::from_mode(0o500)).unwrap();
    let expected: [u8; 32] = Sha256::digest(fs::read(&worker).unwrap()).into();
    let request = root.join("request");
    write_private_new(&request, b"/bin/sleep 10\n").unwrap();
    let started = Instant::now();
    let _scope = crate::pndr_send_protection::coordinator_request_scope(
        started + Duration::from_millis(200),
    );
    let result = invoke_pinned_worker_with_budget(
        &worker,
        expected,
        &request,
        &root,
        b"S17_MAILBOX_DRIVER PASS\n",
        recipient_worker_budget(true),
    );
    assert!(matches!(result, Err("S18_DISCOVERY_TIMEOUT")));
    assert!(started.elapsed() < Duration::from_secs(3));
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn complete_probe_paths_require_exact_socket_output_pairs() {
    let root =
        Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01/rescue-01");
    let flow = root.join("s23-flow-17");
    assert!(complete_protection_pair(
        root,
        &flow,
        &root.join("p/c.sock"),
        &flow
    ));
    for (socket, output) in [
        ("j2/c.sock", "control/rescue-protection-probe-02"),
        ("j3/c.sock", "control/rescue-protection-probe-03"),
    ] {
        let endpoint = root.join(socket);
        let work = root.join(output);
        assert_eq!(complete_probe_work(root, &endpoint).unwrap(), work);
        assert!(complete_protection_pair(root, &flow, &endpoint, &work));
        assert!(!complete_protection_pair(root, &flow, &endpoint, &flow));
        assert!(!complete_protection_pair(
            root,
            &flow,
            &root.join("p/c.sock"),
            &work
        ));
        for wrong in [
            "control/rescue-protection-probe-02",
            "control/rescue-protection-probe-03",
        ] {
            if wrong != output {
                assert!(!complete_protection_pair(
                    root,
                    &flow,
                    &endpoint,
                    &root.join(wrong)
                ));
            }
        }
        let alias = PathBuf::from(format!("{}/.", work.display()));
        assert!(!complete_protection_pair(root, &flow, &endpoint, &alias));
    }
    for suffix in [
        "j1/c.sock",
        "j4/c.sock",
        "j20/c.sock",
        "j30/c.sock",
        "j3/other.sock",
        "j3/c.sock/extra",
        "j3/./c.sock",
        "j3//c.sock",
        "j3/../j3/c.sock",
        "j2/./c.sock",
        "j2//c.sock",
        "j2/../j2/c.sock",
    ] {
        let endpoint = PathBuf::from(format!("{}/{suffix}", root.display()));
        assert!(complete_probe_work(root, &endpoint).is_err());
        assert!(!complete_protection_pair(
            root,
            &flow,
            &endpoint,
            &root.join("control/rescue-protection-probe-03")
        ));
    }
    let wrong = root.parent().unwrap().join("rescue-02");
    assert!(complete_probe_work(&wrong, &wrong.join("j3/c.sock")).is_err());
    assert!(!complete_protection_pair(
        &wrong,
        &wrong.join("s23-flow-17"),
        &wrong.join("p/c.sock"),
        &wrong.join("s23-flow-17")
    ));
}
#[test]
#[ignore = "fresh S18 lab network, original providers, pinned workers and phase supervisor required"]
fn native_local_network_phase() {
    std::panic::set_hook(Box::new(|_| eprintln!("S18_PHASE FAIL PANIC")));
    let result = (|| -> Check {
        let a = Adapter::load()?;
        match std::env::var("CEC_PNDR_S18_PHASE")
            .map_err(|_| "S18_PHASE")?
            .as_str()
        {
            "enroll" => a.enroll(),
            "contacts" => a.contacts(),
            "inspect-public" => public_inspection::inspect(&a),
            "inspect-failed-send" => a.inspect_failed_send(),
            "alice-send" => a.send(0),
            "alice-resume" => a.resume_alice_terminal_change(),
            "bob-receive" => a.receive(0),
            "bob-send" => a.send(1),
            "carol-receive" => a.receive(1),
            _ => Err("S18_PHASE"),
        }
    })();
    match result {
        Ok(()) => println!("S18_PHASE PASS"),
        Err(class) => eprintln!("S18_PHASE FAIL {class}"),
    };
    assert!(result.is_ok(), "S18_PHASE_FAILED");
}
