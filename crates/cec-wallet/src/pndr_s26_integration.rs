//! One fresh local S26 journey. The producer and original-input restorer are
//! separate test processes; the latter has no fixture, old device or payment ID.
use crate::{
    pndr_api::{self as api, Command, DisplayState, FinancialState, Response},
    pndr_owner_restore::{HISTORY_SOURCE_SCHEMA, OriginalHistorySource, OwnerRestoreRequest},
    pndr_owner_runtime::{
        ArchiveCodecSettings, OwnerRuntimeConfig, OwnerRuntimeHandle, PinnedFile, ServiceSettings,
    },
    pndr_owner_setup::{self, CreateWallet, SetupEnvironment, SetupState},
    pndr_recovery_kit::{
        ArchiveWorkerPin, KitCheckRequest, KitTrust, RecoveryFactor, TransportMode,
    },
    pndr_s17_fixture::{
        Check, EnrollmentRefs, Fixture, need, new_dir, read_private, write_private_new,
    },
    pndr_s18_capacity::{self as s18_capacity, Owner},
    pndr_send_protection as protection,
    runtime_client::RuntimeClient,
    runtime_ipc::ResponseStatus,
    wallet_store::{
        CurrentState, WalletStore,
        pndr_recovery::{self, Original, PinnedArchiveWorker},
    },
    wallet_v2::WalletV2,
};
use cec_abci::{
    incremental::VerifiedIncremental,
    joint_head::{Context as JointContext, OpenedJointHead},
    pndr_publication::{Authority, Floor},
    pndr_transport::{ArchiveCodec, UnixTransport},
};
use cec_crypto::pndr_nd1::Package;
use cec_crypto::{pndr_contacts::ContactIssuer, pndr_nd1::Purpose};
use rand_core::{OsRng, RngCore};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S26/attempt-01";
const AMOUNT: u64 = 500;
fn checked<T>(r: std::result::Result<T, impl Sized>, stage: &'static str) -> Check<T> {
    r.map_err(|_| stage)
}
fn phase(name: &'static str) {
    println!("S26_PHASE {name}");
    use std::io::Write;
    let _ = std::io::stdout().flush();
}
fn wait(path: &Path, seconds: u64) -> Check {
    let end = Instant::now() + Duration::from_secs(seconds);
    while !path.exists() {
        need(Instant::now() < end, "S26_PARENT_HANDOFF_DEADLINE")?;
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}
fn role(name: &str) -> Check<PinnedFile> {
    let path = std::env::var_os(name)
        .map(PathBuf::from)
        .ok_or("S26_ROLE_ENVIRONMENT")?;
    let sha256_hex = std::env::var(format!("{name}_SHA256")).map_err(|_| "S26_ROLE_ENVIRONMENT")?;
    need(
        path.is_absolute() && api::hex_id(&sha256_hex, 64),
        "S26_ROLE_PIN",
    )?;
    Ok(PinnedFile { path, sha256_hex })
}
fn worker(name: &str) -> Check<ArchiveWorkerPin> {
    let p = role(name)?;
    Ok(ArchiveWorkerPin {
        path: p.path,
        sha256: hex::decode(p.sha256_hex)
            .map_err(|_| "S26_ROLE_PIN")?
            .try_into()
            .map_err(|_| "S26_ROLE_PIN")?,
    })
}
fn service_role(name: &str) -> Check<crate::pndr_owner_services::WorkerPin> {
    checked(role(name)?.worker(), "S26_RETAINED_WORKER_PIN")
}
fn pinned(path: &Path, cap: usize) -> Check<PinnedFile> {
    Ok(PinnedFile {
        path: path.to_owned(),
        sha256_hex: hex::encode(Sha256::digest(read_private(path, cap)?.as_slice())),
    })
}
fn path_blob(raw: &mut Vec<u8>, path: &Path) -> Check {
    let b = path.to_str().ok_or("S26_PLAN_PATH")?.as_bytes();
    need(path.is_absolute() && b.len() <= 1000, "S26_PLAN_PATH")?;
    raw.extend((b.len() as u32).to_be_bytes());
    raw.extend(b);
    Ok(())
}
fn marker(path: &Path) -> Check {
    write_private_new(path, b"S26_PRIVATE_PHASE_READY\n")
}
fn recipient_services(base: &Path, q: &Path, bob: &Path) -> Check<ServiceSettings> {
    Ok(ServiceSettings {
        current_local_plan: None,
        archive_codec: ArchiveCodecSettings::J6,
        endpoint_root: q.to_owned(),
        enrollment: pinned(&q.join("enrollment"), 16384)?,
        writer_context: pinned(&q.join("writer-context"), 40)?,
        original: pinned(&bob.join("original"), 160)?,
        replacement_bootstrap: None,
        recovery_backend: pinned(&bob.join("recovery-backend"), 16384)?,
        clock: base.join("clock"),
        recipient_key_cipher: pinned(&bob.join("receive-key.cipher"), 65536)?,
        sender_key_cipher: pinned(&bob.join("change-key.cipher"), 65536)?,
        discovery_original: pinned(&q.join("recipient-original"), 16384)?,
        discovery_key_cipher: pinned(&bob.join("receive-key.cipher"), 65536)?,
        archive_worker: role("CEC_PNDR_S17_ARCHIVE_WORKER")?,
        archive_verifier: role("CEC_PNDR_S17_ARCHIVE_VERIFIER")?,
        envelope_worker: role("CEC_PNDR_S17_ENVELOPE_WORKER")?,
        provider_worker: role("CEC_PNDR_S17_PROVIDER_WORKER")?,
        current_discovery_worker: None,
        required_until: 140,
    })
}
struct KeyView {
    ciphertext: Vec<u8>,
    delivery_public: Vec<u8>,
    recovery_public: Vec<u8>,
}
impl KeyView {
    fn from_checked(key: &pndr_recovery::CheckedRecoveryKey) -> Self {
        Self {
            ciphertext: key.ciphertext().to_vec(),
            delivery_public: key.delivery_public().to_vec(),
            recovery_public: key.recovery_public().to_vec(),
        }
    }
    fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.ciphertext).into()
    }
}
struct Sender {
    root: PathBuf,
    original: Original,
    backend: PathBuf,
    keys: [KeyView; 2],
}
impl Sender {
    fn from_owner(owner: Owner) -> Check<Self> {
        let keys = [
            KeyView::from_checked(owner.key(1)?),
            KeyView::from_checked(owner.key(2)?),
        ];
        let out = Self {
            root: owner.receiver.root.clone(),
            original: Original(owner.original.0),
            backend: owner.backend.clone(),
            keys,
        };
        drop(owner);
        Ok(out)
    }
    fn key(&self, role: u8) -> Check<&KeyView> {
        self.keys
            .get(usize::from(role.saturating_sub(1)))
            .ok_or("S26_SENDER_KEY")
    }
}

// The h3 sender already owns a real imported 700 note and its original role-1
// delivery grant. Protect that exact grant; never replace it with a test key.
fn sender(f: &Fixture, archive: &PinnedArchiveWorker) -> Check<Sender> {
    use crate::pndr_envelope::DeliveryGrant;
    let mut receiver = f.fresh_sender("alice")?;
    let (notes, locks) = checked(
        receiver.wallet.store.inspection_notes_and_locks(),
        "S26_SENDER_NOTES",
    )?;
    need(
        notes.len() == 1 && notes[0].value == 700 && locks.is_empty(),
        "S26_FRESH_700_INPUT",
    )?;
    let nf = f.expected_nf(0, 0, 1)?;
    need(
        notes[0].nullifier == nf
            && receiver
                .wallet
                .pndr_eligible(&mut receiver.view, nf)
                .is_ok(),
        "S26_SENDER_ELIGIBLE",
    )?;
    let original = checked(
        pndr_recovery::joint_enrollment(&mut receiver.wallet.store),
        "S26_SENDER_ORIGINAL",
    )?;
    write_private_new(&receiver.root.join("original"), &original.0)?;
    let recovery = receiver.root.join("recovery");
    new_dir(&recovery)?;
    let backend = recovery.join("original-recovery-backend");
    checked(
        archive.enroll_original(&original, &backend, &recovery),
        "S26_SENDER_BACKEND",
    )?;
    let ring = checked(receiver.wallet.store.pndr_ring(), "S26_SENDER_RING")?;
    let note_context = s18_capacity::context(f, Purpose::Note, 1)?;
    let ref_context = s18_capacity::context(f, Purpose::LaterReference, 1)?;
    let note = ring
        .iter()
        .find(|g| g.context == note_context.encode().as_slice())
        .ok_or("S26_SENDER_ROLE1")?;
    let reference = ring
        .iter()
        .find(|g| g.context == ref_context.encode().as_slice())
        .ok_or("S26_SENDER_ROLE1")?;
    let seed = Zeroizing::new(note.seed.ok_or("S26_SENDER_ROLE1")?);
    need(reference.seed == Some(*seed), "S26_SENDER_ROLE1")?;
    new_dir(&receiver.root.join("role-1-retained-key"))?;
    let existing = checked(
        archive.protect_delivery_key(
            &original,
            &backend,
            &note_context,
            &ref_context,
            &seed,
            &receiver.root.join("role-1-retained-key"),
        ),
        "S26_PROTECT_SENDER_ROLE1",
    )?;
    need(
        existing.delivery_public() == f.raw("delivery-generation-1-public.bin")?.as_slice(),
        "S26_ROLE1_MATCH",
    )?;
    drop(ring);
    new_dir(&receiver.root.join("role-2"))?;
    let mut change_seed = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(change_seed.as_mut());
    let change = checked(
        archive.protect_delivery_key(
            &original,
            &backend,
            &s18_capacity::context(f, Purpose::Note, 2)?,
            &s18_capacity::context(f, Purpose::LaterReference, 2)?,
            &change_seed,
            &receiver.root.join("role-2"),
        ),
        "S26_PROTECT_SENDER_CHANGE",
    )?;
    for purpose in [Purpose::Note, Purpose::LaterReference] {
        checked(
            receiver.wallet.pndr_enroll_delivery(
                &mut receiver.view,
                &DeliveryGrant::new(*change_seed, s18_capacity::context(f, purpose, 2)?),
            ),
            "S26_ENROLL_SENDER_CHANGE",
        )?;
    }
    checked(
        receiver.wallet.refresh_view(&mut receiver.view),
        "S26_SENDER_REFRESH",
    )?;
    Sender::from_owner(Owner::from_s26_enrollment(
        receiver,
        original,
        backend,
        [Some(existing), Some(change)],
    )?)
}
/// Reconstruct only a read-only view of the retained A enrollment. Worker
/// recovery opens the exact saved ciphers; it never re-protects or replaces them.
fn retained_sender(f: &Fixture, archive: &PinnedArchiveWorker) -> Check<Sender> {
    let root = f.cases.join("alice");
    let original = Original(
        read_private(&root.join("original"), 160)?
            .as_slice()
            .try_into()
            .map_err(|_| "S26_RETAINED_A_ORIGINAL")?,
    );
    let backend = root.join("recovery/original-recovery-backend");
    read_private(&backend, 16384)?;
    let (mut wallet, mut view) = checked(
        crate::pndr_import_history::reopen(
            &root.join("wallet"),
            &root.join("keyring"),
            &f.genesis,
            &root.join("public-pages"),
        ),
        "S26_RETAINED_A_REOPEN",
    )?;
    need(
        checked(
            pndr_recovery::joint_enrollment(&mut wallet.store),
            "S26_RETAINED_A_ENROLLMENT",
        )?
        .0 == original.0,
        "S26_RETAINED_A_IDENTITY",
    )?;
    let (notes, locks) = checked(
        wallet.store.inspection_notes_and_locks(),
        "S26_RETAINED_A_NOTES",
    )?;
    let (status, _, _) = checked(wallet.runtime_status(), "S26_RETAINED_A_STATUS")?;
    need(
        status.active_ordinary == 0
            && status.active_recovery == 0
            && status.intent_count == 0
            && checked(wallet.store.pndr_send_commands(32), "S26_RETAINED_A_SENDS")?.is_empty()
            && checked(
                wallet
                    .store
                    .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                "S26_RETAINED_A_COMMANDS",
            )?
            .is_empty(),
        "S26_RETAINED_A_NO_FINANCIAL_WORK",
    )?;
    let nf = f.expected_nf(0, 0, 1)?;
    need(
        notes.len() == 1
            && notes[0].value == 700
            && notes[0].nullifier == nf
            && locks.is_empty()
            && wallet.pndr_eligible(&mut view, nf).is_ok(),
        "S26_RETAINED_A_UNSPENT_700",
    )?;
    let ring = checked(wallet.store.pndr_ring(), "S26_RETAINED_A_RING")?;
    let recovery_public = checked(
        archive.recovery_public_key(&original, &backend, &root),
        "S26_RETAINED_A_RECOVERY_PUBLIC",
    )?;
    let mut keys = Vec::with_capacity(2);
    for (role, name) in [(1u8, "receive-key.cipher"), (2, "change-key.cipher")] {
        let ciphertext = read_private(&root.join(name), 65536)?.to_vec();
        let recovered = checked(
            archive.recover_delivery_key(&original, &backend, &ciphertext, &root),
            "S26_RETAINED_A_KEY_RECOVERY",
        )?;
        for purpose in [Purpose::Note, Purpose::LaterReference] {
            let expected = s18_capacity::context(f, purpose, role)?;
            let grant = recovered.grant(purpose);
            let stored = ring
                .iter()
                .find(|g| g.context == expected.encode().as_slice())
                .ok_or("S26_RETAINED_A_GRANT")?;
            need(
                grant.context() == &expected && stored.seed == Some(*grant.seed_copy()),
                "S26_RETAINED_A_KEY_MATCH",
            )?;
        }
        keys.push(KeyView {
            ciphertext,
            delivery_public: recovered.delivery_public().to_vec(),
            recovery_public: recovery_public.clone(),
        });
    }
    need(
        keys[0].delivery_public.as_slice() == f.raw("delivery-generation-1-public.bin")?.as_slice(),
        "S26_RETAINED_A_ROLE1_PUBLIC",
    )?;
    drop((wallet, view, ring));
    Ok(Sender {
        root,
        original,
        backend,
        keys: keys.try_into().map_err(|_| "S26_RETAINED_A_KEYS")?,
    })
}
fn card(
    f: &Fixture,
    owner: &Sender,
    role: u8,
    refs: protection::EnrolledContactReferences,
    name: &str,
    issuer: &ContactIssuer,
) -> Check<(String, Vec<u8>)> {
    let key = owner.key(role)?;
    let policy = f.original_policy_with_issuer(
        1,
        role,
        &key.delivery_public,
        &EnrollmentRefs {
            recovery_key: key
                .recovery_public
                .as_slice()
                .try_into()
                .map_err(|_| "S26_RECOVERY_PUBLIC")?,
            directory: refs.directory,
            arrangement: refs.arrangement,
            policy: refs.policy,
            locator: key.digest(),
        },
        &f.cases.join(name),
        100,
        900,
        issuer,
    )?;
    Ok((
        hex::encode(issuer.public_key().contact_exchange_bytes()),
        policy.signed_bundle().to_vec(),
    ))
}
fn contact(client: &RuntimeClient, root: &str, bytes: &[u8], label: &str) -> Check {
    need(
        matches!(
            checked(
                client.contact_payment(Command::VerifyContact {
                    root_hex: root.into(),
                    label: label.into(),
                    history_b64: vec![cec_api::encode(bytes)]
                }),
                "S26_VERIFY_CONTACT"
            )?,
            Response::Contact { .. }
        ),
        "S26_CONTACT_VIEW",
    )
}
fn root_from_bundle(bundle: &[u8]) -> Check<[u8; 32]> {
    need(
        bundle.starts_with(b"PNDRS08B\x01") && bundle.len() > 43,
        "S26_BUNDLE",
    )?;
    bundle[11..43].try_into().map_err(|_| "S26_BUNDLE")
}
fn trust_bytes(t: &KitTrust) -> Vec<u8> {
    let mut b = b"CECS26CARD\x01".to_vec();
    b.extend(t.original);
    b.extend(t.receive_root);
    b.extend(t.change_root);
    b.extend(t.required_until.to_be_bytes());
    b.push(match t.transport {
        TransportMode::Off => 0,
        TransportMode::Tor => 1,
    });
    b
}
fn read_trust(path: &Path) -> Check<KitTrust> {
    let raw = read_private(path, 256)?;
    let b = raw.as_slice();
    need(
        b.len() == b"CECS26CARD\x01".len() + 160 + 32 + 32 + 8 + 1
            && b.starts_with(b"CECS26CARD\x01"),
        "S26_ORIGINAL_CARD",
    )?;
    let mut at = b"CECS26CARD\x01".len();
    let original = b[at..at + 160]
        .try_into()
        .map_err(|_| "S26_ORIGINAL_CARD")?;
    at += 160;
    let receive_root = b[at..at + 32].try_into().map_err(|_| "S26_ORIGINAL_CARD")?;
    at += 32;
    let change_root = b[at..at + 32].try_into().map_err(|_| "S26_ORIGINAL_CARD")?;
    at += 32;
    let required_until =
        u64::from_be_bytes(b[at..at + 8].try_into().map_err(|_| "S26_ORIGINAL_CARD")?);
    at += 8;
    need(b[at] == 0, "S26_TOR_LOCAL_REFUSAL")?;
    Ok(KitTrust {
        original,
        receive_root,
        change_root,
        required_until,
        transport: TransportMode::Off,
    })
}
fn factor_refusals(backup: &Path, trust: &KitTrust, archive: &ArchiveWorkerPin) -> Check {
    use crate::pndr_recovery_kit::SoftwareRecoveryKitV1;
    let request = |factor, kit: PathBuf, workspace: &str, trust: KitTrust| KitCheckRequest {
        trust,
        factor,
        kit,
        worker: ArchiveWorkerPin {
            path: archive.path.clone(),
            sha256: archive.sha256,
        },
        workspace: backup.join(workspace),
    };
    let original = backup.join("original-kit");
    need(
        SoftwareRecoveryKitV1::self_check(&request(
            RecoveryFactor::LoginOnly,
            original.clone(),
            "login-only-check",
            trust.clone(),
        ))
        .is_err(),
        "S26_LOGIN_ONLY_REFUSES",
    )?;
    need(
        SoftwareRecoveryKitV1::self_check(&request(
            RecoveryFactor::Unsupported,
            original.clone(),
            "unsupported-check",
            trust.clone(),
        ))
        .is_err(),
        "S26_UNSUPPORTED_FACTOR_REFUSES",
    )?;
    need(
        SoftwareRecoveryKitV1::self_check(&request(
            RecoveryFactor::SoftwareRecoveryKitV1,
            backup.join("missing-kit"),
            "missing-kit-check",
            trust.clone(),
        ))
        .is_err(),
        "S26_MISSING_FACTOR_REFUSES",
    )?;
    let mut tampered = read_private(&original, 3 * 1024 * 1024)?;
    *tampered.last_mut().ok_or("S26_KIT_EMPTY")? ^= 1;
    let altered = backup.join("tampered-kit");
    write_private_new(&altered, &tampered)?;
    need(
        SoftwareRecoveryKitV1::self_check(&request(
            RecoveryFactor::SoftwareRecoveryKitV1,
            altered,
            "tampered-kit-check",
            trust.clone(),
        ))
        .is_err(),
        "S26_TAMPERED_KIT_REFUSES",
    )?;
    // Keep the authenticated original header/context and ciphertext intact;
    // alter only the bundled software recovery credential's secret tail.
    // The real archive worker must fail to open the covered owner record.
    let mut wrong = read_private(&original, 3 * 1024 * 1024)?;
    let magic = b"CECS26KIT\x02";
    let length_at = magic.len() + 160 + 32 + 32 + 8 + 1;
    need(
        wrong.starts_with(magic) && wrong.len() >= length_at + 4 + 234,
        "S26_WRONG_FACTOR_SHAPE",
    )?;
    let backend_len = u32::from_be_bytes(
        wrong[length_at..length_at + 4]
            .try_into()
            .map_err(|_| "S26_WRONG_FACTOR_SHAPE")?,
    );
    need(backend_len == 234, "S26_WRONG_FACTOR_SHAPE")?;
    wrong[length_at + 4 + 233] ^= 1;
    let wrong_path = backup.join("wrong-software-factor");
    write_private_new(&wrong_path, &wrong)?;
    need(
        SoftwareRecoveryKitV1::self_check(&request(
            RecoveryFactor::SoftwareRecoveryKitV1,
            wrong_path,
            "wrong-factor-check",
            trust.clone(),
        ))
        .is_err(),
        "S26_WRONG_SOFTWARE_FACTOR_REFUSES",
    )?;
    let mut replaced = trust.clone();
    replaced.original[159] ^= 1;
    need(
        SoftwareRecoveryKitV1::self_check(&request(
            RecoveryFactor::SoftwareRecoveryKitV1,
            original,
            "replaced-card-check",
            replaced,
        ))
        .is_err(),
        "S26_REPLACED_IDENTITY_REFUSES",
    )?;
    Ok(())
}

fn produce(resume: bool) -> Check {
    let f = if resume {
        Fixture::load_existing_s26_journey()?
    } else {
        Fixture::load_s26_journey()?
    };
    let base = Path::new(ROOT);
    let p = base.join("p");
    let q = base.join("q");
    let archive_pin = worker("CEC_PNDR_S17_ARCHIVE_WORKER")?;
    let archive = checked(
        PinnedArchiveWorker::pin(&archive_pin.path, archive_pin.sha256),
        "S26_ARCHIVE_PIN",
    )?;
    let alice = if resume {
        retained_sender(&f, &archive)?
    } else {
        let alice = sender(&f, &archive)?;
        write_private_new(
            &alice.root.join("receive-key.cipher"),
            alice.key(1)?.ciphertext.as_slice(),
        )?;
        write_private_new(
            &alice.root.join("change-key.cipher"),
            alice.key(2)?.ciphertext.as_slice(),
        )?;
        alice
    };
    let bob_root = f.cases.join("bob");
    if !resume {
        new_dir(&bob_root)?;
    }
    let setup = CreateWallet {
        command_id: [0x26; 16],
        directory: bob_root.clone(),
        transport: TransportMode::Off,
    };
    let engine_path = f.source.join("engine-genesis.json");
    let blocks_path = f.source.join("blocks");
    let engine = read_private(&engine_path, 32 * 1024 * 1024)?;
    let genesis = checked(
        cec_abci::genesis::ApplicationGenesis::load_pndr_evaluation(
            &f.helper,
            &engine_path,
            Sha256::digest(engine.as_slice()).into(),
            f.genesis.ledger().context().config,
            cec_crypto::ProfileArtifacts::embedded(),
        ),
        "S26_GENESIS",
    )?;
    let env = SetupEnvironment {
        genesis: Arc::new(genesis),
        history_helper: &f.helper,
        engine_genesis: &engine_path,
        history_blocks: &blocks_path,
        original_height: 3,
        archive_worker: ArchiveWorkerPin {
            path: archive_pin.path.clone(),
            sha256: archive_pin.sha256,
        },
    };
    need(
        TransportMode::default() == TransportMode::Off,
        "S26_TOR_OFF_DEFAULT",
    )?;
    let tor_root = f.cases.join("tor-policy-refusal");
    if !resume {
        new_dir(&tor_root)?;
    }
    let tor = CreateWallet {
        command_id: [0x28; 16],
        directory: tor_root.clone(),
        transport: TransportMode::Tor,
    };
    need(
        pndr_owner_setup::create_wallet(&tor, &env).is_err()
            && tor_root.join("setup-command").exists()
            && !tor_root.join("identity-ready").exists()
            && !tor_root.join("setup-secrets").exists(),
        "S26_TOR_NO_LOCAL_FALLBACK",
    )?;
    let downgraded = CreateWallet {
        command_id: tor.command_id,
        directory: tor_root,
        transport: TransportMode::Off,
    };
    need(
        pndr_owner_setup::create_wallet(&downgraded, &env).is_err(),
        "S26_TOR_POLICY_CHANGE_REFUSES",
    )?;
    let initial = checked(
        pndr_owner_setup::create_wallet(&setup, &env),
        "S26_CREATE_ZERO_WALLET",
    )?;
    need(
        initial.state == SetupState::AwaitingServiceProtection
            && !initial.service_protection_verified,
        "S26_NOT_READY_EARLY",
    )?;
    let same = checked(
        pndr_owner_setup::create_wallet(&setup, &env),
        "S26_REOPEN_SAME_SETUP",
    )?;
    need(
        same.state == initial.state
            && read_private(&bob_root.join("original"), 160)?.as_slice() != alice.original.0,
        "S26_SAME_IDENTITY_REOPEN",
    )?;
    let changed = CreateWallet {
        command_id: [0x27; 16],
        directory: bob_root.clone(),
        transport: TransportMode::Off,
    };
    need(
        pndr_owner_setup::create_wallet(&changed, &env).is_err(),
        "S26_CHANGED_SAME_ID_REFUSES",
    )?;
    let mut plan = b"PNDRS26D\x01\x01".to_vec();
    for path in [
        &p,
        &alice.root.join("original"),
        &bob_root.join("original"),
        &base.join("clock"),
        &alice.backend,
        &archive_pin.path,
    ] {
        path_blob(&mut plan, path)?;
    }
    plan.extend(archive_pin.sha256);
    for path in [
        &alice.root.join("change-key.cipher"),
        &bob_root.join("receive-key.cipher"),
        &bob_root.join("recovery-backend"),
        &bob_root.join("change-key.cipher"),
    ] {
        path_blob(&mut plan, path)?;
    }
    if resume {
        need(
            read_private(&base.join("coordinator.plan"), 4096)?.as_slice() == plan.as_slice(),
            "S26_RETAINED_EXACT_PLAN",
        )?;
        need(
            read_private(&f.cases.join("originals-ready"), 64)?.as_slice()
                == b"S26_PRIVATE_PHASE_READY\n",
            "S26_RETAINED_SETUP_MARKER",
        )?;
        phase("setupresumed");
    } else {
        write_private_new(&base.join("coordinator.plan"), &plan)?;
        marker(&f.cases.join("originals-ready"))?;
        phase("setupready");
    }
    wait(&q.join("bootstrap-ready"), 900)?;
    let history_address: SocketAddr = std::env::var("CEC_PNDR_S26_HISTORY_ADDR")
        .map_err(|_| "S26_HISTORY_ADDRESS")?
        .parse()
        .map_err(|_| "S26_HISTORY_ADDRESS")?;
    need(history_address.ip().is_loopback(), "S26_HISTORY_ADDRESS")?;
    let history_trust = bob_root.join("history-trust");
    let source = OriginalHistorySource {
        schema: HISTORY_SOURCE_SCHEMA.into(),
        engine_genesis_sha256_hex: hex::encode(Sha256::digest(
            read_private(&f.source.join("engine-genesis.json"), 32 * 1024 * 1024)?.as_slice(),
        )),
        address: history_address,
    };
    write_private_new(
        &history_trust,
        &checked(serde_json::to_vec(&source), "S26_HISTORY_SOURCE")?,
    )?;
    let services = recipient_services(base, &q, &bob_root)?;
    let protected = checked(
        pndr_owner_setup::protect_wallet(&setup, &env, services, history_trust),
        "S26_REAL_PROTECTION",
    )?;
    need(
        protected.status().state == SetupState::SaveRecoveryKit,
        "S26_SAVE_KIT_STATE",
    )?;
    let backup = base.join("backup");
    new_dir(&backup)?;
    let kit = checked(
        protected.save_recovery_kit(backup.join("original-kit")),
        "S26_EXPORT_KIT",
    )?;
    let bundle_path = checked(
        protected.check_saved_kit(kit.path.clone()),
        "S26_CHECK_SAVED_KIT",
    )?;
    let receive_bundle = read_private(&bundle_path, 16384)?;
    let change_bundle = read_private(&bob_root.join("change-bundle"), 16384)?;
    let trust = protected.recovery_card();
    need(
        trust.original.as_slice() == read_private(&bob_root.join("original"), 160)?.as_slice()
            && trust.receive_root == root_from_bundle(&receive_bundle)?
            && trust.change_root == root_from_bundle(&change_bundle)?
            && trust.required_until == 140
            && trust.transport == TransportMode::Off,
        "S26_CARD_MATCHES_ACTUAL_BUNDLES",
    )?;
    write_private_new(&backup.join("original-card"), &trust_bytes(&trust))?;
    need(
        checked(
            crate::pndr_recovery_kit::SoftwareRecoveryKitV1::self_check(&KitCheckRequest {
                trust: trust.clone(),
                factor: RecoveryFactor::SoftwareRecoveryKitV1,
                kit: kit.path.clone(),
                worker: ArchiveWorkerPin {
                    path: archive_pin.path.clone(),
                    sha256: archive_pin.sha256,
                },
                workspace: backup.join("independent-kit-check"),
            }),
            "S26_INDEPENDENT_KIT_CHECK",
        )?
        .read_back_authenticated,
        "S26_KIT_READBACK",
    )?;
    factor_refusals(&backup, &trust, &archive_pin)?;
    drop(protected);
    let repeated = checked(
        pndr_owner_setup::protect_wallet(
            &setup,
            &env,
            recipient_services(base, &q, &bob_root)?,
            bob_root.join("history-trust"),
        ),
        "S26_PROTECTION_REOPEN",
    )?;
    need(
        repeated.status().state == SetupState::ReadyToReceive
            && repeated.status().service_protection_verified
            && read_private(&bob_root.join("receive-bundle"), 16384)?.as_slice()
                == receive_bundle.as_slice(),
        "S26_ONE_PROTECTED_IDENTITY",
    )?;
    let first_kit_digest = Sha256::digest(read_private(&kit.path, 3 * 1024 * 1024)?.as_slice());
    let second = checked(
        repeated.save_recovery_kit(backup.join("second-kit")),
        "S26_REEXPORT_SAME_IDENTITY",
    )?;
    checked(
        repeated.check_saved_kit(second.path.clone()),
        "S26_CHECK_SECOND_KIT",
    )?;
    need(
        Sha256::digest(read_private(&kit.path, 3 * 1024 * 1024)?.as_slice()) == first_kit_digest,
        "S26_ORIGINAL_KIT_UNCHANGED",
    )?;
    drop(repeated);
    let mut changed_service = recipient_services(base, &q, &bob_root)?;
    changed_service.required_until = 139;
    need(
        pndr_owner_setup::protect_wallet(
            &setup,
            &env,
            changed_service,
            bob_root.join("history-trust"),
        )
        .is_err(),
        "S26_CHANGED_SERVICE_POLICY_REFUSES",
    )?;
    let local_status = checked(
        pndr_owner_setup::query_status(&setup, &env),
        "S26_LOCAL_STATUS",
    )?;
    need(
        local_status.state == SetupState::ReadyToReceive
            && !local_status.service_protection_verified,
        "S26_LOCAL_STATUS_NO_LIVE_READINESS_CLAIM",
    )?;
    // Keep only the contact bytes and opaque provider-protected cipher needed
    // by the sender after the original recipient device is moved away.
    let recipient_artifacts = alice.root.join("recipient-artifacts");
    new_dir(&recipient_artifacts)?;
    write_private_new(&recipient_artifacts.join("receive-bundle"), &receive_bundle)?;
    write_private_new(
        &recipient_artifacts.join("receive-key.cipher"),
        &read_private(&bob_root.join("receive-key.cipher"), 65536)?,
    )?;
    drop((receive_bundle, change_bundle));
    phase("enrollmentready");
    marker(&f.cases.join("ready-for-device-loss"))?;
    phase("devicelossready");
    wait(&base.join("device-loss-complete"), 180)?;
    need(
        matches!(std::fs::symlink_metadata(&bob_root),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
        "S26_B_ORIGINAL_DEVICE_UNAVAILABLE",
    )?;
    let receive_bundle = read_private(&recipient_artifacts.join("receive-bundle"), 16384)?;
    need(
        root_from_bundle(&receive_bundle)? == trust.receive_root,
        "S26_SENDER_RETAINED_BUNDLE",
    )?;
    phase("devicelost");
    let enrollment = read_private(&p.join("enrollment"), 16384)?;
    let (_, _, a_refs) = checked(
        protection::enrollment_context(&enrollment),
        "S26_A_ENROLLMENT",
    )?;
    let issuer = checked(ContactIssuer::generate(), "S26_A_CONTACT_ISSUER")?;
    let change_issuer = checked(ContactIssuer::generate(), "S26_A_CHANGE_ISSUER")?;
    let (a_root, a_bundle) = card(&f, &alice, 1, a_refs, "alice-contact", &issuer)?;
    let (a_change_root, a_change_bundle) = card(
        &f,
        &alice,
        2,
        a_refs,
        "alice-change-contact",
        &change_issuer,
    )?;
    let b_root = hex::encode(trust.receive_root);
    let c = f.genesis.ledger().context();
    let mut config = json!({"schema":"cec-pndr-owner-runtime-v1","owner_root":base,"wallet_directory":alice.root.join("wallet"),"keyring_directory":alice.root.join("keyring"),"socket":base.join("a.sock"),"open_mode":"unpublished", "expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(f.genesis.ledger().genesis_hash())},"own_contact_root_hex":a_root,"own_change_root_hex":a_change_root,"engine_genesis":pinned(&f.source.join("engine-genesis.json"),32*1024*1024)?,"history_helper":role("CEC_PNDR_S17_HISTORY_HELPER")?,"history_blocks":f.source.join("blocks"),"public_pages":alice.root.join("public-pages"),"contact_history_worker":role("CEC_PNDR_S25_CONTACT_WORKER")?,"seal_worker":role("CEC_PNDR_S17_SEAL_WORKER")?,"services":{"archive_codec":"j5","endpoint_root":p,"original":pinned(&alice.root.join("original"),160)?,"enrollment":pinned(&p.join("enrollment"),16384)?,"writer_context":pinned(&p.join("writer-context"),40)?,"recovery_backend":pinned(&alice.backend,16384)?,"clock":base.join("clock"),"recipient_key_cipher":pinned(&recipient_artifacts.join("receive-key.cipher"),65536)?,"sender_key_cipher":pinned(&alice.root.join("change-key.cipher"),65536)?,"discovery_original":pinned(&p.join("sender-original"),16384)?,"discovery_key_cipher":pinned(&alice.root.join("change-key.cipher"),65536)?,"archive_worker":role("CEC_PNDR_S17_ARCHIVE_WORKER")?,"archive_verifier":role("CEC_PNDR_S17_ARCHIVE_VERIFIER")?,"envelope_worker":role("CEC_PNDR_S17_ENVELOPE_WORKER")?,"provider_worker":role("CEC_PNDR_S17_PROVIDER_WORKER")?,"required_until":130},"release":{"mode":"offline_fixture","path":f.source.join("offline-hop-0-candidate.bin")},"requests":null,"startup_timeout_seconds":180,"proof_timeout_seconds":1800,"seal_timeout_ms":30000,"history_target":3});
    drop(alice);
    let actor = checked(
        OwnerRuntimeHandle::start(checked(
            serde_json::from_value::<OwnerRuntimeConfig>(config.clone()),
            "S26_A_CONFIG",
        )?),
        "S26_A_ACTOR",
    )?;
    let client_dir = base.join("ca");
    new_dir(&client_dir)?;
    let client = checked(
        RuntimeClient::open(&base.join("a.sock"), &client_dir),
        "S26_A_CLIENT",
    )?;
    contact(&client, &a_root, &a_bundle, "sender original")?;
    contact(&client, &a_change_root, &a_change_bundle, "sender change")?;
    contact(&client, &b_root, &receive_bundle, "recipient verified")?;
    // The recipient device is closed before quote/confirmation; no acceptance,
    // notification or recipient process takes part in this ordinary payment.
    let quote = match checked(
        client.contact_payment(Command::Quote {
            root_hex: b_root,
            amount: AMOUNT,
            memo: "S26 late deposit".into(),
            request_id: None,
        }),
        "S26_QUOTE",
    )? {
        Response::Quote { quote } => quote,
        _ => return Err("S26_QUOTE_RESPONSE"),
    };
    need(
        quote.amount == 500 && quote.fee == 1 && quote.total_debit == 501,
        "S26_EXACT_DEBIT",
    )?;
    let command = checked(client.new_contact_command_id(), "S26_COMMAND_ID")?;
    let retained = checked(
        client.retain_contact_confirmation(command.clone(), quote),
        "S26_RETAIN_CONFIRM",
    )?;
    let reply = checked(client.deliver_once(&retained), "S26_CONFIRM")?;
    need(
        matches!(
            reply.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        ),
        "S26_CONFIRM_ACCEPTED",
    )?;
    let end = Instant::now() + Duration::from_secs(1800);
    let candidate = loop {
        need(
            !actor.is_finished() && Instant::now() < end,
            "S26_CANDIDATE_DEADLINE",
        )?;
        if f.source.join("offline-hop-0-candidate.bin").exists() {
            break true;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    need(candidate, "S26_CANDIDATE")?;
    let report = checked(actor.stop(), "S26_A_STOP")?;
    need(report.proof_jobs_started == 1, "S26_ONE_PROOF")?;
    drop(client);
    marker(&f.cases.join("released-ready"))?;
    phase("candidatereleased");
    wait(&f.source.join("terminal-manifest.json"), 900)?;
    config["history_blocks"] = json!(f.source.join("terminal-blocks"));
    config["history_target"] = json!(6);
    config["open_mode"] = json!("published");
    let observer = checked(
        OwnerRuntimeHandle::start(checked(
            serde_json::from_value::<OwnerRuntimeConfig>(config),
            "S26_OBSERVER_CONFIG",
        )?),
        "S26_SENDER_OBSERVER",
    )?;
    let observation = (|| -> Check {
        let client = checked(
            RuntimeClient::open(&base.join("a.sock"), &client_dir),
            "S26_SENDER_REOPEN",
        )?;
        let end = Instant::now() + Duration::from_secs(600);
        loop {
            need(
                Instant::now() < end && !observer.is_finished(),
                "S26_SENT_DEADLINE",
            )?;
            let _ = client.discover_contact_payments(api::MAX_ACTIVITY);
            if let Ok(Response::Operation { operation }) = client.contact_payment(Command::Query {
                command_id: command.clone(),
            }) {
                need(
                    operation.command_id.as_deref() == Some(command.as_str()),
                    "S26_SENT_ASSOCIATION",
                )?;
                if operation.display == DisplayState::Sent
                    && operation.financial == FinancialState::VerifiedFinal
                {
                    need(
                        operation.transaction_id_hex.is_some(),
                        "S26_SENT_TRANSACTION",
                    )?;
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    })();
    let observed_report = checked(observer.stop(), "S26_OBSERVER_STOP")?;
    need(
        observed_report.proof_jobs_started == 0,
        "S26_NO_SECOND_PROOF",
    )?;
    observation?;
    // The parent publishes exact signed h4-6 and starts the original public
    // history service before the independent restore selector runs.
    phase("historyready");
    Ok(())
}

fn restore_original_kit() -> Check {
    restore_original_kit_mode(false)
}

fn resume_original_kit() -> Check {
    restore_original_kit_mode(true)
}

fn restore_original_kit_mode(resuming: bool) -> Check {
    let base = Path::new(ROOT);
    let backup = base.join("backup");
    let trust = read_trust(&backup.join("original-card"))?;
    let archive = worker("CEC_PNDR_S17_ARCHIVE_WORKER")?;
    let destination = base.join("restoration/new-device");
    let request = OwnerRestoreRequest {
        kit: KitCheckRequest {
            trust,
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit: backup.join("original-kit"),
            worker: archive,
            workspace: base.join(if resuming {
                "restoration/resume-kit-check"
            } else {
                "restoration/restore-kit-check"
            }),
        },
        destination: destination.clone(),
        coordinator: base.join("q/c.sock"),
        archive_verifier: worker("CEC_PNDR_S17_ARCHIVE_VERIFIER")?,
        envelope_worker: worker("CEC_PNDR_S17_ENVELOPE_WORKER")?,
        provider_worker: worker("CEC_PNDR_S17_PROVIDER_WORKER")?,
        history_helper: worker("CEC_PNDR_S17_HISTORY_HELPER")?,
        engine_genesis: base.join("backup/engine-genesis.json"),
        clock: base.join("clock"),
        archive_codec: ArchiveCodecSettings::J6,
        timeout_seconds: 1800,
    };
    phase(if resuming {
        "restoreresumebegin"
    } else {
        "restorebegin"
    });
    let result = if resuming {
        checked(
            crate::pndr_owner_restore::resume(request),
            "S26_ORIGINAL_INPUT_RESUME",
        )?
    } else {
        checked(
            crate::pndr_owner_restore::restore(request),
            "S26_ORIGINAL_INPUT_RESTORE",
        )?
    };
    need(
        result.disk_reopened && result.available_received == 1 && result.verified_height >= 6,
        "S26_RESTORED_AVAILABLE",
    )?;
    write_private_new(
        &base.join("restoration/restore-report.json"),
        &checked(
            serde_json::to_vec(
                &json!({"verified_height":result.verified_height,"writer_generation":result.writer_generation,"available_received":result.available_received,"disk_reopened":result.disk_reopened,"history_policy":result.history_policy}),
            ),
            "S26_REPORT_ENCODING",
        )?,
    )?;
    phase(if resuming {
        "restoreresumecomplete"
    } else {
        "restorecomplete"
    });
    Ok(())
}

/// Controller readback runs only after the isolated restoration process exited.
/// Expected amounts are assertions here, never restorer inputs.
fn compare_after_restore() -> Check {
    let f = Fixture::load_existing_s26_journey()?;
    let base = Path::new(ROOT);
    let trust = read_trust(&base.join("backup/original-card"))?;
    let original_b = read_private(&base.join("bob-device-forensic/original"), 160)?;
    need(
        original_b.as_slice() == trust.original,
        "S26_RESTORED_ORIGINAL_IDENTITY",
    )?;
    let original_a = Original(
        read_private(&f.cases.join("alice/original"), 160)?
            .as_slice()
            .try_into()
            .map_err(|_| "S26_A_ORIGINAL")?,
    );
    let a_pub = s18_capacity::connect_authority_with_archive_codec(
        &original_a,
        &base.join("p"),
        &f.cases.join("compare-a-verifier"),
        ArchiveCodec::J5,
    )?;
    let mut a = f.open_with_authority(f.cases.join("alice"), a_pub.authority)?;
    let operations = checked(
        a.wallet
            .store
            .pndr_workflow_operations(None, api::MAX_ACTIVITY),
        "S26_ONE_OPERATION",
    )?;
    need(operations.len() == 1, "S26_ONE_OPERATION")?;
    let op = &operations[0];
    let outbox = checked(a.wallet.store.pndr_outbox(&op.native_command), "S26_OUTBOX")?
        .ok_or("S26_OUTBOX")?;
    need(
        outbox.bytes.as_slice()
            == read_private(&f.source.join("offline-hop-0-candidate.bin"), 32768)?.as_slice(),
        "S26_EXACT_RELEASED_BYTES",
    )?;
    need(
        checked(a.wallet.store.state_data(&outbox.tx), "S26_SEND_STATE")?
            .is_some_and(|v| v.state == CurrentState::Checkpointed),
        "S26_CHECKPOINTED_SEND",
    )?;
    let intent = checked(
        a.wallet.store.intent_data(&op.native_command),
        "S26_RETAINED_INTENT",
    )?;
    need(
        intent.inputs == vec![f.expected_nf(0, 0, 1)?]
            && intent.amount == 500
            && intent.change == 199,
        "S26_EXACT_DEBIT_AND_CHANGE",
    )?;
    need(
        checked(a.wallet.store.pndr_send_commands(32), "S26_SEND_COMMANDS")?
            == vec![op.native_command],
        "S26_NO_DUPLICATE_SEND",
    )?;

    let destination = base.join("restoration/new-device");
    need(
        read_private(&destination.join("restore-complete"), 64)?.as_slice()
            == b"CEC-S26-RESTORED-REOPENED\n",
        "S26_RESTORE_MARKER",
    )?;
    let indexed = destination.join("restored/data");
    let keyring = destination.join("restored/keyring");
    let identity = read_private(&keyring.join("llwr-wallet-id"), 32)?;
    need(
        identity.as_slice() == &trust.original[128..],
        "S26_REOPENED_IDENTITY",
    )?;
    let q = base.join("q");
    let enrollment = read_private(&q.join("enrollment"), 16384)?;
    let (pair, _, _) = checked(
        protection::enrollment_context(&enrollment),
        "S26_Q_ENROLLMENT",
    )?;
    need(pair.original == trust.original, "S26_Q_ORIGINAL")?;
    let writer = read_private(&destination.join("writer-context"), 40)?;
    let verifier_root = f.cases.join("compare-b-verifier");
    new_dir(&verifier_root)?;
    let verifier_pin = worker("CEC_PNDR_S17_ARCHIVE_VERIFIER")?;
    let verifier = Arc::new(checked(
        cec_abci::pndr_archive::Verifier::pin(
            &verifier_pin.path,
            verifier_pin.sha256,
            &verifier_root,
            60,
        ),
        "S26_B_VERIFIER",
    )?);
    let transport = Arc::new(checked(
        UnixTransport::new_for_capacity_with_archive_codec(
            &q.join("c.sock"),
            pair.capacity,
            ArchiveCodec::J6,
        ),
        "S26_B_TRANSPORT",
    )?);
    let floor = checked(Floor::genesis(&pair), "S26_B_FLOOR")?;
    let authority = Arc::new(checked(
        Authority::connect(
            pair,
            u64::from_be_bytes(writer[..8].try_into().map_err(|_| "S26_WRITER_CONTEXT")?),
            writer[8..].try_into().map_err(|_| "S26_WRITER_CONTEXT")?,
            [floor; 2],
            transport,
            verifier,
        ),
        "S26_B_AUTHORITY",
    )?);
    let c = f.genesis.ledger().context();
    let head = checked(
        OpenedJointHead::open_publication(
            &keyring,
            &indexed.join("objects"),
            JointContext {
                network: c.network,
                config: c.config,
                profile: c.profile,
                genesis: f.genesis.ledger().genesis_hash(),
            },
            identity
                .as_slice()
                .try_into()
                .map_err(|_| "S26_B_IDENTITY")?,
            authority,
        ),
        "S26_B_REOPEN",
    )?;
    let store = checked(WalletStore::open_joint(&indexed, head), "S26_B_STORE")?;
    let mut view = checked(
        VerifiedIncremental::restore(
            &f.genesis,
            checked(store.joint_head(), "S26_B_HEAD")?,
            &destination.join("public-pages"),
        ),
        "S26_B_VIEW",
    )?;
    let mut b = WalletV2::from_store(store);
    need(view.height() >= 6, "S26_B_VERIFIED_H6")?;
    let mut totals = [0u64; 2];
    for (index, (wallet, view)) in [(&mut a.wallet, &mut a.view), (&mut b, &mut view)]
        .into_iter()
        .enumerate()
    {
        let (notes, locks) = checked(
            wallet.store.inspection_notes_and_locks(),
            "S26_ACCOUNTING_NOTES",
        )?;
        need(locks.is_empty(), "S26_NO_FINAL_LOCKS")?;
        for note in notes {
            if note.origin == outbox.tx && wallet.pndr_eligible(view, note.nullifier).is_ok() {
                need(note.internal == (index == 0), "S26_NOTE_ROLE")?;
                totals[index] = totals[index]
                    .checked_add(note.value)
                    .ok_or("S26_ACCOUNTING_OVERFLOW")?;
            }
        }
    }
    let replay = checked(
        cec_abci::observer::VerifiedReplay::replay_until(
            &f.genesis,
            &f.helper,
            &f.source.join("engine-genesis.json"),
            &f.source.join("terminal-blocks"),
            6,
            Instant::now() + Duration::from_secs(120),
        ),
        "S26_INDEPENDENT_HISTORY_REPLAY",
    )?;
    let prior_change = checked(
        Package::decode(&f.raw("package-0-1.bin")?),
        "S26_BASELINE_CHANGE",
    )?
    .opening
    .value;
    need(
        totals == [199, 500]
            && prior_change == 299
            && replay.ledger().collected_fees() == 2
            && u128::from(totals[0])
                + u128::from(totals[1])
                + u128::from(prior_change)
                + replay.ledger().collected_fees()
                == 1000,
        "S26_EXACT_ACCOUNTING_CONSERVATION",
    )?;
    phase("accountingverified");
    Ok(())
}

/// Diagnostic only: reconstruct the already captured sender archive into a
/// fresh guarded quarantine. No wallet writer, signer, provider or payment runs.
fn diagnose_retained_sender_archive_only() -> Check {
    let base = Path::new(ROOT);
    let output = base.join("sender-archive-diagnostic");
    need(
        matches!(std::fs::symlink_metadata(&output),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
        "S26_ARCHIVE_DIAGNOSTIC_ABSENT",
    )?;
    let original = Original(
        read_private(&base.join("cases/journey/alice/original"), 160)?
            .as_slice()
            .try_into()
            .map_err(|_| "S26_ARCHIVE_ORIGINAL")?,
    );
    let capture = base.join("p/send/native-1");
    let descriptor = read_private(&capture.join("restored-descriptor"), 4096)?;
    checked(
        pndr_recovery::diagnose_existing_joint_archive(
            &original,
            &descriptor,
            &capture.join("restored-archive"),
            &output,
        ),
        "S26_GUARDED_ARCHIVE_DIAGNOSTIC",
    )?;
    phase("archivediagnosticcomplete");
    Ok(())
}

/// Original factor export for the owner coordinator's same-state restart.
/// The input is the saved kit/card only; no old B wallet/keyring is opened.
fn materialize_original_service_factors_only() -> Check {
    use crate::pndr_recovery_kit::{KitImportRequest, SoftwareRecoveryKitV1};
    let base = Path::new(ROOT);
    let destination = base.join("service-originals");
    let workspace = base.join("service-kit-check");
    for path in [&destination, &workspace] {
        need(
            matches!(std::fs::symlink_metadata(path),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
            "S26_SERVICE_FACTOR_OUTPUT_ABSENT",
        )?;
    }
    let trust = read_trust(&base.join("backup/original-card"))?;
    let materialized = checked(
        SoftwareRecoveryKitV1::materialize(&KitImportRequest {
            check: KitCheckRequest {
                trust: trust.clone(),
                factor: RecoveryFactor::SoftwareRecoveryKitV1,
                kit: base.join("backup/original-kit"),
                worker: worker("CEC_PNDR_S17_ARCHIVE_WORKER")?,
                workspace,
            },
            destination: destination.clone(),
        }),
        "S26_ORIGINAL_SERVICE_FACTOR_IMPORT",
    )?;
    need(
        materialized.path == destination
            && read_private(&destination.join("original"), 160)?.as_slice()
                == trust.original.as_slice()
            && read_private(&destination.join("software-backend"), 234)?.len() == 234
            && !read_private(&destination.join("service-recovery"), 262144)?.is_empty(),
        "S26_ORIGINAL_SERVICE_FACTORS_BOUND",
    )?;
    phase("servicefactorsmaterialized");
    Ok(())
}

fn retained_protection_class(error: &crate::WalletError) -> &'static str {
    use crate::WalletError as E;
    match error {
        E::Address => "address",
        E::Network => "network",
        E::Artifact => "artifact",
        E::NotSynchronized => "not_synchronized",
        E::History => "history",
        E::Receipt => "receipt",
        E::Request => "request",
        E::Crypto => "crypto",
        E::Note => "note",
        E::Insufficient => "insufficient",
        E::Consolidation => "consolidation",
        E::Arithmetic => "arithmetic",
        E::Limit => "limit",
        E::Io => "io",
        E::Permissions => "permissions",
        E::Busy => "busy",
        E::Encryption => "encryption",
        E::JournalRollback => "journal_rollback",
        E::PersistenceUncertain => "persistence_uncertain",
        E::Entropy => "entropy",
        E::UnknownOperation => "unknown_operation",
        E::RecoveryGuarded => "recovery_guarded",
        E::TerminalOperation => "terminal_operation",
    }
}

/// Authenticate the exact current A publication and prepare the retained
/// operation without scheduling its upload, release, proof or confirmation.
struct RetainedPrepared {
    command: String,
    quote: api::Quote,
    candidate_len: usize,
    candidate_sha256: [u8; 32],
    transaction_hex: String,
}
fn retained_confirm(
    client: &RuntimeClient,
    directory: &Path,
) -> Check<(crate::runtime_client::RetainedCommand, Command)> {
    let mut found = None;
    let mut count = 0usize;
    for entry in std::fs::read_dir(directory).map_err(|_| "S26_RETAINED_CLIENT_DIRECTORY")? {
        let entry = entry.map_err(|_| "S26_RETAINED_CLIENT_DIRECTORY")?;
        count += 1;
        need(count <= 16, "S26_RETAINED_CLIENT_BOUND")?;
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.ends_with(".request.json"))
        {
            continue;
        }
        need(found.is_none(), "S26_ONE_RETAINED_CONFIRM")?;
        let retained = checked(
            client.load_retained_file(&entry.path()),
            "S26_RETAINED_CLIENT_REQUEST",
        )?;
        let data: serde_json::Value = checked(
            serde_json::from_slice(&read_private(&entry.path(), 128 * 1024)?),
            "S26_RETAINED_CLIENT_JSON",
        )?;
        let encoded = checked(
            serde_json::to_vec(&data["request"]),
            "S26_RETAINED_REQUEST_ENCODING",
        )?;
        let request = checked(
            crate::runtime_ipc::decode_request(&encoded),
            "S26_RETAINED_REQUEST_GRAMMAR",
        )?;
        let crate::runtime_ipc::TypedRuntimeCommand::ContactPayment { operation } = request.command
        else {
            return Err("S26_RETAINED_NOT_CONTACT_PAYMENT");
        };
        need(
            matches!(&operation, Command::Confirm { .. })
                && retained.command_id() == operation.command_id(),
            "S26_RETAINED_EXACT_CONFIRM",
        )?;
        let receipt = checked(client.receipt_file(&retained), "S26_RETAINED_RECEIPT_PATH")?;
        let record: serde_json::Value = checked(
            serde_json::from_slice(&read_private(&receipt, 128 * 1024)?),
            "S26_RETAINED_ATTEMPT_RECEIPT",
        )?;
        need(
            record["local_request_id"].as_str() == Some(retained.local_request_id())
                && record["request_sha256_hex"].as_str() == Some(retained.request_sha256_hex()),
            "S26_EXISTING_ATTEMPT_BOUND",
        )?;
        found = Some((retained, operation));
    }
    found.ok_or("S26_RETAINED_CONFIRM_MISSING")
}

fn retained_actor_config(f: &Fixture) -> Check<serde_json::Value> {
    let base = Path::new(ROOT);
    let a = f.cases.join("alice");
    let p = base.join("p");
    let own = read_private(&f.cases.join("alice-contact/independent-root.bin"), 32)?;
    let change = read_private(
        &f.cases.join("alice-change-contact/independent-root.bin"),
        32,
    )?;
    need(
        own.len() == 32 && change.len() == 32 && own != change,
        "S26_RETAINED_CONTACT_ROOTS",
    )?;
    let c = f.genesis.ledger().context();
    Ok(
        json!({"schema":"cec-pndr-owner-runtime-v1","owner_root":base,"wallet_directory":a.join("wallet"),"keyring_directory":a.join("keyring"),"socket":base.join("a.sock"),"open_mode":"published","expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(f.genesis.ledger().genesis_hash())},"own_contact_root_hex":hex::encode(own.as_slice()),"own_change_root_hex":hex::encode(change.as_slice()),"engine_genesis":pinned(&f.source.join("engine-genesis.json"),32*1024*1024)?,"history_helper":role("CEC_PNDR_S17_HISTORY_HELPER")?,"history_blocks":f.source.join("blocks"),"public_pages":a.join("public-pages"),"contact_history_worker":role("CEC_PNDR_S25_CONTACT_WORKER")?,"seal_worker":role("CEC_PNDR_S17_SEAL_WORKER")?,"services":{"archive_codec":"j5","endpoint_root":p,"original":pinned(&a.join("original"),160)?,"enrollment":pinned(&p.join("enrollment"),16384)?,"writer_context":pinned(&p.join("writer-context"),40)?,"recovery_backend":pinned(&a.join("recovery/original-recovery-backend"),16384)?,"clock":base.join("clock"),"recipient_key_cipher":pinned(&a.join("recipient-artifacts/receive-key.cipher"),65536)?,"sender_key_cipher":pinned(&a.join("change-key.cipher"),65536)?,"discovery_original":pinned(&p.join("sender-original"),16384)?,"discovery_key_cipher":pinned(&a.join("change-key.cipher"),65536)?,"archive_worker":role("CEC_PNDR_S17_ARCHIVE_WORKER")?,"archive_verifier":role("CEC_PNDR_S17_ARCHIVE_VERIFIER")?,"envelope_worker":role("CEC_PNDR_S17_ENVELOPE_WORKER")?,"provider_worker":role("CEC_PNDR_S17_PROVIDER_WORKER")?,"required_until":130},"release":{"mode":"offline_fixture","path":f.source.join("offline-hop-0-candidate.bin")},"requests":null,"startup_timeout_seconds":180,"proof_timeout_seconds":1800,"seal_timeout_ms":30000,"history_target":3}),
    )
}

fn observe_retained_sender(
    f: &Fixture,
    prepared: &RetainedPrepared,
    queue_discovery: bool,
) -> Check {
    let base = Path::new(ROOT);
    let mut config = retained_actor_config(f)?;
    config["history_blocks"] = json!(f.source.join("terminal-blocks"));
    config["history_target"] = json!(6);
    let observer = checked(
        OwnerRuntimeHandle::start(checked(
            serde_json::from_value::<OwnerRuntimeConfig>(config),
            "S26_RETAINED_OBSERVER_CONFIG",
        )?),
        "S26_RETAINED_OBSERVER_START",
    )?;
    let observed = (|| -> Check {
        let client = checked(
            RuntimeClient::open(&base.join("a.sock"), &base.join("ca")),
            "S26_RETAINED_OBSERVER_CLIENT",
        )?;
        if queue_discovery {
            let admission = checked(
                client.discover_contact_payments(api::MAX_ACTIVITY),
                "S26_RETAINED_DISCOVERY_ADMISSION",
            )?;
            println!(
                "S26_RETAINED_DISCOVERY status={} code={}",
                checked(
                    serde_json::to_string(&admission.status),
                    "S26_RETAINED_STATUS_ENCODE"
                )?,
                checked(
                    serde_json::to_string(&admission.error_code),
                    "S26_RETAINED_CODE_ENCODE"
                )?
            );
            need(
                matches!(
                    admission.status,
                    ResponseStatus::Accepted
                        | ResponseStatus::Observed
                        | ResponseStatus::Deferred
                        | ResponseStatus::Unknown
                ),
                "S26_RETAINED_DISCOVERY_REFUSED",
            )?;
        }
        let end = Instant::now() + Duration::from_secs(600);
        let mut last = None;
        loop {
            need(
                !observer.is_finished() && Instant::now() < end,
                "S26_RETAINED_SENT_DEADLINE",
            )?;
            let reply = checked(
                crate::runtime_ipc::call(
                    &base.join("a.sock"),
                    crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                        operation: Command::Query {
                            command_id: prepared.command.clone(),
                        },
                    },
                ),
                "S26_RETAINED_SENT_QUERY_IPC",
            )?;
            let closed = (reply.status, reply.error_code);
            if last != Some(closed) {
                println!(
                    "S26_RETAINED_SENT_QUERY status={} code={}",
                    checked(
                        serde_json::to_string(&reply.status),
                        "S26_RETAINED_STATUS_ENCODE"
                    )?,
                    checked(
                        serde_json::to_string(&reply.error_code),
                        "S26_RETAINED_CODE_ENCODE"
                    )?
                );
                last = Some(closed);
            }
            need(
                !matches!(
                    reply.status,
                    ResponseStatus::Refused | ResponseStatus::Stopped
                ),
                "S26_RETAINED_SENT_QUERY_REFUSED",
            )?;
            if reply.status == ResponseStatus::Observed {
                let Some(Response::Operation { operation }) = reply.contact_payment else {
                    return Err("S26_RETAINED_SENT_OPERATION");
                };
                need(
                    operation.command_id.as_deref() == Some(prepared.command.as_str())
                        && operation.transaction_id_hex.as_deref()
                            == Some(prepared.transaction_hex.as_str()),
                    "S26_RETAINED_SENT_ASSOCIATION",
                )?;
                if operation.display == DisplayState::Sent
                    && operation.financial == FinancialState::VerifiedFinal
                {
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    })();
    let report = checked(observer.stop(), "S26_RETAINED_OBSERVER_STOP")?;
    if report.terminal_error.is_some() {
        eprintln!(
            "S26_RETAINED_OBSERVER stage={:?} class={:?}",
            report.terminal_stage, report.terminal_wallet_error
        );
    }
    observed?;
    need(
        matches!(
            report.outcome,
            crate::pndr_owner_runtime::OwnerOutcome::Stopped
        ) && report.proof_jobs_started == 0
            && (queue_discovery || report.network_jobs_started == 0),
        "S26_RETAINED_OBSERVER_NO_NEW_JOBS",
    )?;
    phase("historyready");
    Ok(())
}

fn observe_released_retained_finality(queue_discovery: bool) -> Check {
    let f = Fixture::load_existing_s26_journey()?;
    let base = Path::new(ROOT);
    let original = Original(
        read_private(&f.cases.join("alice/original"), 160)?
            .as_slice()
            .try_into()
            .map_err(|_| "S26_RETAINED_FINALITY_ORIGINAL")?,
    );
    let publication = s18_capacity::connect_authority_with_archive_codec(
        &original,
        &base.join("p"),
        &f.cases.join(if queue_discovery {
            "finality-a-verifier"
        } else {
            "finality-readback-a-verifier"
        }),
        ArchiveCodec::J5,
    )?;
    let mut sender = f.open_with_authority(f.cases.join("alice"), publication.authority)?;
    let operations = checked(
        sender
            .wallet
            .store
            .pndr_workflow_operations(None, api::MAX_ACTIVITY),
        "S26_RETAINED_FINALITY_OPERATIONS",
    )?;
    need(operations.len() == 1, "S26_RETAINED_FINALITY_ONE_OPERATION")?;
    let operation = &operations[0];
    let outbox = checked(
        sender.wallet.store.pndr_outbox(&operation.native_command),
        "S26_RETAINED_FINALITY_OUTBOX",
    )?
    .ok_or("S26_RETAINED_FINALITY_OUTBOX")?;
    need(
        checked(
            sender.wallet.store.pndr_send_commands(32),
            "S26_RETAINED_FINALITY_SENDS",
        )? == vec![operation.native_command]
            && checked(
                sender
                    .wallet
                    .pndr_owner_proof_dispatched(operation.native_command),
                "S26_RETAINED_FINALITY_PROOF",
            )?,
        "S26_RETAINED_FINALITY_SAME_SEND",
    )?;
    need(
        !outbox.bytes.is_empty() && outbox.bytes.len() <= 32768,
        "S26_RETAINED_FINALITY_BOUND",
    )?;
    let candidate = read_private(
        &f.source.join("offline-hop-0-candidate.bin"),
        outbox.bytes.len(),
    )?;
    need(
        candidate.as_slice() == outbox.bytes.as_slice(),
        "S26_RETAINED_FINALITY_EXACT_CANDIDATE",
    )?;
    let prepared = RetainedPrepared {
        command: hex::encode(operation.command),
        quote: operation.quote.clone(),
        candidate_len: outbox.bytes.len(),
        candidate_sha256: Sha256::digest(&outbox.bytes).into(),
        transaction_hex: hex::encode(outbox.tx),
    };
    drop(sender);
    need(
        f.source.join("terminal-manifest.json").is_file()
            && f.source.join("terminal-blocks").is_dir(),
        "S26_RETAINED_FINALITY_TERMINAL_HISTORY",
    )?;
    observe_retained_sender(&f, &prepared, queue_discovery)
}
fn diagnose_retained_protection_only() -> Check<RetainedPrepared> {
    use crate::{
        pndr_owner_services::{OwnerServiceConfig, PndrOwnerServices},
        wallet_store::IntentState,
    };
    let f = Fixture::load_existing_s26_journey()?;
    let base = Path::new(ROOT);
    let p = base.join("p");
    let a = f.cases.join("alice");
    need(
        matches!(std::fs::symlink_metadata(f.source.join("offline-hop-0-candidate.bin")),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
        "S26_RETAINED_NO_RELEASE",
    )?;
    let engine = f.source.join("engine-genesis.json");
    let raw = read_private(&engine, 32 * 1024 * 1024)?;
    let genesis = Arc::new(checked(
        cec_abci::genesis::ApplicationGenesis::load_pndr_evaluation(
            &f.helper,
            &engine,
            Sha256::digest(raw.as_slice()).into(),
            f.genesis.ledger().context().config,
            cec_crypto::ProfileArtifacts::embedded(),
        ),
        "S26_RETAINED_GENESIS",
    )?);
    let services = checked(
        PndrOwnerServices::new(
            OwnerServiceConfig {
                current_local_plan: None,
                archive_codec: ArchiveCodec::J5,
                owner_root: base.to_path_buf(),
                original: a.join("original"),
                replacement_bootstrap: None,
                recovery_backend: a.join("recovery/original-recovery-backend"),
                endpoint_root: p.clone(),
                writer_context: p.join("writer-context"),
                clock: base.join("clock"),
                recipient_key_cipher: a.join("recipient-artifacts/receive-key.cipher"),
                sender_key_cipher: a.join("change-key.cipher"),
                discovery_original: p.join("sender-original"),
                discovery_key_cipher: a.join("change-key.cipher"),
                archive_worker: service_role("CEC_PNDR_S17_ARCHIVE_WORKER")?,
                archive_verifier: service_role("CEC_PNDR_S17_ARCHIVE_VERIFIER")?,
                envelope_worker: service_role("CEC_PNDR_S17_ENVELOPE_WORKER")?,
                provider_worker: service_role("CEC_PNDR_S17_PROVIDER_WORKER")?,
                current_discovery_worker: None,
                directory_floor: None,
                history_helper: service_role("CEC_PNDR_S17_HISTORY_HELPER")?,
                engine_genesis: engine,
                history_blocks: f.source.join("blocks"),
                public_pages: a.join("public-pages"),
                required_until: 130,
            },
            genesis.clone(),
        ),
        "S26_RETAINED_SERVICES",
    )?;
    let authority = checked(services.connect(), "S26_RETAINED_AUTHORITY")?;
    checked(
        authority.check_retained_epoch(&a.join("keyring")),
        "S26_RETAINED_EPOCH",
    )?;
    let identity = read_private(&a.join("keyring/llwr-wallet-id"), 32)?;
    let c = genesis.ledger().context();
    let indexed = a.join("wallet/indexed-objects-v2");
    let head = checked(
        OpenedJointHead::open_publication(
            &a.join("keyring"),
            &indexed.join("objects"),
            JointContext {
                network: c.network,
                config: c.config,
                profile: c.profile,
                genesis: genesis.ledger().genesis_hash(),
            },
            identity
                .as_slice()
                .try_into()
                .map_err(|_| "S26_RETAINED_IDENTITY")?,
            authority,
        ),
        "S26_RETAINED_PUBLICATION_OPEN",
    )?;
    let store = checked(
        WalletStore::open_joint(&indexed, head),
        "S26_RETAINED_STORE",
    )?;
    let mut view = checked(
        VerifiedIncremental::restore(
            &genesis,
            checked(store.joint_head(), "S26_RETAINED_HEAD")?,
            &a.join("public-pages"),
        ),
        "S26_RETAINED_VIEW",
    )?;
    let mut wallet = WalletV2::from_store(store);
    let operations = checked(
        wallet
            .store
            .pndr_workflow_operations(None, api::MAX_ACTIVITY),
        "S26_RETAINED_OPERATIONS",
    )?;
    need(operations.len() == 1, "S26_RETAINED_ONE_OPERATION")?;
    let operation = &operations[0];
    let command = operation.native_command;
    let outbox = checked(wallet.store.pndr_outbox(&command), "S26_RETAINED_OUTBOX")?
        .ok_or("S26_RETAINED_OUTBOX")?;
    need(
        !outbox.bytes.is_empty() && outbox.bytes.len() <= 32768,
        "S26_RETAINED_CANDIDATE_BOUND",
    )?;
    let prepared = RetainedPrepared {
        command: hex::encode(operation.command),
        quote: operation.quote.clone(),
        candidate_len: outbox.bytes.len(),
        candidate_sha256: Sha256::digest(&outbox.bytes).into(),
        transaction_hex: hex::encode(outbox.tx),
    };
    need(
        matches!(checked(wallet.store.intent_state(&command),"S26_RETAINED_INTENT")?,Some(IntentState::Proved{tx}) if tx==outbox.tx)
            && checked(wallet.store.pndr_frames(&command), "S26_RETAINED_FRAMES")?
                .is_some_and(|frames| frames.len() == 2)
            && checked(
                wallet.pndr_owner_proof_dispatched(command),
                "S26_RETAINED_PROOF",
            )?,
        "S26_RETAINED_EXACT_PROVED_STATE",
    )?;
    phase("retainedpreparebegin");
    let protection = services.prepare_retained_protection(&mut wallet, &mut view, operation);
    match protection {
        Ok((_authority, job, _initial_observed)) => {
            drop(job);
            phase("retainedpreparecomplete");
            Ok(prepared)
        }
        Err(error) => {
            eprintln!(
                "S26_RETAINED_PREPARE class={}",
                retained_protection_class(&error)
            );
            Err("S26_RETAINED_PREPARE")
        }
    }
}

fn continue_retained_payment() -> Check {
    let prepared = diagnose_retained_protection_only()?;
    let f = Fixture::load_existing_s26_journey()?;
    let base = Path::new(ROOT);
    need(
        matches!(std::fs::symlink_metadata(f.cases.join("bob")),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
        "S26_RETAINED_B_DEVICE_ABSENT",
    )?;
    let trust = read_trust(&base.join("backup/original-card"))?;
    need(
        prepared.quote.root_hex == hex::encode(trust.receive_root)
            && prepared.quote.amount == 500
            && prepared.quote.fee == 1
            && prepared.quote.total_debit == 501
            && prepared.quote.memo == "S26 late deposit"
            && prepared.quote.request_id.is_none(),
        "S26_RETAINED_EXACT_QUOTE",
    )?;
    let config = retained_actor_config(&f)?;
    let actor = checked(
        OwnerRuntimeHandle::start(checked(
            serde_json::from_value::<OwnerRuntimeConfig>(config.clone()),
            "S26_RETAINED_ACTOR_CONFIG",
        )?),
        "S26_RETAINED_ACTOR_START",
    )?;
    let attempt = (|| -> Check {
        let client = checked(
            RuntimeClient::open(&base.join("a.sock"), &base.join("ca")),
            "S26_RETAINED_CLIENT_OPEN",
        )?;
        let (retained, confirmation) = retained_confirm(&client, &base.join("ca"))?;
        let Command::Confirm { command_id, quote } = &confirmation else {
            return Err("S26_RETAINED_CONFIRM_GRAMMAR");
        };
        need(
            command_id == &prepared.command
                && quote == &prepared.quote
                && retained.command_id() == Some(prepared.command.as_str()),
            "S26_RETAINED_CONFIRM_MATCH",
        )?;
        let status = checked(client.status_details(), "S26_RETAINED_ACTOR_STATUS")?;
        need(!status.paused, "S26_RETAINED_ACTOR_PAUSED")?;
        let before = checked(client.query_original(&retained), "S26_RETAINED_PRIOR_QUERY")?;
        println!(
            "S26_RETAINED_PRIOR_QUERY status={} code={}",
            checked(
                serde_json::to_string(&before.status),
                "S26_RETAINED_STATUS_ENCODE"
            )?,
            checked(
                serde_json::to_string(&before.error_code),
                "S26_RETAINED_CODE_ENCODE"
            )?
        );
        need(
            match before.status {
                ResponseStatus::Observed => {
                    matches!(before.contact_payment,Some(Response::Operation { operation }) if operation.command_id.as_deref()==Some(prepared.command.as_str()) && operation.transaction_id_hex.as_deref()==Some(prepared.transaction_hex.as_str()))
                }
                ResponseStatus::Unknown => true,
                _ => false,
            },
            "S26_RETAINED_PRIOR_OPERATION",
        )?;
        phase("retainedconfirmbegin");
        // The original client receipt already records an attempted delivery.
        // Explicit owner reentry sends exactly that retained Confirm once; no
        // second RuntimeClient local action or automatic retry is created.
        let reply = checked(
            crate::runtime_ipc::call(
                &base.join("a.sock"),
                crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                    operation: confirmation,
                },
            ),
            "S26_RETAINED_EXACT_CONFIRM",
        )?;
        println!(
            "S26_RETAINED_CONFIRM status={} code={}",
            checked(
                serde_json::to_string(&reply.status),
                "S26_RETAINED_STATUS_ENCODE"
            )?,
            checked(
                serde_json::to_string(&reply.error_code),
                "S26_RETAINED_CODE_ENCODE"
            )?
        );
        need(
            matches!(
                reply.status,
                ResponseStatus::Accepted | ResponseStatus::Observed | ResponseStatus::Unknown
            ),
            "S26_RETAINED_CONFIRM_ADMISSION",
        )?;
        let candidate = f.source.join("offline-hop-0-candidate.bin");
        let end = Instant::now() + Duration::from_secs(1800);
        let mut next_query = Instant::now();
        let mut last = None;
        loop {
            match std::fs::symlink_metadata(&candidate) {
                Ok(metadata) => {
                    need(metadata.is_file(), "S26_RETAINED_CANDIDATE_TYPE")?;
                    need(
                        metadata.len() <= prepared.candidate_len as u64,
                        "S26_RETAINED_CANDIDATE_OVERSIZE",
                    )?;
                    if metadata.len() == prepared.candidate_len as u64 {
                        let bytes = read_private(&candidate, prepared.candidate_len)?;
                        need(
                            bytes.len() == prepared.candidate_len
                                && <[u8; 32]>::from(Sha256::digest(bytes.as_slice()))
                                    == prepared.candidate_sha256,
                            "S26_RETAINED_EXACT_CANDIDATE",
                        )?;
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(_) => return Err("S26_RETAINED_CANDIDATE_METADATA"),
            }
            need(
                !actor.is_finished() && Instant::now() < end,
                "S26_RETAINED_CANDIDATE_DEADLINE",
            )?;
            if Instant::now() >= next_query {
                let response = checked(client.query_original(&retained), "S26_RETAINED_QUERY")?;
                let closed = (response.status, response.error_code);
                if last != Some(closed) {
                    println!(
                        "S26_RETAINED_QUERY status={} code={}",
                        checked(
                            serde_json::to_string(&response.status),
                            "S26_RETAINED_STATUS_ENCODE"
                        )?,
                        checked(
                            serde_json::to_string(&response.error_code),
                            "S26_RETAINED_CODE_ENCODE"
                        )?
                    );
                    last = Some(closed);
                }
                need(
                    !matches!(
                        response.status,
                        ResponseStatus::Refused | ResponseStatus::Stopped
                    ),
                    "S26_RETAINED_QUERY_REFUSED",
                )?;
                if let Some(Response::Operation { operation }) = response.contact_payment {
                    need(
                        operation.command_id.as_deref() == Some(prepared.command.as_str()),
                        "S26_RETAINED_QUERY_ASSOCIATION",
                    )?;
                    need(
                        !(operation.protection == api::ProtectionState::NeedsAttention
                            && operation.freshness == api::Freshness::Guarded),
                        "S26_RETAINED_PROTECTION_DEFERRED",
                    )?;
                }
                next_query = Instant::now() + Duration::from_secs(5);
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        let final_query = checked(
            client.query_original(&retained),
            "S26_RETAINED_RELEASE_QUERY",
        )?;
        println!(
            "S26_RETAINED_RELEASE_QUERY status={} code={}",
            checked(
                serde_json::to_string(&final_query.status),
                "S26_RETAINED_STATUS_ENCODE"
            )?,
            checked(
                serde_json::to_string(&final_query.error_code),
                "S26_RETAINED_CODE_ENCODE"
            )?
        );
        need(
            match final_query.status {
                ResponseStatus::Observed => {
                    matches!(final_query.contact_payment,Some(Response::Operation { operation }) if operation.command_id.as_deref()==Some(prepared.command.as_str()) && operation.transaction_id_hex.as_deref()==Some(prepared.transaction_hex.as_str()) && operation.display==DisplayState::CheckingPayment && operation.financial==FinancialState::OutcomeUncertain)
                }
                ResponseStatus::Unknown => true,
                _ => false,
            },
            "S26_RETAINED_RELEASED_UNCERTAIN",
        )?;
        Ok(())
    })();
    let report = checked(actor.stop(), "S26_RETAINED_OWNER_STOP")?;
    if report.terminal_error.is_some() {
        eprintln!(
            "S26_RETAINED_OWNER stage={:?} class={:?}",
            report.terminal_stage, report.terminal_wallet_error
        );
    }
    attempt?;
    need(
        matches!(
            report.outcome,
            crate::pndr_owner_runtime::OwnerOutcome::Stopped
        ) && report.proof_jobs_started == 0,
        "S26_RETAINED_NO_NEW_PROOF",
    )?;
    let durable_candidate = read_private(
        &f.source.join("offline-hop-0-candidate.bin"),
        prepared.candidate_len,
    )?;
    need(
        durable_candidate.len() == prepared.candidate_len
            && <[u8; 32]>::from(Sha256::digest(durable_candidate.as_slice()))
                == prepared.candidate_sha256,
        "S26_RETAINED_DURABLE_CANDIDATE",
    )?;
    marker(&f.cases.join("released-ready"))?;
    phase("candidatereleased");
    wait(&f.source.join("terminal-manifest.json"), 900)?;
    observe_retained_sender(&f, &prepared, true)
}

#[test]
#[ignore = "one explicit fresh S26 signed offline journey"]
fn enroll_and_late_deposit() {
    if let Err(stage) = produce(false) {
        panic!("S26_JOURNEY_FAIL {stage}");
    }
}

#[test]
#[ignore = "resume the exact retained S26 identities after failed provider bootstrap"]
fn continue_enrollment_after_provider_setup() {
    if let Err(stage) = produce(true) {
        panic!("S26_JOURNEY_RESUME_FAIL {stage}");
    }
}

#[test]
#[ignore = "run in loss-isolated process with only original kit/card and declared services"]
fn original_kit_restore() {
    if let Err(stage) = restore_original_kit() {
        panic!("S26_RESTORE_FAIL {stage}");
    }
}

#[test]
#[ignore = "resume the same guarded destination using original saved kit and a fresh check workspace"]
fn resume_original_kit_restore() {
    if let Err(stage) = resume_original_kit() {
        panic!("S26_RESTORE_RESUME_FAIL {stage}");
    }
}

#[test]
#[ignore = "run only after the independent original-kit restore process exits"]
fn independent_final_accounting() {
    if let Err(stage) = compare_after_restore() {
        panic!("S26_ACCOUNTING_FAIL {stage}");
    }
}

#[test]
#[ignore = "guarded diagnostic of one already retained S26 sender archive"]
fn diagnose_retained_sender_archive() {
    if let Err(stage) = diagnose_retained_sender_archive_only() {
        panic!("S26_ARCHIVE_DIAGNOSTIC_FAIL {stage}");
    }
}

#[test]
#[ignore = "materialize original S26 service factors from saved kit only"]
fn materialize_original_service_factors() {
    if let Err(stage) = materialize_original_service_factors_only() {
        panic!("S26_SERVICE_FACTOR_IMPORT_FAIL {stage}");
    }
}

#[test]
#[ignore = "prepare one retained S26 sender protection without submitting the job"]
fn diagnose_retained_protection() {
    if let Err(stage) = diagnose_retained_protection_only() {
        panic!("S26_RETAINED_PROTECTION_DIAGNOSTIC_FAIL {stage}");
    }
}

#[test]
#[ignore = "exact same S26 retained Confirm only after publication/protection gate"]
fn continue_retained_payment_after_service_repair() {
    if let Err(stage) = continue_retained_payment() {
        panic!("S26_RETAINED_CONTINUATION_FAIL {stage}");
    }
}

#[test]
#[ignore = "observe finality of the one already released S26 candidate without confirming again"]
fn observe_retained_finality() {
    if let Err(stage) = observe_released_retained_finality(true) {
        panic!("S26_RETAINED_FINALITY_FAIL {stage}");
    }
}

#[test]
#[ignore = "read only the original retained S26 payment after all six native actions"]
fn read_retained_finality() {
    if let Err(stage) = observe_released_retained_finality(false) {
        panic!("S26_RETAINED_FINALITY_READBACK_FAIL {stage}");
    }
}
