//! Fresh OFFLINE component coverage of the complete two-hop wallet lifecycle.
//! No validator daemon, network submission, or payment release is performed.
//! The supervisor supplies genuine signed offline suffixes for the exact proof
//! bytes emitted here. Every wallet snapshot uses the maintained archive
//! producer, publication Authority and pinned production archive verifier.
use crate::{
    pndr_envelope::DeliveryGrant,
    pndr_import_history::{self, HistoryPaths},
    pndr_s17_fixture::{
        Check, EnrollmentRefs, Fixture, ProviderProcess, Receiver,
        decode_original_discovery_for_capacity, need, new_dir, private_dir, read_private,
        write_private_new,
    },
    pndr_send_contact::CheckedReceivingPolicy,
    pndr_send_protection::{self as protect, EnrolledContactReferences},
    wallet_store::{
        pndr_import::ImportDisposition,
        pndr_recovery::{self, CheckedRecoveryKey, Original, PinnedArchiveWorker},
    },
    wallet_v2::pndr_send::PndrBegin,
};
use cec_abci::pndr_publication::{Authority, Floor, Transport};
use cec_abci::pndr_transport::UnixTransport;
use cec_core::pndr_publication::{Capacity, Committed, Pair, Statement};
use cec_crypto::pndr_nd1::{Context, Purpose};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-02/offline-07";
const RETAINED_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-02/offline-06";
const CAPACITY: Capacity = Capacity::S18LabV1;

#[test]
fn s25_workflow_codec_budget_preserves_old_bounds_and_fits_j5_exactly() {
    use crate::{WalletError, pndr_owner_services::workflow_capacity_budget};
    use cec_abci::pndr_transport::ArchiveCodec;

    // C: exercise the actual production projection, not a supplied coverage or
    // funding verdict. The coordinator separately authenticates signed grants.
    for codec in [ArchiveCodec::J3, ArchiveCodec::J4] {
        let budget = workflow_capacity_budget(codec, 6).unwrap();
        assert_eq!(budget.sender_members_upper, 154);
        assert_eq!(budget.sender_sets_upper, 26);
        assert_eq!(budget.sender_bytes_upper, 9_658_249);
    }
    let budget = workflow_capacity_budget(ArchiveCodec::J5, 6).unwrap();
    assert_eq!(budget.sender_members_upper, 160);
    assert_eq!(budget.sender_sets_upper, 32);
    assert_eq!(budget.sender_bytes_upper, 10_095_433);
    assert_eq!(budget.sender_members_upper, CAPACITY.max_members());
    assert_eq!(budget.sender_sets_upper, CAPACITY.max_sets());
    assert!(budget.sender_bytes_upper < 10 * 1024 * 1024);
    for codec in [
        ArchiveCodec::J3,
        ArchiveCodec::J4,
        ArchiveCodec::J5,
        ArchiveCodec::J6,
    ] {
        for publications in [0, 7, usize::MAX] {
            assert!(matches!(
                workflow_capacity_budget(codec, publications),
                Err(WalletError::Limit)
            ));
        }
    }
}

#[test]
fn s25_fresh_six_j6_exceeds_unchanged_workflow_capacity() {
    use crate::pndr_owner_services::workflow_capacity_budget;
    use cec_abci::pndr_transport::ArchiveCodec;

    // C: the actual uniform fresh-workflow projection must not be confused
    // with the separately authenticated retained-prefix completion allowance.
    // The production caller retains these same member/set/byte comparisons.
    let budget = workflow_capacity_budget(ArchiveCodec::J6, 6).unwrap();
    assert_eq!(budget.sender_members_upper, 166);
    assert_eq!(budget.sender_sets_upper, 32);
    assert_eq!(budget.sender_bytes_upper, 10_488_649);
    assert!(budget.sender_members_upper > CAPACITY.max_members());
    assert!(budget.sender_sets_upper <= CAPACITY.max_sets());
    assert!(budget.sender_bytes_upper > 10 * 1024 * 1024);
}

fn env_path(name: &str) -> Check<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .ok_or("OFFLINE_CAPACITY_ENVIRONMENT")
}
fn role(name: &str) -> Check<(PathBuf, [u8; 32])> {
    let hash = std::env::var(format!("{name}_SHA256")).map_err(|_| "OFFLINE_CAPACITY_ROLE")?;
    Ok((
        env_path(name)?,
        hex::decode(hash)
            .map_err(|_| "OFFLINE_CAPACITY_ROLE")?
            .try_into()
            .map_err(|_| "OFFLINE_CAPACITY_ROLE")?,
    ))
}
pub(crate) fn context(f: &Fixture, purpose: Purpose, role: u8) -> Check<Context> {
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
    .map_err(|_| "OFFLINE_CAPACITY_DELIVERY_CONTEXT")
}
fn wait(path: &Path) -> Check {
    let deadline = Instant::now() + Duration::from_secs(420);
    while !path.exists() {
        need(
            Instant::now() < deadline,
            "OFFLINE_CAPACITY_SUPERVISOR_TIMEOUT",
        )?;
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(())
}
pub(crate) struct Owner {
    pub(crate) receiver: Receiver,
    pub(crate) original: Original,
    pub(crate) backend: PathBuf,
    keys: [Option<CheckedRecoveryKey>; 2],
}
impl Owner {
    /// Exact S28 offline stopped-stage continuation. No enrollment, key
    /// generation or fresh wallet fallback exists on this constructor.
    pub(crate) fn from_s28_retained(
        mut receiver: Receiver,
        original: Original,
        backend: PathBuf,
    ) -> Check<Self> {
        let root = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/capacity-recovery-01/offline/cases",
        );
        need(
            (1..=3).any(|index| receiver.root == root.join(format!("owner-{index}")))
                && backend == receiver.root.join("recovery/original-recovery-backend"),
            "S28_RETAINED_OWNER_SCOPE",
        )?;
        need(
            pndr_recovery::joint_enrollment(&mut receiver.wallet.store)
                .map_err(|_| "S28_RETAINED_ORIGINAL")?
                .0
                == original.0,
            "S28_RETAINED_ORIGINAL",
        )?;
        Ok(Self {
            receiver,
            original,
            backend,
            keys: [None, None],
        })
    }
    pub(crate) fn from_s26_enrollment(
        receiver: Receiver,
        original: Original,
        backend: PathBuf,
        keys: [Option<CheckedRecoveryKey>; 2],
    ) -> Check<Self> {
        need(
            receiver.root
                == Path::new(
                    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S26/attempt-01/cases/journey/alice",
                )
                && keys.iter().all(Option::is_some),
            "S26_ENROLLMENT_COMPOSITION_SCOPE",
        )?;
        Ok(Self {
            receiver,
            original,
            backend,
            keys,
        })
    }
    /// S25-only composition of already verified enrolled material. Provisioning
    /// and continuation checks live in its owning fixture; S18's constructor and
    /// key selection are unchanged.
    pub(crate) fn from_s25_enrollment(
        receiver: Receiver,
        original: Original,
        backend: PathBuf,
        keys: [Option<CheckedRecoveryKey>; 2],
    ) -> Check<Self> {
        need(
            receiver.root
                == Path::new(
                    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S25/attempt-01/offline/cases/runtime-api/alice",
                )
                && keys.iter().all(Option::is_some),
            "S25_ENROLLMENT_COMPOSITION_SCOPE",
        )?;
        Ok(Self {
            receiver,
            original,
            backend,
            keys,
        })
    }
    pub(crate) fn new(
        f: &Fixture,
        mut receiver: Receiver,
        roles: &[u8],
        worker: &PinnedArchiveWorker,
    ) -> Check<Self> {
        let original = pndr_recovery::joint_enrollment(&mut receiver.wallet.store)
            .map_err(|_| "OFFLINE_CAPACITY_ORIGINAL")?;
        write_private_new(&receiver.root.join("original"), &original.0)?;
        let recovery = receiver.root.join("recovery");
        new_dir(&recovery)?;
        let backend = recovery.join("original-recovery-backend");
        worker
            .enroll_original(&original, &backend, &recovery)
            .map_err(|_| "OFFLINE_CAPACITY_RECOVERY_ENROLLMENT")?;
        let mut keys = [None, None];
        for &role in roles {
            let root = receiver.root.join(format!("role-{role}"));
            new_dir(&root)?;
            let mut seed = Zeroizing::new([0; 32]);
            OsRng.fill_bytes(seed.as_mut());
            let key = worker
                .protect_delivery_key(
                    &original,
                    &backend,
                    &context(f, Purpose::Note, role)?,
                    &context(f, Purpose::LaterReference, role)?,
                    &seed,
                    &root,
                )
                .map_err(|_| "OFFLINE_CAPACITY_DELIVERY_PROTECTION")?;
            for purpose in [Purpose::Note, Purpose::LaterReference] {
                receiver
                    .wallet
                    .pndr_enroll_delivery(
                        &mut receiver.view,
                        &DeliveryGrant::new(*seed, context(f, purpose, role)?),
                    )
                    .map_err(|_| "OFFLINE_CAPACITY_DELIVERY_ENROLLMENT")?;
            }
            keys[usize::from(role - 1)] = Some(key);
        }
        receiver
            .wallet
            .refresh_view(&mut receiver.view)
            .map_err(|_| "OFFLINE_CAPACITY_ENROLLMENT_REFRESH")?;
        Ok(Self {
            receiver,
            original,
            backend,
            keys,
        })
    }
    pub(crate) fn key(&self, role: u8) -> Check<&CheckedRecoveryKey> {
        self.keys[usize::from(role - 1)]
            .as_ref()
            .ok_or("OFFLINE_CAPACITY_ENROLLED_ROLE")
    }
}
pub(crate) fn policy(
    f: &Fixture,
    owner: &Owner,
    seed_owner: usize,
    role: u8,
    refs: EnrolledContactReferences,
    root: &Path,
) -> Check<CheckedReceivingPolicy> {
    let key = owner.key(role)?;
    f.original_policy(
        seed_owner,
        role,
        key.delivery_public(),
        &EnrollmentRefs {
            recovery_key: key
                .recovery_public()
                .try_into()
                .map_err(|_| "OFFLINE_CAPACITY_RECOVERY_PUBLIC")?,
            directory: refs.directory,
            arrangement: refs.arrangement,
            policy: refs.policy,
            locator: key.digest(),
        },
        root,
        100,
        900,
    )
}
pub(crate) struct Published {
    pub(crate) authority: Arc<Authority>,
    pub(crate) transport: Arc<UnixTransport>,
    pub(crate) pair: Pair,
    pub(crate) endpoint: PathBuf,
}
pub(crate) fn connect_authority(
    original: &Original,
    endpoint_root: &Path,
    verifier_root: &Path,
) -> Check<Published> {
    connect_authority_with_archive_codec(
        original,
        endpoint_root,
        verifier_root,
        cec_abci::pndr_transport::ArchiveCodec::J3,
    )
}
/// Explicit archive admission for an amended laboratory deployment. Existing
/// callers retain their original J3 bound and worker roles.
pub(crate) fn connect_authority_with_archive_codec(
    original: &Original,
    endpoint_root: &Path,
    verifier_root: &Path,
    archive_codec: cec_abci::pndr_transport::ArchiveCodec,
) -> Check<Published> {
    let enrollment = read_private(&endpoint_root.join("enrollment"), 16384)?;
    let (pair, _, _) = protect::enrollment_context(&enrollment)
        .map_err(|_| "OFFLINE_CAPACITY_PROVIDER_ENROLLMENT")?;
    need(
        pair.original == original.0 && pair.capacity == CAPACITY,
        "OFFLINE_CAPACITY_ORIGINAL_PROFILE",
    )?;
    let writer = read_private(&endpoint_root.join("writer-context"), 40)?;
    need(writer.len() == 40, "OFFLINE_CAPACITY_WRITER_CONTEXT")?;
    let (path, hash) = role("CEC_PNDR_S17_ARCHIVE_VERIFIER")?;
    new_dir(verifier_root)?;
    let verifier = Arc::new(
        cec_abci::pndr_archive::Verifier::pin(&path, hash, verifier_root, 60)
            .map_err(|_| "OFFLINE_CAPACITY_PRODUCTION_VERIFIER")?,
    );
    let endpoint = endpoint_root.join("c.sock");
    let transport = Arc::new(
        UnixTransport::new_for_capacity_with_archive_codec(&endpoint, pair.capacity, archive_codec)
            .map_err(|_| "OFFLINE_CAPACITY_TRANSPORT")?,
    );
    let floor = Floor::genesis(&pair).map_err(|_| "OFFLINE_CAPACITY_FLOOR")?;
    let authority = Arc::new(
        Authority::connect(
            pair.clone(),
            u64::from_be_bytes(
                writer[..8]
                    .try_into()
                    .map_err(|_| "OFFLINE_CAPACITY_WRITER_CONTEXT")?,
            ),
            writer[8..]
                .try_into()
                .map_err(|_| "OFFLINE_CAPACITY_WRITER_CONTEXT")?,
            [floor; 2],
            transport.clone(),
            verifier,
        )
        .map_err(|_| "OFFLINE_CAPACITY_AUTHORITY")?,
    );
    Ok(Published {
        authority,
        transport,
        pair,
        endpoint,
    })
}
fn bootstrap(f: &Fixture, owner: &mut Owner, endpoint_root: &Path, hop: usize) -> Check<Published> {
    let published = connect_authority(
        &owner.original,
        endpoint_root,
        &f.cases.join(format!("verifier-{hop}")),
    )?;
    let archive = f
        .cases
        .join(format!("hop-{hop}-initial-publication.archive"));
    pndr_recovery::export_joint(&mut owner.receiver.wallet.store, &owner.original, &archive)
        .map_err(|_| "OFFLINE_CAPACITY_REAL_ARCHIVE_EXPORT")?;
    owner
        .receiver
        .wallet
        .store
        .bootstrap_pndr_publication(
            published.authority.clone(),
            read_private(&archive, 1_300_000)?.to_vec(),
        )
        .map_err(|_| "OFFLINE_CAPACITY_REAL_BOOTSTRAP")?;
    owner
        .receiver
        .wallet
        .refresh_view(&mut owner.receiver.view)
        .map_err(|_| "OFFLINE_CAPACITY_BOOTSTRAP_REFRESH")?;
    Ok(published)
}

fn checkpoint(
    f: &Fixture,
    owner: &mut Owner,
    published: &Published,
    hop: usize,
    phase: &str,
) -> Check<usize> {
    let raw = published
        .transport
        .current_publication()
        .map_err(|_| "OFFLINE_CAPACITY_CURRENT_PUBLICATION")?;
    let statement = Statement::parse_for_capacity(&raw.statement, published.pair.capacity)
        .map_err(|_| "OFFLINE_CAPACITY_STATEMENT")?;
    let committed = Committed::verify(
        &published.pair,
        statement,
        [
            &raw.records[0],
            &raw.records[1],
            &raw.records[2],
            &raw.records[3],
            &raw.records[4],
        ],
    )
    .map_err(|_| "OFFLINE_CAPACITY_TWO_DOMAIN_AUTHENTICATION")?;
    let statement = committed.statement();
    let selected = owner
        .receiver
        .wallet
        .store
        .joint_head()
        .map_err(|_| "OFFLINE_CAPACITY_SELECTED_HEAD")?
        .selection_hash()
        .map_err(|_| "OFFLINE_CAPACITY_SELECTED_HEAD")?;
    need(
        statement.native.head == selected
            && published
                .authority
                .verified_current_head()
                .map_err(|_| "OFFLINE_CAPACITY_VERIFIED_CURRENT")?
                == selected,
        "OFFLINE_CAPACITY_CURRENT_SELECTION",
    )?;
    let copies = protect::coordinator_request_for_capacity(&published.endpoint, 24, &[], CAPACITY)
        .map_err(|_| "OFFLINE_CAPACITY_ACTUAL_COPY_INVENTORY")?;
    let mut decoder = pndr_recovery::Decoder::new(&copies);
    let count = decoder.take(1).map_err(|_| "OFFLINE_CAPACITY_COPY_WIRE")?[0] as usize;
    need(
        count <= CAPACITY.max_members(),
        "OFFLINE_CAPACITY_COPY_MEMBER_BOUND",
    )?;
    let mut kinds = [0usize; 3];
    let mut max_control = 0;
    for _ in 0..count {
        let kind = decoder.take(1).map_err(|_| "OFFLINE_CAPACITY_COPY_WIRE")?[0] as usize;
        need(kind < 3, "OFFLINE_CAPACITY_COPY_KIND")?;
        let object = decoder
            .blob(65536)
            .map_err(|_| "OFFLINE_CAPACITY_COPY_WIRE")?;
        kinds[kind] += 1;
        if kind == 2 {
            need(
                object.starts_with(b"PNDRS12V\x03") && object.len() <= 61129,
                "OFFLINE_CAPACITY_SELECTED_CONTROL",
            )?;
            max_control = max_control.max(object.len());
        }
    }
    decoder.end().map_err(|_| "OFFLINE_CAPACITY_COPY_WIRE")?;
    need(kinds[0] > 0, "OFFLINE_CAPACITY_REAL_PUBLICATION_COUNT")?;
    // The mandatory native producer already exported and fully verified these
    // exact bytes before COMMIT. Measure its immutable per-publication artifact
    // directly, with the full authenticated native binding and local selection.
    let archive_path = published
        .endpoint
        .parent()
        .ok_or("OFFLINE_CAPACITY_REAL_ARCHIVE_PATH")?
        .join(format!("send/native-{}/archive", kinds[0]));
    let archive = read_private(&archive_path, 1_300_000)?;
    need(
        archive.len() as u64 == statement.native.archive_length
            && <[u8; 32]>::from(Sha256::digest(archive.as_slice()))
                == statement.native.archive_digest,
        "OFFLINE_CAPACITY_REAL_ARCHIVE_COMMITTED_BINDING",
    )?;
    for closure in &statement.closure {
        need(
            closure.members.len() <= CAPACITY.max_members()
                && closure.sets.len() <= CAPACITY.max_sets(),
            "OFFLINE_CAPACITY_CLOSURE_BOUND",
        )?;
    }
    let report = serde_json::json!({"schema":"cec-pndr-s18-offline-capacity-stage-v1",
        "scope":"OFFLINE_COMPONENT_NOT_NETWORK_PAYMENT", "hop":hop,"phase":phase,
        "native_archive_bytes":archive.len(),"statement_bytes":raw.statement.len(),
        "native_archive_source":"EXACT_COMMITTED_PRODUCER_BYTES","native_archive_binding_verified":true,
        "closure_members":statement.closure.each_ref().map(|c|c.members.len()),
        "closure_sets":statement.closure.each_ref().map(|c|c.sets.len()),
        "publication_capsules":kinds[0],"archive_objects":kinds[1],
        "owner_controls":kinds[2],"largest_owner_control_bytes":max_control});
    write_private_new(
        &f.cases.join(format!("hop-{hop}-{phase}.json")),
        &serde_json::to_vec(&report).map_err(|_| "OFFLINE_CAPACITY_REPORT")?,
    )?;
    Ok(kinds[0])
}
fn advance(f: &Fixture, r: &mut Receiver, hop: usize) -> Check {
    r.view = pndr_import_history::advance(
        &mut r.wallet,
        &f.genesis,
        &HistoryPaths {
            helper: &f.helper,
            engine_genesis: &f.source.join("engine-genesis.json"),
            blocks: &f.source.join(format!("offline-hop-{hop}-blocks")),
            pages: &r.root.join("public-pages"),
        },
        6 + hop as u64 * 3,
    )
    .map_err(|_| "OFFLINE_CAPACITY_GENUINE_SIGNED_HISTORY")?;
    Ok(())
}
fn intake(
    f: &Fixture,
    r: &mut Receiver,
    note: &[u8],
    reference: &[u8],
    cursor: &[u8],
) -> Check<u64> {
    r.wallet
        .pndr_intake(&mut r.view, cursor, note, Some(reference), &f.worker)
        .map_err(|_| "OFFLINE_CAPACITY_REAL_INTAKE")
}
fn import(f: &Fixture, r: &mut Receiver, delivery: u64) -> Check<[u8; 32]> {
    let plan = r
        .wallet
        .pndr_prepare(&mut r.view, delivery, &f.worker, &f.genesis.crypto())
        .map_err(|_| "OFFLINE_CAPACITY_REAL_IMPORT_PREPARE")?;
    need(
        r.wallet
            .pndr_commit(plan)
            .map_err(|_| "OFFLINE_CAPACITY_REAL_IMPORT_COMMIT")?
            == ImportDisposition::Imported,
        "OFFLINE_CAPACITY_REAL_IMPORT_DISPOSITION",
    )?;
    r.wallet
        .refresh_view(&mut r.view)
        .map_err(|_| "OFFLINE_CAPACITY_IMPORT_REFRESH")?;
    let nf = r
        .wallet
        .store
        .pndr_delivery_state(delivery)
        .map_err(|_| "OFFLINE_CAPACITY_IMPORTED_STATE")?
        .nullifier
        .ok_or("OFFLINE_CAPACITY_IMPORTED_NULLIFIER")?;
    r.wallet
        .pndr_eligible(&mut r.view, nf)
        .map_err(|_| "OFFLINE_CAPACITY_IMPORTED_SPENDABILITY")?;
    Ok(nf)
}
// Canonical decoder DATA boundaries only; service authentication is exercised
// separately below by the real original-kit discovery worker.
fn discovery_decoder_boundaries() -> Check {
    fn packet(count: usize) -> Vec<u8> {
        let mut raw = b"PNDRS17RD\x01".to_vec();
        for _ in 0..2 {
            raw.push(count as u8);
            for _ in 0..count {
                raw.extend([0; 140]);
                raw.extend(1u32.to_be_bytes());
                raw.push(1);
            }
        }
        raw
    }
    for (capacity, count, accepted) in [
        (Capacity::Legacy, 54, true),
        (Capacity::Legacy, 55, false),
        (CAPACITY, 160, true),
        (CAPACITY, 161, false),
    ] {
        need(
            decode_original_discovery_for_capacity(&packet(count), capacity).is_ok() == accepted,
            "OFFLINE_CAPACITY_DISCOVERY_DECODER_BOUNDARIES",
        )?;
    }
    Ok(())
}
fn missing_prior_dependency_refuses(
    f: &Fixture,
    sender: &mut Owner,
    published: &Published,
    worker: &PinnedArchiveWorker,
    command: [u8; 32],
    hop: usize,
    endpoint_root: &Path,
) -> Check {
    let (path, hash) = role("CEC_PNDR_S17_PROVIDER_WORKER")?;
    let mut providers = ProviderProcess::discover_original_with_worker_for_capacity(
        &path,
        hash,
        endpoint_root,
        false,
        &f.cases.join(format!("hop-{hop}-original-sender-discovery")),
        CAPACITY,
    )?;
    let store = &mut sender.receiver.wallet.store;
    let head = store
        .joint_head()
        .map_err(|_| "OFFLINE_CAPACITY_NEGATIVE_HEAD")?
        .selection_hash()
        .map_err(|_| "OFFLINE_CAPACITY_NEGATIVE_HEAD")?;
    let local = store
        .pndr_send_local_state(&command)
        .map_err(|_| "OFFLINE_CAPACITY_NEGATIVE_LOCAL_STATE")?;
    let generation = store.generation();
    let outbox = store
        .pndr_outbox(&command)
        .map_err(|_| "OFFLINE_CAPACITY_NEGATIVE_OUTBOX")?
        .ok_or("OFFLINE_CAPACITY_NEGATIVE_OUTBOX")?;
    need(
        store
            .state_data(&outbox.tx)
            .map_err(|_| "OFFLINE_CAPACITY_NEGATIVE_PENDING")?
            .is_some_and(|s| s.state == crate::wallet_store::CurrentState::Pending),
        "OFFLINE_CAPACITY_NEGATIVE_BEFORE_TERMINAL",
    )?;
    let checked = worker
        .audit_discovered_sender_archive(
            store,
            &sender.original,
            &sender.backend,
            command,
            &published.pair,
            [&providers[0], &providers[1]],
            &sender.receiver.root,
        )
        .map_err(|_| "OFFLINE_CAPACITY_ORIGINAL_DISCOVERY_POSITIVE")?;
    need(
        checked.local_state() == local,
        "OFFLINE_CAPACITY_ORIGINAL_DISCOVERY_LOCAL_STATE",
    )?;
    let current = published
        .transport
        .current_publication()
        .map_err(|_| "OFFLINE_CAPACITY_NEGATIVE_CURRENT")?;
    let statement = Statement::parse_for_capacity(&current.statement, published.pair.capacity)
        .map_err(|_| "OFFLINE_CAPACITY_NEGATIVE_STATEMENT")?;
    let committed = Committed::verify(
        &published.pair,
        statement,
        [
            &current.records[0],
            &current.records[1],
            &current.records[2],
            &current.records[3],
            &current.records[4],
        ],
    )
    .map_err(|_| "OFFLINE_CAPACITY_NEGATIVE_AUTHENTICATION")?;
    let closure = &committed.statement().closure[1];
    let root = closure
        .members
        .iter()
        .position(|m| *m == closure.root)
        .ok_or("OFFLINE_CAPACITY_NEGATIVE_CURRENT_ROOT")?;
    need(
        root > 0 && committed.statement().native.head == head,
        "OFFLINE_CAPACITY_NEGATIVE_ACTUAL_PRIOR_CLOSURE",
    )?;
    let prior = closure.members[0];
    need(
        providers[1].iter().filter(|(a, _)| *a == prior).count() == 1,
        "OFFLINE_CAPACITY_NEGATIVE_ACTUAL_PRIOR_DISCOVERY",
    )?;
    let index = providers[1]
        .iter()
        .position(|(a, _)| *a == prior)
        .ok_or("OFFLINE_CAPACITY_NEGATIVE_ACTUAL_PRIOR_DISCOVERY")?;
    providers[1].remove(index);
    need(
        matches!(
            worker.audit_discovered_sender_archive(
                store,
                &sender.original,
                &sender.backend,
                command,
                &published.pair,
                [&providers[0], &providers[1]],
                &sender.receiver.root
            ),
            Err(crate::WalletError::Artifact)
        ),
        "OFFLINE_CAPACITY_MISSING_PRIOR_DEPENDENCY_REFUSED",
    )?;
    need(
        store.generation() == generation
            && store
                .joint_head()
                .map_err(|_| "OFFLINE_CAPACITY_NEGATIVE_HEAD")?
                .selection_hash()
                .map_err(|_| "OFFLINE_CAPACITY_NEGATIVE_HEAD")?
                == head
            && store
                .pndr_send_local_state(&command)
                .map_err(|_| "OFFLINE_CAPACITY_NEGATIVE_LOCAL_STATE")?
                == local
            && published
                .authority
                .verified_current_head()
                .map_err(|_| "OFFLINE_CAPACITY_NEGATIVE_CURRENT")?
                == head,
        "OFFLINE_CAPACITY_NEGATIVE_PRESERVES_EXACT_STATE",
    )?;
    let report = serde_json::json!({"schema":"cec-pndr-s18-offline-missing-prior-v1",
        "scope":"OFFLINE_COMPONENT_NOT_NETWORK_PAYMENT","hop":hop,
        "original_two_provider_discovery_audited":true,
        "missing_domain_b_prior_dependency_refused":true,
        "head_local_state_and_generation_unchanged":true});
    write_private_new(
        &f.cases.join(format!("hop-{hop}-missing-prior.json")),
        &serde_json::to_vec(&report).map_err(|_| "OFFLINE_CAPACITY_NEGATIVE_REPORT")?,
    )
}

fn run() -> Check {
    discovery_decoder_boundaries()?;
    private_dir(Path::new(ROOT))?;
    let f = Fixture::load_s18_capacity()?;
    let providers = PathBuf::from(ROOT);
    let (path, hash) = role("CEC_PNDR_S17_ARCHIVE_WORKER")?;
    let worker =
        PinnedArchiveWorker::pin(&path, hash).map_err(|_| "OFFLINE_CAPACITY_ARCHIVE_WORKER")?;
    let (path, hash) = role("CEC_PNDR_S17_SEAL_WORKER")?;
    let sealer = crate::pndr_seal::PinnedSealWorker::pin(&path, hash)
        .map_err(|_| "OFFLINE_CAPACITY_SEAL_WORKER")?;
    // All source identities, proofs, genesis, keyrings and original recoveries
    // are newly generated for this isolated component fixture.
    let mut owners = vec![
        Owner::new(&f, f.fresh_sender("owner-1")?, &[2], &worker)?,
        Owner::new(&f, f.fresh("owner-2", 2, 3)?, &[1, 2], &worker)?,
        Owner::new(&f, f.fresh("owner-3", 0, 3)?, &[1], &worker)?,
    ];
    write_private_new(
        &f.cases.join("originals-ready"),
        b"S18_OFFLINE_ORIGINALS_READY\n",
    )?;
    wait(&providers.join("hop-1/enrollment"))?;
    wait(&providers.join("hop-0/c.sock"))?;
    wait(&providers.join("hop-1/c.sock"))?;
    let mut received = None;
    for hop in 0..2 {
        let endpoint_root = providers.join(format!("hop-{hop}"));
        let enrollment = read_private(&endpoint_root.join("enrollment"), 16384)?;
        let (pair, recipient_refs, sender_refs) = protect::enrollment_context(&enrollment)
            .map_err(|_| "OFFLINE_CAPACITY_PROVIDER_ENROLLMENT")?;
        need(
            pair.capacity == CAPACITY,
            "OFFLINE_CAPACITY_SELECTED_PROFILE",
        )?;
        let mut sender = owners.remove(0);
        let recipient = &mut owners[0];
        if hop == 1 {
            let nf = received.ok_or("OFFLINE_CAPACITY_BOB_RECEIVED_NOTE")?;
            sender
                .receiver
                .wallet
                .pndr_eligible(&mut sender.receiver.view, nf)
                .map_err(|_| "OFFLINE_CAPACITY_BOB_POST_RECEIVE_SPENDABLE")?;
        }
        let recipient_policy = policy(
            &f,
            recipient,
            [2, 0][hop],
            1,
            recipient_refs,
            &f.cases.join(format!("hop-{hop}-recipient-contact")),
        )?;
        let sender_policy = policy(
            &f,
            &sender,
            [1, 2][hop],
            2,
            sender_refs,
            &f.cases.join(format!("hop-{hop}-sender-contact")),
        )?;
        let mut command = [0; 32];
        OsRng.fill_bytes(&mut command);
        let request = crate::PaymentRequest {
            network: f.genesis.ledger().context().network,
            receiver: Option::<cec_crypto::Address>::from(
                cec_crypto::Address::from_raw_address_bytes(&recipient_policy.destination()),
            )
            .ok_or("OFFLINE_CAPACITY_DESTINATION")?,
            amount: [500, 300][hop],
        };
        let proof = match sender
            .receiver
            .wallet
            .pndr_begin_send(
                &mut sender.receiver.view,
                command,
                &request,
                &recipient_policy,
                &sender_policy,
                100,
            )
            .map_err(|_| "OFFLINE_CAPACITY_REAL_BEGIN")?
        {
            PndrBegin::Proof(proof) => proof,
            PndrBegin::Retained => return Err("OFFLINE_CAPACITY_FRESH_COMMAND"),
        };
        sender
            .receiver
            .wallet
            .refresh_view(&mut sender.receiver.view)
            .map_err(|_| "OFFLINE_CAPACITY_RESERVATION_REFRESH")?;
        let intent = sender
            .receiver
            .wallet
            .store
            .intent_data(&command)
            .map_err(|_| "OFFLINE_CAPACITY_REAL_INTENT")?;
        if let Some(nf) = received {
            need(
                intent.inputs == vec![nf],
                "OFFLINE_CAPACITY_BOB_EXACT_RECEIVED_INPUT",
            )?;
        }
        let signed = sender
            .receiver
            .wallet
            .pndr_prove_current(&mut sender.receiver.view, &f.genesis.crypto(), proof, 100)
            .map_err(|_| "OFFLINE_CAPACITY_REAL_PROOF")?;
        let tx = sender
            .receiver
            .wallet
            .pndr_commit_signed(&mut sender.receiver.view, &f.genesis.crypto(), signed)
            .map_err(|_| "OFFLINE_CAPACITY_REAL_SIGNED_COMMIT")?;
        sender
            .receiver
            .wallet
            .refresh_view(&mut sender.receiver.view)
            .map_err(|_| "OFFLINE_CAPACITY_SIGNED_REFRESH")?;
        sender
            .receiver
            .wallet
            .pndr_seal_outbox(
                &mut sender.receiver.view,
                command,
                &sealer,
                Duration::from_secs(30),
                100,
            )
            .map_err(|_| "OFFLINE_CAPACITY_REAL_SEAL")?;
        let outbox = sender
            .receiver
            .wallet
            .store
            .pndr_outbox(&command)
            .map_err(|_| "OFFLINE_CAPACITY_OUTBOX")?
            .ok_or("OFFLINE_CAPACITY_OUTBOX")?;
        let frames = sender
            .receiver
            .wallet
            .store
            .pndr_frames(&command)
            .map_err(|_| "OFFLINE_CAPACITY_FRAMES")?
            .ok_or("OFFLINE_CAPACITY_FRAMES")?;
        need(
            frames.len() == 2 && outbox.tx == tx,
            "OFFLINE_CAPACITY_TWO_REAL_OUTPUTS",
        )?;
        let published = bootstrap(&f, &mut sender, &endpoint_root, hop)?;
        need(
            checkpoint(&f, &mut sender, &published, hop, "bootstrap")? == 1,
            "OFFLINE_CAPACITY_SINGLE_BOOTSTRAP",
        )?;
        // These bytes are evaluated OFFLINE by the maintained fixture producer.
        // They never pass a release, dispatch, RPC, or validator network.
        write_private_new(
            &f.source.join(format!("offline-hop-{hop}-candidate.bin")),
            &outbox.bytes,
        )?;
        wait(&f.source.join(format!("offline-hop-{hop}-manifest.json")))?;
        advance(&f, &mut sender.receiver, hop)?;
        checkpoint(&f, &mut sender, &published, hop, "history")?;
        missing_prior_dependency_refuses(
            &f,
            &mut sender,
            &published,
            &worker,
            command,
            hop,
            &endpoint_root,
        )?;
        let included = sender
            .receiver
            .wallet
            .pndr_inspect_inclusion(&mut sender.receiver.view, &f.genesis.crypto(), command)
            .map_err(|_| "OFFLINE_CAPACITY_AUTHENTIC_INCLUSION")?;
        need(
            sender
                .receiver
                .wallet
                .apply_inclusion(included)
                .map_err(|_| "OFFLINE_CAPACITY_TERMINAL_COMMIT")?,
            "OFFLINE_CAPACITY_TERMINAL_CHANGED",
        )?;
        sender
            .receiver
            .wallet
            .refresh_view(&mut sender.receiver.view)
            .map_err(|_| "OFFLINE_CAPACITY_TERMINAL_REFRESH")?;
        checkpoint(&f, &mut sender, &published, hop, "terminal")?;
        let change = intake(
            &f,
            &mut sender.receiver,
            &frames[1].note,
            &frames[1].reference,
            b"s18-offline-real-change",
        )?;
        checkpoint(&f, &mut sender, &published, hop, "change-intake")?;
        let change_nf = import(&f, &mut sender.receiver, change)?;
        let note = sender
            .receiver
            .wallet
            .store
            .note_data(&change_nf)
            .map_err(|_| "OFFLINE_CAPACITY_CHANGE_NOTE")?
            .ok_or("OFFLINE_CAPACITY_CHANGE_NOTE")?;
        need(
            note.origin == tx && note.internal && note.value == intent.change,
            "OFFLINE_CAPACITY_EXACT_REAL_CHANGE",
        )?;
        let publications = checkpoint(&f, &mut sender, &published, hop, "change-imported")?;
        need(
            publications >= 5 && publications <= 6,
            "OFFLINE_CAPACITY_FULL_PUBLICATION_SEQUENCE",
        )?;
        // Close and reopen the same wallet/keyring/history under the same
        // selected Authority. A restart may not add or replace a publication.
        sender.receiver = f.reopen_with_authority(sender.receiver, published.authority.clone())?;
        need(
            checkpoint(&f, &mut sender, &published, hop, "restarted")? == publications,
            "OFFLINE_CAPACITY_RESTART_KEEPS_EXACT_PUBLICATION",
        )?;
        sender
            .receiver
            .wallet
            .pndr_eligible(&mut sender.receiver.view, change_nf)
            .map_err(|_| "OFFLINE_CAPACITY_RESTART_CHANGE_SPENDABLE")?;
        for input in &intent.inputs {
            need(
                sender
                    .receiver
                    .view
                    .spend(input)
                    .map_err(|_| "OFFLINE_CAPACITY_INPUT_SPEND")?
                    == Some(tx),
                "OFFLINE_CAPACITY_EXACT_INPUT_CONSUMED",
            )?;
        }
        advance(&f, &mut recipient.receiver, hop)?;
        let delivery = intake(
            &f,
            &mut recipient.receiver,
            &frames[0].note,
            &frames[0].reference,
            b"s18-offline-real-recipient",
        )?;
        let nf = import(&f, &mut recipient.receiver, delivery)?;
        let note = recipient
            .receiver
            .wallet
            .store
            .note_data(&nf)
            .map_err(|_| "OFFLINE_CAPACITY_RECIPIENT_NOTE")?
            .ok_or("OFFLINE_CAPACITY_RECIPIENT_NOTE")?;
        need(
            note.origin == tx && !note.internal && note.value == request.amount,
            "OFFLINE_CAPACITY_EXACT_RECIPIENT_IMPORT",
        )?;
        if hop == 0 {
            let reply =
                protect::coordinator_request_for_capacity(&published.endpoint, 29, &[], CAPACITY)
                    .map_err(|_| "OFFLINE_CAPACITY_ALICE_RETIREMENT")?;
            need(
                reply.is_empty()
                    && read_private(&endpoint_root.join("retired"), 64)?.as_slice()
                        == b"S18_ALICE_OWNER_AUTHORITY_RETIRED\n"
                    && !published.endpoint.exists(),
                "OFFLINE_CAPACITY_ALICE_RETIRED_BEFORE_BOB",
            )?;
        }
        received = Some(nf);
        write_private_new(
            &f.cases.join(format!("hop-{hop}-complete")),
            b"S18_OFFLINE_COMPONENT_HOP_COMPLETE\n",
        )?;
    }
    write_private_new(
        &f.cases.join("complete"),
        b"S18_OFFLINE_COMPONENT_CAPACITY_COMPLETE\n",
    )
}

// Exactly one retained export observation. No bootstrap, proof, intake, import,
// release, terminal mutation, or new publication is called by this selector.
fn retained_export_diagnostic() -> Check {
    use std::os::unix::fs::MetadataExt;
    private_dir(Path::new(RETAINED_ROOT))?;
    let f = Fixture::load_existing_s18_capacity()?;
    let diagnostic = f.cases.join("retained-export-diagnostic-03");
    new_dir(&diagnostic)?;
    let root = f.cases.join("owner-1");
    let original = Original(
        read_private(&root.join("original"), 160)?
            .as_slice()
            .try_into()
            .map_err(|_| "OFFLINE_EXPORT_DIAGNOSTIC_ORIGINAL")?,
    );
    let published = connect_authority(
        &original,
        &Path::new(RETAINED_ROOT).join("hop-0"),
        &diagnostic.join("verifier"),
    )?;
    published
        .authority
        .check_retained_epoch(&root.join("keyring"))
        .map_err(|_| "OFFLINE_EXPORT_DIAGNOSTIC_RETAINED_EPOCH")?;
    let mut receiver = f.open_with_authority(root, published.authority.clone())?;
    let head = receiver
        .wallet
        .store
        .joint_head()
        .map_err(|_| "OFFLINE_EXPORT_DIAGNOSTIC_HEAD")?
        .selection_hash()
        .map_err(|_| "OFFLINE_EXPORT_DIAGNOSTIC_HEAD")?;
    let generation = receiver.wallet.store.generation();
    let raw = published
        .transport
        .current_publication()
        .map_err(|_| "OFFLINE_EXPORT_DIAGNOSTIC_CURRENT")?;
    let statement = Statement::parse_for_capacity(&raw.statement, published.pair.capacity)
        .map_err(|_| "OFFLINE_EXPORT_DIAGNOSTIC_STATEMENT")?;
    let committed = Committed::verify(
        &published.pair,
        statement,
        [
            &raw.records[0],
            &raw.records[1],
            &raw.records[2],
            &raw.records[3],
            &raw.records[4],
        ],
    )
    .map_err(|_| "OFFLINE_EXPORT_DIAGNOSTIC_COMMITTED")?;
    need(
        committed.statement().native.head == head
            && published
                .authority
                .verified_current_head()
                .map_err(|_| "OFFLINE_EXPORT_DIAGNOSTIC_VERIFIED_CURRENT")?
                == head,
        "OFFLINE_EXPORT_DIAGNOSTIC_CURRENT_SELECTION",
    )?;
    let archive = diagnostic.join("retained-export.archive");
    let (exported, stage) =
        pndr_recovery::diagnose_joint_export(&mut receiver.wallet.store, &original, &archive);
    let export_error = exported.as_ref().err().map(ToString::to_string);
    if let Some(error) = &export_error {
        eprintln!("S18_OFFLINE_EXPORT_DIAGNOSTIC STAGE={stage} ERROR={error}");
    } else {
        println!("S18_OFFLINE_EXPORT_DIAGNOSTIC STAGE={stage} SUCCESS");
    }
    // Independently attempt the normal descriptor operation on whatever exact
    // artifact the real exporter produced. Preserve its original export result.
    let described =
        pndr_recovery::describe_joint_archive(&mut receiver.wallet.store, &original, &archive)
            .and_then(|d| d.encode().map(|b| b.len()));
    let descriptor_error = described.as_ref().err().map(ToString::to_string);
    if let Some(error) = &descriptor_error {
        eprintln!("S18_OFFLINE_EXPORT_DIAGNOSTIC STAGE=DESCRIBE_RETAINED_EXPORT ERROR={error}");
    }
    let metadata = std::fs::symlink_metadata(&archive).ok();
    let archive_bytes = metadata.as_ref().map(|m| m.len());
    let head_after = receiver
        .wallet
        .store
        .joint_head()
        .map_err(|_| "OFFLINE_EXPORT_DIAGNOSTIC_HEAD")?
        .selection_hash()
        .map_err(|_| "OFFLINE_EXPORT_DIAGNOSTIC_HEAD")?;
    need(
        head_after == head
            && receiver.wallet.store.generation() == generation
            && receiver.view.selection_hash() == head,
        "OFFLINE_EXPORT_DIAGNOSTIC_STATE_UNCHANGED",
    )?;
    let statement = committed.statement();
    let report = serde_json::json!({"schema":"cec-pndr-s18-retained-export-diagnostic-v1",
        "scope":"RETAINED_OFFLINE_COMPONENT_DIAGNOSIS_ONLY",
        "production_statement_and_commit_verified":true,"selected_head_matches":true,
        "closure_members":statement.closure.each_ref().map(|c|c.members.len()),
        "closure_sets":statement.closure.each_ref().map(|c|c.sets.len()),
        "statement_bytes":raw.statement.len(),"committed_archive_bytes":statement.native.archive_length,
        "export_stage":stage,"export_success":exported.is_ok(),"export_error_class":export_error,
        "descriptor_success":described.is_ok(),"descriptor_error_class":descriptor_error,
        "descriptor_bytes":described.ok(),"archive_bytes":archive_bytes,
        "archive_links":metadata.as_ref().map(|m|m.nlink()),
        "archive_mode":metadata.as_ref().map(|m|m.mode() & 0o7777),
        "selected_state_unchanged":true,"publication_not_invoked":true});
    write_private_new(
        &diagnostic.join("result.json"),
        &serde_json::to_vec(&report).map_err(|_| "OFFLINE_EXPORT_DIAGNOSTIC_REPORT")?,
    )
}

#[test]
#[ignore = "retained exact offline06 state and original resumed providers required; no fresh lifecycle execution"]
fn retained_native_archive_export_diagnostic() {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("S18_OFFLINE_EXPORT_DIAGNOSTIC FAIL PANIC")
    }));
    let result = retained_export_diagnostic();
    match result {
        Ok(()) => println!("S18_OFFLINE_EXPORT_DIAGNOSTIC COMPLETE"),
        Err(class) => eprintln!("S18_OFFLINE_EXPORT_DIAGNOSTIC FAIL {class}"),
    }
    assert!(result.is_ok(), "S18_OFFLINE_EXPORT_DIAGNOSTIC_FAILED");
}

#[test]
#[ignore = "fresh isolated S18 offline producer fixture, original providers, pinned workers and suffix supervisor required"]
fn full_two_hop_native_archive_lifecycle() {
    std::panic::set_hook(Box::new(|_| eprintln!("S18_OFFLINE_CAPACITY FAIL PANIC")));
    let result = run();
    match result {
        Ok(()) => println!("S18_OFFLINE_CAPACITY COMPONENT_PASS"),
        Err(class) => eprintln!("S18_OFFLINE_CAPACITY FAIL {class}"),
    }
    assert!(result.is_ok(), "S18_OFFLINE_CAPACITY_FAILED");
}
