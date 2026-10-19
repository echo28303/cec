//! Explicit S19 process phases. The cold phase receives original recovery
//! factors, pinned roles, an empty destination and authenticated service/history
//! endpoints. Comparisons are OUTPUTS for the independent controller only.
use crate::{
    pndr_envelope::PinnedWorker,
    pndr_s17_fixture::{
        Check, Fixture, Receiver, need, new_dir, private_dir, read_private, write_private_new,
    },
    pndr_s18_local_network::Adapter,
    pndr_send_protection::{
        self as protect, Dependency, Obligation, ProtectionSource, Role, Scope,
        SocketProtectionSource,
    },
    wallet_store::{
        WalletStore,
        pndr_recovery::{Original, PinnedArchiveWorker},
    },
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    joint_head::{Context as JointContext, OpenedJointHead},
    pndr_publication::{Authority, Floor, Transport},
    pndr_transport::UnixTransport,
};
use cec_core::pndr_publication::{Capacity, Committed, FENCE, Pair, Statement};
use cec_crypto::pndr_nd1::Context;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const SCOPE: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S19/attempt-01";
const CAPACITY: Capacity = Capacity::S18LabV1;
fn path(name: &str) -> Check<PathBuf> {
    std::env::var_os(format!("CEC_PNDR_S19_{name}"))
        .map(PathBuf::from)
        .ok_or("S19_ENVIRONMENT")
}
fn hash(name: &str) -> Check<[u8; 32]> {
    hex::decode(std::env::var(format!("CEC_PNDR_S19_{name}")).map_err(|_| "S19_ENVIRONMENT")?)
        .map_err(|_| "S19_PIN")?
        .try_into()
        .map_err(|_| "S19_PIN")
}
fn scoped(p: &Path) -> Check {
    need(
        p.is_absolute()
            && p.starts_with(SCOPE)
            && !p.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            }),
        "S19_SCOPE",
    )
}
fn wait(p: &Path) -> Check {
    scoped(p)?;
    let deadline = Instant::now() + Duration::from_secs(600);
    while !p.try_exists().map_err(|_| "S19_WAIT_METADATA")? {
        need(Instant::now() < deadline, "S19_PHASE_TIMEOUT")?;
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(())
}
fn mode() -> Check<bool> {
    match std::env::var("CEC_PNDR_S19_MODE")
        .map_err(|_| "S19_MODE")?
        .as_str()
    {
        "PRE_SUBMIT" => Ok(true),
        "LOST_REPLY" => Ok(false),
        _ => Err("S19_MODE"),
    }
}
fn marker(root: &Path, name: &str) -> Check {
    write_private_new(&root.join(name), b"S19_PHASE_COMPLETE\n")
}
pub(super) struct Run {
    pub(super) root: PathBuf,
    pub(super) adapter: Adapter,
    original_enrollment: Option<PathBuf>,
    original_clock: Option<PathBuf>,
}
impl Run {
    fn load(cold: bool) -> Check<Self> {
        let root = path("ROOT")?;
        scoped(&root)?;
        private_dir(&root)?;
        let cases = if cold {
            path("DESTINATION")?
        } else {
            root.join("devices")
        };
        scoped(&cases)?;
        private_dir(&cases)?;
        let engine = path("ENGINE_GENESIS")?;
        let engine_bytes = read_private(&engine, 32 * 1024 * 1024)?;
        need(
            <[u8; 32]>::from(Sha256::digest(engine_bytes.as_slice())) == hash("ENGINE_SHA256")?,
            "S19_ENGINE_PIN",
        )?;
        let helper = path("HISTORY_HELPER")?;
        let genesis = ApplicationGenesis::load_pndr_evaluation(
            &helper,
            &engine,
            hash("ENGINE_SHA256")?,
            hash("CONFIG_SHA256")?,
            cec_crypto::ProfileArtifacts::embedded(),
        )
        .map_err(|_| "S19_AUTHENTIC_GENESIS")?;
        let initial_height = std::env::var("CEC_PNDR_S19_INITIAL_HEIGHT")
            .map_err(|_| "S19_INITIAL_HEIGHT")?
            .parse::<u64>()
            .map_err(|_| "S19_INITIAL_HEIGHT")?;
        need(initial_height > 0, "S19_INITIAL_HEIGHT")?;
        let source = if cold {
            engine.parent().ok_or("S19_ENGINE")?.to_path_buf()
        } else {
            path("SOURCE")?
        };
        let factors = path("ORIGINAL_FACTORS")?;
        scoped(&factors)?;
        private_dir(&factors)?;
        need(
            !factors.starts_with(root.join("devices")),
            "S19_INDEPENDENT_FACTORS",
        )?;
        let adapter = Adapter {
            f: Fixture {
                source,
                cases,
                helper,
                genesis,
                worker: PinnedWorker::pin(
                    &path("ENVELOPE_WORKER")?,
                    hash("ENVELOPE_WORKER_SHA256")?,
                )
                .map_err(|_| "S19_ENVELOPE_PIN")?,
            },
            lab: if cold {
                PathBuf::new()
            } else {
                path("LAB_RUN")?
            },
            providers: if cold {
                path("PROGRESS_ROOT")?
            } else {
                path("PROVIDERS")?
            },
            blocks: path("BLOCKS")?,
            engine,
            archive: PinnedArchiveWorker::pin(
                &path("ARCHIVE_WORKER")?,
                hash("ARCHIVE_WORKER_SHA256")?,
            )
            .map_err(|_| "S19_ARCHIVE_PIN")?,
            initial_height,
            factors: Some(factors),
        };
        Ok(Self {
            root,
            adapter,
            original_enrollment: None,
            original_clock: None,
        })
    }
    /// S23 passes only its own adapter and owner-authenticated original scope
    /// projection. Historical S19 environment/scope authority is not inherited.
    pub(super) fn private_transport(
        root: PathBuf,
        adapter: Adapter,
        enrollment: PathBuf,
        clock: PathBuf,
    ) -> Self {
        Self {
            root,
            adapter,
            original_enrollment: Some(enrollment),
            original_clock: Some(clock),
        }
    }
    fn factors(&self) -> Check<PathBuf> {
        self.adapter.factors.clone().ok_or("S19_ORIGINAL_FACTORS")
    }
    pub(super) fn original(&self) -> Check<Original> {
        Ok(Original(
            read_private(&self.factors()?.join("owner-1/original"), 160)?
                .as_slice()
                .try_into()
                .map_err(|_| "S19_ORIGINAL")?,
        ))
    }
    pub(super) fn backend(&self) -> Check<PathBuf> {
        Ok(self.factors()?.join("owner-1/original-recovery-backend"))
    }
    fn enrollment(&self) -> Check<Zeroizing<Vec<u8>>> {
        let p = match &self.original_enrollment {
            Some(path) => path.clone(),
            None => path("ENROLLMENT")?,
        };
        need(
            self.original_enrollment.is_some() || p.starts_with(self.factors()?),
            "S19_ORIGINAL_ENROLLMENT_SCOPE",
        )?;
        read_private(&p, 16384)
    }
    fn pair(&self) -> Check<Pair> {
        let enrollment = self.enrollment()?;
        let pair = protect::enrollment_context(&enrollment)
            .map_err(|_| "S19_ENROLLMENT")?
            .0;
        need(
            pair.capacity == CAPACITY && pair.original == self.original()?.0,
            "S19_ORIGINAL_PAIR",
        )?;
        let kit_path = path("SERVICE_KIT")?;
        need(
            kit_path.starts_with(self.factors()?),
            "S19_ORIGINAL_KIT_SCOPE",
        )?;
        let kit = read_private(&kit_path, 16384)?;
        let mut r = Reader::new(&kit);
        r.tag(b"PNDRS19SK\x01")?;
        let enrolled =
            Pair::parse_for_capacity(r.blob(4096)?, CAPACITY).map_err(|_| "S19_ORIGINAL_KIT")?;
        need(enrolled == pair, "S19_ORIGINAL_KIT_PAIR")?;
        Ok(pair)
    }
    pub(super) fn authority(
        &self,
        pair: Pair,
        generation: u64,
        session: [u8; 32],
        floors: [Floor; 2],
        endpoint: &Path,
        name: &str,
    ) -> Check<Arc<Authority>> {
        let root = self.adapter.f.cases.join(name);
        new_dir(&root)?;
        let (verifier_path, verifier_hash) = if self.original_enrollment.is_some() {
            let p = std::env::var_os("CEC_PNDR_S18_ARCHIVE_VERIFIER")
                .map(PathBuf::from)
                .ok_or("S23_VERIFIER")?;
            let h: [u8; 32] = hex::decode(
                std::env::var("CEC_PNDR_S18_ARCHIVE_VERIFIER_SHA256")
                    .map_err(|_| "S23_VERIFIER")?,
            )
            .map_err(|_| "S23_VERIFIER")?
            .try_into()
            .map_err(|_| "S23_VERIFIER")?;
            (p, h)
        } else {
            (path("ARCHIVE_VERIFIER")?, hash("ARCHIVE_VERIFIER_SHA256")?)
        };
        let verifier = Arc::new(
            cec_abci::pndr_archive::Verifier::pin(&verifier_path, verifier_hash, &root, 60)
                .map_err(|_| "S19_VERIFIER_PIN")?,
        );
        let transport = Arc::new(
            UnixTransport::new_for_capacity(endpoint, pair.capacity)
                .map_err(|_| "S19_TRANSPORT")?,
        );
        Ok(Arc::new(
            Authority::connect(pair, generation, session, floors, transport, verifier)
                .map_err(|_| "S19_AUTHORITY")?,
        ))
    }
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, at: 0 }
    }
    fn take(&mut self, n: usize) -> Check<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or("S19_WIRE")?;
        let v = self.raw.get(self.at..end).ok_or("S19_WIRE")?;
        self.at = end;
        Ok(v)
    }
    fn byte(&mut self) -> Check<u8> {
        Ok(self.take(1)?[0])
    }
    fn tag(&mut self, tag: &[u8]) -> Check {
        need(self.take(tag.len())? == tag, "S19_WIRE")
    }
    fn blob(&mut self, max: usize) -> Check<&'a [u8]> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| "S19_WIRE")?) as usize;
        need(n <= max, "S19_WIRE_BOUND")?;
        self.take(n)
    }
    fn end(&self) -> Check {
        need(self.at == self.raw.len(), "S19_WIRE_TRAILING")
    }
}
pub(super) fn committed(raw: &[u8], pair: &Pair) -> Check<Committed> {
    let data = cec_abci::pndr_transport::publication(raw, pair.capacity)
        .map_err(|_| "S19_TRANSACTION_WIRE")?;
    let statement = Statement::parse_for_capacity(&data.statement, pair.capacity)
        .map_err(|_| "S19_STATEMENT")?;
    Committed::verify(
        pair,
        statement,
        [
            &data.records[0],
            &data.records[1],
            &data.records[2],
            &data.records[3],
            &data.records[4],
        ],
    )
    .map_err(|_| "S19_COMMITTED_CERTIFICATE")
}
pub(super) fn floors(c: &Committed) -> Check<[Floor; 2]> {
    let mut floors = [Floor::default(); 2];
    for record in c.records() {
        let fields = record.fields();
        let i = usize::from(fields.domain);
        need(i < 2, "S19_DOMAIN")?;
        if fields.revision > floors[i].revision {
            floors[i] = Floor {
                revision: fields.revision,
                cut: record.identity(),
            };
        }
    }
    need(
        floors.iter().all(|f| f.revision > 0 && f.cut != [0; 32]),
        "S19_SIGNED_FLOORS",
    )?;
    Ok(floors)
}
pub(super) fn epoch(c: &Committed) -> Check<(u64, [u8; 32])> {
    let s = c.statement();
    if s.kind == FENCE {
        Ok((
            s.generation.checked_add(1).ok_or("S19_GENERATION")?,
            s.next_session,
        ))
    } else {
        Ok((s.generation, s.session))
    }
}
pub(super) type Objects = Vec<([u8; 140], Vec<u8>)>;
pub(super) struct Discovery {
    pub(super) current: Committed,
    pub(super) history: Vec<Committed>,
    pub(super) providers: [Objects; 2],
}
pub(super) fn discover(endpoint: &Path, pair: &Pair) -> Check<Discovery> {
    let bytes = Zeroizing::new(
        protect::coordinator_request_for_capacity(endpoint, 32, &[], pair.capacity)
            .map_err(|_| "S19_ORIGINAL_DISCOVERY")?,
    );
    let mut r = Reader::new(&bytes);
    r.tag(b"PNDRS19RD\x01")?;
    let current = committed(r.blob(pair.capacity.max_body())?, pair)?;
    let count = usize::from(r.byte()?);
    need(count > 0 && count <= 16, "S19_JOURNAL_COUNT")?;
    let mut history = Vec::new();
    for _ in 0..count {
        history.push(committed(r.blob(pair.capacity.max_body())?, pair)?);
    }
    let mut providers: [Objects; 2] = [vec![], vec![]];
    for objects in &mut providers {
        let count = usize::from(r.byte()?);
        need(
            count > 0 && count <= pair.capacity.max_members(),
            "S19_OBJECT_COUNT",
        )?;
        for _ in 0..count {
            objects.push((
                r.take(140)?.try_into().map_err(|_| "S19_ASSOCIATION")?,
                r.blob(65536)?.to_vec(),
            ));
        }
    }
    r.end()?;
    // Every original-catalog owner control is checked by the archive restorer;
    // also require an unbroken authenticated publication record history here.
    let mut records: [BTreeMap<u64, ([u8; 32], [u8; 32])>; 2] = [BTreeMap::new(), BTreeMap::new()];
    for c in history.iter().chain(std::iter::once(&current)) {
        for record in c.records() {
            let f = record.fields();
            let value = (f.previous, record.identity());
            if let Some(old) = records[usize::from(f.domain)].insert(f.revision, value) {
                need(old == value, "S19_HISTORY_FORK")?;
            }
        }
    }
    let selected = floors(&current)?;
    for domain in 0..2 {
        let mut cut = pair.identity().map_err(|_| "S19_PAIR")?;
        let mut revision = 0;
        for (next, (previous, id)) in &records[domain] {
            need(*next == revision + 1 && *previous == cut, "S19_HISTORY_GAP")?;
            revision = *next;
            cut = *id;
        }
        need(
            revision == selected[domain].revision && cut == selected[domain].cut,
            "S19_CURRENT_HISTORY_CUT",
        )?;
    }
    Ok(Discovery {
        current,
        history,
        providers,
    })
}
pub(super) fn financial_projection(
    receiver: &mut Receiver,
    command: [u8; 32],
) -> Check<Zeroizing<Vec<u8>>> {
    let store = &mut receiver.wallet.store;
    let request = match store.pndr_send_request(&command) {
        Ok(Some(request)) => request,
        Ok(None) => {
            eprintln!("S19_COMPARE_REQUEST_ABSENT");
            return Err("S19_COMPARE_REQUEST");
        }
        Err(error) => {
            // WalletError has closed, payload-free labels. A refused enrolled
            // read must never be reported as proof the request disappeared.
            eprintln!("S19_COMPARE_REQUEST_READ_REFUSED {error}");
            return Err("S19_COMPARE_REQUEST");
        }
    };
    let intent = store
        .intent_data(&command)
        .map_err(|_| "S19_COMPARE_INTENT")?;
    let outbox = store
        .pndr_outbox(&command)
        .map_err(|_| "S19_COMPARE_OUTBOX")?
        .ok_or("S19_COMPARE_OUTBOX")?;
    let frames = store
        .pndr_frames(&command)
        .map_err(|_| "S19_COMPARE_FRAMES")?
        .ok_or("S19_COMPARE_FRAMES")?;
    let mut locks = Vec::new();
    for nf in &intent.inputs {
        locks.push((
            *nf,
            store
                .lock_data(nf)
                .map_err(|_| "S19_COMPARE_LOCK")?
                .ok_or("S19_COMPARE_LOCK")?,
        ));
    }
    let financial = store
        .financial_metadata_bytes()
        .map_err(|_| "S19_COMPARE_COUNTERS")?;
    let raw = Zeroizing::new(
        serde_json::to_vec(&(
            store.generation(),
            request,
            intent,
            outbox,
            frames,
            locks,
            financial.as_slice(),
        ))
        .map_err(|_| "S19_COMPARE_ENCODE")?,
    );
    Ok(raw)
}
/// Selected terminal DATA comparison. This is not a writer or release permit.
/// The pending projection above deliberately continues to require live locks.
pub(super) fn terminal_financial_projection(
    receiver: &mut Receiver,
    command: [u8; 32],
) -> Check<Zeroizing<Vec<u8>>> {
    let selected = receiver.view.selection_hash();
    let store = &mut receiver.wallet.store;
    let generation = store.generation();
    store
        .check_joint_selection(selected)
        .map_err(|_| "S23_TERMINAL_SELECTION")?;
    let head = store.joint_head().map_err(|_| "S23_TERMINAL_HEAD")?;
    let context = head.expected_context().clone();
    let wallet = head
        .wallet_identity()
        .map_err(|_| "S23_TERMINAL_IDENTITY")?;
    let frozen = store
        .prepare_export()
        .map_err(|_| "S23_TERMINAL_SNAPSHOT")?;
    need(
        frozen.selection_hash() == selected && frozen.generation() == generation,
        "S23_TERMINAL_SNAPSHOT_BINDING",
    )?;
    let bytes = frozen.terminal_financial_projection(&context, wallet, command)?;
    store
        .check_joint_selection(selected)
        .map_err(|_| "S23_TERMINAL_SELECTION_AFTER")?;
    need(
        store.generation() == generation,
        "S23_TERMINAL_GENERATION_AFTER",
    )?;
    Ok(bytes)
}
pub(super) fn terminal_financial_projection_data(
    store: &mut WalletStore,
    command: [u8; 32],
) -> Check<Zeroizing<Vec<u8>>> {
    let request = store
        .pndr_send_request(&command)
        .map_err(|_| "S23_TERMINAL_REQUEST")?
        .ok_or("S23_TERMINAL_REQUEST")?;
    let intent = store
        .intent_data(&command)
        .map_err(|_| "S23_TERMINAL_INTENT")?;
    let (outbox, expected) = store
        .pndr_outbox_with_change(&command)
        .map_err(|_| "S23_TERMINAL_OUTBOX")?;
    let frames = store
        .pndr_frames(&command)
        .map_err(|_| "S23_TERMINAL_FRAMES")?
        .ok_or("S23_TERMINAL_FRAMES")?;
    let state = store
        .state_data(&outbox.tx)
        .map_err(|_| "S23_TERMINAL_STATE")?
        .ok_or("S23_TERMINAL_STATE")?;
    need(
        state.state == crate::wallet_store::CurrentState::Checkpointed && intent.original.is_none(),
        "S23_TERMINAL_CHECKPOINTED",
    )?;
    let mut locks = Vec::new();
    for nf in &intent.inputs {
        let lock = store.lock_data(nf).map_err(|_| "S23_TERMINAL_LOCK")?;
        need(lock.is_none(), "S23_TERMINAL_LOCK_RETIRED")?;
        locks.push((*nf, lock));
    }
    let progress = store.pndr_progress().map_err(|_| "S23_TERMINAL_PROGRESS")?;
    // This S23 suffix completes the last delivered sender change. A different
    // last delivery must refuse; it cannot substitute a controller's expected nf.
    let delivery = store
        .pndr_delivery_state(progress.delivered)
        .map_err(|_| "S23_TERMINAL_DELIVERY")?;
    need(
        delivery.disposition == crate::wallet_store::pndr_import::ImportDisposition::Imported,
        "S23_TERMINAL_IMPORTED",
    )?;
    let nf = delivery.nullifier.ok_or("S23_TERMINAL_IMPORTED")?;
    let note = store
        .note_data(&nf)
        .map_err(|_| "S23_TERMINAL_NOTE")?
        .ok_or("S23_TERMINAL_NOTE")?;
    let association = store
        .pndr_association(&nf)
        .map_err(|_| "S23_TERMINAL_ASSOCIATION")?
        .ok_or("S23_TERMINAL_ASSOCIATION")?;
    expected
        .check(outbox.tx, &note, &association)
        .map_err(|_| "S23_TERMINAL_CHANGE_BINDING")?;
    need(
        note.value == intent.change && !intent.inputs.contains(&nf),
        "S23_TERMINAL_CHANGE_VALUE",
    )?;
    let financial = store
        .financial_metadata_bytes()
        .map_err(|_| "S23_TERMINAL_METADATA")?;
    Ok(Zeroizing::new(
        serde_json::to_vec(&(
            store.generation(),
            request,
            intent,
            outbox,
            frames,
            locks,
            state,
            progress,
            delivery,
            note,
            association,
            financial.as_slice(),
        ))
        .map_err(|_| "S23_TERMINAL_ENCODE")?,
    ))
}
fn comparison(receiver: &mut Receiver, command: [u8; 32], target: &Path) -> Check {
    write_private_new(target, &financial_projection(receiver, command)?)
}
fn sink(path: &Path) -> Check<fs::File> {
    scoped(path)?;
    fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "S19_SINK")
}
fn release(
    f: &Fixture,
    receiver: &mut Receiver,
    command: [u8; 32],
    native: &Authority,
    archive: &crate::wallet_store::pndr_recovery::CheckedSenderArchive,
    source: &mut SocketProtectionSource,
    sink: &mut fs::File,
) -> Check {
    let checked = source
        .refresh()
        .map_err(|_| "S19_CURRENT_TWO_COPY_PROTECTION")?;
    crate::pndr_s18_local_network::release_checked(
        f, receiver, command, native, archive, &checked, sink,
    )?;
    sink.sync_all().map_err(|_| "S19_SINK_SYNC")
}
// Select recovery-key ciphertext by its recovered authenticated locator. These
// projected bytes confer no authority; refresh subsequently verifies all four
// original catalog enrollments, signed pages/sets, object associations and bytes.
fn evidence_objects(endpoint: &Path, pair: &Pair) -> Check<[[Objects; 2]; 2]> {
    let challenges = [[1u8; 32], [2; 32], [3; 32], [4; 32]];
    let raw = Zeroizing::new(
        protect::coordinator_request_for_capacity(
            endpoint,
            21,
            &challenges.concat(),
            pair.capacity,
        )
        .map_err(|_| "S19_SCOPE_DISCOVERY")?,
    );
    let mut r = Reader::new(&raw);
    r.tag(b"PNDRS17CV\x01")?;
    need(
        Pair::parse_for_capacity(r.blob(4096)?, pair.capacity).map_err(|_| "S19_EVIDENCE_PAIR")?
            == *pair,
        "S19_EVIDENCE_PAIR",
    )?;
    let mut objects: [[Objects; 2]; 2] = std::array::from_fn(|_| std::array::from_fn(|_| vec![]));
    for scopes in &mut objects {
        for (scope, values) in scopes.iter_mut().enumerate() {
            need(usize::from(r.byte()?) == scope, "S19_SCOPE_ORDER")?;
            r.take(9 * 32 + 8 + 32)?;
            r.blob(307)?;
            let events =
                u16::from_be_bytes(r.take(2)?.try_into().map_err(|_| "S19_EVENTS")?) as usize;
            need(events <= 256, "S19_EVENTS")?;
            for _ in 0..events {
                r.blob(1619)?;
            }
            let sets = usize::from(r.byte()?);
            need(sets <= pair.capacity.max_sets(), "S19_SETS")?;
            for _ in 0..sets {
                r.blob(381 + 8 * 140)?;
                r.blob(1619)?;
            }
            let count = usize::from(r.byte()?);
            need(
                count
                    <= if scope == 0 {
                        3
                    } else {
                        pair.capacity.max_members()
                    },
                "S19_SCOPE_OBJECTS",
            )?;
            for _ in 0..count {
                values.push((
                    r.take(140)?.try_into().map_err(|_| "S19_ASSOCIATION")?,
                    r.blob(65536)?.to_vec(),
                ));
            }
        }
    }
    r.end()?;
    Ok(objects)
}
fn by_digest(objects: &Objects, digest: [u8; 32]) -> Check<Vec<u8>> {
    let mut found = objects
        .iter()
        .filter(|(_, bytes)| <[u8; 32]>::from(Sha256::digest(bytes)) == digest);
    let bytes = found.next().ok_or("S19_KEY_DEPENDENCY")?.1.clone();
    need(found.next().is_none(), "S19_KEY_DEPENDENCY_DUPLICATE")?;
    Ok(bytes)
}
/// Select the native producer publication from authenticated committed DATA.
/// Delivery publications may share its head but name an ordinary delivery key.
/// Its archive is capsule + chunks, excluding the final control self association.
pub(super) fn selected_archive_objects(
    current: &Committed,
    history: &[Committed],
    providers: &[Objects; 2],
) -> Check<Vec<Vec<u8>>> {
    let selected = current.statement();
    let object = |domain: usize, association: &[u8; 140]| -> Check<Vec<u8>> {
        let mut matches = providers[domain].iter().filter(|(a, _)| a == association);
        let bytes = matches.next().ok_or("S19_ARCHIVE_DEPENDENCY")?.1.clone();
        need(
            matches.next().is_none()
                && bytes.len()
                    == u32::from_be_bytes(
                        association[32..36]
                            .try_into()
                            .map_err(|_| "S19_ASSOCIATION")?,
                    ) as usize
                && Sha256::digest(&bytes).as_slice() == &association[36..68],
            "S19_ARCHIVE_ASSOCIATION",
        )?;
        Ok(bytes)
    };
    let mut found: Option<Vec<Vec<u8>>> = None;
    for certificate in history.iter().chain(std::iter::once(current)) {
        let statement = certificate.statement();
        if statement.kind != cec_core::pndr_publication::PUBLISH
            || statement.native.head != selected.native.head
        {
            continue;
        }
        let mut binding = statement.native.clone();
        binding.parent = selected.native.parent;
        need(binding == selected.native, "S19_ARCHIVE_NATIVE_BINDING")?;
        let mut groups: [Vec<Vec<u8>>; 2] = [vec![], vec![]];
        let mut capsule_roots = 0;
        for domain in 0..2 {
            let closure = &statement.closure[domain];
            if !object(domain, &closure.root)?.starts_with(b"PNDRS12R\x03") {
                continue;
            }
            capsule_roots += 1;
            let start = closure
                .members
                .iter()
                .position(|a| *a == closure.root)
                .ok_or("S19_ARCHIVE_ROOT")?;
            need(
                closure.members.last() == Some(&statement.intents[domain])
                    && closure.members.len() > start + 2,
                "S19_ARCHIVE_SELF_CONTROL",
            )?;
            for association in &closure.members[start..closure.members.len() - 1] {
                groups[domain].push(object(domain, association)?);
            }
        }
        if capsule_roots == 0 {
            continue;
        }
        need(
            capsule_roots == 2 && groups[0] == groups[1] && (2..=24).contains(&groups[0].len()),
            "S19_TWO_EXACT_NATIVE_ARCHIVES",
        )?;
        if let Some(old) = &found {
            need(*old == groups[0], "S19_ARCHIVE_AMBIGUITY")?;
        } else {
            found = Some(std::mem::take(&mut groups[0]));
        }
    }
    found.ok_or("S19_SELECTED_NATIVE_ARCHIVE")
}

#[cfg(test)]
mod archive_order_tests {
    use super::*;
    use cec_core::pndr_publication as wire;
    use ed25519_dalek::{Signer, SigningKey};

    fn fixture() -> (Pair, Statement, [Objects; 2], Vec<Vec<u8>>) {
        let pair = Pair {
            capacity: CAPACITY,
            original: [1; 160],
            domains: std::array::from_fn(|i| wire::Domain {
                service: [i as u8 + 2; 32],
                key: SigningKey::from_bytes(&[i as u8 + 21; 32])
                    .verifying_key()
                    .to_bytes(),
                enrollment: [i as u8 + 4; 32],
            }),
        };
        let ordered = vec![
            b"PNDRS12R\x03public-fixture".to_vec(),
            b"first-chunk".to_vec(),
            b"second-chunk".to_vec(),
            b"last-chunk".to_vec(),
        ];
        let mut all = ordered.clone();
        all.push(b"owner-control".to_vec());
        let providers: [Objects; 2] = std::array::from_fn(|domain| {
            all.iter()
                .enumerate()
                .map(|(ordinal, bytes)| {
                    let mut association = [0; 140];
                    association[..32].fill(ordinal as u8 + 1);
                    association[32..36].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
                    association[36..68].copy_from_slice(&Sha256::digest(bytes));
                    association[68..100].fill(domain as u8 + 11);
                    association[100..108].copy_from_slice(&1u64.to_be_bytes());
                    association[108..].fill(ordinal as u8 + 31);
                    (association, bytes.clone())
                })
                .collect()
        });
        let statement = Statement {
            capacity: CAPACITY,
            pair: pair.identity().unwrap(),
            request: [7; 32],
            kind: wire::PUBLISH,
            generation: 1,
            session: [8; 32],
            native: wire::NativeBinding {
                parent: [0; 32],
                head: [9; 32],
                private_manifest: [10; 32],
                public_record: [11; 32],
                command: [12; 32],
                command_kind: 3,
                archive_digest: [13; 32],
                archive_length: 99,
            },
            intents: std::array::from_fn(|d| providers[d].last().unwrap().0),
            closure: std::array::from_fn(|d| wire::Closure {
                root: providers[d][0].0,
                members: providers[d].iter().map(|(a, _)| *a).collect(),
                sets: vec![[d as u8 + 1; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        (pair, statement, providers, ordered)
    }
    fn committed(pair: &Pair, statement: Statement) -> Committed {
        let mut raw: Vec<Vec<u8>> = vec![];
        let mut previous = [pair.identity().unwrap(); 2];
        let mut peer_record = [0; 32];
        for (phase, domain, revision) in [
            (wire::PREPARED_A, 0, 1),
            (wire::PREPARED_B, 1, 1),
            (wire::COMMIT, 0, 2),
            (wire::RESOLVED_COMMIT, 1, 2),
            (wire::SETTLED_COMMIT, 0, 3),
        ] {
            let body = wire::RecordFields {
                pair: pair.identity().unwrap(),
                request: statement.request,
                statement: statement.identity().unwrap(),
                revision,
                previous: previous[domain],
                peer_record,
                phase,
                domain: domain as u8,
            }
            .body()
            .unwrap();
            let signature = SigningKey::from_bytes(&[domain as u8 + 21; 32])
                .sign(&wire::signature_message(&body));
            let mut record = body;
            record.extend(signature.to_bytes());
            peer_record = wire::Record::parse(&record, pair).unwrap().identity();
            previous[domain] = peer_record;
            raw.push(record);
        }
        Committed::verify(pair, statement, std::array::from_fn(|i| raw[i].as_slice())).unwrap()
    }
    #[test]
    fn authenticated_archive_order_survives_permuted_and_hash_sorted_lookup() {
        let (pair, statement, mut providers, ordered) = fixture();
        let current = committed(&pair, statement);
        providers[0].sort_by_key(|(_, bytes)| <[u8; 32]>::from(Sha256::digest(bytes)));
        providers[1].reverse();
        for _ in 0..providers[0].len() {
            assert_eq!(
                selected_archive_objects(&current, &[], &providers).unwrap(),
                ordered
            );
            providers[0].rotate_left(1);
            providers[1].rotate_right(1);
        }
    }
    #[test]
    fn authenticated_archive_lookup_refuses_changed_missing_duplicate_and_binding() {
        let (pair, statement, providers, _) = fixture();
        let current = committed(&pair, statement.clone());
        let mut changed = providers.clone();
        changed[0][1].1[0] ^= 1;
        assert!(selected_archive_objects(&current, &[], &changed).is_err());
        let mut missing = providers.clone();
        missing[1].remove(1);
        assert!(selected_archive_objects(&current, &[], &missing).is_err());
        let mut duplicate = providers.clone();
        duplicate[1].push(providers[1][1].clone());
        assert!(selected_archive_objects(&current, &[], &duplicate).is_err());
        let mut different = statement;
        different.native.archive_digest[0] ^= 1;
        let selected = committed(&pair, different);
        assert!(selected_archive_objects(&selected, &[current], &providers).is_err());
    }
}

pub(super) fn protection(
    run: &Run,
    receiver: &mut Receiver,
    command: [u8; 32],
    endpoint: &Path,
    pair: &Pair,
    discovery: &Discovery,
) -> Check<(
    crate::wallet_store::pndr_recovery::CheckedSenderArchive,
    SocketProtectionSource,
)> {
    let native_objects =
        selected_archive_objects(&discovery.current, &discovery.history, &discovery.providers)?;
    let archive = run
        .adapter
        .archive
        .audit_existing_sender_archive(
            &mut receiver.wallet.store,
            &run.original()?,
            &run.backend()?,
            command,
            &native_objects[0],
            &native_objects[1..],
            &receiver.root,
        )
        .map_err(|_| "S19_RECOVERED_ARCHIVE_AUDIT")?;
    let request = receiver
        .wallet
        .store
        .pndr_send_request(&command)
        .map_err(|_| "S19_REQUEST")?
        .ok_or("S19_REQUEST")?;
    let frames = receiver
        .wallet
        .store
        .pndr_frames(&command)
        .map_err(|_| "S19_FRAMES")?
        .ok_or("S19_FRAMES")?;
    need(frames.len() == 2, "S19_EXACT_TWO_OUTPUTS")?;
    let scopes = evidence_objects(endpoint, pair)?;
    let mut nodes = Vec::new();
    for (output, scope, locator, raw_context) in [
        (
            0,
            Scope::Recipient,
            request.recipient_recovery_locator,
            request.recipient_context.as_slice(),
        ),
        (
            1,
            Scope::Sender,
            request.sender_recovery_locator,
            request.change_context.as_slice(),
        ),
    ] {
        let scope_index = usize::from(scope == Scope::Sender);
        let key = by_digest(&scopes[0][scope_index], locator)?;
        need(
            by_digest(&scopes[1][scope_index], locator)? == key,
            "S19_TWO_KEY_COPIES",
        )?;
        let generation = Context::decode(raw_context)
            .map_err(|_| "S19_RECOVERED_CONTEXT")?
            .generation();
        let key_index = nodes.len();
        nodes.push(Dependency {
            scope,
            role: Role::RecoveryKey,
            digest: locator,
            length: key.len() as u32,
            generation,
            ancestors: vec![],
        });
        for (role, bytes) in [
            (Role::Note, &frames[output].note),
            (Role::FinalReference, &frames[output].reference),
        ] {
            nodes.push(Dependency {
                scope,
                role,
                digest: Sha256::digest(bytes).into(),
                length: bytes.len() as u32,
                generation,
                ancestors: vec![key_index],
            });
        }
    }
    let copies = Zeroizing::new(
        protect::coordinator_request_for_capacity(endpoint, 24, &[], pair.capacity)
            .map_err(|_| "S19_NATIVE_COPIES")?,
    );
    let mut r = Reader::new(&copies);
    let count = usize::from(r.byte()?);
    need(
        count > 0 && count <= pair.capacity.max_members(),
        "S19_NATIVE_COPIES",
    )?;
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..count {
        let role = match r.byte()? {
            0 => Role::OwnerCapsule,
            1 => Role::FinancialArchive,
            2 => Role::OwnerControl,
            _ => return Err("S19_COPY_KIND"),
        };
        let bytes = r.blob(65536)?;
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        need(seen.insert(digest), "S19_COPY_DUPLICATE")?;
        nodes.push(Dependency {
            scope: Scope::Sender,
            role,
            digest,
            length: bytes.len() as u32,
            generation: 1,
            ancestors: vec![],
        });
    }
    r.end()?;
    let outbox = receiver
        .wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "S19_OUTBOX")?
        .ok_or("S19_OUTBOX")?;
    let obligation = Obligation {
        command,
        candidate: Sha256::digest(&outbox.bytes).into(),
        local_state: archive.local_state(),
        nodes,
    };
    obligation
        .identity_for_capacity(pair.capacity)
        .map_err(|_| "S19_COMPLETE_OBLIGATION")?;
    let source = SocketProtectionSource::enrolled(
        endpoint.to_path_buf(),
        &run.enrollment()?,
        obligation,
        archive.clone(),
        match &run.original_clock {
            Some(path) => path.clone(),
            None => path("CLOCK")?,
        },
        180,
    )
    .map_err(|_| "S19_ORIGINAL_PROTECTION_SOURCE")?;
    Ok((archive, source))
}
fn initial(phase: &str) -> Check {
    let run = Run::load(false)?;
    let offline = mode()?;
    match phase {
        "enroll" => run.adapter.enroll_selected(2, offline),
        "contacts" => run.adapter.contacts_selected(1, offline),
        "receive" => run.adapter.receive(0),
        "inspect-public" => {
            // Include the selected FENCE and post-takeover controls discovered
            // from both original authenticated catalogs, not only old paths.
            let pair = run.pair()?;
            let discovered = discover(&path("COORDINATOR")?, &pair)?;
            let controls = discovered
                .providers
                .iter()
                .flatten()
                .filter(|(_, bytes)| bytes.starts_with(b"PNDRS12V\x03"))
                .map(|(_, bytes)| bytes[..32].to_vec())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            need(!controls.is_empty(), "S19_PUBLIC_RECOVERED_CONTROLS")?;
            run.adapter.inspect_sender_loss(controls)
        }
        "prepare" | "send-lost-reply" => {
            run.pair()?; // Original service bootstrap must already be frozen.
            need((phase == "prepare") == offline, "S19_LOSS_MODEL")?;
            let mut prepared = run.adapter.prepare_sender(0)?;
            let (_, generation, session) = prepared
                .native
                .escape_context(prepared.receiver.view.selection_hash())
                .map_err(|_| "S19_ORIGINAL_WRITER_CONTEXT")?;
            let mut writer = generation.to_be_bytes().to_vec();
            writer.extend(session);
            write_private_new(
                &prepared.receiver.root.join("retained-writer-context"),
                &writer,
            )?;
            private_dir(&run.root.join("controller"))?;
            comparison(
                &mut prepared.receiver,
                prepared.command,
                &run.root.join("controller/controller-before.json"),
            )?;
            if offline {
                let outbox = prepared
                    .receiver
                    .wallet
                    .store
                    .pndr_outbox(&prepared.command)
                    .map_err(|_| "S19_OFFLINE_CANDIDATE")?
                    .ok_or("S19_OFFLINE_CANDIDATE")?;
                write_private_new(
                    &run.adapter.f.source.join("offline-hop-0-candidate.bin"),
                    &outbox.bytes,
                )?;
            }
            if phase == "send-lost-reply" {
                let mut output = sink(&path("RELEASE_SINK")?)?;
                release(
                    &run.adapter.f,
                    &mut prepared.receiver,
                    prepared.command,
                    &prepared.native,
                    &prepared.archive,
                    &mut prepared.source,
                    &mut output,
                )?;
                output.sync_all().map_err(|_| "S19_RELEASE_SYNC")?;
                marker(&run.root, "release-complete")?;
                // The controller submits only gate-emitted bytes and discards
                // the real response before this old device is declared lost.
                // No response contents enter this wallet or the fresh restorer.
                wait(&run.root.join("discarded-reply"))?;
            }
            drop(prepared);
            marker(&run.root, "sender-stopped")
        }
        _ => Err("S19_INITIAL_PHASE"),
    }
}
fn restore() -> Check {
    // No lost-device paths, current IDs, selected heads or comparison inputs are
    // loaded by this branch. The caller separately confines its filesystem view.
    let run = Run::load(true)?;
    let destination = &run.adapter.f.cases;
    need(
        fs::read_dir(destination)
            .map_err(|_| "S19_DESTINATION")?
            .next()
            .is_none(),
        "S19_EMPTY_DESTINATION",
    )?;
    // Only the empty restored destination is writable in the fresh process.
    // This output subtree is not a source of original enrollment or state.
    need(
        run.adapter.providers.parent() == Some(destination.as_path()),
        "S19_PROGRESS_DESTINATION",
    )?;
    new_dir(&run.adapter.providers)?;
    new_dir(&run.adapter.providers.join("hop-0"))?;
    let pair = run.pair()?;
    let endpoint = path("COORDINATOR")?;
    scoped(&endpoint)?;
    let discovered = discover(&endpoint, &pair)?;
    let (generation, session) = epoch(&discovered.current)?;
    let observer = run.authority(
        pair.clone(),
        generation,
        session,
        floors(&discovered.current)?,
        &endpoint,
        "observer-verifier",
    )?;
    observer
        .verify_existing(discovered.current.statement().native.head)
        .map_err(|_| "S19_FRESH_CURRENT_OBSERVATION")?;
    if mode()? {
        let mut missing = discovered.providers.clone();
        let critical = discovered.current.statement().closure[1].root;
        let index = missing[1]
            .iter()
            .position(|(a, _)| *a == critical)
            .ok_or("S19_MISSING_CONTROL_SETUP")?;
        missing[1].remove(index);
        need(
            matches!(
                run.adapter.archive.recover_discovered_sender_archive(
                    &run.original()?,
                    &run.backend()?,
                    &pair,
                    &discovered.current,
                    &discovered.history,
                    [&missing[0], &missing[1]],
                    destination,
                    &destination.join("missing-quarantine")
                ),
                Err(crate::WalletError::Artifact)
            ),
            "S19_MISSING_DEPENDENCY_REFUSAL",
        )?;
        let wrong = destination.join("wrong-recovery-authority");
        new_dir(&wrong)?;
        let backend = wrong.join("backend");
        run.adapter
            .archive
            .enroll_original(&run.original()?, &backend, &wrong)
            .map_err(|_| "S19_WRONG_AUTHORITY_SETUP")?;
        need(
            matches!(
                run.adapter.archive.recover_discovered_sender_archive(
                    &run.original()?,
                    &backend,
                    &pair,
                    &discovered.current,
                    &discovered.history,
                    [&discovered.providers[0], &discovered.providers[1]],
                    destination,
                    &destination.join("wrong-quarantine")
                ),
                Err(crate::WalletError::Encryption)
            ),
            "S19_WRONG_AUTHORITY_REFUSAL",
        )?;
    }
    let mut guarded = run
        .adapter
        .archive
        .recover_discovered_sender_archive(
            &run.original()?,
            &run.backend()?,
            &pair,
            &discovered.current,
            &discovered.history,
            [&discovered.providers[0], &discovered.providers[1]],
            destination,
            &destination.join("quarantine"),
        )
        .map_err(|_| "S19_ORIGINAL_ONLY_ARCHIVE_RESTORE")?;
    let commands = guarded
        .pndr_sender_commands(2)
        .map_err(|_| "S19_RECOVERED_COMMAND_ENUMERATION")?;
    need(commands.len() == 1, "S19_ONE_RECOVERED_COMMAND")?;
    let command = commands[0];
    let exposure = guarded
        .pndr_recovered_exposure(&command, &observer)
        .map_err(|_| "S19_GUARDED_EXPOSURE")?;
    let exposure_class = match exposure {
        crate::wallet_store::pndr_send_store::ExposureObservation::Unknown => "UNKNOWN",
        crate::wallet_store::pndr_send_store::ExposureObservation::AuthenticatedPossible {
            decisions,
        } if decisions > 0 => "AUTHENTICATED_POSSIBLE",
        _ => return Err("S19_EXPOSURE"),
    };
    need(
        if mode()? {
            exposure_class == "UNKNOWN"
        } else {
            exposure_class == "AUTHENTICATED_POSSIBLE"
        },
        "S19_DECLARED_LOSS_EXPOSURE",
    )?;
    write_private_new(&destination.join("exposure-before-history.json"), &serde_json::to_vec(&serde_json::json!({"schema":"cec-pndr-s19-exposure-v1", "class": exposure_class, "guarded":true})).map_err(|_| "S19_EXPOSURE_ENCODE")?)?;
    drop(observer);
    let bound = guarded
        .verify_history(
            &run.adapter.f.genesis,
            &destination.join("public-pages"),
            &run.adapter.f.helper,
            &run.adapter.engine,
            &run.adapter.blocks,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(180),
        )
        .map_err(|_| "S19_AUTHENTIC_STORED_HISTORY")?;
    let raw = protect::coordinator_request_for_capacity(&endpoint, 33, &[], pair.capacity)
        .map_err(|_| "S19_RECOVERY_FENCE")?;
    let fence = committed(&raw, &pair)?;
    let before = discovered.current.statement();
    let after = fence.statement();
    let mut expected = before.native.clone();
    expected.parent = expected.head;
    need(
        after.kind == FENCE
            && after.native == expected
            && ((after.generation == generation && after.session == session)
                || (before.kind == FENCE && after == before)),
        "S19_EXACT_SAME_HEAD_FENCE",
    )?;
    for domain in 0..2 {
        need(
            before.closure[domain]
                .members
                .iter()
                .all(|m| after.closure[domain].members.contains(m))
                && before.closure[domain]
                    .sets
                    .iter()
                    .all(|s| after.closure[domain].sets.contains(s)),
            "S19_FENCE_RETAINS_COMPLETE_CLOSURE",
        )?;
    }
    let (generation, session) = epoch(&fence)?;
    let native = run.authority(
        pair.clone(),
        generation,
        session,
        floors(&fence)?,
        &endpoint,
        "writer-verifier",
    )?;
    native
        .verify_existing(after.native.head)
        .map_err(|_| "S19_SUCCESSOR_CURRENT")?;
    let (store, view) = bound
        .into_authorized(
            native.clone(),
            &run.adapter.f.genesis,
            &destination.join("public-pages"),
        )
        .map_err(|_| "S19_GUARDED_ACTIVATION")?;
    let mut receiver = Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root: destination.clone(),
    };
    comparison(
        &mut receiver,
        command,
        &destination.join("controller-restored.json"),
    )?;
    if mode()? {
        changed_request_refuses(&mut receiver, command)?;
    }
    let discovered = discover(&endpoint, &pair)?;
    let (archive, mut source) =
        protection(&run, &mut receiver, command, &endpoint, &pair, &discovered)?;
    source
        .refresh()
        .map_err(|_| "S19_CURRENT_PROTECTION_POSITIVE")?;
    marker(destination, "fence-complete")?;
    wait(&destination.join("continue-after-fence"))?;
    if mode()? {
        let outbox = receiver
            .wallet
            .store
            .pndr_outbox(&command)
            .map_err(|_| "S19_RECOVERED_OUTBOX")?
            .ok_or("S19_RECOVERED_OUTBOX")?;
        let output_path = path("RELEASE_SINK")?;
        let mut output = sink(&output_path)?;
        for _ in 0..2 {
            release(
                &run.adapter.f,
                &mut receiver,
                command,
                &native,
                &archive,
                &mut source,
                &mut output,
            )?;
        }
        drop(output);
        let emitted = read_private(&output_path, 65536)?;
        need(
            emitted.len() == 2 * outbox.bytes.len()
                && &emitted[..outbox.bytes.len()] == outbox.bytes.as_slice()
                && &emitted[outbox.bytes.len()..] == outbox.bytes.as_slice(),
            "S19_REPEATED_EXACT_RETRY",
        )?;
        marker(destination, "retry-complete")?;
    }
    let final_height = path("FINAL_HEIGHT_FILE")?;
    wait(&final_height)?;
    let height = u64::from_be_bytes(
        read_private(&final_height, 8)?
            .as_slice()
            .try_into()
            .map_err(|_| "S19_FINAL_HEIGHT")?,
    );
    need(height >= receiver.view.height(), "S19_HISTORY_MONOTONIC")?;
    if height > receiver.view.height() {
        run.adapter.advance(&mut receiver, height)?;
    }
    let included = receiver
        .wallet
        .pndr_inspect_inclusion(&mut receiver.view, &run.adapter.f.genesis.crypto(), command)
        .map_err(|_| "S19_AUTHENTIC_TERMINAL")?;
    receiver
        .wallet
        .apply_inclusion(included)
        .map_err(|_| "S19_TERMINAL_RECONCILIATION")?;
    receiver
        .wallet
        .refresh_view(&mut receiver.view)
        .map_err(|_| "S19_TERMINAL_REFRESH")?;
    // All key material comes from the restored native ring, never old files.
    run.adapter
        .finish_sender_change_enrolled(&mut receiver, 0, command, u64::from(mode()?))?;
    let generation = receiver.wallet.store.generation();
    let state = receiver
        .wallet
        .store
        .pndr_send_local_state(&command)
        .map_err(|_| "S19_FINAL_LOCAL_STATE")?;
    run.adapter
        .finish_sender_change_enrolled(&mut receiver, 0, command, u64::from(mode()?))?;
    need(
        receiver.wallet.store.generation() == generation
            && receiver
                .wallet
                .store
                .pndr_send_local_state(&command)
                .map_err(|_| "S19_REPEAT_LOCAL_STATE")?
                == state,
        "S19_REPEAT_CHANGE_IDEMPOTENT",
    )?;
    let final_discovery = discover(&endpoint, &pair)?;
    need(
        final_discovery.current.statement().native.head == receiver.view.selection_hash(),
        "S19_FINAL_CAPACITY_SELECTED_HEAD",
    )?;
    native
        .verify_existing(receiver.view.selection_hash())
        .map_err(|_| "S19_FINAL_CAPACITY_AUTHENTIC_CURRENT")?;
    let mut objects = [0usize; 2];
    let mut bytes = [0usize; 2];
    let mut controls = [0usize; 2];
    let mut capsules = [0usize; 2];
    for domain in 0..2 {
        for (_, object) in &final_discovery.providers[domain] {
            objects[domain] += 1;
            bytes[domain] += object.len();
            controls[domain] += usize::from(object.starts_with(b"PNDRS12V\x03"));
            capsules[domain] += usize::from(object.starts_with(b"PNDRS12R\x03"));
        }
        need(
            objects[domain] <= CAPACITY.max_members()
                && bytes[domain] <= 10 * 1024 * 1024
                && controls[domain] <= 8
                && (5..=6).contains(&capsules[domain]),
            "S19_EXECUTED_FINITE_CAPACITY",
        )?;
    }
    let statement = final_discovery.current.statement();
    let capacity = serde_json::json!({"schema":"cec-pndr-s19-executed-capacity-v1",
        "capacity":"S18LabV1", "both_current_certificates_verified":true,
        "selected_native_head_verified":true,"objects":objects,"ciphertext_bytes":bytes,
        "owner_controls":controls,"native_capsules":capsules,
        "closure_members":statement.closure.each_ref().map(|c|c.members.len()),
        "closure_sets":statement.closure.each_ref().map(|c|c.sets.len()),
        "selected_native_archive_bytes":statement.native.archive_length,
        "catalog_events":"UNKNOWN","funding_enforced_by_original_signed_scopes":true});
    write_private_new(
        &destination.join("executed-capacity.json"),
        &serde_json::to_vec(&capacity).map_err(|_| "S19_EXECUTED_CAPACITY_ENCODE")?,
    )?;
    marker(destination, "recovery-complete")
}

fn changed_request_refuses(receiver: &mut Receiver, command: [u8; 32]) -> Check {
    let request = receiver
        .wallet
        .store
        .pndr_send_request(&command)
        .map_err(|_| "S19_CHANGED_REQUEST_SETUP")?
        .ok_or("S19_CHANGED_REQUEST_SETUP")?;
    // These exact original trust roots are authenticated by the recovered native
    // archive. No new contact root is accepted from the current service reply.
    let policy = |raw: &[u8], context: &[u8]| {
        let root: [u8; 32] = raw
            .get(11..43)
            .ok_or("S19_RETAINED_POLICY_ROOT")?
            .try_into()
            .map_err(|_| "S19_RETAINED_POLICY_ROOT")?;
        crate::pndr_send_contact::CheckedReceivingPolicy::verify(
            raw,
            root,
            &Context::decode(context).map_err(|_| "S19_RETAINED_POLICY_CONTEXT")?,
            request.checked_at,
        )
        .map_err(|_| "S19_RETAINED_POLICY_AUTHENTICATION")
    };
    let recipient = policy(&request.recipient_policy, &request.recipient_context)?;
    let sender = policy(&request.sender_policy, &request.change_context)?;
    let changed = crate::PaymentRequest {
        network: recipient.context().network(),
        receiver: Option::<cec_crypto::Address>::from(cec_crypto::Address::from_raw_address_bytes(
            &recipient.destination(),
        ))
        .ok_or("S19_CHANGED_REQUEST_ADDRESS")?,
        amount: request
            .amount
            .checked_add(1)
            .ok_or("S19_CHANGED_REQUEST_AMOUNT")?,
    };
    let before = financial_projection(receiver, command)?;
    need(
        matches!(
            receiver.wallet.pndr_begin_send(
                &mut receiver.view,
                command,
                &changed,
                &recipient,
                &sender,
                request.checked_at
            ),
            Err(crate::WalletError::Request)
        ),
        "S19_CHANGED_REQUEST_REFUSAL",
    )?;
    need(
        before.as_slice() == financial_projection(receiver, command)?.as_slice(),
        "S19_CHANGED_REQUEST_ZERO_REGENERATION",
    )
}

/// Starts while the old retained epoch is still current, then waits across the
/// actual recovery fence. The original view deliberately remains preterminal.
fn stale_return() -> Check {
    let run = Run::load(false)?;
    let pair = run.pair()?;
    let endpoint = path("COORDINATOR")?;
    let discovered = discover(&endpoint, &pair)?;
    let root = run.adapter.f.cases.join("owner-1");
    let retained = read_private(&root.join("retained-writer-context"), 40)?;
    need(retained.len() == 40, "S19_OLD_WRITER_CONTEXT")?;
    let generation = u64::from_be_bytes(
        retained[..8]
            .try_into()
            .map_err(|_| "S19_OLD_WRITER_CONTEXT")?,
    );
    let session = retained[8..]
        .try_into()
        .map_err(|_| "S19_OLD_WRITER_CONTEXT")?;
    let native = run.authority(
        pair.clone(),
        generation,
        session,
        floors(&discovered.current)?,
        &endpoint,
        "returning-verifier",
    )?;
    let keyring = root.join("keyring");
    native
        .check_retained_epoch(&keyring)
        .map_err(|_| "S19_OLD_RETAINED_EPOCH")?;
    let indexed = root.join("wallet/indexed-objects-v2");
    let identity = read_private(&keyring.join("llwr-wallet-id"), 32)?;
    let c = run.adapter.f.genesis.ledger().context();
    let head = OpenedJointHead::open_publication(
        &keyring,
        &indexed.join("objects"),
        JointContext {
            network: c.network,
            config: c.config,
            profile: c.profile,
            genesis: run.adapter.f.genesis.ledger().genesis_hash(),
        },
        identity
            .as_slice()
            .try_into()
            .map_err(|_| "S19_OLD_IDENTITY")?,
        native.clone(),
    )
    .map_err(|_| "S19_OLD_VALID_REOPEN")?;
    let mut store = WalletStore::open_joint(&indexed, head).map_err(|_| "S19_OLD_VALID_STORE")?;
    let commands = store
        .pndr_send_commands(2)
        .map_err(|_| "S19_OLD_COMMAND_ENUMERATION")?;
    need(commands.len() == 1, "S19_OLD_ONE_COMMAND")?;
    let command = commands[0];
    let view = VerifiedIncremental::restore(
        &run.adapter.f.genesis,
        store.joint_head().map_err(|_| "S19_OLD_HEAD")?,
        &root.join("public-pages"),
    )
    .map_err(|_| "S19_OLD_VALID_VIEW")?;
    let mut receiver = Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root,
    };
    let (archive, mut source) =
        protection(&run, &mut receiver, command, &endpoint, &pair, &discovered)?;
    let checked = source
        .refresh()
        .map_err(|_| "S19_OLD_APPLICABLE_PROTECTION")?;
    let outbox = receiver
        .wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "S19_OLD_OUTBOX")?
        .ok_or("S19_OLD_OUTBOX")?;
    need(
        receiver
            .view
            .applied(&outbox.tx)
            .map_err(|_| "S19_OLD_TERMINAL_QUERY")?
            .is_none(),
        "S19_OLD_PRETERMINAL_VIEW",
    )?;
    let selected = receiver.view.selection_hash();
    native
        .check_current(selected)
        .map_err(|_| "S19_OLD_CURRENT_POSITIVE")?;
    marker(&run.root, "stale-ready")?;
    wait(&run.root.join("stale-trigger"))?;
    need(
        matches!(
            native.check_current(selected),
            Err(cec_abci::pndr_publication::Error::Stale)
        ),
        "S19_INTENDED_STALE_EPOCH",
    )?;
    let mut output = sink(&path("RELEASE_SINK")?)?;
    let mut authority = protect::NativeEscapeAuthority { authority: &native };
    let before_release = native
        .diagnostic_position()
        .map_err(|_| "S19_OLD_RELEASE_DIAGNOSTIC_POSITION")?;
    let result = receiver.wallet.pndr_release_to(
        &mut receiver.view,
        &run.adapter.f.genesis.crypto(),
        command,
        &checked,
        &archive,
        &native,
        &mut authority,
        &mut output,
    );
    need(
        matches!(
            result,
            Err(crate::WalletError::JournalRollback | crate::WalletError::RecoveryGuarded)
        ),
        "S19_OLD_NATIVE_RELEASE_REFUSAL",
    )?;
    let refusal = native
        .diagnostic_failure_since(before_release)
        .map_err(|_| "S19_OLD_RELEASE_DIAGNOSTIC_READ")?
        .ok_or("S19_OLD_RELEASE_DIAGNOSTIC_REQUIRED")?;
    need(
        matches!(
            refusal.stage(),
            cec_abci::pndr_publication::FailureStage::Current
        ) && matches!(refusal.error(), cec_abci::pndr_publication::Error::Stale)
            && refusal.head() == selected
            && refusal.candidate().is_none(),
        "S19_ACTUAL_RELEASE_STALE_BOUNDARY",
    )?;
    need(
        output
            .metadata()
            .map_err(|_| "S19_STALE_SINK_METADATA")?
            .len()
            == 0,
        "S19_STALE_ZERO_EGRESS",
    )?;
    marker(&run.root, "stale-complete")
}

#[test]
#[ignore = "explicit fresh S19 original factors, isolated phase process and owned supervisor required"]
fn sender_loss_recovery_phase() {
    std::panic::set_hook(Box::new(|_| eprintln!("S19_PHASE FAIL PANIC")));
    let result = (|| -> Check {
        let phase = std::env::var("CEC_PNDR_S19_PHASE").map_err(|_| "S19_PHASE")?;
        match phase.as_str() {
            "restore" => restore(),
            "stale-return" => stale_return(),
            "enroll" | "contacts" | "prepare" | "send-lost-reply" | "receive"
            | "inspect-public" => initial(&phase),
            _ => Err("S19_PHASE"),
        }
    })();
    match result {
        Ok(()) => println!("S19_PHASE PASS"),
        Err(class) => eprintln!("S19_PHASE FAIL {class}"),
    }
    assert!(result.is_ok(), "S19_PHASE_FAILED");
}
