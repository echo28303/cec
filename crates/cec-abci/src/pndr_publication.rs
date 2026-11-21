//! Explicit opt-in shared publication authority. Provider statements authenticate
//! recovery/publication decisions, never native financial validity or history.
use cec_core::pndr_arrangement::NativeAnchor;
use cec_core::pndr_publication::{
    self as wire, Committed, Id, NativeBinding, Pair, Record, Snapshot, Statement,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
};

const NOFOLLOW: i32 = 0x20000;
pub(crate) const MARKER: &str = "pndr-publication-v1";
const GUARDED: &[u8] = b"PNDR-NATIVE-GUARDED-v1\n";
const ENROLLED: &[u8] = b"PNDR-NATIVE-ENROLLED-v1\n";
const ENROLLED_S13: &[u8] = b"PNDR-NATIVE-ENROLLED-S13-v1\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unavailable,
    Guarded,
    Stale,
    Fork,
    Protocol,
    Permissions,
    Io,
    UnknownDecision,
    Historical,
}
pub type Result<T> = std::result::Result<T, Error>;

// An unavailable domain must never hide a verified refusal from its peer.
// Callers may defer unavailable observations; every other error stays fatal.
fn retain_observation_failure(refusal: &mut Option<Error>, error: Error) {
    if refusal.is_none() || (*refusal == Some(Error::Unavailable) && error != Error::Unavailable) {
        *refusal = Some(error);
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Floor {
    pub revision: u64,
    pub cut: Id,
}
impl Floor {
    /// The originally enrolled pair is the independently known chain anchor.
    /// A zero cut is never a valid provider history position.
    pub fn genesis(pair: &Pair) -> Result<Self> {
        Ok(Self {
            revision: 0,
            cut: pair.identity().map_err(|_| Error::Protocol)?,
        })
    }
    fn valid(self, pair: Id) -> bool {
        self.cut != [0; 32] && (self.revision != 0 || self.cut == pair)
    }
}
/// Untrusted response bytes. Only this module's strict verifier creates authority.
pub struct Observation {
    pub snapshot: Vec<u8>,
    pub suffix: Vec<Vec<u8>>,
}
pub struct Publication {
    pub statement: Vec<u8>,
    pub records: [Vec<u8>; 5],
}
/// The adapter transports to the originally enrolled domains and seals/uploads
/// the exact native archive before preparation. Its success is not trusted: all
/// provider signatures, peer chains and exact native bindings are checked here.
pub trait Transport: Send + Sync {
    /// Pure admission for this transport's explicitly selected owner codec.
    /// This grants no publication authority and must not seal, contact a
    /// provider, or retain intent. Other backends keep their own format bounds;
    /// wrappers must forward this check when they forward a concrete transport.
    fn check_archive_admission(
        &self,
        _archive_length: u64,
        _descriptor_length: usize,
    ) -> Result<()> {
        Ok(())
    }
    fn observe(&self, challenge: Id, floors: [Floor; 2]) -> [Result<Observation>; 2];
    fn current_publication(&self) -> Result<Publication>;
    fn publish(
        &self,
        candidate: &NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
    ) -> Result<Publication>;
    /// Separate S17 decision serialized by the genuine publication/fence store.
    fn escape(&self, _intent: &cec_core::pndr_send_protection::EscapeIntent) -> Result<Vec<u8>> {
        Err(Error::Unavailable)
    }
    fn lookup_escapes(&self, _command: Id, _candidate: Id) -> Result<Vec<Vec<u8>>> {
        Err(Error::Unavailable)
    }
    /// Optional owned crash/pause instrumentation at the actual native boundary.
    /// It supplies no publication authority and cannot replace verification.
    fn before_materialize(&self, _candidate: &NativeBinding) -> Result<()> {
        Ok(())
    }
}
struct State {
    floors: [Floor; 2],
    marker: Option<(PathBuf, MarkerEpoch)>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct ArrangementStamp {
    enrollment: Id,
    arrangement: Id,
    generation: u64,
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct MarkerEpoch {
    pair: Id,
    generation: u64,
    session: Id,
    verifier: Id,
    arrangement: Option<ArrangementStamp>,
}
struct RetainedMarker {
    epoch: MarkerEpoch,
    floors: [Floor; 2],
}
/// Non-authorizing observation of a failed native publication boundary.
/// Diagnostics never invoke transport or alter the returned operation result.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FailureStage {
    Current,
    Publish,
    BeforeMaterialize,
    AfterMaterialize,
    Activate,
    Open,
}
pub struct DiagnosticPosition<'a> {
    sequence: u64,
    owner: &'a Mutex<Diagnostics>,
}
#[derive(Clone)]
pub struct FailureReceipt {
    sequence: u64,
    stage: FailureStage,
    error: Error,
    head: Id,
    candidate: Option<NativeBinding>,
}
impl FailureReceipt {
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn stage(&self) -> FailureStage {
        self.stage
    }
    pub fn error(&self) -> Error {
        self.error
    }
    pub fn head(&self) -> Id {
        self.head
    }
    pub fn candidate(&self) -> Option<&NativeBinding> {
        self.candidate.as_ref()
    }
}
#[derive(Default)]
struct Diagnostics {
    sequence: u64,
    disabled: bool,
    failure: Option<FailureReceipt>,
}
impl Diagnostics {
    fn record(
        &mut self,
        stage: FailureStage,
        head: Id,
        candidate: Option<&NativeBinding>,
        error: Error,
    ) {
        let Some(sequence) = self.sequence.checked_add(1) else {
            self.disabled = true;
            self.failure = None;
            return;
        };
        self.sequence = sequence;
        self.failure = Some(FailureReceipt {
            sequence,
            stage,
            error,
            head,
            candidate: candidate.cloned(),
        });
    }
    fn since(&self, sequence: u64) -> Result<Option<FailureReceipt>> {
        if self.disabled {
            return Err(Error::Guarded);
        }
        if self.sequence == sequence {
            return Ok(None);
        }
        if sequence.checked_add(1) != Some(self.sequence) {
            return Err(Error::Guarded);
        }
        Ok(self.failure.clone())
    }
}
type B06NativeUseCheck = dyn Fn() -> Result<()> + Send + Sync;
fn b06_native_keyring_path(keyring: &Path) -> bool {
    use cec_core::pndr_dpos_b06_binding::{OWNER_ROOT, RESTORED_OWNER_ROOT};
    [
        Path::new(OWNER_ROOT).join("keyring"),
        Path::new(RESTORED_OWNER_ROOT).join("keyring"),
        Path::new(RESTORED_OWNER_ROOT).join("reconstruction/restored/keyring"),
    ]
    .iter()
    .any(|expected| keyring.as_os_str() == expected.as_os_str())
}
fn b04_native_keyring_path(keyring: &Path) -> bool {
    use cec_core::pndr_dpos_b04_binding::{OWNER_ROOT, RECIPIENT_ROOT, RESTORED_OWNER_ROOT};
    [
        Path::new(OWNER_ROOT).join("keyring"),
        Path::new(RESTORED_OWNER_ROOT).join("keyring"),
        Path::new(RESTORED_OWNER_ROOT).join("reconstruction/restored/keyring"),
        Path::new(RECIPIENT_ROOT).join("keyring"),
    ]
    .iter()
    .any(|expected| keyring.as_os_str() == expected.as_os_str())
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum B06NativeUsePhase {
    ReadOnlyOpen,
    CheckedImport,
}
struct B06NativeUseSlot {
    id: u64,
    phase: B06NativeUsePhase,
    check: Arc<B06NativeUseCheck>,
}
static B06_NATIVE_USE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Process-local startup restriction. Its lifetime spans verified history
/// import and publication; it adds no serialized or restart authority.
pub struct B06NativeUseGuard {
    authority: Arc<Authority>,
    id: u64,
    keyring: PathBuf,
    wallet: Id,
    // Attested only by the admitted B04 constructor, never inferred from the
    // shared guard type or a caller's path/capacity assertion.
    b04: bool,
}

/// One exact retained kind2 publication. Only the genuine history-recovery
/// finisher can mint this after replay and complete target comparison. It never
/// promotes the ordinary operational guard or authorizes another candidate.
pub(crate) struct ExactB04HistoryPublication<'a> {
    guard: &'a B06NativeUseGuard,
    candidate: NativeBinding,
    epoch: Id,
    retained: Arc<dyn Fn() -> Result<()> + Send + Sync>,
}
impl B06NativeUseGuard {
    pub(crate) fn matches_keyring_wallet(&self, keyring: &Path, wallet: Id) -> bool {
        self.keyring.as_os_str() == keyring.as_os_str() && self.wallet == wallet
    }
}
impl Drop for B06NativeUseGuard {
    fn drop(&mut self) {
        if let Ok(mut selected) = self.authority.b06_native_use.lock()
            && selected.as_ref().is_some_and(|slot| slot.id == self.id)
        {
            *selected = None;
        }
    }
}

pub struct Authority {
    pair: Pair,
    generation: u64,
    session: Id,
    transport: Arc<dyn Transport>,
    verifier: Arc<crate::pndr_archive::Verifier>,
    state: Mutex<State>,
    diagnostics: Mutex<Diagnostics>,
    b06_native_use: Mutex<Option<B06NativeUseSlot>>,
    // Authenticated arrangement DATA, not a maintenance-issued writer token.
    successor: Option<NativeAnchor>,
    operational_extension: Option<cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension>,
    operational_effect_clock: Option<cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock>,
}
fn check_operational_extension_binding(
    capacity: wire::Capacity,
    original: &[u8; 160],
    pair: Id,
    extension: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
) -> Result<()> {
    if capacity != wire::Capacity::DposI5LocalV1
        || extension.publication_pair_identity() != pair
        || !extension.matches_context(
            original[..32].try_into().map_err(|_| Error::Protocol)?,
            original[32..64].try_into().map_err(|_| Error::Protocol)?,
            original[64..96].try_into().map_err(|_| Error::Protocol)?,
            original[96..128].try_into().map_err(|_| Error::Protocol)?,
        )
    {
        return Err(Error::Protocol);
    }
    Ok(())
}
fn check_operational_tail_identity(
    capacity: wire::Capacity,
    pair: Id,
    extension: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    participant_pair: Id,
    participant_permit: Id,
) -> Result<()> {
    if capacity != wire::Capacity::DposI5LocalV1
        || pair != participant_pair
        || extension.identity() != participant_permit
    {
        return Err(Error::Protocol);
    }
    Ok(())
}
fn read_operational_effect_file(path: &Path, max: u64) -> Result<Vec<u8>> {
    if path.canonicalize().map_err(|_| Error::Guarded)? != path {
        return Err(Error::Permissions);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Guarded)?;
    let before = file.metadata().map_err(|_| Error::Io)?;
    if !before.is_file()
        || before.mode() & 0o077 != 0
        || before.uid() != directory_owner(path)?
        || before.len() > max
    {
        return Err(Error::Permissions);
    }
    let mut raw = Vec::new();
    Read::by_ref(&mut file)
        .take(max + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Io)?;
    let after = file.metadata().map_err(|_| Error::Io)?;
    if raw.len() as u64 != before.len()
        || (
            before.dev(),
            before.ino(),
            before.len(),
            before.mtime(),
            before.mtime_nsec(),
        ) != (
            after.dev(),
            after.ino(),
            after.len(),
            after.mtime(),
            after.mtime_nsec(),
        )
    {
        return Err(Error::Guarded);
    }
    Ok(raw)
}
fn check_operational_effect_clock(
    extension: Option<&cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension>,
    clock: Option<&cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock>,
    root: &Path,
) -> Result<()> {
    let Some(extension) = extension else {
        return if clock.is_none() {
            Ok(())
        } else {
            Err(Error::Guarded)
        };
    };
    let clock = clock.ok_or(Error::Guarded)?;
    let lease = clock.effect_lease().ok_or(Error::Guarded)?;
    if !(5..=24).contains(&lease.run_ordinal)
        || (lease.run_ordinal == 5
            && hex::encode(lease.predecessor_clock_sha256)
                != cec_core::pndr_swaps_s08_extension::RUN5_PREDECESSOR_CLOCK_SHA256)
    {
        return Err(Error::Guarded);
    }
    let paths = if lease.run_ordinal == 12 {
        // The closed software correction shares the original ordinal/clock;
        // its selected artifact files must still be checked at this boundary.
        cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected()
    } else {
        cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::for_ordinal(
            lease.run_ordinal,
        )
    }
    .map_err(|_| Error::Guarded)?;
    if paths.ordinal != lease.run_ordinal {
        return Err(Error::Guarded);
    }
    clock.check_live(extension).map_err(|_| Error::Guarded)?;
    let permit = read_operational_effect_file(&root.join(extension.permit_filename()), 16384)?;
    let selection = read_operational_effect_file(&root.join(&paths.selection), 1 << 20)?;
    let selected_clock = read_operational_effect_file(&root.join(&paths.clock), 16384)?;
    if matches!(
        lease.run_ordinal,
        11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24
    ) {
        let amendment = read_operational_effect_file(
            &root.join(cec_core::pndr_swaps_s08_extension::CONTACT_MASTER_FILE),
            131072,
        )?;
        if hex::encode(Sha256::digest(&amendment))
            != cec_core::pndr_swaps_s08_extension::CONTACT_MASTER_SHA256
        {
            return Err(Error::Guarded);
        }
    }
    if matches!(
        lease.run_ordinal,
        12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24
    ) {
        let time_owner = read_operational_effect_file(&root.join(&paths.time_owner), 131072)?;
        if hex::encode(Sha256::digest(&time_owner))
            != if lease.run_ordinal == 24 {
                cec_core::pndr_swaps_s08_extension::CONTACT_OBS6_TIME_OWNER_SHA256
            } else if lease.run_ordinal == 23 {
                cec_core::pndr_swaps_s08_extension::CONTACT_OBS5_TIME_OWNER_SHA256
            } else if lease.run_ordinal == 22 {
                cec_core::pndr_swaps_s08_extension::CONTACT_OBS3_TIME_OWNER_SHA256
            } else if lease.run_ordinal == 21 {
                cec_core::pndr_swaps_s08_extension::CONTACT_OBS2_TIME_OWNER_SHA256
            } else if lease.run_ordinal == 20 {
                cec_core::pndr_swaps_s08_extension::CONTACT_NS8_R1_TIME_OWNER_SHA256
            } else if lease.run_ordinal == 19 {
                cec_core::pndr_swaps_s08_extension::CONTACT_NS8_TIME_OWNER_SHA256
            } else if lease.run_ordinal == 18 {
                cec_core::pndr_swaps_s08_extension::CONTACT_NS7_TIME_OWNER_SHA256
            } else if lease.run_ordinal == 17 {
                cec_core::pndr_swaps_s08_extension::CONTACT_NS6_TIME_OWNER_SHA256
            } else if lease.run_ordinal == 16 {
                cec_core::pndr_swaps_s08_extension::CONTACT_NS5_TIME_OWNER_SHA256
            } else if lease.run_ordinal == 15 {
                cec_core::pndr_swaps_s08_extension::CONTACT_NS4_TIME_OWNER_SHA256
            } else if lease.run_ordinal == 14 {
                cec_core::pndr_swaps_s08_extension::CONTACT_NS3_TIME_OWNER_SHA256
            } else if lease.run_ordinal == 13 {
                cec_core::pndr_swaps_s08_extension::CONTACT_NS2_TIME_OWNER_SHA256
            } else {
                cec_core::pndr_swaps_s08_extension::CONTACT_SUCCESSOR_TIME_OWNER_SHA256
            }
        {
            return Err(Error::Guarded);
        }
    }
    if permit != extension.canonical_bytes()
        || paths
            .clock_selection_digest(&selection)
            .map_err(|_| Error::Guarded)?
            != clock.selection_digest()
        || selected_clock != clock.canonical_bytes()
    {
        return Err(Error::Guarded);
    }
    clock.check_live(extension).map_err(|_| Error::Guarded)
}
fn prepared_reader_epoch(encoded_marker: &[u8], actual_reader: Id, adoption: Option<Id>) -> Id {
    if let Some(adoption) = adoption {
        let mut binding = b"CEC-PNDR-NATIVE-READER-ADOPTION-EPOCH-v1\0".to_vec();
        binding.extend(encoded_marker);
        binding.extend(actual_reader);
        binding.extend(adoption);
        wire::digest(&binding)
    } else {
        wire::digest(encoded_marker)
    }
}
impl Authority {
    /// The pair comes from original owner-authenticated enrollment; floors are
    /// independently retained DATA, never copied from the challenged response.
    pub fn connect(
        pair: Pair,
        generation: u64,
        session: Id,
        floors: [Floor; 2],
        transport: Arc<dyn Transport>,
        verifier: Arc<crate::pndr_archive::Verifier>,
    ) -> Result<Self> {
        let anchor = pair.identity().map_err(|_| Error::Protocol)?;
        if generation == 0 || session == [0; 32] || floors.iter().any(|f| !f.valid(anchor)) {
            return Err(Error::Protocol);
        }
        Ok(Self {
            pair,
            generation,
            session,
            transport,
            verifier,
            state: Mutex::new(State {
                floors,
                marker: None,
            }),
            diagnostics: Mutex::new(Diagnostics::default()),
            b06_native_use: Mutex::new(None),
            successor: None,
            operational_extension: None,
            operational_effect_clock: None,
        })
    }
    /// Opt-in S13 activation uses an authenticated selected arrangement and a
    /// separate real owner RECOVERY FENCE under that pair. The initial selected
    /// anchor retains the inherited native head/epoch; the owner fence advances
    /// exactly once. A copied archive or maintenance selection cannot activate
    /// this authority: attach still requires the full current five-record
    /// certificate and both independently challenged selected providers.
    pub fn connect_successor(
        anchor: NativeAnchor,
        generation: u64,
        session: Id,
        floors: [Floor; 2],
        transport: Arc<dyn Transport>,
        verifier: Arc<crate::pndr_archive::Verifier>,
    ) -> Result<Self> {
        anchor
            .activation_state()
            .map_err(|_| Error::UnknownDecision)?;
        if anchor.writer_generation().checked_add(1) != Some(generation)
            || session == anchor.session()
        {
            return Err(Error::Stale);
        }
        let mut authority = Self::connect(
            anchor.pair().clone(),
            generation,
            session,
            floors,
            transport,
            verifier,
        )?;
        authority.successor = Some(anchor);
        Ok(authority)
    }
    /// Exact authenticated migration-anchor DATA for the guarded native import
    /// path. It is not the potentially newer current native publication.
    pub fn successor_anchor(&self) -> Option<&NativeAnchor> {
        self.successor.as_ref()
    }
    fn marker_epoch(&self) -> Result<MarkerEpoch> {
        self.verifier.check_reader_selection()?;
        if self
            .verifier
            .adoption_permit_identity()
            .is_some_and(|permit| {
                self.operational_extension
                    .as_ref()
                    .map(|extension| extension.identity())
                    != Some(permit)
            })
        {
            return Err(Error::Protocol);
        }
        Ok(MarkerEpoch {
            pair: self.pair_identity()?,
            generation: self.generation,
            session: self.session,
            verifier: self.verifier.enrolled_identity(),
            arrangement: self.successor.as_ref().map(|a| ArrangementStamp {
                enrollment: a.enrollment_identity(),
                arrangement: a.arrangement_identity(),
                generation: a.arrangement_generation(),
            }),
        })
    }
    /// Binds a prepared native operation to this exact immutable authority.
    /// This identity is private DATA and supplies no writer permission itself.
    pub(crate) fn epoch_identity(&self) -> Result<Id> {
        let encoded = encode_marker(self.marker_epoch()?, [Floor::genesis(&self.pair)?; 2]);
        Ok(prepared_reader_epoch(
            &encoded,
            self.verifier.binary_identity(),
            self.verifier.adoption_identity(),
        ))
    }
    pub fn diagnostic_position(&self) -> Result<DiagnosticPosition<'_>> {
        let d = self.diagnostics.lock().map_err(|_| Error::Guarded)?;
        if d.disabled {
            return Err(Error::Guarded);
        }
        Ok(DiagnosticPosition {
            sequence: d.sequence,
            owner: &self.diagnostics,
        })
    }
    /// Exactly one new failed boundary is required; ambiguity fails closed.
    pub fn diagnostic_failure_since(
        &self,
        before: DiagnosticPosition<'_>,
    ) -> Result<Option<FailureReceipt>> {
        if !std::ptr::eq(before.owner, &self.diagnostics) {
            return Err(Error::Guarded);
        }
        let d = self.diagnostics.lock().map_err(|_| Error::Guarded)?;
        d.since(before.sequence)
    }
    fn diagnostic_error(
        &self,
        stage: FailureStage,
        head: Id,
        candidate: Option<&NativeBinding>,
        error: Option<Error>,
    ) {
        let Some(error) = error else {
            return;
        };
        let Ok(mut d) = self.diagnostics.lock() else {
            return;
        };
        d.record(stage, head, candidate, error);
    }
    /// Selected by the authenticated original pair; never by a transport hint.
    pub fn capacity(&self) -> wire::Capacity {
        self.pair.capacity
    }
    /// Checked operational DATA only. Enrollment, pair identity, marker and
    /// service/generation budgets remain the original capacity. Native replay
    /// separately requires the same activated permit in the selected ledger.
    pub fn with_operational_extension(
        mut self,
        extension: cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<Self> {
        if self
            .operational_extension
            .as_ref()
            .is_some_and(|old| old.identity() != extension.identity())
        {
            return Err(Error::Protocol);
        }
        check_operational_extension_binding(
            self.capacity(),
            &self.pair.original,
            self.pair_identity()?,
            &extension,
        )?;
        self.operational_extension = Some(extension);
        Ok(self)
    }
    /// Admit only a separately checked original Alice/Carol tail participant.
    /// This changes the height envelope, never the pair, financial command
    /// eligibility, enrollment marker or independent live-effect clock.
    pub fn with_operational_tail_participant(
        mut self,
        extension: cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
        participant: cec_core::pndr_swaps_s08_extension::VerifiedOperationalTailParticipant,
    ) -> Result<Self> {
        if self
            .operational_extension
            .as_ref()
            .is_some_and(|old| old.identity() != extension.identity())
        {
            return Err(Error::Protocol);
        }
        participant
            .check_original(&self.pair.original)
            .map_err(|_| Error::Protocol)?;
        check_operational_tail_identity(
            self.capacity(),
            self.pair_identity()?,
            &extension,
            participant.pair_identity(),
            participant.permit_identity(),
        )?;
        let original = &self.pair.original;
        if !extension.matches_context(
            original[..32].try_into().map_err(|_| Error::Protocol)?,
            original[32..64].try_into().map_err(|_| Error::Protocol)?,
            original[64..96].try_into().map_err(|_| Error::Protocol)?,
            original[96..128].try_into().map_err(|_| Error::Protocol)?,
        ) {
            return Err(Error::Protocol);
        }
        self.operational_extension = Some(extension);
        Ok(self)
    }
    /// The static envelope remains usable for historical DATA without this
    /// clock. New effects require the exact current files and fresh live time.
    pub fn with_operational_effect_clock(
        mut self,
        clock: cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock,
    ) -> Result<Self> {
        if self.operational_extension.is_none()
            || self
                .operational_effect_clock
                .as_ref()
                .is_some_and(|old| old != &clock)
        {
            return Err(Error::Guarded);
        }
        check_operational_effect_clock(
            self.operational_extension.as_ref(),
            Some(&clock),
            Path::new(cec_core::pndr_swaps_s08_extension::RUN_ROOT),
        )?;
        self.operational_effect_clock = Some(clock);
        Ok(self)
    }
    /// Install one native-owned startup restriction on this exact authority.
    /// The callback must check sealed trust/epoch/deadline and must not call
    /// back into Authority or the opened joint head.
    pub fn set_b06_native_use_guard(
        self: &Arc<Self>,
        genesis: &crate::genesis::ApplicationGenesis,
        keyring: &Path,
        wallet: Id,
        check: Arc<dyn Fn() -> Result<()> + Send + Sync>,
    ) -> Result<B06NativeUseGuard> {
        if !genesis.ledger().descriptor().dpos_b06_local() || !b06_native_keyring_path(keyring) {
            return Err(Error::Protocol);
        }
        self.set_selected_native_use_guard(genesis, keyring, wallet, check, false)
    }
    /// The B04 original/recovered owner and independent recipient are checked
    /// against their own descriptor and exact paths before sharing the lifecycle.
    pub fn set_b04_native_use_guard(
        self: &Arc<Self>,
        genesis: &crate::genesis::ApplicationGenesis,
        keyring: &Path,
        wallet: Id,
        check: Arc<dyn Fn() -> Result<()> + Send + Sync>,
    ) -> Result<B06NativeUseGuard> {
        if !genesis.ledger().descriptor().dpos_b04_local() || !b04_native_keyring_path(keyring) {
            return Err(Error::Protocol);
        }
        self.set_selected_native_use_guard(genesis, keyring, wallet, check, true)
    }
    /// Admit the exact protected S02 payer or its same-pair restored keyring.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn set_dpos_s02_native_use_guard(
        self: &Arc<Self>,
        genesis: &crate::genesis::ApplicationGenesis,
        keyring: &Path,
        wallet: Id,
        check: Arc<dyn Fn() -> Result<()> + Send + Sync>,
    ) -> Result<B06NativeUseGuard> {
        use cec_core::pndr_dpos_s02_binding as s02;

        let descriptor = genesis.ledger().descriptor();
        if !descriptor.dpos_s02_candidate() || !descriptor.network_admission_allowed() {
            return Err(Error::Protocol);
        }
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(Error::Protocol)?;
        let binding = s02::verify_manifest(permit.manifest()).map_err(|_| Error::Protocol)?;
        let owner = &binding.owners[0];
        let run = s02::run_for_owner(&owner.owner_root).ok_or(Error::Protocol)?;
        let expected = if self.generation == 1 {
            owner.owner_root.join("keyring")
        } else {
            s02::restored_root(run).join("reconstruction/restored/keyring")
        };
        if keyring.as_os_str() != expected.as_os_str()
            || keyring
                .canonicalize()
                .map_err(|_| Error::Permissions)?
                .as_os_str()
                != expected.as_os_str()
        {
            return Err(Error::Protocol);
        }
        self.set_selected_native_use_guard(genesis, keyring, wallet, check, false)
    }
    fn set_selected_native_use_guard(
        self: &Arc<Self>,
        genesis: &crate::genesis::ApplicationGenesis,
        keyring: &Path,
        wallet: Id,
        check: Arc<dyn Fn() -> Result<()> + Send + Sync>,
        b04: bool,
    ) -> Result<B06NativeUseGuard> {
        let descriptor = genesis.ledger().descriptor();
        if wallet == [0; 32]
            || !descriptor.network_admission_allowed()
            || self.capacity() != wire::Capacity::DposI5LocalV1
        {
            return Err(Error::Protocol);
        }
        let context = genesis.ledger().context();
        let mut expected = [0u8; 128];
        for (index, value) in [
            context.network,
            context.config,
            context.profile,
            genesis.ledger().genesis_hash(),
        ]
        .into_iter()
        .enumerate()
        {
            expected[index * 32..(index + 1) * 32].copy_from_slice(&value);
        }
        if self.pair.original[..128] != expected || self.pair.original[128..] != wallet {
            return Err(Error::Protocol);
        }
        check()?;
        let mut selected = self.b06_native_use.lock().map_err(|_| Error::Guarded)?;
        if selected.is_some() {
            return Err(Error::Guarded);
        }
        let id = B06_NATIVE_USE_SEQUENCE
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |next| {
                next.checked_add(1)
            })
            .map_err(|_| Error::Guarded)?;
        *selected = Some(B06NativeUseSlot {
            id,
            phase: B06NativeUsePhase::ReadOnlyOpen,
            check,
        });
        Ok(B06NativeUseGuard {
            authority: Arc::clone(self),
            id,
            keyring: keyring.to_path_buf(),
            wallet,
            b04,
        })
    }

    pub(crate) fn check_b04_history_guard(
        &self,
        guard: &B06NativeUseGuard,
        keyring: &Path,
        wallet: Id,
    ) -> Result<()> {
        self.b04_history_guard_check(guard, keyring, wallet)?()?;
        self.check_retained_epoch(keyring)
    }

    fn b04_history_guard_check(
        &self,
        guard: &B06NativeUseGuard,
        keyring: &Path,
        wallet: Id,
    ) -> Result<Arc<B06NativeUseCheck>> {
        let expected = Path::new(cec_core::pndr_dpos_b04_binding::RECIPIENT_ROOT).join("keyring");
        if !guard.b04
            || !std::ptr::eq(self, Arc::as_ptr(&guard.authority))
            || !guard.matches_keyring_wallet(keyring, wallet)
            || keyring.as_os_str() != expected.as_os_str()
        {
            return Err(Error::Guarded);
        }
        {
            let selected = self.b06_native_use.lock().map_err(|_| Error::Guarded)?;
            let slot = selected.as_ref().ok_or(Error::Guarded)?;
            if slot.id != guard.id || slot.phase != B06NativeUsePhase::ReadOnlyOpen {
                return Err(Error::Guarded);
            }
            Ok(Arc::clone(&slot.check))
        }
    }

    pub(crate) fn exact_b04_history<'a>(
        &self,
        guard: &'a B06NativeUseGuard,
        candidate: &NativeBinding,
        retained: Arc<dyn Fn() -> Result<()> + Send + Sync>,
    ) -> Result<ExactB04HistoryPublication<'a>> {
        if candidate.command_kind != 2 || candidate.parent == candidate.head {
            return Err(Error::Protocol);
        }
        let permit = ExactB04HistoryPublication {
            guard,
            candidate: candidate.clone(),
            epoch: self.epoch_identity()?,
            retained,
        };
        self.check_exact_b04_history(&permit, candidate)?;
        Ok(permit)
    }

    pub(crate) fn check_exact_b04_history(
        &self,
        permit: &ExactB04HistoryPublication<'_>,
        candidate: &NativeBinding,
    ) -> Result<()> {
        if permit.candidate != *candidate || permit.epoch != self.epoch_identity()? {
            return Err(Error::Stale);
        }
        self.check_b04_history_guard(permit.guard, &permit.guard.keyring, permit.guard.wallet)?;
        (permit.retained)()?;
        // Fresh full certificate and both challenged provider observations;
        // the original parent or this exact committed candidate alone is legal.
        let head = self.verified_current_head()?;
        self.check_history_recovery(candidate, head)?;
        (permit.retained)()?;
        self.check_b04_history_guard(permit.guard, &permit.guard.keyring, permit.guard.wallet)?;
        check_operational_effect_clock(
            self.operational_extension.as_ref(),
            self.operational_effect_clock.as_ref(),
            Path::new(cec_core::pndr_swaps_s08_extension::RUN_ROOT),
        )
    }

    pub(crate) fn check_publication_effect(
        &self,
        candidate: &NativeBinding,
        exact: Option<&ExactB04HistoryPublication<'_>>,
    ) -> Result<()> {
        match exact {
            Some(permit) => self.check_exact_b04_history(permit, candidate),
            None => self.check_operational_effect(),
        }
    }
    pub(crate) fn activate_b06_native_use_guard(
        self: &Arc<Self>,
        guard: &B06NativeUseGuard,
    ) -> Result<()> {
        if !Arc::ptr_eq(self, &guard.authority) {
            return Err(Error::Protocol);
        }
        let check = {
            let selected = self.b06_native_use.lock().map_err(|_| Error::Guarded)?;
            let slot = selected.as_ref().ok_or(Error::Guarded)?;
            if slot.id != guard.id || slot.phase != B06NativeUsePhase::ReadOnlyOpen {
                return Err(Error::Guarded);
            }
            Arc::clone(&slot.check)
        };
        check()?;
        let mut selected = self.b06_native_use.lock().map_err(|_| Error::Guarded)?;
        let slot = selected.as_mut().ok_or(Error::Guarded)?;
        if slot.id != guard.id || slot.phase != B06NativeUsePhase::ReadOnlyOpen {
            return Err(Error::Guarded);
        }
        slot.phase = B06NativeUsePhase::CheckedImport;
        Ok(())
    }
    pub fn check_operational_effect(&self) -> Result<()> {
        let native_check = self
            .b06_native_use
            .lock()
            .map_err(|_| Error::Guarded)?
            .as_ref()
            .map(|slot| (slot.phase, Arc::clone(&slot.check)));
        if let Some((phase, check)) = native_check {
            if phase == B06NativeUsePhase::ReadOnlyOpen {
                return Err(Error::Guarded);
            }
            check()?;
        }
        check_operational_effect_clock(
            self.operational_extension.as_ref(),
            self.operational_effect_clock.as_ref(),
            Path::new(cec_core::pndr_swaps_s08_extension::RUN_ROOT),
        )
    }
    pub fn operational_extension(
        &self,
    ) -> Option<&cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension> {
        self.operational_extension.as_ref()
    }
    pub fn max_native_height(&self) -> u64 {
        self.operational_extension.as_ref().map_or_else(
            || self.capacity().max_native_height(),
            |extension| extension.max_native_height(),
        )
    }
    pub fn pair_identity(&self) -> Result<Id> {
        self.pair.identity().map_err(|_| Error::Protocol)
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn session(&self) -> Id {
        self.session
    }
    /// Check only that retained local enrollment DATA names this authority's
    /// exact pair, epoch and verifier. This makes no currentness claim and does
    /// not observe providers, advance floors or modify the retained marker.
    pub fn check_retained_epoch(&self, keyring: &Path) -> Result<()> {
        let raw = read_marker(&keyring.join(MARKER))?.ok_or(Error::Guarded)?;
        if decode_marker(&raw)?.epoch != self.marker_epoch()? {
            return Err(Error::Stale);
        }
        Ok(())
    }
    /// Authenticate retained owner enrollment for a same-head successor
    /// handoff. An absent/guarded marker cannot create owner membership. An
    /// exact new epoch is accepted only to resume an already durable attach.
    pub fn check_owned_predecessor(&self, keyring: &Path) -> Result<()> {
        let raw = read_marker(&keyring.join(MARKER))?.ok_or(Error::Guarded)?;
        let previous = decode_marker(&raw)?;
        if previous.epoch == self.marker_epoch()? {
            return Ok(());
        }
        self.check_predecessor_marker(&previous)
    }
    /// Non-authorizing digest for the held owner's durable handoff intent.
    pub fn owned_marker_digest(&self, keyring: &Path) -> Result<Id> {
        self.check_owned_predecessor(keyring)?;
        let raw = read_marker(&keyring.join(MARKER))?.ok_or(Error::Guarded)?;
        Ok(wire::digest(&raw))
    }
    /// Narrow retained-intent reconciliation. This does not enroll or expose a
    /// general writer: its sole caller immediately retries the exact native
    /// operation and must verify the shared decision before selecting locally.
    pub(crate) fn attach_prepared(&self, keyring: &Path, candidate: &NativeBinding) -> Result<()> {
        if candidate.command_kind != 1 {
            return Err(Error::Protocol);
        }
        let path = keyring.join(MARKER);
        let retained = decode_marker(&read_marker(&path)?.ok_or(Error::Guarded)?)?;
        if retained.epoch != self.marker_epoch()? {
            return Err(Error::Stale);
        }
        {
            let mut state = self.state.lock().map_err(|_| Error::Guarded)?;
            for (known, floor) in state.floors.iter_mut().zip(retained.floors) {
                if known.revision == floor.revision && known.cut != floor.cut {
                    return Err(Error::Fork);
                }
                if floor.revision > known.revision {
                    *known = floor;
                }
            }
            state.marker = Some((path, retained.epoch));
        }
        let committed = self.verified(self.transport.current_publication()?)?;
        let statement = committed.statement();
        self.verify_epoch(statement)?;
        if statement.native.head == candidate.head {
            if statement.kind != wire::PUBLISH || statement.native != *candidate {
                return Err(Error::Protocol);
            }
        } else if statement.native.head != candidate.parent {
            return Err(Error::Stale);
        }
        Ok(())
    }
    pub(crate) fn attach_history_recovery(
        &self,
        keyring: &Path,
        candidate: &NativeBinding,
    ) -> Result<Id> {
        if candidate.command_kind != 2 {
            return Err(Error::Protocol);
        }
        let path = keyring.join(MARKER);
        let retained = decode_marker(&read_marker(&path)?.ok_or(Error::Guarded)?)?;
        if retained.epoch != self.marker_epoch()? {
            return Err(Error::Stale);
        }
        {
            let mut state = self.state.lock().map_err(|_| Error::Guarded)?;
            for (known, floor) in state.floors.iter_mut().zip(retained.floors) {
                if known.revision == floor.revision && known.cut != floor.cut {
                    return Err(Error::Fork);
                }
                if floor.revision > known.revision {
                    *known = floor;
                }
            }
            state.marker = Some((path, retained.epoch));
        }
        let committed = self.verified(self.transport.current_publication()?)?;
        self.verify_epoch(committed.statement())?;
        let head = committed.statement().native.head;
        self.check_history_recovery(candidate, head)?;
        Ok(head)
    }
    pub(crate) fn check_history_recovery(&self, candidate: &NativeBinding, head: Id) -> Result<()> {
        if candidate.command_kind != 2 || (head != candidate.parent && head != candidate.head) {
            return Err(Error::Stale);
        }
        let committed = self.verified(self.transport.current_publication()?)?;
        let statement = committed.statement();
        self.verify_epoch(statement)?;
        if !history_recovery_binding(statement, candidate, head, self.generation, self.session) {
            return Err(Error::Stale);
        }
        if self.observe(head)? != statement.identity().map_err(|_| Error::Protocol)? {
            return Err(Error::Stale);
        }
        Ok(())
    }
    pub fn check_native_context(
        &self,
        context: &crate::joint_head::Context,
        wallet: Id,
    ) -> Result<()> {
        let mut expected = [0u8; 160];
        for (i, id) in [
            context.network,
            context.config,
            context.profile,
            context.genesis,
            wallet,
        ]
        .iter()
        .enumerate()
        {
            expected[i * 32..(i + 1) * 32].copy_from_slice(id);
        }
        if self.pair.original != expected {
            return Err(Error::Protocol);
        }
        Ok(())
    }
    fn verified(&self, p: Publication) -> Result<Committed> {
        let s = Statement::parse_for_capacity(&p.statement, self.pair.capacity)
            .map_err(|_| Error::Protocol)?;
        Committed::verify(
            &self.pair,
            s,
            [
                &p.records[0],
                &p.records[1],
                &p.records[2],
                &p.records[3],
                &p.records[4],
            ],
        )
        .map_err(|_| Error::Protocol)
    }
    fn verify_epoch(&self, s: &Statement) -> Result<()> {
        let (generation, session) = if s.kind == wire::FENCE {
            (
                s.generation.checked_add(1).ok_or(Error::Protocol)?,
                s.next_session,
            )
        } else {
            (s.generation, s.session)
        };
        if generation != self.generation || session != self.session {
            return Err(Error::Stale);
        }
        Ok(())
    }
    fn fresh_snapshots(&self) -> Result<(MutexGuard<'_, State>, [Result<Snapshot>; 2])> {
        let mut state = self.state.lock().map_err(|_| Error::Guarded)?;
        if let Some((path, retained_epoch)) = &state.marker {
            let raw = read_marker(path)?.ok_or(Error::Guarded)?;
            let retained = decode_marker(&raw)?;
            if retained.epoch != *retained_epoch {
                return Err(Error::Stale);
            }
            for (known, retained) in state.floors.iter().zip(retained.floors) {
                if retained.revision < known.revision
                    || (retained.revision == known.revision && retained.cut != known.cut)
                {
                    return Err(Error::Fork);
                }
            }
            state.floors = retained.floors;
        }
        let mut challenge = [0u8; 32];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut challenge))
            .map_err(|_| Error::Io)?;
        if challenge == [0; 32] {
            return Err(Error::Io);
        }
        let observations = self.transport.observe(challenge, state.floors);
        let mut snapshots = [Err(Error::Guarded), Err(Error::Guarded)];
        let mut floors = state.floors;
        for (i, observed) in observations.into_iter().enumerate() {
            let checked = (|| -> Result<Snapshot> {
                let o = observed?;
                if o.suffix.len() > self.pair.capacity.max_transactions() * 3 {
                    return Err(Error::Protocol);
                }
                let snapshot = Snapshot::verify(&o.snapshot, &self.pair, challenge, i as u8)
                    .map_err(|_| Error::Protocol)?;
                let f = snapshot.fields();
                let mut floor = floors[i];
                for bytes in o.suffix {
                    let r = Record::parse(&bytes, &self.pair).map_err(|_| Error::Protocol)?;
                    let rfields = r.fields();
                    if rfields.domain != i as u8
                        || rfields.previous != floor.cut
                        || floor.revision.checked_add(1) != Some(rfields.revision)
                    {
                        return Err(Error::Fork);
                    }
                    floor = Floor {
                        revision: rfields.revision,
                        cut: r.identity(),
                    };
                }
                if floor.revision != f.revision || floor.cut != f.cut {
                    return Err(Error::Fork);
                }
                floors[i] = floor;
                Ok(snapshot)
            })();
            // Keep per-domain refusals as well as successful snapshots: a
            // verified peer refusal must still outrank an unavailable domain.
            snapshots[i] = checked;
        }
        if let Some((path, retained_epoch)) = &state.marker {
            // An attach may be checking a newer epoch while its old retained
            // marker is only a floor persistence target. Preserve that marker's
            // epoch until the complete current certificate has been verified.
            let raw = read_marker(path)?.ok_or(Error::Guarded)?;
            if decode_marker(&raw)?.epoch != *retained_epoch {
                return Err(Error::Stale);
            }
            replace_marker(path, &encode_marker(*retained_epoch, floors))?;
        }
        state.floors = floors;
        Ok((state, snapshots))
    }
    fn observe(&self, head: Id) -> Result<Id> {
        let (_state, snapshots) = self.fresh_snapshots()?;
        let mut publication = None;
        let mut refusal = None;
        for observed in snapshots {
            let snapshot = match observed {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    retain_observation_failure(&mut refusal, error);
                    continue;
                }
            };
            let f = snapshot.fields();
            if !f.ready || f.pending != [0; 32] {
                retain_observation_failure(&mut refusal, Error::Guarded);
            }
            if f.generation != self.generation || f.session != self.session || f.head != head {
                retain_observation_failure(&mut refusal, Error::Stale);
            }
            if publication.is_some_and(|p| p != f.publication) || f.publication == [0; 32] {
                retain_observation_failure(&mut refusal, Error::Guarded);
            }
            publication = Some(f.publication);
        }
        if let Some(error) = refusal {
            return Err(error);
        }
        publication.ok_or(Error::Guarded)
    }

    /// Reconcile only an explicitly reopened original B06 bootstrap. Unsigned
    /// transport errors and diagnostic dispatched flags never establish absence.
    pub(crate) fn reconcile_b06_initial(
        &self,
        keyring: &Path,
        candidate: &NativeBinding,
    ) -> Result<B06InitialReconciliation> {
        if keyring.as_os_str()
            != Path::new(cec_core::pndr_dpos_b06_binding::OWNER_ROOT)
                .join("keyring")
                .as_os_str()
        {
            return Err(Error::Guarded);
        }
        self.reconcile_selected_initial(keyring, candidate)
    }
    pub(crate) fn reconcile_b04_initial(
        &self,
        keyring: &Path,
        candidate: &NativeBinding,
    ) -> Result<B06InitialReconciliation> {
        if ![
            cec_core::pndr_dpos_b04_binding::OWNER_ROOT,
            cec_core::pndr_dpos_b04_binding::RECIPIENT_ROOT,
        ]
        .iter()
        .any(|root| keyring.as_os_str() == Path::new(root).join("keyring").as_os_str())
        {
            return Err(Error::Guarded);
        }
        self.reconcile_selected_initial(keyring, candidate)
    }
    fn reconcile_selected_initial(
        &self,
        keyring: &Path,
        candidate: &NativeBinding,
    ) -> Result<B06InitialReconciliation> {
        if read_marker(&keyring.join(MARKER))?.as_deref() != Some(GUARDED)
            || self.capacity() != wire::Capacity::DposI5LocalV1
            || self.generation != 1
            || candidate.command_kind != 3
            || candidate.parent != [0; 32]
            || candidate.head == [0; 32]
            || candidate.archive_digest == [0; 32]
            || candidate.archive_length == 0
        {
            return Err(Error::Guarded);
        }
        let (_state, observations) = self.fresh_snapshots()?;
        let mut snapshots = Vec::with_capacity(2);
        let mut refusal = None;
        for observed in observations {
            match observed {
                Ok(snapshot) => snapshots.push(snapshot),
                Err(error) => retain_observation_failure(&mut refusal, error),
            }
        }
        if let Some(error) = refusal {
            return Err(error);
        }
        if snapshots.len() != 2 {
            return Err(Error::Guarded);
        }
        let pair = self.pair_identity()?;
        let virgin = |snapshot: &Snapshot| {
            b06_virgin_snapshot(snapshot, pair, self.generation, self.session)
        };
        if snapshots.iter().all(virgin) {
            return Ok(B06InitialReconciliation::Virgin);
        }
        if snapshots.iter().any(virgin)
            || snapshots.iter().any(|snapshot| {
                let f = snapshot.fields();
                f.generation != self.generation
                    || f.session != self.session
                    || !f.ready
                    || f.pending != [0; 32]
            })
        {
            return Err(Error::Guarded);
        }
        let committed = self.verified(self.transport.current_publication()?)?;
        let statement = committed.statement();
        self.verify_epoch(statement)?;
        let publication = statement.identity().map_err(|_| Error::Protocol)?;
        if statement.kind != wire::PUBLISH
            || statement.native != *candidate
            || snapshots.iter().any(|snapshot| {
                let f = snapshot.fields();
                f.head != candidate.head || f.publication != publication
            })
        {
            return Err(Error::Stale);
        }
        // attach() rechecks the full certificate and challenged currentness
        // before replacing GUARDED with the enrolled marker. No publish occurs.
        Ok(B06InitialReconciliation::Committed)
    }
    pub fn check_current(&self, head: Id) -> Result<()> {
        let result = self.observe(head).map(|_| ());
        self.diagnostic_error(
            FailureStage::Current,
            head,
            None,
            result.as_ref().err().copied(),
        );
        result
    }
    /// Full certificate and current observations are both necessary for a new
    /// enrollment/recovered writer. A historical certificate alone is DATA.
    pub fn verify_existing(&self, head: Id) -> Result<()> {
        if self.verified_current_head()? != head {
            return Err(Error::Stale);
        }
        Ok(())
    }
    /// Return only head DATA after the same full certificate, epoch and both
    /// independently challenged provider checks used by an enrolled reopen.
    /// Original-enrollment recovery lookup uses durable command and exact-byte
    /// candidate identity. No caller supplies a lost latest/private decision ID.
    pub fn lookup_escapes(
        &self,
        command: Id,
        candidate: Id,
    ) -> Result<Vec<cec_core::pndr_send_protection::EscapeDecision>> {
        self.transport
            .lookup_escapes(command, candidate)?
            .into_iter()
            .map(|raw| {
                let decision =
                    cec_core::pndr_send_protection::EscapeDecision::authenticate(&raw, &self.pair)
                        .map_err(|_| Error::Protocol)?;
                if decision.intent().command != command || decision.intent().candidate != candidate
                {
                    return Err(Error::Protocol);
                }
                Ok(decision)
            })
            .collect()
    }
    /// Fresh authenticated context only; this is deliberately not a release.
    pub fn escape_context(&self, head: Id) -> Result<(Id, u64, Id)> {
        let committed = self.verified(self.transport.current_publication()?)?;
        let statement = committed.statement();
        self.verify_epoch(statement)?;
        let publication = statement.identity().map_err(|_| Error::Protocol)?;
        if statement.native.head != head || self.observe(head)? != publication {
            return Err(Error::Stale);
        }
        Ok((publication, self.generation, self.session))
    }
    /// Only an exact signed durable decision from the real shared store grants
    /// escape. A later fence preserves this historical decision and its bytes.
    pub fn commit_escape(
        &self,
        intent: &cec_core::pndr_send_protection::EscapeIntent,
    ) -> Result<cec_core::pndr_send_protection::EscapeDecision> {
        self.check_operational_effect()?;
        if intent.pair != self.pair_identity()?
            || intent.generation != self.generation
            || intent.session != self.session
        {
            return Err(Error::Stale);
        }
        let context = self
            .escape_context(intent.native_head)
            .inspect_err(|error| {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "PNDR_NATIVE_ESCAPE_REFUSAL stage=CURRENT_CONTEXT error={error:?}",
                );
            })?;
        if context.0 != intent.publication {
            return Err(Error::Stale);
        }
        self.check_operational_effect()?;
        let raw = self.transport.escape(intent).inspect_err(|error| {
            let _ = writeln!(
                std::io::stderr().lock(),
                "PNDR_NATIVE_ESCAPE_REFUSAL stage=TRANSPORT_DECISION error={error:?}",
            );
        })?;
        cec_core::pndr_send_protection::EscapeDecision::verify(&raw, &self.pair, intent)
            .map_err(|_| Error::Protocol)
    }
    pub fn verified_current_head(&self) -> Result<Id> {
        let committed = self.verified(self.transport.current_publication()?)?;
        let s = committed.statement();
        self.verify_epoch(s)?;
        if self.observe(s.native.head)? != s.identity().map_err(|_| Error::Protocol)? {
            return Err(Error::Stale);
        }
        Ok(s.native.head)
    }
    pub(crate) fn publish(
        &self,
        candidate: &NativeBinding,
        archive: &crate::pndr_archive::ProtectedArchive,
    ) -> Result<Committed> {
        self.publish_scoped(candidate, archive, None)
    }
    pub(crate) fn publish_scoped(
        &self,
        candidate: &NativeBinding,
        archive: &crate::pndr_archive::ProtectedArchive,
        exact: Option<&ExactB04HistoryPublication<'_>>,
    ) -> Result<Committed> {
        let result = (|| {
            self.check_publication_effect(candidate, exact)?;
            archive.validate(candidate, &self.pair.original, &self.verifier)?;
            self.check_archive_admission(archive)?;
            self.check_publication_effect(candidate, exact)?;
            let committed = self.verified(self.transport.publish(
                candidate,
                archive.descriptor(),
                archive.bytes(),
            )?)?;
            if exact.is_some() {
                self.check_publication_effect(candidate, exact)?;
            }
            let s = committed.statement();
            if s.kind != wire::PUBLISH
                || s.generation != self.generation
                || s.session != self.session
                || s.native != *candidate
            {
                return Err(Error::Protocol);
            }
            // COMMIT was the shared linearization point. A later fence does not undo
            // it, but a returning old process may not report current writer success.
            let observed = self.observe(candidate.head);
            if exact.is_some() {
                self.check_publication_effect(candidate, exact)?;
            }
            match observed {
                Ok(id) if id == s.identity().map_err(|_| Error::Protocol)? => Ok(committed),
                Ok(_) | Err(Error::Stale) => Err(Error::Historical),
                Err(e) => Err(e),
            }
        })();
        self.diagnostic_error(
            FailureStage::Publish,
            candidate.head,
            Some(candidate),
            result.as_ref().err().copied(),
        );
        result
    }
    pub(crate) fn verify_archive(
        &self,
        binding: NativeBinding,
        head: &[u8],
        source_head: &[u8],
        source_private: &[u8],
        identity: &[u8],
        archive: Vec<u8>,
    ) -> Result<crate::pndr_archive::ProtectedArchive> {
        if archive.len() as u64 > wire::S28Local::RAW_ARCHIVE_BYTES {
            return Err(Error::Protocol);
        }
        let verified = self.verifier.verify(
            self.pair.original,
            binding,
            head,
            source_head,
            source_private,
            identity,
            archive,
        )?;
        // The parser's generic 64MiB bound is not a sealing-codec allowance.
        // Reject the actual selected transport's oversize before returning the
        // token which finish_publication can retain in a publication WAL.
        self.check_archive_admission(&verified)?;
        Ok(verified)
    }
    pub(crate) fn check_archive_admission(
        &self,
        archive: &crate::pndr_archive::ProtectedArchive,
    ) -> Result<()> {
        if archive.bytes().len() as u64 > wire::S28Local::RAW_ARCHIVE_BYTES {
            return Err(Error::Protocol);
        }
        self.transport
            .check_archive_admission(archive.bytes().len() as u64, archive.descriptor().len())
    }
    pub(crate) fn before_materialize(&self, candidate: &NativeBinding) -> Result<()> {
        self.before_materialize_scoped(candidate, None)
    }
    pub(crate) fn before_materialize_scoped(
        &self,
        candidate: &NativeBinding,
        exact: Option<&ExactB04HistoryPublication<'_>>,
    ) -> Result<()> {
        let result = self
            .check_publication_effect(candidate, exact)
            .and_then(|()| self.transport.before_materialize(candidate))
            .and_then(|()| self.check_current(candidate.head))
            .and_then(|()| self.check_publication_effect(candidate, exact));
        self.diagnostic_error(
            FailureStage::BeforeMaterialize,
            candidate.head,
            Some(candidate),
            result.as_ref().err().copied(),
        );
        result
    }
    /// The caller retains the genuine verified decision returned by publish.
    /// A later fence preserves that historical decision without current-writer
    /// success. The outward native-head error mapping remains unchanged.
    pub(crate) fn after_materialize(
        &self,
        committed: &Committed,
        candidate: &NativeBinding,
    ) -> Result<()> {
        self.after_materialize_scoped(committed, candidate, None)
    }
    pub(crate) fn after_materialize_scoped(
        &self,
        committed: &Committed,
        candidate: &NativeBinding,
        exact: Option<&ExactB04HistoryPublication<'_>>,
    ) -> Result<()> {
        let s = committed.statement();
        let result = (|| {
            self.check_publication_effect(candidate, exact)?;
            if s.pair != self.pair_identity()? || s.kind != wire::PUBLISH || s.native != *candidate
            {
                return Err(Error::Protocol);
            }
            self.verify_epoch(s)?;
            let observed = self.observe(s.native.head);
            if exact.is_some() {
                self.check_publication_effect(candidate, exact)?;
            }
            match observed {
                Ok(id) if id == s.identity().map_err(|_| Error::Protocol)? => Ok(()),
                Ok(_) | Err(Error::Stale) => Err(Error::Historical),
                Err(error) => Err(error),
            }
        })();
        self.diagnostic_error(
            FailureStage::AfterMaterialize,
            s.native.head,
            Some(&s.native),
            result.as_ref().err().copied(),
        );
        result
    }
    fn marker_bytes(&self, floors: [Floor; 2]) -> Result<Vec<u8>> {
        Ok(encode_marker(self.marker_epoch()?, floors))
    }
    pub(crate) fn attach(&self, keyring: &Path, head: Id, allow_enroll: bool) -> Result<()> {
        let result = self.attach_inner(keyring, head, allow_enroll);
        self.diagnostic_error(
            if allow_enroll {
                FailureStage::Activate
            } else {
                FailureStage::Open
            },
            head,
            None,
            result.as_ref().err().copied(),
        );
        result
    }
    fn attach_inner(&self, keyring: &Path, head: Id, allow_enroll: bool) -> Result<()> {
        if allow_enroll {
            self.check_operational_effect()?;
        }
        let path = keyring.join(MARKER);
        let old = read_marker(&path)?;
        let epoch = self.marker_epoch()?;
        let mut changed_arrangement = false;
        if !allow_enroll {
            if decode_marker(old.as_deref().ok_or(Error::Guarded)?)?.epoch != epoch {
                return Err(Error::Stale);
            }
        } else if let Some(bytes) = &old {
            if bytes != GUARDED {
                let previous = decode_marker(bytes)?;
                if previous.epoch.arrangement != epoch.arrangement {
                    self.check_predecessor_marker(&previous)?;
                    changed_arrangement = true;
                } else {
                    let previous = previous.epoch;
                    if previous.pair != epoch.pair
                        || previous.generation > epoch.generation
                        || (previous.generation == epoch.generation
                            && previous.session != epoch.session)
                        || previous.verifier != epoch.verifier
                    {
                        return Err(Error::Stale);
                    }
                }
            }
        }
        if changed_arrangement {
            // First authenticate the real new-pair owner decision. A requested
            // epoch/session alone must never replace independently retained
            // enrollment. The signed full settlement need not yet be current;
            // it is safe retained DATA while challenged currentness can fail.
            let committed = self.verified(self.transport.current_publication()?)?;
            self.verify_epoch(committed.statement())?;
            if committed.statement().native.head != head {
                return Err(Error::Stale);
            }
            let mut state = self.state.lock().map_err(|_| Error::Guarded)?;
            if read_marker(&path)?.as_deref() != old.as_deref() {
                return Err(Error::Stale);
            }
            self.check_operational_effect()?;
            replace_marker(&path, &self.marker_bytes(state.floors)?)?;
            state.marker = Some((path.clone(), epoch));
        }
        // An existing independent floor constrains the challenge BEFORE any
        // authority is accepted or the marker is replaced on reopen/takeover.
        if let Some(bytes) = old
            .as_deref()
            .filter(|b| *b != GUARDED && !changed_arrangement)
        {
            let retained = decode_marker(bytes)?;
            let mut state = self.state.lock().map_err(|_| Error::Guarded)?;
            for (known, floor) in state.floors.iter_mut().zip(retained.floors) {
                if known.revision == floor.revision && known.cut != floor.cut {
                    return Err(Error::Fork);
                }
                if floor.revision > known.revision {
                    *known = floor;
                }
            }
            // Bind the existing exact marker before contacting either peer.
            // A verified higher suffix must survive a failed/partial reopen.
            // This grants no authority: verify_existing still must complete.
            state.marker = Some((path.clone(), retained.epoch));
        }
        self.verify_existing(head)?;
        let mut state = self.state.lock().map_err(|_| Error::Guarded)?;
        let bytes = self.marker_bytes(state.floors)?;
        if allow_enroll {
            self.check_operational_effect()?;
        }
        if old.is_some() {
            replace_marker(&path, &bytes)?;
        } else {
            create_marker(&path, &bytes)?;
        }
        state.marker = Some((path, epoch));
        Ok(())
    }
    fn check_predecessor_marker(&self, previous: &RetainedMarker) -> Result<()> {
        let anchor = self.successor.as_ref().ok_or(Error::Stale)?;
        let old = previous.epoch.arrangement.ok_or(Error::Stale)?;
        if old.enrollment != anchor.enrollment_identity()
            || old.generation >= anchor.arrangement_generation()
            || !anchor.contains_arrangement(old.arrangement, old.generation)
            || previous.epoch.verifier != self.verifier.enrolled_identity()
            || previous.epoch.generation > anchor.writer_generation()
            || (previous.epoch.generation == anchor.writer_generation()
                && previous.epoch.session != anchor.session())
            || !(0..2).all(|domain| {
                anchor.covers_position(
                    old.arrangement,
                    old.generation,
                    domain,
                    0,
                    previous.epoch.pair,
                )
            })
        {
            return Err(Error::Stale);
        }
        for (domain, floor) in previous.floors.iter().enumerate() {
            if !anchor.covers_position(
                old.arrangement,
                old.generation,
                domain as u8,
                floor.revision,
                floor.cut,
            ) {
                return Err(Error::Fork);
            }
        }
        Ok(())
    }
}

/// Only an authenticated same-head takeover FENCE can be the parent of this
/// writer's first history publication. Candidate completion still requires its
/// exact PUBLISH. Epoch/certificate/floor/current observation checks surround
/// this predicate in check_history_recovery and remain mandatory.
fn history_recovery_binding(
    statement: &Statement,
    candidate: &NativeBinding,
    head: Id,
    generation: u64,
    session: Id,
) -> bool {
    if candidate.command_kind != 2
        || statement.native.head != head
        || (head != candidate.parent && head != candidate.head)
    {
        return false;
    }
    if statement.kind == wire::PUBLISH {
        return head != candidate.head || statement.native == *candidate;
    }
    statement.kind == wire::FENCE
        && head == candidate.parent
        && statement.native.parent == candidate.parent
        && statement.generation.checked_add(1) == Some(generation)
        && statement.next_session == session
}
pub(crate) fn marker_present(keyring: &Path) -> Result<bool> {
    Ok(read_marker(&keyring.join(MARKER))?.is_some())
}
fn b06_virgin_snapshot(snapshot: &Snapshot, pair: Id, generation: u64, session: Id) -> bool {
    let f = snapshot.fields();
    f.generation == generation
        && f.session == session
        && f.revision == 0
        && f.cut == pair
        && f.head == [0; 32]
        && f.publication == [0; 32]
        && f.pending == [0; 32]
        && !f.ready
}

pub(crate) enum B06InitialReconciliation {
    /// Both independently challenged original providers remain at their
    /// authenticated revision-zero publication state, with no pending decision.
    Virgin,
    /// The exact original publication is already fully committed and current.
    Committed,
}

pub(crate) enum InitialPublicationMarker {
    Absent,
    Guarded,
    Enrolled,
}
pub(crate) fn initial_publication_marker(keyring: &Path) -> Result<InitialPublicationMarker> {
    match read_marker(&keyring.join(MARKER))? {
        None => Ok(InitialPublicationMarker::Absent),
        Some(raw) if raw == GUARDED => Ok(InitialPublicationMarker::Guarded),
        Some(raw) => {
            decode_marker(&raw)?;
            Ok(InitialPublicationMarker::Enrolled)
        }
    }
}
pub(crate) fn initialize_guard(keyring: &Path) -> Result<()> {
    create_marker(&keyring.join(MARKER), GUARDED)
}
pub(crate) fn validate_guarded_marker(keyring: &Path) -> Result<()> {
    let raw = read_marker(&keyring.join(MARKER))?.ok_or(Error::Guarded)?;
    if raw != GUARDED {
        decode_marker(&raw)?;
    }
    Ok(())
}
fn encode_marker(epoch: MarkerEpoch, floors: [Floor; 2]) -> Vec<u8> {
    let mut out = if let Some(stamp) = epoch.arrangement {
        let mut bytes = ENROLLED_S13.to_vec();
        bytes.extend(stamp.enrollment);
        bytes.extend(stamp.arrangement);
        bytes.extend(stamp.generation.to_be_bytes());
        bytes
    } else {
        ENROLLED.to_vec()
    };
    out.extend(epoch.pair);
    out.extend(epoch.generation.to_be_bytes());
    out.extend(epoch.session);
    for floor in floors {
        out.extend(floor.revision.to_be_bytes());
        out.extend(floor.cut);
    }
    out.extend(epoch.verifier);
    out
}
fn decode_marker(raw: &[u8]) -> Result<RetainedMarker> {
    let (raw, arrangement) = if let Some(body) = raw.strip_prefix(ENROLLED_S13) {
        if body.len() < 72 {
            return Err(Error::Protocol);
        }
        let stamp = ArrangementStamp {
            enrollment: body[..32].try_into().map_err(|_| Error::Protocol)?,
            arrangement: body[32..64].try_into().map_err(|_| Error::Protocol)?,
            generation: u64::from_be_bytes(body[64..72].try_into().map_err(|_| Error::Protocol)?),
        };
        if stamp.enrollment == [0; 32] || stamp.arrangement == [0; 32] || stamp.generation > 2 {
            return Err(Error::Protocol);
        }
        (&body[72..], Some(stamp))
    } else {
        (raw.strip_prefix(ENROLLED).ok_or(Error::Guarded)?, None)
    };
    if raw.len() != 32 + 8 + 32 + 2 * (8 + 32) + 32 {
        return Err(Error::Protocol);
    }
    let pair = raw[..32].try_into().map_err(|_| Error::Protocol)?;
    let generation = u64::from_be_bytes(raw[32..40].try_into().map_err(|_| Error::Protocol)?);
    let session = raw[40..72].try_into().map_err(|_| Error::Protocol)?;
    let mut floors = [Floor::default(); 2];
    for (i, floor) in floors.iter_mut().enumerate() {
        let at = 72 + i * 40;
        floor.revision =
            u64::from_be_bytes(raw[at..at + 8].try_into().map_err(|_| Error::Protocol)?);
        floor.cut = raw[at + 8..at + 40]
            .try_into()
            .map_err(|_| Error::Protocol)?;
    }
    if pair == [0; 32]
        || generation == 0
        || session == [0; 32]
        || floors.iter().any(|f| !f.valid(pair))
    {
        return Err(Error::Protocol);
    }
    let verifier = raw[152..184].try_into().map_err(|_| Error::Protocol)?;
    if verifier == [0; 32] {
        return Err(Error::Protocol);
    }
    Ok(RetainedMarker {
        epoch: MarkerEpoch {
            pair,
            generation,
            session,
            verifier,
            arrangement,
        },
        floors,
    })
}
#[cfg(test)]
fn decode_enrolled(raw: &[u8]) -> Result<(Id, u64, Id, [Floor; 2], Id)> {
    let retained = decode_marker(raw)?;
    if retained.epoch.arrangement.is_some() {
        return Err(Error::Guarded);
    }
    let e = retained.epoch;
    Ok((e.pair, e.generation, e.session, retained.floors, e.verifier))
}
fn read_marker(path: &Path) -> Result<Option<Vec<u8>>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW)
        .open(path);
    let mut file = match file {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Io),
    };
    let m = file.metadata().map_err(|_| Error::Io)?;
    if !m.is_file()
        || m.mode() & 0o777 != 0o600
        || m.uid() != directory_owner(path)?
        || m.len() > 1024
    {
        return Err(Error::Permissions);
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|_| Error::Io)?;
    Ok(Some(bytes))
}
fn directory_owner(path: &Path) -> Result<u32> {
    Ok(
        fs::symlink_metadata(path.parent().ok_or(Error::Permissions)?)
            .map_err(|_| Error::Io)?
            .uid(),
    )
}
fn create_marker(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Io)?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|_| Error::Io)?;
    sync_parent(path)
}
fn sync_parent(path: &Path) -> Result<()> {
    File::open(path.parent().ok_or(Error::Permissions)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Io)
}
fn replace_marker(path: &Path, bytes: &[u8]) -> Result<()> {
    // The native sole writer lease and Authority mutex serialize replacements.
    // Retain failed temporaries; never overwrite an unexamined temporary.
    let mut entropy = [0u8; 16];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut entropy))
        .map_err(|_| Error::Io)?;
    let temporary = path.with_file_name(format!("pndr-marker-{}", hex::encode(entropy)));
    create_marker(&temporary, bytes)?;
    fs::rename(&temporary, path).map_err(|_| Error::Io)?;
    sync_parent(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn b04_exact_history_guard_refuses_foreign_changed_dropped_and_ordinary_authority() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        use std::sync::atomic::AtomicBool;
        // No verifier execution or provider interaction: these are the owning
        // local guard refusals which must precede either boundary. The genuine
        // replay/publication positive belongs to native integration.
        struct NoTraffic;
        impl Transport for NoTraffic {
            fn observe(&self, _: Id, _: [Floor; 2]) -> [Result<Observation>; 2] {
                panic!("local refusal contacted providers")
            }
            fn current_publication(&self) -> Result<Publication> {
                panic!("local refusal contacted providers")
            }
            fn publish(&self, _: &NativeBinding, _: &[u8], _: &[u8]) -> Result<Publication> {
                panic!("local refusal published")
            }
        }
        let root = std::env::temp_dir().join(format!(
            "cec-b04-exact-history-{}-{}",
            std::process::id(),
            B06_NATIVE_USE_SEQUENCE.fetch_add(1, Ordering::Relaxed),
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let executable = root.join("unused-verifier");
        let raw = b"#!/bin/sh\nexit 1\n";
        fs::write(&executable, raw).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o500)).unwrap();
        let verifier = Arc::new(
            crate::pndr_archive::Verifier::pin(
                &executable,
                <Id>::from(Sha256::digest(raw)),
                &root,
                1,
            )
            .unwrap(),
        );
        let pair = Pair {
            capacity: wire::Capacity::DposI5LocalV1,
            original: [7; 160],
            domains: std::array::from_fn(|i| wire::Domain {
                service: [i as u8 + 1; 32],
                key: ed25519_dalek::SigningKey::from_bytes(&[i as u8 + 11; 32])
                    .verifying_key()
                    .to_bytes(),
                enrollment: [i as u8 + 21; 32],
            }),
        };
        let make = || {
            Arc::new(
                Authority::connect(
                    pair.clone(),
                    1,
                    [31; 32],
                    [Floor::genesis(&pair).unwrap(); 2],
                    Arc::new(NoTraffic),
                    verifier.clone(),
                )
                .unwrap(),
            )
        };
        let authority = make();
        let keyring = Path::new(cec_core::pndr_dpos_b04_binding::RECIPIENT_ROOT).join("keyring");
        let live = Arc::new(AtomicBool::new(true));
        let checked = live.clone();
        *authority.b06_native_use.lock().unwrap() = Some(B06NativeUseSlot {
            id: 7,
            phase: B06NativeUsePhase::ReadOnlyOpen,
            check: Arc::new(move || {
                if checked.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(Error::Guarded)
                }
            }),
        });
        let mut guard = B06NativeUseGuard {
            authority: authority.clone(),
            id: 7,
            keyring: keyring.clone(),
            wallet: [41; 32],
            b04: true,
        };
        assert!(
            authority
                .b04_history_guard_check(&guard, &keyring, [41; 32])
                .is_ok()
        );
        assert_eq!(authority.check_operational_effect(), Err(Error::Guarded));
        assert!(
            make()
                .b04_history_guard_check(&guard, &keyring, [41; 32])
                .is_err()
        );
        for (path, wallet) in [
            (
                Path::new(cec_core::pndr_dpos_b04_binding::OWNER_ROOT).join("keyring"),
                [41; 32],
            ),
            (PathBuf::from(format!("{}/.", keyring.display())), [41; 32]),
            (keyring.clone(), [42; 32]),
        ] {
            assert!(
                authority
                    .b04_history_guard_check(&guard, &path, wallet)
                    .is_err()
            );
        }
        guard.b04 = false; // Historical B06 guard provenance cannot select B04.
        assert!(
            authority
                .b04_history_guard_check(&guard, &keyring, [41; 32])
                .is_err()
        );
        guard.b04 = true;
        let candidate = NativeBinding {
            parent: [1; 32],
            head: [2; 32],
            private_manifest: [3; 32],
            public_record: [4; 32],
            command: [5; 32],
            command_kind: 2,
            archive_digest: [6; 32],
            archive_length: 123,
        };
        let permit = ExactB04HistoryPublication {
            guard: &guard,
            candidate: candidate.clone(),
            epoch: authority.epoch_identity().unwrap(),
            retained: Arc::new(|| Ok(())),
        };
        for change in 0..8 {
            let mut wrong = candidate.clone();
            match change {
                0 => wrong.parent[0] ^= 1,
                1 => wrong.head[0] ^= 1,
                2 => wrong.private_manifest[0] ^= 1,
                3 => wrong.public_record[0] ^= 1,
                4 => wrong.command[0] ^= 1,
                5 => wrong.command_kind = 1,
                6 => wrong.archive_digest[0] ^= 1,
                _ => wrong.archive_length += 1,
            }
            assert_eq!(
                authority.check_exact_b04_history(&permit, &wrong),
                Err(Error::Stale)
            );
        }
        assert_eq!(authority.check_operational_effect(), Err(Error::Guarded));
        live.store(false, Ordering::Release);
        assert_eq!(
            authority.check_exact_b04_history(&permit, &candidate),
            Err(Error::Guarded)
        );
        live.store(true, Ordering::Release);
        authority.b06_native_use.lock().unwrap().take(); // Same revocation as guard Drop.
        assert_eq!(
            authority.check_exact_b04_history(&permit, &candidate),
            Err(Error::Guarded)
        );
        drop(permit);
        drop(guard);
        drop(authority);
        drop(verifier);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn b04_native_keyring_selection_preserves_all_original_b06_boundaries() {
        use cec_core::pndr_dpos_b04_binding::{OWNER_ROOT, RECIPIENT_ROOT, RESTORED_OWNER_ROOT};
        for path in [
            Path::new(OWNER_ROOT).join("keyring"),
            Path::new(RESTORED_OWNER_ROOT).join("keyring"),
            Path::new(RESTORED_OWNER_ROOT).join("reconstruction/restored/keyring"),
            Path::new(RECIPIENT_ROOT).join("keyring"),
        ] {
            assert!(b04_native_keyring_path(&path));
            assert!(!b06_native_keyring_path(&path));
            assert!(!b04_native_keyring_path(&PathBuf::from(format!(
                "{}/.",
                path.display()
            ))));
        }
        for root in [
            cec_core::pndr_dpos_b06_binding::OWNER_ROOT,
            cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT,
        ] {
            assert!(!b04_native_keyring_path(&Path::new(root).join("keyring")));
        }
        for path in [
            format!("{OWNER_ROOT}-other/keyring"),
            format!("{RESTORED_OWNER_ROOT}/../vault/account/keyring"),
            format!("{RECIPIENT_ROOT}/reconstruction/restored/keyring"),
        ] {
            assert!(!b04_native_keyring_path(Path::new(&path)));
        }
    }
    #[test]
    fn b06_native_keyring_selection_accepts_only_exact_original_or_saved_kit_layout() {
        use cec_core::pndr_dpos_b06_binding::{OWNER_ROOT, RESTORED_OWNER_ROOT};
        for path in [
            Path::new(OWNER_ROOT).join("keyring"),
            Path::new(RESTORED_OWNER_ROOT).join("keyring"),
            Path::new(RESTORED_OWNER_ROOT).join("reconstruction/restored/keyring"),
        ] {
            assert!(b06_native_keyring_path(&path));
            assert!(!b06_native_keyring_path(&PathBuf::from(format!(
                "{}/.",
                path.display()
            ))));
        }
        for path in [
            Path::new(OWNER_ROOT).join("reconstruction/restored/keyring"),
            Path::new(RESTORED_OWNER_ROOT).join("reconstruction/other/keyring"),
            Path::new(RESTORED_OWNER_ROOT).join("reconstruction/restored/keyring/child"),
            Path::new("/foreign/account/reconstruction/restored/keyring").to_path_buf(),
        ] {
            assert!(!b06_native_keyring_path(&path));
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn operational_effect_clock_requires_live_current_files_but_not_for_historical_data() {
        use cec_core::pndr_swaps_s08_extension::{
            CLOCK_RUN5_SCHEMA, DECISION_SHA256, EFFECT_MASTER_SHA256, RUN_ROOT,
            RUN5_CHECKPOINT_BLOCK_HEX, RUN5_CHECKPOINT_HEIGHT, RUN5_CHECKPOINT_STATE_HEX,
            RUN5_PREDECESSOR_CLOCK_SHA256, VerifiedOperationalExtension,
            approved_successor_permit_bytes,
        };
        use std::os::unix::fs::DirBuilderExt;
        #[repr(C)]
        struct Timespec {
            seconds: std::os::raw::c_long,
            nanos: std::os::raw::c_long,
        }
        unsafe extern "C" {
            fn clock_gettime(
                clock: std::os::raw::c_int,
                time: *mut Timespec,
            ) -> std::os::raw::c_int;
        }
        let mut time = Timespec {
            seconds: 0,
            nanos: 0,
        };
        assert_eq!(unsafe { clock_gettime(1, &mut time) }, 0);
        let mono = time.seconds as u64 * 1_000_000_000 + time.nanos as u64;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let unix = now.as_secs();
        let permit =
            VerifiedOperationalExtension::verify(&approved_successor_permit_bytes().unwrap())
                .unwrap();
        let root = std::env::temp_dir().join(format!(
            "cec-operational-clock-{}-{}",
            std::process::id(),
            now.as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let write = |name: &str, raw: &[u8]| {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(root.join(name))
                .unwrap();
            file.write_all(raw).unwrap();
            file.sync_all().unwrap();
        };
        let selection = b"immutable selected operational execution DATA";
        let selection_id: Id = Sha256::digest(selection).into();
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        let mut value = serde_json::json!({"schema":CLOCK_RUN5_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,"time_owner_decision_sha256":hex::encode([43;32]),
            "selection_sha256":hex::encode(selection_id),"permit_sha256":hex::encode(permit.permit_sha256()),"boot_id":boot.trim(),
            "started_monotonic_ns":mono,"action_deadline_monotonic_ns":mono+10_200_000_000_000u64,"deadline_monotonic_ns":mono+10_800_000_000_000u64,
            "start_unix":unix,"action_deadline_unix":unix+10200,"deadline_unix":unix+10800,"budget_seconds":10800,"cleanup_reserve_seconds":600,
            "master_authorization_sha256":EFFECT_MASTER_SHA256,"run_ordinal":5,"predecessor_clock_sha256":RUN5_PREDECESSOR_CLOCK_SHA256,
            "checkpoint_height":RUN5_CHECKPOINT_HEIGHT,"checkpoint_block_hash_hex":RUN5_CHECKPOINT_BLOCK_HEX,"checkpoint_state_hash_hex":RUN5_CHECKPOINT_STATE_HEX});
        let raw = cec_core::cj::encode(&value).unwrap();
        let clock = permit.verify_live_clock(&raw, selection_id).unwrap();
        write(
            "s08-operational-extension-run5-permit.json",
            permit.canonical_bytes(),
        );
        write("s08-operational-extension-selection-r8.json", selection);
        write("s08-operational-extension-started-r8.json", &raw);
        assert_eq!(check_operational_effect_clock(None, None, &root), Ok(()));
        assert_eq!(
            check_operational_effect_clock(Some(&permit), None, &root),
            Err(Error::Guarded)
        );
        check_operational_effect_clock(Some(&permit), Some(&clock), &root).unwrap();
        let mut prior = value.clone();
        prior["schema"] = cec_core::pndr_swaps_s08_extension::CLOCK_LEASE_SCHEMA.into();
        prior["run_ordinal"] = 2.into();
        prior["checkpoint_height"] =
            cec_core::pndr_swaps_s08_extension::EFFECT_CHECKPOINT_HEIGHT.into();
        prior["checkpoint_block_hash_hex"] =
            cec_core::pndr_swaps_s08_extension::EFFECT_CHECKPOINT_BLOCK_HEX.into();
        prior["checkpoint_state_hash_hex"] =
            cec_core::pndr_swaps_s08_extension::EFFECT_CHECKPOINT_STATE_HEX.into();
        let prior_permit = permit.predecessor().unwrap();
        prior["permit_sha256"] = hex::encode(prior_permit.permit_sha256()).into();
        let prior_raw = cec_core::cj::encode(&prior).unwrap();
        let prior_clock = prior_permit
            .verify_live_clock(&prior_raw, selection_id)
            .unwrap();
        write("s08-operational-extension-started-r8.json", &prior_raw);
        assert_eq!(
            check_operational_effect_clock(Some(&permit), Some(&prior_clock), &root),
            Err(Error::Guarded)
        );
        write("s08-operational-extension-started-r8.json", &raw);
        write(
            "s08-operational-extension-selection-r8.json",
            b"crossed selected execution",
        );
        assert_eq!(
            check_operational_effect_clock(Some(&permit), Some(&clock), &root),
            Err(Error::Guarded)
        );
        write("s08-operational-extension-selection-r8.json", selection);
        write(
            "s08-operational-extension-started-r8.json",
            b"crossed clock",
        );
        assert_eq!(
            check_operational_effect_clock(Some(&permit), Some(&clock), &root),
            Err(Error::Guarded)
        );
        write("s08-operational-extension-started-r8.json", &raw);
        write(
            "s08-operational-extension-run5-permit.json",
            b"crossed permit",
        );
        assert_eq!(
            check_operational_effect_clock(Some(&permit), Some(&clock), &root),
            Err(Error::Guarded)
        );
        write(
            "s08-operational-extension-run5-permit.json",
            permit.canonical_bytes(),
        );
        value["started_monotonic_ns"] = mono.saturating_sub(10_801_000_000_000).into();
        let start = value["started_monotonic_ns"].as_u64().unwrap();
        value["action_deadline_monotonic_ns"] = (start + 10_200_000_000_000u64).into();
        value["deadline_monotonic_ns"] = (start + 10_800_000_000_000u64).into();
        value["start_unix"] = (unix - 10801).into();
        value["action_deadline_unix"] = (unix - 601).into();
        value["deadline_unix"] = (unix - 1).into();
        let expired = cec_core::cj::encode(&value).unwrap();
        let historical_clock = permit.verify_clock_binding(&expired, selection_id).unwrap();
        write("s08-operational-extension-started-r8.json", &expired);
        assert_eq!(
            check_operational_effect_clock(Some(&permit), Some(&historical_clock), &root),
            Err(Error::Guarded)
        );
        // Static envelope DATA does not acquire a clock dependency on reopen.
        assert_eq!(
            VerifiedOperationalExtension::verify(permit.canonical_bytes()).unwrap(),
            permit
        );
        assert_eq!(permit.max_native_height(), 5120);
        // Opted-in immutable owner DATA covers the actual publication effect
        // guard for NS3. All clock/selection files below live only in this
        // disposable directory; no retained clock or capability is created.
        if let Some(owner_path) = std::env::var_os("CEC_SWAPS_S08_CONTACT_OWNER_RECORD") {
            use cec_core::pndr_swaps_s08_extension as e;
            assert_eq!(
                Path::new(&owner_path),
                Path::new(RUN_ROOT).join(e::CONTACT_MASTER_FILE)
            );
            let master = read_operational_effect_file(Path::new(&owner_path), 131072).unwrap();
            let obs6 = std::env::var_os("CEC_SWAPS_S08_OBS6_PREFLIGHT").is_some();
            let obs5 = std::env::var_os("CEC_SWAPS_S08_OBS5_PREFLIGHT").is_some();
            let obs3 = std::env::var_os("CEC_SWAPS_S08_OBS3_PREFLIGHT").is_some();
            let obs2 = std::env::var_os("CEC_SWAPS_S08_OBS2_PREFLIGHT").is_some();
            let ns8_r1 = std::env::var_os("CEC_SWAPS_S08_NS8_R1_PREFLIGHT").is_some();
            let ns8 = std::env::var_os("CEC_SWAPS_S08_NS8_PREFLIGHT").is_some();
            let ns7 = std::env::var_os("CEC_SWAPS_S08_NS7_PREFLIGHT").is_some();
            let ns6 = std::env::var_os("CEC_SWAPS_S08_NS6_PREFLIGHT").is_some();
            let ns5 = std::env::var_os("CEC_SWAPS_S08_NS5_PREFLIGHT").is_some();
            let ns4 = std::env::var_os("CEC_SWAPS_S08_NS4_PREFLIGHT").is_some();
            let paths = e::OperationalExecutionPaths::for_ordinal(if obs6 {
                24
            } else if obs5 {
                23
            } else if obs3 {
                22
            } else if obs2 {
                21
            } else if ns8_r1 {
                20
            } else if ns8 {
                19
            } else if ns7 {
                18
            } else if ns6 {
                17
            } else if ns5 {
                16
            } else if ns4 {
                15
            } else {
                14
            })
            .unwrap();
            let time_owner =
                read_operational_effect_file(&Path::new(RUN_ROOT).join(&paths.time_owner), 131072)
                    .unwrap();
            let permit = VerifiedOperationalExtension::verify(
                &e::approved_tail_successor_permit_bytes().unwrap(),
            )
            .unwrap();
            let mut ns3 = value.clone();
            for (key, field) in [
                ("schema", e::CLOCK_CONTACT_NS3_SCHEMA),
                (
                    "time_owner_decision_sha256",
                    e::CONTACT_NS3_TIME_OWNER_SHA256,
                ),
                ("master_authorization_sha256", e::CONTACT_MASTER_SHA256),
                (
                    "predecessor_clock_sha256",
                    e::CONTACT_NS3_FAILED_CLOCK_SHA256,
                ),
                ("failed_clock_sha256", e::CONTACT_NS3_FAILED_CLOCK_SHA256),
                (
                    "failed_selection_sha256",
                    e::CONTACT_NS3_FAILED_SELECTION_SHA256,
                ),
                (
                    "failed_cleanup_sha256",
                    e::CONTACT_NS3_FAILED_CLEANUP_SHA256,
                ),
                (
                    "original_preparation_receipt_sha256",
                    e::CONTACT_PREPARATION_RECEIPT_SHA256,
                ),
                (
                    "checkpoint_block_hash_hex",
                    e::CONTACT_NS3_CHECKPOINT_BLOCK_HEX,
                ),
                (
                    "checkpoint_state_hash_hex",
                    e::CONTACT_NS3_CHECKPOINT_STATE_HEX,
                ),
            ] {
                ns3[key] = field.into();
            }
            ns3["permit_sha256"] = hex::encode(permit.permit_sha256()).into();
            ns3["run_ordinal"] = 14.into();
            ns3["checkpoint_height"] = e::CONTACT_NS3_CHECKPOINT_HEIGHT.into();
            ns3["budget_seconds"] = 7200.into();
            ns3["started_monotonic_ns"] = mono.into();
            ns3["action_deadline_monotonic_ns"] = (mono + 6_600_000_000_000u64).into();
            ns3["deadline_monotonic_ns"] = (mono + 7_200_000_000_000u64).into();
            ns3["start_unix"] = unix.into();
            ns3["action_deadline_unix"] = (unix + 6600).into();
            ns3["deadline_unix"] = (unix + 7200).into();
            if ns4 {
                for (key, field) in [
                    ("schema", e::CLOCK_CONTACT_NS4_SCHEMA),
                    (
                        "time_owner_decision_sha256",
                        e::CONTACT_NS4_TIME_OWNER_SHA256,
                    ),
                    (
                        "predecessor_clock_sha256",
                        e::CONTACT_NS4_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_clock_sha256",
                        e::CONTACT_NS4_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_selection_sha256",
                        e::CONTACT_NS4_PREDECESSOR_SELECTION_SHA256,
                    ),
                    (
                        "failed_cleanup_sha256",
                        e::CONTACT_NS4_PREDECESSOR_CLEANUP_SHA256,
                    ),
                    (
                        "confirmed_transfer_sha256",
                        e::CONTACT_NS4_CONFIRMED_TRANSFER_SHA256,
                    ),
                    (
                        "checkpoint_block_hash_hex",
                        e::CONTACT_NS4_CHECKPOINT_BLOCK_HEX,
                    ),
                    (
                        "checkpoint_state_hash_hex",
                        e::CONTACT_NS4_CHECKPOINT_STATE_HEX,
                    ),
                ] {
                    ns3[key] = field.into();
                }
                ns3["run_ordinal"] = 15.into();
                ns3["checkpoint_height"] = e::CONTACT_NS4_CHECKPOINT_HEIGHT.into();
            }
            if ns5 {
                for (key, field) in [
                    ("schema", e::CLOCK_CONTACT_NS5_SCHEMA),
                    (
                        "time_owner_decision_sha256",
                        e::CONTACT_NS5_TIME_OWNER_SHA256,
                    ),
                    (
                        "predecessor_clock_sha256",
                        e::CONTACT_NS5_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_clock_sha256",
                        e::CONTACT_NS5_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_selection_sha256",
                        e::CONTACT_NS5_PREDECESSOR_SELECTION_SHA256,
                    ),
                    (
                        "failed_cleanup_sha256",
                        e::CONTACT_NS5_PREDECESSOR_CLEANUP_SHA256,
                    ),
                    (
                        "confirmed_transfer_sha256",
                        e::CONTACT_NS5_CONFIRMED_TRANSFER_SHA256,
                    ),
                    (
                        "checkpoint_block_hash_hex",
                        e::CONTACT_NS5_CHECKPOINT_BLOCK_HEX,
                    ),
                    (
                        "checkpoint_state_hash_hex",
                        e::CONTACT_NS5_CHECKPOINT_STATE_HEX,
                    ),
                ] {
                    ns3[key] = field.into();
                }
                ns3["run_ordinal"] = 16.into();
                ns3["checkpoint_height"] = e::CONTACT_NS5_CHECKPOINT_HEIGHT.into();
            }
            if ns6 {
                for (key, field) in [
                    ("schema", e::CLOCK_CONTACT_NS6_SCHEMA),
                    (
                        "time_owner_decision_sha256",
                        e::CONTACT_NS6_TIME_OWNER_SHA256,
                    ),
                    (
                        "predecessor_clock_sha256",
                        e::CONTACT_NS6_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_clock_sha256",
                        e::CONTACT_NS6_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_selection_sha256",
                        e::CONTACT_NS6_PREDECESSOR_SELECTION_SHA256,
                    ),
                    (
                        "failed_cleanup_sha256",
                        e::CONTACT_NS6_PREDECESSOR_CLEANUP_SHA256,
                    ),
                    (
                        "confirmed_transfer_sha256",
                        e::CONTACT_NS6_CONFIRMED_TRANSFER_SHA256,
                    ),
                    (
                        "checkpoint_block_hash_hex",
                        e::CONTACT_NS6_CHECKPOINT_BLOCK_HEX,
                    ),
                    (
                        "checkpoint_state_hash_hex",
                        e::CONTACT_NS6_CHECKPOINT_STATE_HEX,
                    ),
                ] {
                    ns3[key] = field.into();
                }
                ns3["run_ordinal"] = 17.into();
                ns3["checkpoint_height"] = e::CONTACT_NS6_CHECKPOINT_HEIGHT.into();
            }
            if ns7 {
                for (key, field) in [
                    ("schema", e::CLOCK_CONTACT_NS7_SCHEMA),
                    (
                        "time_owner_decision_sha256",
                        e::CONTACT_NS7_TIME_OWNER_SHA256,
                    ),
                    (
                        "predecessor_clock_sha256",
                        e::CONTACT_NS7_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_clock_sha256",
                        e::CONTACT_NS7_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_selection_sha256",
                        e::CONTACT_NS7_PREDECESSOR_SELECTION_SHA256,
                    ),
                    (
                        "failed_cleanup_sha256",
                        e::CONTACT_NS7_PREDECESSOR_CLEANUP_SHA256,
                    ),
                    (
                        "confirmed_transfer_sha256",
                        e::CONTACT_NS7_CONFIRMED_TRANSFER_SHA256,
                    ),
                    (
                        "checkpoint_block_hash_hex",
                        e::CONTACT_NS7_CHECKPOINT_BLOCK_HEX,
                    ),
                    (
                        "checkpoint_state_hash_hex",
                        e::CONTACT_NS7_CHECKPOINT_STATE_HEX,
                    ),
                ] {
                    ns3[key] = field.into();
                }
                ns3["run_ordinal"] = 18.into();
                ns3["checkpoint_height"] = e::CONTACT_NS7_CHECKPOINT_HEIGHT.into();
            }
            if ns8 {
                for (key, field) in [
                    ("schema", e::CLOCK_CONTACT_NS8_SCHEMA),
                    (
                        "time_owner_decision_sha256",
                        e::CONTACT_NS8_TIME_OWNER_SHA256,
                    ),
                    (
                        "predecessor_clock_sha256",
                        e::CONTACT_NS8_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_clock_sha256",
                        e::CONTACT_NS8_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_selection_sha256",
                        e::CONTACT_NS8_PREDECESSOR_SELECTION_SHA256,
                    ),
                    (
                        "failed_cleanup_sha256",
                        e::CONTACT_NS8_PREDECESSOR_CLEANUP_SHA256,
                    ),
                    (
                        "confirmed_transfer_sha256",
                        e::CONTACT_NS8_CONFIRMED_TRANSFER_SHA256,
                    ),
                    (
                        "checkpoint_block_hash_hex",
                        e::CONTACT_NS8_CHECKPOINT_BLOCK_HEX,
                    ),
                    (
                        "checkpoint_state_hash_hex",
                        e::CONTACT_NS8_CHECKPOINT_STATE_HEX,
                    ),
                ] {
                    ns3[key] = field.into();
                }
                ns3["run_ordinal"] = 19.into();
                ns3["checkpoint_height"] = e::CONTACT_NS8_CHECKPOINT_HEIGHT.into();
            }
            if ns8_r1 {
                for (key, field) in [
                    ("schema", e::CLOCK_CONTACT_NS8_R1_SCHEMA),
                    (
                        "time_owner_decision_sha256",
                        e::CONTACT_NS8_R1_TIME_OWNER_SHA256,
                    ),
                    (
                        "predecessor_clock_sha256",
                        e::CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_clock_sha256",
                        e::CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_selection_sha256",
                        e::CONTACT_NS8_R1_PREDECESSOR_SELECTION_SHA256,
                    ),
                    (
                        "failed_cleanup_sha256",
                        e::CONTACT_NS8_R1_PREDECESSOR_CLEANUP_SHA256,
                    ),
                    (
                        "confirmed_transfer_sha256",
                        e::CONTACT_NS8_R1_CONFIRMED_TRANSFER_SHA256,
                    ),
                    (
                        "checkpoint_block_hash_hex",
                        e::CONTACT_NS8_R1_CHECKPOINT_BLOCK_HEX,
                    ),
                    (
                        "checkpoint_state_hash_hex",
                        e::CONTACT_NS8_R1_CHECKPOINT_STATE_HEX,
                    ),
                ] {
                    ns3[key] = field.into();
                }
                ns3["run_ordinal"] = 20.into();
                ns3["checkpoint_height"] = e::CONTACT_NS8_R1_CHECKPOINT_HEIGHT.into();
            }
            if obs2 {
                for (key, field) in [
                    ("schema", e::CLOCK_CONTACT_OBS2_SCHEMA),
                    (
                        "time_owner_decision_sha256",
                        e::CONTACT_OBS2_TIME_OWNER_SHA256,
                    ),
                    (
                        "predecessor_clock_sha256",
                        e::CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_clock_sha256",
                        e::CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_selection_sha256",
                        e::CONTACT_OBS2_PREDECESSOR_SELECTION_SHA256,
                    ),
                    (
                        "failed_cleanup_sha256",
                        e::CONTACT_OBS2_PREDECESSOR_CLEANUP_SHA256,
                    ),
                    (
                        "confirmed_transfer_sha256",
                        e::CONTACT_OBS2_CONFIRMED_TRANSFER_SHA256,
                    ),
                    (
                        "checkpoint_block_hash_hex",
                        e::CONTACT_OBS2_CHECKPOINT_BLOCK_HEX,
                    ),
                    (
                        "checkpoint_state_hash_hex",
                        e::CONTACT_OBS2_CHECKPOINT_STATE_HEX,
                    ),
                ] {
                    ns3[key] = field.into();
                }
                ns3["run_ordinal"] = 21.into();
                ns3["checkpoint_height"] = e::CONTACT_OBS2_CHECKPOINT_HEIGHT.into();
            }
            if obs3 {
                for (key, field) in [
                    ("schema", e::CLOCK_CONTACT_OBS3_SCHEMA),
                    (
                        "time_owner_decision_sha256",
                        e::CONTACT_OBS3_TIME_OWNER_SHA256,
                    ),
                    (
                        "predecessor_clock_sha256",
                        e::CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_clock_sha256",
                        e::CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_selection_sha256",
                        e::CONTACT_OBS3_PREDECESSOR_SELECTION_SHA256,
                    ),
                    (
                        "failed_cleanup_sha256",
                        e::CONTACT_OBS3_PREDECESSOR_CLEANUP_SHA256,
                    ),
                    (
                        "confirmed_transfer_sha256",
                        e::CONTACT_OBS3_CONFIRMED_TRANSFER_SHA256,
                    ),
                    (
                        "checkpoint_block_hash_hex",
                        e::CONTACT_OBS3_CHECKPOINT_BLOCK_HEX,
                    ),
                    (
                        "checkpoint_state_hash_hex",
                        e::CONTACT_OBS3_CHECKPOINT_STATE_HEX,
                    ),
                ] {
                    ns3[key] = field.into();
                }
                ns3["run_ordinal"] = 22.into();
                ns3["checkpoint_height"] = e::CONTACT_OBS3_CHECKPOINT_HEIGHT.into();
            }
            if obs5 {
                for (key, field) in [
                    ("schema", e::CLOCK_CONTACT_OBS5_SCHEMA),
                    (
                        "time_owner_decision_sha256",
                        e::CONTACT_OBS5_TIME_OWNER_SHA256,
                    ),
                    (
                        "predecessor_clock_sha256",
                        e::CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_clock_sha256",
                        e::CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_selection_sha256",
                        e::CONTACT_OBS5_PREDECESSOR_SELECTION_SHA256,
                    ),
                    (
                        "failed_cleanup_sha256",
                        e::CONTACT_OBS5_PREDECESSOR_CLEANUP_SHA256,
                    ),
                    (
                        "confirmed_transfer_sha256",
                        e::CONTACT_OBS5_CONFIRMED_TRANSFER_SHA256,
                    ),
                    (
                        "checkpoint_block_hash_hex",
                        e::CONTACT_OBS5_CHECKPOINT_BLOCK_HEX,
                    ),
                    (
                        "checkpoint_state_hash_hex",
                        e::CONTACT_OBS5_CHECKPOINT_STATE_HEX,
                    ),
                ] {
                    ns3[key] = field.into();
                }
                ns3["run_ordinal"] = 23.into();
                ns3["checkpoint_height"] = e::CONTACT_OBS5_CHECKPOINT_HEIGHT.into();
            }
            if obs6 {
                for (key, field) in [
                    ("schema", e::CLOCK_CONTACT_OBS6_SCHEMA),
                    (
                        "time_owner_decision_sha256",
                        e::CONTACT_OBS6_TIME_OWNER_SHA256,
                    ),
                    (
                        "predecessor_clock_sha256",
                        e::CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_clock_sha256",
                        e::CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256,
                    ),
                    (
                        "failed_selection_sha256",
                        e::CONTACT_OBS6_PREDECESSOR_SELECTION_SHA256,
                    ),
                    (
                        "failed_cleanup_sha256",
                        e::CONTACT_OBS6_PREDECESSOR_CLEANUP_SHA256,
                    ),
                    (
                        "confirmed_transfer_sha256",
                        e::CONTACT_OBS6_CONFIRMED_TRANSFER_SHA256,
                    ),
                    (
                        "checkpoint_block_hash_hex",
                        e::CONTACT_OBS6_CHECKPOINT_BLOCK_HEX,
                    ),
                    (
                        "checkpoint_state_hash_hex",
                        e::CONTACT_OBS6_CHECKPOINT_STATE_HEX,
                    ),
                ] {
                    ns3[key] = field.into();
                }
                ns3["run_ordinal"] = 24.into();
                ns3["checkpoint_height"] = e::CONTACT_OBS6_CHECKPOINT_HEIGHT.into();
            }
            let raw = cec_core::cj::encode(&ns3).unwrap();
            let clock = permit.verify_live_clock(&raw, selection_id).unwrap();
            write(permit.permit_filename(), permit.canonical_bytes());
            write(&paths.selection, selection);
            write(&paths.clock, &raw);
            write(e::CONTACT_MASTER_FILE, &master);
            write(&paths.time_owner, &time_owner);
            check_operational_effect_clock(Some(&permit), Some(&clock), &root).unwrap();
            for (name, original) in [
                (paths.selection.as_str(), selection.as_slice()),
                (paths.clock.as_str(), raw.as_slice()),
                (e::CONTACT_MASTER_FILE, master.as_slice()),
                (paths.time_owner.as_str(), time_owner.as_slice()),
            ] {
                write(name, b"crossed immutable DATA");
                assert_eq!(
                    check_operational_effect_clock(Some(&permit), Some(&clock), &root),
                    Err(Error::Guarded)
                );
                write(name, original);
            }
            eprintln!(
                "S08_PUBLICATION_EFFECT_FIXTURE status=PASS ordinal={} scope=disposable_DATA_only",
                paths.ordinal
            );
        }
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn operational_tail_identity_joins_do_not_widen_the_default_bob_pair_guard() {
        use cec_core::pndr_swaps_s08_extension::{
            TAIL_ALICE_PAIR_ID_HEX, TAIL_CAROL_PAIR_ID_HEX, VerifiedOperationalExtension,
            approved_permit_bytes,
        };
        let extension =
            VerifiedOperationalExtension::verify(&approved_permit_bytes().unwrap()).unwrap();
        let alice: Id = hex::decode(TAIL_ALICE_PAIR_ID_HEX)
            .unwrap()
            .try_into()
            .unwrap();
        let carol: Id = hex::decode(TAIL_CAROL_PAIR_ID_HEX)
            .unwrap()
            .try_into()
            .unwrap();
        let context = extension.original_context();
        let mut original = [0u8; 160];
        for (slot, value) in original[..128].chunks_exact_mut(32).zip([
            context.network,
            context.config,
            context.profile,
            context.genesis,
        ]) {
            slot.copy_from_slice(&value);
        }
        // The core private checked type owns the full Original160 hash and
        // Alice/Carol whitelist. Here exercise the actual Authority join and
        // unchanged Bob path without storing any private Original160 fixture.
        for pair in [alice, carol] {
            check_operational_tail_identity(
                wire::Capacity::DposI5LocalV1,
                pair,
                &extension,
                pair,
                extension.identity(),
            )
            .unwrap();
            assert_eq!(
                check_operational_extension_binding(
                    wire::Capacity::DposI5LocalV1,
                    &original,
                    pair,
                    &extension
                ),
                Err(Error::Protocol)
            );
            assert_eq!(
                check_operational_tail_identity(
                    wire::Capacity::S28LocalV1,
                    pair,
                    &extension,
                    pair,
                    extension.identity()
                ),
                Err(Error::Protocol)
            );
        }
        assert_eq!(
            check_operational_tail_identity(
                wire::Capacity::DposI5LocalV1,
                alice,
                &extension,
                carol,
                extension.identity()
            ),
            Err(Error::Protocol)
        );
        assert_eq!(
            check_operational_tail_identity(
                wire::Capacity::DposI5LocalV1,
                extension.publication_pair_identity(),
                &extension,
                alice,
                extension.identity()
            ),
            Err(Error::Protocol)
        );
        let mut crossed_permit = extension.identity();
        crossed_permit[0] ^= 1;
        assert_eq!(
            check_operational_tail_identity(
                wire::Capacity::DposI5LocalV1,
                alice,
                &extension,
                alice,
                crossed_permit
            ),
            Err(Error::Protocol)
        );
    }
    #[test]
    fn operational_height_envelope_requires_exact_original_publication_context() {
        use cec_core::pndr_swaps_s08_extension::{
            VerifiedOperationalExtension, approved_permit_bytes,
        };
        let extension =
            VerifiedOperationalExtension::verify(&approved_permit_bytes().unwrap()).unwrap();
        let context = extension.original_context();
        let mut original = [0u8; 160];
        for (slot, value) in original[..128].chunks_exact_mut(32).zip([
            context.network,
            context.config,
            context.profile,
            context.genesis,
        ]) {
            slot.copy_from_slice(&value);
        }
        let pair = extension.publication_pair_identity();
        check_operational_extension_binding(
            wire::Capacity::DposI5LocalV1,
            &original,
            pair,
            &extension,
        )
        .unwrap();
        assert_eq!(extension.max_native_height(), 4608);
        assert_eq!(wire::Capacity::DposI5LocalV1.max_native_height(), 4096);
        assert_eq!(
            check_operational_extension_binding(
                wire::Capacity::S28LocalV1,
                &original,
                pair,
                &extension
            ),
            Err(Error::Protocol)
        );
        let mut crossed_pair = pair;
        crossed_pair[0] ^= 1;
        assert_eq!(
            check_operational_extension_binding(
                wire::Capacity::DposI5LocalV1,
                &original,
                crossed_pair,
                &extension
            ),
            Err(Error::Protocol)
        );
        for at in [0, 32, 64, 96] {
            let mut crossed = original;
            crossed[at] ^= 1;
            assert_eq!(
                check_operational_extension_binding(
                    wire::Capacity::DposI5LocalV1,
                    &crossed,
                    pair,
                    &extension
                ),
                Err(Error::Protocol)
            );
        }
    }
    #[test]
    fn reader_adoption_preserves_enrolled_marker_but_binds_prepared_epoch() {
        let pair = [17; 32];
        let enrolled = [23; 32];
        let reader = [29; 32];
        let epoch = MarkerEpoch {
            pair,
            generation: 2,
            session: [31; 32],
            verifier: enrolled,
            arrangement: None,
        };
        let floors = [Floor {
            revision: 0,
            cut: pair,
        }; 2];
        let old = encode_marker(epoch, floors);
        let reopened = decode_marker(&old).unwrap();
        assert!(reopened.epoch == epoch && reopened.epoch.verifier == enrolled);
        assert_eq!(encode_marker(reopened.epoch, reopened.floors), old);
        let ordinary = prepared_reader_epoch(&old, enrolled, None);
        assert_eq!(ordinary, wire::digest(&old));
        let adopted = prepared_reader_epoch(&old, reader, Some([37; 32]));
        assert_ne!(adopted, ordinary);
        assert_ne!(adopted, prepared_reader_epoch(&old, reader, Some([41; 32])));
        assert_ne!(
            adopted,
            prepared_reader_epoch(&old, [43; 32], Some([37; 32]))
        );
        assert_eq!(decode_marker(&old).unwrap().epoch.verifier, enrolled);
    }
    #[test]
    fn b06_virgin_requires_fresh_signed_original_state_without_pending_or_history() {
        use ed25519_dalek::{Signer, SigningKey};
        let keys = [
            SigningKey::from_bytes(&[31; 32]),
            SigningKey::from_bytes(&[32; 32]),
        ];
        let pair = Pair {
            capacity: wire::Capacity::DposI5LocalV1,
            original: [7; 160],
            domains: std::array::from_fn(|i| wire::Domain {
                service: [i as u8 + 1; 32],
                key: keys[i].verifying_key().to_bytes(),
                enrollment: [i as u8 + 3; 32],
            }),
        };
        let challenge = [9; 32];
        let pair_id = pair.identity().unwrap();
        let session = [11; 32];
        let fields = |domain| wire::SnapshotFields {
            pair: pair_id,
            challenge,
            generation: 1,
            session,
            head: [0; 32],
            publication: [0; 32],
            revision: 0,
            cut: pair_id,
            pending: [0; 32],
            ready: false,
            domain,
        };
        let sign = |fields: &wire::SnapshotFields| {
            let mut raw = fields.body().unwrap();
            raw.extend(
                keys[fields.domain as usize]
                    .sign(&wire::signature_message(&raw))
                    .to_bytes(),
            );
            raw
        };
        for domain in 0..=1 {
            let original = fields(domain);
            let raw = sign(&original);
            let snapshot = Snapshot::verify(&raw, &pair, challenge, domain).unwrap();
            assert!(b06_virgin_snapshot(&snapshot, pair_id, 1, session));
            assert!(Snapshot::verify(&raw, &pair, [10; 32], domain).is_err());
            assert!(Snapshot::verify(&raw, &pair, challenge, 1 - domain).is_err());
            for change in 0..7 {
                let mut changed = original.clone();
                match change {
                    0 => changed.pending = [13; 32],
                    1 => changed.publication = [14; 32],
                    2 => changed.head = [15; 32],
                    3 => changed.revision = 1,
                    4 => changed.cut = [16; 32],
                    5 => changed.generation = 2,
                    _ => changed.session = [17; 32],
                }
                let checked = Snapshot::verify(&sign(&changed), &pair, challenge, domain).unwrap();
                assert!(
                    !b06_virgin_snapshot(&checked, pair_id, 1, session),
                    "{change}"
                );
            }
        }
    }

    #[test]
    fn unavailable_never_masks_a_peer_observation_refusal() {
        let mut unavailable = None;
        retain_observation_failure(&mut unavailable, Error::Unavailable);
        retain_observation_failure(&mut unavailable, Error::Unavailable);
        assert_eq!(unavailable, Some(Error::Unavailable));
        for hard in [
            Error::Guarded,
            Error::Stale,
            Error::Fork,
            Error::Protocol,
            Error::Permissions,
            Error::Io,
            Error::UnknownDecision,
            Error::Historical,
        ] {
            for errors in [[Error::Unavailable, hard], [hard, Error::Unavailable]] {
                let mut refusal = None;
                for error in errors {
                    retain_observation_failure(&mut refusal, error);
                }
                assert_eq!(refusal, Some(hard));
            }
        }
        let mut first_hard = Some(Error::Protocol);
        retain_observation_failure(&mut first_hard, Error::Fork);
        assert_eq!(first_hard, Some(Error::Protocol));
    }

    #[test]
    fn history_recovery_accepts_only_exact_successor_fence_parent() {
        let candidate = NativeBinding {
            parent: [10; 32],
            head: [11; 32],
            private_manifest: [12; 32],
            public_record: [13; 32],
            command: [14; 32],
            command_kind: 2,
            archive_digest: [15; 32],
            archive_length: 100,
        };
        let mut parent = candidate.clone();
        parent.head = candidate.parent;
        parent.parent = candidate.parent;
        let mut statement = Statement {
            capacity: wire::Capacity::S28LocalV1,
            pair: [1; 32],
            request: [2; 32],
            kind: wire::FENCE,
            generation: 1,
            session: [21; 32],
            native: parent,
            closure: [0, 1].map(|_| wire::Closure {
                root: [0; 140],
                members: Vec::new(),
                sets: Vec::new(),
            }),
            intents: [[0; 140]; 2],
            expected: [[0; 112]; 2],
            next_session: [22; 32],
            next_grants: [[0; 32]; 2],
        };
        assert!(history_recovery_binding(
            &statement,
            &candidate,
            candidate.parent,
            2,
            [22; 32]
        ));
        assert!(!history_recovery_binding(
            &statement,
            &candidate,
            candidate.parent,
            1,
            [22; 32]
        ));
        assert!(!history_recovery_binding(
            &statement,
            &candidate,
            candidate.parent,
            2,
            [23; 32]
        ));
        statement.native.parent = [9; 32];
        assert!(!history_recovery_binding(
            &statement,
            &candidate,
            candidate.parent,
            2,
            [22; 32]
        ));
        statement.native = candidate.clone();
        assert!(!history_recovery_binding(
            &statement,
            &candidate,
            candidate.head,
            2,
            [22; 32]
        ));
        statement.kind = wire::PUBLISH;
        assert!(history_recovery_binding(
            &statement,
            &candidate,
            candidate.head,
            2,
            [22; 32]
        ));
        statement.native.archive_digest = [99; 32];
        assert!(!history_recovery_binding(
            &statement,
            &candidate,
            candidate.head,
            2,
            [22; 32]
        ));
    }
    #[test]
    fn diagnostic_one_failure_keeps_exact_stage_error_and_source() {
        let mut d = Diagnostics::default();
        d.record(FailureStage::Current, [3; 32], None, Error::Stale);
        let r = d.since(0).unwrap().unwrap();
        assert!(
            r.sequence() == 1
                && r.stage() == FailureStage::Current
                && r.error() == Error::Stale
                && r.head() == [3; 32]
                && r.candidate().is_none()
        );
        assert!(d.since(1).unwrap().is_none());
    }
    #[test]
    fn diagnostic_multiple_failures_refuse_ambiguous_attribution() {
        let mut d = Diagnostics::default();
        d.record(FailureStage::Current, [3; 32], None, Error::Stale);
        d.record(FailureStage::Activate, [5; 32], None, Error::Unavailable);
        assert!(matches!(d.since(0), Err(Error::Guarded)));
    }
    #[test]
    fn diagnostic_overflow_disables_receipt_without_operation_authority() {
        let mut d = Diagnostics {
            sequence: u64::MAX,
            disabled: false,
            failure: None,
        };
        d.record(FailureStage::Publish, [7; 32], None, Error::UnknownDecision);
        assert!(d.disabled && d.failure.is_none());
        assert!(matches!(d.since(u64::MAX), Err(Error::Guarded)));
    }

    #[test]
    fn enrolled_marker_preserves_pair_anchored_genesis_and_retained_floor() {
        let pair = [17; 32];
        let mut marker = ENROLLED.to_vec();
        marker.extend(pair);
        marker.extend(1u64.to_be_bytes());
        marker.extend([29; 32]);
        for floor in [
            Floor {
                revision: 0,
                cut: pair,
            },
            Floor {
                revision: 7,
                cut: [31; 32],
            },
        ] {
            marker.extend(floor.revision.to_be_bytes());
            marker.extend(floor.cut);
        }
        marker.extend([37; 32]);
        let (_, _, _, retained, _) = decode_enrolled(&marker).expect("valid retained marker");
        assert_eq!(retained[0].cut, pair);
        assert_eq!(retained[1].revision, 7);
        // Reopening cannot reinterpret the uninitialized zero value, or a
        // different enrollment's initial cut, as the independent chain anchor.
        let at = ENROLLED.len() + 80;
        marker[at..at + 32].fill(0);
        assert!(matches!(decode_enrolled(&marker), Err(Error::Protocol)));
        marker[at..at + 32].fill(43);
        assert!(matches!(decode_enrolled(&marker), Err(Error::Protocol)));
    }
    #[test]
    fn s13_marker_roundtrip_preserves_arrangement_and_separate_writer_epoch() {
        let epoch = MarkerEpoch {
            pair: [17; 32],
            generation: 9,
            session: [19; 32],
            verifier: [23; 32],
            arrangement: Some(ArrangementStamp {
                enrollment: [29; 32],
                arrangement: [31; 32],
                generation: 2,
            }),
        };
        let floors = [
            Floor {
                revision: 0,
                cut: epoch.pair,
            },
            Floor {
                revision: 7,
                cut: [37; 32],
            },
        ];
        let bytes = encode_marker(epoch, floors);
        let decoded = decode_marker(&bytes).unwrap();
        assert!(decoded.epoch == epoch && decoded.floors == floors);
        // An S12 caller cannot interpret this opt-in enrollment as its own.
        assert!(matches!(decode_enrolled(&bytes), Err(Error::Guarded)));
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(matches!(decode_marker(&extra), Err(Error::Protocol)));
        assert!(decode_marker(&bytes[..bytes.len() - 1]).is_err());
    }
    #[test]
    fn s13_marker_rejects_missing_identity_and_unqualified_replacement_horizon() {
        let mut epoch = MarkerEpoch {
            pair: [17; 32],
            generation: 9,
            session: [19; 32],
            verifier: [23; 32],
            arrangement: Some(ArrangementStamp {
                enrollment: [29; 32],
                arrangement: [31; 32],
                generation: 3,
            }),
        };
        let floors = [Floor {
            revision: 0,
            cut: epoch.pair,
        }; 2];
        assert!(decode_marker(&encode_marker(epoch, floors)).is_err());
        epoch.arrangement.as_mut().unwrap().generation = 0;
        epoch.arrangement.as_mut().unwrap().enrollment = [0; 32];
        assert!(decode_marker(&encode_marker(epoch, floors)).is_err());
    }
}
