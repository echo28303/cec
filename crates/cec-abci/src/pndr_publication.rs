//! Explicit opt-in shared publication authority. Provider statements authenticate
//! recovery/publication decisions, never native financial validity or history.
use cec_core::pndr_publication::{
    self as wire, Committed, Id, NativeBinding, Pair, Record, Snapshot, Statement,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

const NOFOLLOW: i32 = 0x20000;
pub(crate) const MARKER: &str = "pndr-publication-v1";
const GUARDED: &[u8] = b"PNDR-NATIVE-GUARDED-v1\n";
const ENROLLED: &[u8] = b"PNDR-NATIVE-ENROLLED-v1\n";
const MAX_RECORDS: usize = wire::MAX_TRANSACTIONS * 3;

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
    fn observe(&self, challenge: Id, floors: [Floor; 2]) -> [Result<Observation>; 2];
    fn current_publication(&self) -> Result<Publication>;
    fn publish(
        &self,
        candidate: &NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
    ) -> Result<Publication>;
    /// Optional owned crash/pause instrumentation at the actual native boundary.
    /// It supplies no publication authority and cannot replace verification.
    fn before_materialize(&self, _candidate: &NativeBinding) -> Result<()> {
        Ok(())
    }
}
struct State {
    floors: [Floor; 2],
    marker: Option<(PathBuf, u64, Id)>,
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
pub struct Authority {
    pair: Pair,
    generation: u64,
    session: Id,
    transport: Arc<dyn Transport>,
    verifier: Arc<crate::pndr_archive::Verifier>,
    state: Mutex<State>,
    diagnostics: Mutex<Diagnostics>,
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
        })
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
        let (pair, generation, session, _, verifier) = decode_enrolled(&raw)?;
        if pair != self.pair_identity()?
            || generation != self.generation
            || session != self.session
            || verifier != self.verifier.binary_identity()
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    pub(crate) fn check_native_context(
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
        let s = Statement::parse(&p.statement).map_err(|_| Error::Protocol)?;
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
    fn observe(&self, head: Id) -> Result<Id> {
        let mut state = self.state.lock().map_err(|_| Error::Guarded)?;
        if let Some((path, retained_generation, retained_session)) = &state.marker {
            let raw = read_marker(path)?.ok_or(Error::Guarded)?;
            let (pair, generation, session, floors, verifier) = decode_enrolled(&raw)?;
            if pair != self.pair_identity()?
                || generation != *retained_generation
                || session != *retained_session
                || verifier != self.verifier.binary_identity()
            {
                return Err(Error::Stale);
            }
            for (known, retained) in state.floors.iter().zip(floors) {
                if retained.revision < known.revision
                    || (retained.revision == known.revision && retained.cut != known.cut)
                {
                    return Err(Error::Fork);
                }
            }
            state.floors = floors;
        }
        let mut challenge = [0u8; 32];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut challenge))
            .map_err(|_| Error::Io)?;
        if challenge == [0; 32] {
            return Err(Error::Io);
        }
        let observations = self.transport.observe(challenge, state.floors);
        let mut publication = None;
        let mut floors = state.floors;
        let mut refusal = None;
        for (i, observed) in observations.into_iter().enumerate() {
            let checked = (|| -> Result<Snapshot> {
                let o = observed?;
                if o.suffix.len() > MAX_RECORDS {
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
            let snapshot = match checked {
                Ok(s) => s,
                Err(e) => {
                    refusal.get_or_insert(e);
                    continue;
                }
            };
            let f = snapshot.fields();
            // Each verified contiguous higher cut is retained even if another
            // provider is absent or this snapshot cannot authorize writing.
            if !f.ready || f.pending != [0; 32] {
                refusal.get_or_insert(Error::Guarded);
            }
            if f.generation != self.generation || f.session != self.session || f.head != head {
                refusal.get_or_insert(Error::Stale);
            }
            if publication.is_some_and(|p| p != f.publication) || f.publication == [0; 32] {
                refusal.get_or_insert(Error::Guarded);
            }
            publication = Some(f.publication);
        }
        if let Some((path, retained_generation, retained_session)) = &state.marker {
            // An attach may be checking a newer epoch while its old retained
            // marker is only a floor persistence target. Preserve that marker's
            // epoch until the complete current certificate has been verified.
            let raw = read_marker(path)?.ok_or(Error::Guarded)?;
            let (pair, generation, session, _, verifier) = decode_enrolled(&raw)?;
            if pair != self.pair_identity()?
                || generation != *retained_generation
                || session != *retained_session
                || verifier != self.verifier.binary_identity()
            {
                return Err(Error::Stale);
            }
            let mut bytes = self.marker_bytes(floors)?;
            let offset = ENROLLED.len() + 32;
            bytes[offset..offset + 8].copy_from_slice(&generation.to_be_bytes());
            bytes[offset + 8..offset + 40].copy_from_slice(&session);
            replace_marker(path, &bytes)?;
        }
        state.floors = floors;
        if let Some(error) = refusal {
            return Err(error);
        }
        publication.ok_or(Error::Guarded)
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
        let result = (|| {
            archive.validate(
                candidate,
                &self.pair.original,
                self.verifier.binary_identity(),
            )?;
            let committed = self.verified(self.transport.publish(
                candidate,
                archive.descriptor(),
                archive.bytes(),
            )?)?;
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
            match self.observe(candidate.head) {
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
        self.verifier.verify(
            self.pair.original,
            binding,
            head,
            source_head,
            source_private,
            identity,
            archive,
        )
    }
    pub(crate) fn before_materialize(&self, candidate: &NativeBinding) -> Result<()> {
        let result = self.transport.before_materialize(candidate);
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
        let s = committed.statement();
        let result = (|| {
            if s.pair != self.pair_identity()? || s.kind != wire::PUBLISH || s.native != *candidate
            {
                return Err(Error::Protocol);
            }
            self.verify_epoch(s)?;
            match self.observe(s.native.head) {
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
        let mut out = ENROLLED.to_vec();
        out.extend(self.pair_identity()?);
        out.extend(self.generation.to_be_bytes());
        out.extend(self.session);
        for floor in floors {
            out.extend(floor.revision.to_be_bytes());
            out.extend(floor.cut);
        }
        out.extend(self.verifier.binary_identity());
        Ok(out)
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
        let path = keyring.join(MARKER);
        let old = read_marker(&path)?;
        if !allow_enroll {
            let (pair, generation, session, _, verifier) =
                decode_enrolled(old.as_deref().ok_or(Error::Guarded)?)?;
            if pair != self.pair_identity()?
                || generation != self.generation
                || session != self.session
                || verifier != self.verifier.binary_identity()
            {
                return Err(Error::Stale);
            }
        } else if let Some(bytes) = &old {
            if bytes != GUARDED {
                let (pair, generation, session, _, verifier) = decode_enrolled(bytes)?;
                if pair != self.pair_identity()?
                    || generation > self.generation
                    || (generation == self.generation && session != self.session)
                    || verifier != self.verifier.binary_identity()
                {
                    return Err(Error::Stale);
                }
            }
        }
        // An existing independent floor constrains the challenge BEFORE any
        // authority is accepted or the marker is replaced on reopen/takeover.
        if let Some(bytes) = old.as_deref().filter(|b| *b != GUARDED) {
            let (_, retained_generation, retained_session, retained, _) = decode_enrolled(bytes)?;
            let mut state = self.state.lock().map_err(|_| Error::Guarded)?;
            for (known, floor) in state.floors.iter_mut().zip(retained) {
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
            state.marker = Some((path.clone(), retained_generation, retained_session));
        }
        self.verify_existing(head)?;
        let mut state = self.state.lock().map_err(|_| Error::Guarded)?;
        let bytes = self.marker_bytes(state.floors)?;
        if old.is_some() {
            replace_marker(&path, &bytes)?;
        } else {
            create_marker(&path, &bytes)?;
        }
        state.marker = Some((path, self.generation, self.session));
        Ok(())
    }
}
pub(crate) fn marker_present(keyring: &Path) -> Result<bool> {
    Ok(read_marker(&keyring.join(MARKER))?.is_some())
}
pub(crate) fn initialize_guard(keyring: &Path) -> Result<()> {
    create_marker(&keyring.join(MARKER), GUARDED)
}
pub(crate) fn validate_guarded_marker(keyring: &Path) -> Result<()> {
    let raw = read_marker(&keyring.join(MARKER))?.ok_or(Error::Guarded)?;
    if raw != GUARDED {
        decode_enrolled(&raw)?;
    }
    Ok(())
}
fn decode_enrolled(raw: &[u8]) -> Result<(Id, u64, Id, [Floor; 2], Id)> {
    let raw = raw.strip_prefix(ENROLLED).ok_or(Error::Guarded)?;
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
    Ok((pair, generation, session, floors, verifier))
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
}
