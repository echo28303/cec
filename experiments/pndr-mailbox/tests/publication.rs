//! Provider component tests: real signatures, retained opaque object bytes,
//! funded protection and durable publication; no native payment claim.
#[allow(dead_code)]
#[path = "../src/lib.rs"]
mod mailbox;
use mailbox::{
    Error, Metrics, admission as a, catalog as c, protocol as p, publication as v,
    store::{Limits, Store, journal as j},
};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
// Shared source-included wire modules use these crate-root aliases.
use mailbox::{
    Node, Result, Stage, admission, catalog, journal, laboratory, metric, migration,
    migration_client, pndr_publication, pndr_s28_capacity, pndr_s28_grant, private_read,
    private_root, protocol, publication, read_deadline, store, write_deadline,
};
use v::wire as w;
type R<T = ()> = mailbox::Result<T>;
const ZERO: [u8; 32] = [0; 32];
const ORIGIN: u64 = 100;
// The exact current policy requires each new protection to cover its3600s
// drain allowance. Expiry/renewal cases advance the clock around that bound.
const HOLD_UNTIL: u64 = ORIGIN + w::S28Local::COMPLETION_SECONDS;
const RENEWED_UNTIL: u64 = HOLD_UNTIL + w::S28Local::COMPLETION_SECONDS + 1;
fn need(v: bool) -> R {
    if v { Ok(()) } else { Err(Error::Invalid) }
}
fn random() -> R<p::Id> {
    let mut v = [0; 32];
    getrandom::fill(&mut v).map_err(|_| Error::StorageUnavailable)?;
    Ok(v)
}
fn wire<T>(v: w::Result<T>) -> R<T> {
    v.map_err(|_| Error::Invalid)
}
struct Clock(AtomicU64);
impl a::Clock for Clock {
    fn seconds(&self) -> R<u64> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}
fn request10(
    s: &Store,
    m: &Metrics,
    op: u8,
    cap: &a::Permission,
    q: p::Id,
    body: &[u8],
) -> R<Vec<u8>> {
    let raw = a::request(op, cap, q, body)?;
    let h = a::Header10::parse(raw.len() - 4, &raw[4..4 + a::HEADER], &s.pin(), m)?;
    s.handle10(&h, &raw[4 + a::HEADER..])
}
fn request_publication(
    s: &Store,
    m: &Metrics,
    op: u8,
    cap: &j::Capability12,
    q: p::Id,
    body: &[u8],
) -> R<Vec<u8>> {
    let capacity = s.publication_capacity()?;
    let raw = v::request_for_capacity(op, cap, q, body, capacity)?;
    let h = v::Header::parse_for_capacity(
        raw.len() - 4,
        &raw[4..4 + v::HEADER],
        &s.pin(),
        m,
        capacity,
    )?;
    s.handle_publication(&h, &raw[4 + v::HEADER..])
}
fn association(a: &a::Association) -> R<[u8; 140]> {
    let mut v = Vec::new();
    a.encode(&mut v);
    v.try_into().map_err(|_| Error::Invalid)
}
struct Domain {
    root: PathBuf,
    store: Option<Store>,
    e: j::Enrollment,
    credentials: j::Credentials,
    permissions: Vec<a::Permission>,
    members: Vec<a::Association>,
    protection: a::Protected,
    reference: [u8; 64],
}
struct Fixture {
    d: [Domain; 2],
    pair: w::Pair,
    clock: Arc<Clock>,
    m: Arc<Metrics>,
}
impl Fixture {
    fn new(label: &str) -> R<Self> {
        Self::for_capacity(label, w::Capacity::S28LocalV1)
    }
    fn for_capacity(label: &str, capacity: w::Capacity) -> R<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let parent = std::env::temp_dir().join(format!(
            "pndr-current-publication-{}-{}",
            std::process::id(),
            hex_id(&random()?)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&parent)
            .map_err(|_| Error::StorageUnavailable)?;
        let m = Arc::new(Metrics::default());
        let clock = Arc::new(Clock(AtomicU64::new(ORIGIN)));
        let network = random()?;
        let session = random()?;
        let d = [
            Self::domain(
                &parent.join(format!("pub-{label}-a")),
                network,
                session,
                m.clone(),
                clock.clone(),
                capacity,
            )?,
            Self::domain(
                &parent.join(format!("pub-{label}-b")),
                network,
                session,
                m.clone(),
                clock.clone(),
                capacity,
            )?,
        ];
        let mut original = [0; 160];
        original[..32].copy_from_slice(&network);
        for chunk in original[32..].chunks_exact_mut(32) {
            chunk.copy_from_slice(&random()?);
        }
        let pair = w::Pair {
            capacity,
            original,
            domains: std::array::from_fn(|i| w::Domain {
                service: *d[i].e.pin.service(),
                key: *d[i].e.pin.public_key(),
                enrollment: d[i].e.identity(&m),
            }),
        };
        let f = Self { d, pair, clock, m };
        for i in 0..2 {
            f.s(i)?.enroll_publication(&f.pair, i as u8, ZERO)?;
        }
        Ok(f)
    }
    fn domain(
        root: &Path,
        network: p::Id,
        session: p::Id,
        m: Arc<Metrics>,
        clock: Arc<Clock>,
        capacity: w::Capacity,
    ) -> R<Domain> {
        let namespace = random()?;
        let stage = random()?;
        let protected_request = random()?;
        let grants = [1, 2]
            .into_iter()
            .map(|right| {
                Ok(p::Grant {
                    capacity,
                    namespace,
                    id: if right == 1 { stage } else { random()? },
                    right,
                    max_object: capacity.max_object() as u32,
                    max_bytes: w::S28Local::NAMESPACE_BYTES,
                    max_objects: w::S28Local::NAMESPACE_OBJECTS,
                    generation: 1,
                })
            })
            .collect::<R<Vec<_>>>()?;
        // Both local capacities share the S28 namespace/funding envelope; I5
        // changes the native-history horizon. Select the exact signed policy
        // before provisioning, rather than mutating an enrolled capacity.
        let policy = match capacity {
            w::Capacity::S28LocalV1 => a::Policy::s28_local(random()?, random()?, ORIGIN)?,
            w::Capacity::DposI5LocalV1 => a::Policy::dpos_i5_local(random()?, random()?, ORIGIN)?,
        };
        let fields = (1..=3)
            .map(|right| {
                Ok(a::PermissionFields {
                    namespace,
                    grant: if right == 1 { stage } else { random()? },
                    account: policy.account,
                    policy: policy.id,
                    stage,
                    set_request: if right == 3 { protected_request } else { ZERO },
                    generation: 1,
                    right,
                })
            })
            .collect::<R<Vec<_>>>()?;
        let discover = c::DiscoverFields::new(namespace, random()?, random()?, 1, 2)?;
        let reserved = c::reserved_metadata(&policy)?;
        let lane_id = random()?;
        let lane = j::LaneFields {
            lane: lane_id,
            config: capacity.config_binding(namespace, policy.account, policy.id, lane_id),
            writer_generation: 1,
            writer_session: session,
            writer_grant: random()?,
            read_grant: random()?,
            recovery_grant: random()?,
        };
        let (funded, e, credentials) = Store::provision_journal_service(
            root,
            network,
            namespace,
            Limits {
                objects: w::S28Local::NAMESPACE_OBJECTS,
                bytes: w::S28Local::NAMESPACE_BYTES,
            },
            grants,
            policy.clone(),
            fields,
            discover,
            reserved,
            lane,
            Some(&random()?),
            m.clone(),
        )?;
        let store = Store::open_with_clock(root, m.clone(), clock)?;
        let stage = &funded.permissions[0];
        let sponsor = &funded.permissions[1];
        let mut members = Vec::new();
        for _ in 0..2 {
            let q = random()?;
            let bytes = random()?.into_iter().chain([91; 9]).collect::<Vec<_>>();
            let length = bytes.len() as u32;
            let digest = p::hash(&bytes, &m);
            let ticket = a::Ticket::verify(
                &request10(
                    &store,
                    &m,
                    1,
                    stage,
                    q,
                    &a::reserve_body(q, length, digest, 140),
                )?,
                &e.pin,
                &a::TicketFields {
                    namespace,
                    account: e.account,
                    policy: e.policy,
                    stage: stage.fields().grant,
                    request: q,
                    object: q,
                    digest,
                    generation: 1,
                    length,
                    admitted_at: ORIGIN,
                    expires: 140,
                },
                &m,
            )?;
            let mut body = ticket.bytes().to_vec();
            body.extend(&bytes);
            let receipt = p::Receipt::verify(
                &request10(&store, &m, 2, stage, q, &body)?,
                &e.pin,
                &namespace,
                &q,
                &m,
            )?;
            receipt.verify_bytes(&bytes, &m)?;
            members.push(a::Association::from_receipt(&receipt));
        }
        members.sort_by_key(|a| a.object);
        let protection = Self::protect(
            &store,
            &m,
            &e,
            sponsor,
            protected_request,
            &members,
            ORIGIN,
            HOLD_UNTIL,
        )?;
        let mut reference = [0; 64];
        reference[..32].copy_from_slice(&sponsor.fields().grant);
        reference[32..].copy_from_slice(&protected_request);
        Ok(Domain {
            root: root.to_path_buf(),
            store: Some(store),
            e,
            credentials,
            permissions: funded.permissions,
            members,
            protection,
            reference,
        })
    }
    fn protect(
        store: &Store,
        m: &Metrics,
        e: &j::Enrollment,
        sponsor: &a::Permission,
        q: p::Id,
        members: &[a::Association],
        now: u64,
        until: u64,
    ) -> R<a::Protected> {
        let units = a::set_units(members)?;
        a::Protected::verify(
            &request10(store, m, 3, sponsor, q, &a::protect_body(until, members)?)?,
            &e.pin,
            &a::ProtectedFields {
                namespace: e.namespace,
                account: e.account,
                policy: e.policy,
                original_grant: sponsor.fields().grant,
                original_request: q,
                operation_grant: sponsor.fields().grant,
                operation_request: q,
                previous: ZERO,
                generation: 1,
                admitted_at: now,
                recorded_at: now,
                until,
                charge: a::cost(units, now, until)?,
                units,
                step: 0,
                members: members.to_vec(),
            },
            m,
        )
    }
    fn s(&self, i: usize) -> R<&Store> {
        self.d[i].store.as_ref().ok_or(Error::Invalid)
    }
    fn snapshot(&self, i: usize) -> R<w::SnapshotFields> {
        let challenge = random()?;
        let o = self.s(i)?.publication_observe(
            &self.d[i].credentials.read,
            challenge,
            0,
            wire(self.pair.identity())?,
        )?;
        let snap = wire(w::Snapshot::verify(
            &o.snapshot,
            &self.pair,
            challenge,
            i as u8,
        ))?;
        Ok(snap.fields().clone())
    }
    fn statement(&self, kind: u8) -> R<w::Statement> {
        let current = self.snapshot(0)?;
        let closure = [
            w::Closure {
                root: association(&self.d[0].members[0])?,
                members: self.d[0]
                    .members
                    .iter()
                    .map(association)
                    .collect::<R<Vec<_>>>()?,
                sets: vec![self.d[0].reference],
            },
            w::Closure {
                root: association(&self.d[1].members[0])?,
                members: self.d[1]
                    .members
                    .iter()
                    .map(association)
                    .collect::<R<Vec<_>>>()?,
                sets: vec![self.d[1].reference],
            },
        ];
        let mut expected = [[0; 112]; 2];
        if kind == w::FENCE {
            for (i, d) in self.d.iter().enumerate() {
                let e = d.e.initial(&self.m);
                let mut bytes = e.revision.to_be_bytes().to_vec();
                bytes.extend(e.cut);
                bytes.extend(e.selected);
                bytes.extend(e.generation.to_be_bytes());
                bytes.extend(e.session);
                expected[i] = bytes.try_into().map_err(|_| Error::Invalid)?;
            }
        }
        let s = w::Statement {
            capacity: self.pair.capacity,
            pair: wire(self.pair.identity())?,
            request: random()?,
            kind,
            generation: current.generation,
            session: current.session,
            native: w::NativeBinding {
                parent: current.head,
                head: if kind == w::FENCE {
                    current.head
                } else {
                    random()?
                },
                private_manifest: random()?,
                public_record: random()?,
                command: random()?,
                command_kind: 1,
                archive_digest: self.d[0].members[0].digest,
                archive_length: self.d[0].members[0].length as u64,
            },
            intents: [
                association(self.d[0].members.last().ok_or(Error::Invalid)?)?,
                association(self.d[1].members.last().ok_or(Error::Invalid)?)?,
            ],
            closure,
            expected,
            next_session: if kind == w::FENCE { random()? } else { ZERO },
            next_grants: if kind == w::FENCE {
                [random()?, random()?]
            } else {
                [ZERO; 2]
            },
        };
        wire(s.encode())?;
        Ok(s)
    }
    fn cap(&self, i: usize, s: &w::Statement) -> &j::Capability12 {
        if s.kind == w::FENCE {
            &self.d[i].credentials.recovery
        } else {
            &self.d[i].credentials.writer
        }
    }
    fn prepare(&self, s: &w::Statement) -> R<[w::Record; 2]> {
        let a = self.s(0)?.publication_prepare(self.cap(0, s), s, None)?;
        let b = self
            .s(1)?
            .publication_prepare(self.cap(1, s), s, Some(&a))?;
        Ok([a, b])
    }
    fn commit(&self, s: &w::Statement) -> R<w::Committed> {
        let p = self.prepare(s)?;
        let id = wire(s.identity())?;
        let c = self
            .s(0)?
            .publication_decide(self.cap(0, s), id, Some(&p[1]), true)?;
        let r = self
            .s(1)?
            .publication_resolve(&self.d[1].credentials.recovery, s, &p[0], &c)?;
        let z = self
            .s(0)?
            .publication_settle(&self.d[0].credentials.recovery, id, &r)?;
        wire(w::Committed::verify(
            &self.pair,
            s.clone(),
            [p[0].bytes(), p[1].bytes(), c.bytes(), r.bytes(), z.bytes()],
        ))
    }
    fn bootstrap(&self) -> R<w::Committed> {
        let s = self.statement(w::PUBLISH)?;
        self.commit(&s)
    }
    fn reopen(&mut self) -> R {
        for d in &mut self.d {
            drop(d.store.take());
            d.store = Some(Store::open_with_clock(
                &d.root,
                self.m.clone(),
                self.clock.clone(),
            )?);
        }
        Ok(())
    }
    fn fresh_protection(&mut self) -> R {
        let now = self.clock.0.load(Ordering::SeqCst);
        for i in 0..2 {
            let q = random()?;
            let p = Self::protect(
                self.s(i)?,
                &self.m,
                &self.d[i].e,
                &self.d[i].permissions[1],
                q,
                &self.d[i].members,
                now,
                RENEWED_UNTIL,
            )?;
            let grant = self.d[i].permissions[1].fields().grant;
            self.d[i].reference[..32].copy_from_slice(&grant);
            self.d[i].reference[32..].copy_from_slice(&q);
            self.d[i].protection = p;
        }
        Ok(())
    }
}

fn hex_id(id: &[u8; 32]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let parent = self.d[0].root.parent().map(Path::to_owned);
        for domain in &mut self.d {
            drop(domain.store.take());
        }
        if let Some(parent) = parent {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
}

#[test]
fn publication_abort_before_b_prepare_is_terminal() -> R {
    let f = Fixture::new("abort")?;
    let initial = f.bootstrap()?;
    let s = f.statement(w::PUBLISH)?;
    let a = f.s(0)?.publication_prepare(f.cap(0, &s), &s, None)?;
    let id = wire(s.identity())?;
    let aborted = f
        .s(0)?
        .publication_decide(&f.d[0].credentials.recovery, id, None, false)?;
    need(aborted.fields().peer_record == a.identity())?;
    let b = f
        .s(1)?
        .publication_resolve(&f.d[1].credentials.recovery, &s, &a, &aborted)?;
    f.s(0)?
        .publication_settle(&f.d[0].credentials.recovery, id, &b)?;
    need(matches!(
        f.s(1)?.publication_prepare(f.cap(1, &s), &s, Some(&a)),
        Err(Error::ImmutableConflict)
    ))?;
    need(
        f.snapshot(0)?.publication == wire(initial.statement().identity())?
            && f.snapshot(1)?.publication == wire(initial.statement().identity())?,
    )?;
    let fence = f.statement(w::FENCE)?;
    f.commit(&fence)?;
    need(matches!(
        f.s(0)?
            .publication_decide(&f.d[0].credentials.writer, id, None, true),
        Err(Error::Stale)
    ))?;
    need(matches!(
        f.s(1)?
            .publication_prepare(&f.d[1].credentials.writer, &s, Some(&a)),
        Err(Error::Stale)
    ))
}
/// Actual provider transport over a disposable funded original pair. A valid
/// current-WRITER success distinguishes a later FENCE refusal from codec denial.
#[test]
fn dpos_current_writer_probe_authenticates_before_and_refuses_after_fence() -> R {
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
        sync::atomic::AtomicBool,
        thread,
        time::Duration,
    };
    fn exchange(socket: &Path, raw: &[u8]) -> R<Vec<u8>> {
        let pinned = mailbox::local_socket::PinnedSocketPath::new(socket)
            .map_err(|_| Error::StorageUnavailable)?;
        let mut stream =
            UnixStream::connect(pinned.kernel_path()).map_err(|_| Error::StorageUnavailable)?;
        pinned
            .check_current()
            .map_err(|_| Error::StorageUnavailable)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| Error::StorageUnavailable)?;
        stream
            .write_all(raw)
            .map_err(|_| Error::StorageUnavailable)?;
        stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(|_| Error::StorageUnavailable)?;
        let mut bytes = Vec::new();
        stream
            .take(4096)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::StorageUnavailable)?;
        Ok(bytes)
    }
    fn probe(f: &mut Fixture, current: bool, original: &w::Committed) -> R {
        drop(f.d[0].store.take());
        let socket = f.d[0].root.join("m.sock");
        let node = Node::open_with_clock(&f.d[0].root, f.m.clone(), f.clock.clone())?;
        let store = node.test_store();
        let stop = Arc::new(AtomicBool::new(false));
        let child_stop = stop.clone();
        let child = thread::spawn(move || node.serve(child_stop));
        let result = (|| {
            let capacity = f.pair.capacity;
            let query = random()?;
            let request = v::request_for_capacity(
                v::CURRENT_WRITER_AUTHORITY,
                &f.d[0].credentials.writer,
                query,
                &[],
                capacity,
            )?;
            need(request.len() == v::HEADER + 4)?;
            need(
                v::request_for_capacity(
                    v::CURRENT_WRITER_AUTHORITY,
                    &f.d[0].credentials.writer,
                    query,
                    &[1],
                    capacity,
                )
                .is_err(),
            )?;
            let before = (
                store.test_oracle()?,
                store.test_publication_oracle()?,
                store.test_publication_metadata()?,
                store
                    .publication_history_data()?
                    .into_iter()
                    .map(|tx| tx.encode())
                    .collect::<R<Vec<_>>>()?,
            );
            let metrics = f.m.snapshot();
            let response = exchange(&socket, &request)?;
            if current {
                need(
                    v::response_body_for_capacity(
                        &response,
                        v::CURRENT_WRITER_AUTHORITY,
                        &query,
                        capacity,
                    )?
                    .is_empty(),
                )?;
            } else {
                let mut denied = 43u32.to_be_bytes().to_vec();
                denied.extend(b"PNDRS09R\x01");
                denied.extend([0, 1]);
                denied.extend([0; 32]);
                need(response == denied)?;
            }
            let after = (
                store.test_oracle()?,
                store.test_publication_oracle()?,
                store.test_publication_metadata()?,
                store
                    .publication_history_data()?
                    .into_iter()
                    .map(|tx| tx.encode())
                    .collect::<R<Vec<_>>>()?,
            );
            need(before == after)?;
            let observed = f.m.snapshot();
            need(
                observed[metric::BODY_ALLOCS] == metrics[metric::BODY_ALLOCS]
                    && observed[metric::BODY_LIVE] == metrics[metric::BODY_LIVE],
            )?;
            // The original READ credential still retrieves the exact old signed
            // transaction through the ordinary historical DATA operation.
            let query = random()?;
            let request = v::request_for_capacity(
                v::GET,
                &f.d[0].credentials.read,
                query,
                &wire(original.statement().identity())?,
                capacity,
            )?;
            let response = exchange(&socket, &request)?;
            let body = v::response_body_for_capacity(&response, v::GET, &query, capacity)?;
            let historical = v::Transaction::parse(body, &f.pair)?;
            need(historical.statement == *original.statement() && historical.records.len() == 5)
        })();
        stop.store(true, Ordering::SeqCst);
        let joined = child.join().map_err(|_| Error::StorageUnavailable)?;
        drop(store);
        joined?;
        f.d[0].store = Some(Store::open_with_clock(
            &f.d[0].root,
            f.m.clone(),
            f.clock.clone(),
        )?);
        result
    }
    let mut fixture = Fixture::for_capacity("dpos-writer-probe", w::Capacity::DposI5LocalV1)?;
    let original = fixture.bootstrap()?;
    probe(&mut fixture, true, &original)?;
    let fence = fixture.statement(w::FENCE)?;
    fixture.commit(&fence)?;
    probe(&mut fixture, false, &original)
}

#[test]
fn publication_commit_before_fence_retains_historical_decision() -> R {
    let f = Fixture::new("historical")?;
    let old = f.bootstrap()?;
    let fence = f.statement(w::FENCE)?;
    let fenced = f.commit(&fence)?;
    for i in 0..2 {
        let snapshot = f.snapshot(i)?;
        need(
            snapshot.ready
                && snapshot.generation == 2
                && snapshot.session == fence.next_session
                && snapshot.head == old.statement().native.head
                && snapshot.publication == wire(fence.identity())?,
        )?;
        need(matches!(
            f.s(i)?.authorize12(&f.d[i].credentials.writer),
            Err(Error::Denied)
        ))?;
        f.s(i)?
            .publication_writer(&f.d[i].credentials.recovery, &fenced)?;
    }
    let old_tx = f
        .s(0)?
        .publication_get(&f.d[0].credentials.read, wire(old.statement().identity())?)?;
    need(old_tx.records.len() == 5)?;
    wire(w::Committed::verify(
        &f.pair,
        old_tx.statement,
        [
            old_tx.records[0].bytes(),
            old_tx.records[1].bytes(),
            old_tx.records[2].bytes(),
            old_tx.records[3].bytes(),
            old_tx.records[4].bytes(),
        ],
    ))?;
    Ok(())
}
#[test]
fn publication_lost_decision_reply_reopen_resolves_exactly() -> R {
    let mut f = Fixture::new("reopen")?;
    f.bootstrap()?;
    let s = f.statement(w::PUBLISH)?;
    let p = f.prepare(&s)?;
    let id = wire(s.identity())?;
    drop(
        f.s(0)?
            .publication_decide(f.cap(0, &s), id, Some(&p[1]), true)?,
    );
    need(!f.snapshot(0)?.ready && !f.snapshot(1)?.ready)?;
    f.reopen()?;
    let retained = f.s(0)?.publication_get(&f.d[0].credentials.read, id)?;
    let decision = retained
        .records
        .iter()
        .find(|r| r.fields().phase == w::COMMIT)
        .ok_or(Error::Invalid)?;
    need(matches!(
        f.s(0)?
            .publication_decide(&f.d[0].credentials.recovery, id, None, false),
        Err(Error::ImmutableConflict)
    ))?;
    let r = f
        .s(1)?
        .publication_resolve(&f.d[1].credentials.recovery, &s, &p[0], decision)?;
    f.s(0)?
        .publication_settle(&f.d[0].credentials.recovery, id, &r)?;
    f.reopen()?;
    for i in 0..2 {
        let snap = f.snapshot(i)?;
        need(snap.ready && snap.head == s.native.head && snap.publication == id)?;
    }
    Ok(())
}
#[test]
fn publication_expired_hold_commits_guarded_then_fresh_protect_fence() -> R {
    let mut f = Fixture::new("expiry")?;
    let s = f.statement(w::PUBLISH)?;
    let p = f.prepare(&s)?;
    let held = f.s(0)?.test_publication_oracle()?;
    need(held[1] == 2 && held[2] == 82)?;
    f.clock.0.store(HOLD_UNTIL + 1, Ordering::SeqCst);
    let renewal = &f.d[0].permissions[2];
    let original = f.d[0].protection.fields();
    let q = random()?;
    need(matches!(
        request10(
            f.s(0)?,
            &f.m,
            4,
            renewal,
            q,
            &a::renew_body(
                original.original_grant,
                original.original_request,
                f.d[0].protection.body_identity(&f.m),
                RENEWED_UNTIL
            )
        ),
        Err(Error::Invalid)
    ))?;
    need(f.s(0)?.test_publication_oracle()?[1..3] == held[1..3])?;
    let id = wire(s.identity())?;
    let c = f
        .s(0)?
        .publication_decide(f.cap(0, &s), id, Some(&p[1]), true)?;
    let b = f
        .s(1)?
        .publication_resolve(&f.d[1].credentials.recovery, &s, &p[0], &c)?;
    f.s(0)?
        .publication_settle(&f.d[0].credentials.recovery, id, &b)?;
    for i in 0..2 {
        need(!f.snapshot(i)?.ready && f.s(i)?.test_publication_oracle()?[1] == 0)?;
    }
    need(matches!(
        f.s(0)?
            .publication_prepare(&f.d[0].credentials.writer, &f.statement(w::PUBLISH)?, None),
        Err(Error::Denied)
    ))?;
    f.fresh_protection()?;
    let fence = f.statement(w::FENCE)?;
    let proof = f.commit(&fence)?;
    for i in 0..2 {
        need(f.snapshot(i)?.ready)?;
        f.s(i)?
            .publication_writer(&f.d[i].credentials.recovery, &proof)?;
    }
    Ok(())
}
#[test]
fn publication_before_expiry_renewal_remains_valid() -> R {
    let f = Fixture::new("renew")?;
    let s = f.statement(w::PUBLISH)?;
    let p = f.prepare(&s)?;
    f.clock.0.store(HOLD_UNTIL - 10, Ordering::SeqCst);
    for i in 0..2 {
        let old = &f.d[i].protection;
        let cap = &f.d[i].permissions[2];
        let q = random()?;
        let raw = request10(
            f.s(i)?,
            &f.m,
            4,
            cap,
            q,
            &a::renew_body(
                old.fields().original_grant,
                old.fields().original_request,
                old.body_identity(&f.m),
                RENEWED_UNTIL,
            ),
        )?;
        let mut expected = old.fields().clone();
        expected.operation_grant = cap.fields().grant;
        expected.operation_request = q;
        expected.previous = old.body_identity(&f.m);
        expected.recorded_at = HOLD_UNTIL - 10;
        expected.until = RENEWED_UNTIL;
        expected.charge = a::cost(expected.units, HOLD_UNTIL, RENEWED_UNTIL)?;
        expected.step = 1;
        a::Protected::verify(&raw, &f.d[i].e.pin, &expected, &f.m)?;
    }
    f.clock.0.store(HOLD_UNTIL + 1, Ordering::SeqCst);
    let id = wire(s.identity())?;
    let c = f
        .s(0)?
        .publication_decide(f.cap(0, &s), id, Some(&p[1]), true)?;
    let r = f
        .s(1)?
        .publication_resolve(&f.d[1].credentials.recovery, &s, &p[0], &c)?;
    f.s(0)?
        .publication_settle(&f.d[0].credentials.recovery, id, &r)?;
    need(f.snapshot(0)?.ready && f.snapshot(1)?.ready)
}
#[test]
fn publication_enrollment_refuses_direct_journal_mutation_and_wrong_right() -> R {
    let f = Fixture::new("bypass")?;
    let s = f.statement(w::PUBLISH)?;
    need(matches!(
        f.s(0)?
            .publication_prepare(&f.d[0].credentials.read, &s, None),
        Err(Error::Denied)
    ))?;
    let body = j::fence_body(&f.d[0].e.initial(&f.m), random()?, random()?);
    let raw = j::request(j::FENCE, &f.d[0].credentials.recovery, random()?, &body)?;
    let h = j::Header12::parse(raw.len() - 4, &raw[4..4 + j::HEADER], &f.s(0)?.pin(), &f.m)?;
    need(matches!(
        f.s(0)?.handle12(&h, &raw[4 + j::HEADER..]),
        Err(Error::Denied)
    ))?;
    need(matches!(
        f.s(0)?.enroll_publication(&f.pair, 0, random()?),
        Err(Error::Invalid)
    ))?;
    need(!f.snapshot(0)?.ready)?;
    f.bootstrap()?;
    need(f.snapshot(0)?.ready)
}
#[test]
fn publication_real_wire_floor_and_exact_association_refusals() -> R {
    let f = Fixture::new("wire")?;
    let s = f.statement(w::PUBLISH)?;
    let before = f.s(0)?.test_publication_oracle()?;
    let mut wrong = s.clone();
    wrong.closure[0].members[0][36] ^= 1;
    wrong.closure[0].root = wrong.closure[0].members[0];
    need(matches!(
        f.s(0)?.publication_prepare(f.cap(0, &wrong), &wrong, None),
        Err(Error::Denied)
    ))?;
    // A refused association must not poison an otherwise intact store.
    need(f.s(0)?.test_publication_oracle()? == before)?;
    let raw = request_publication(
        f.s(0)?,
        &f.m,
        v::PREPARE,
        f.cap(0, &s),
        random()?,
        &v::prepare_body(&s, None)?,
    )?;
    let a = wire(w::Record::parse(&raw, &f.pair))?;
    let b = f.s(1)?.publication_prepare(f.cap(1, &s), &s, Some(&a))?;
    let id = wire(s.identity())?;
    let c = f
        .s(0)?
        .publication_decide(f.cap(0, &s), id, Some(&b), true)?;
    let r = f
        .s(1)?
        .publication_resolve(&f.d[1].credentials.recovery, &s, &a, &c)?;
    f.s(0)?
        .publication_settle(&f.d[0].credentials.recovery, id, &r)?;
    let challenge = random()?;
    let obs = f.s(0)?.publication_observe(
        &f.d[0].credentials.read,
        challenge,
        0,
        wire(f.pair.identity())?,
    )?;
    let snap = wire(w::Snapshot::verify(&obs.snapshot, &f.pair, challenge, 0))?;
    need(
        obs.records.len() == 3
            && obs
                .records
                .last()
                .is_some_and(|r| r.identity() == snap.fields().cut),
    )?;
    need(matches!(
        f.s(0)?.publication_observe(
            &f.d[0].credentials.read,
            random()?,
            snap.fields().revision,
            random()?
        ),
        Err(Error::ImmutableConflict)
    ))?;
    let returned = request_publication(
        f.s(0)?,
        &f.m,
        v::CURRENT,
        &f.d[0].credentials.read,
        random()?,
        &[],
    )?;
    let tx = v::Transaction::parse(&returned, &f.pair)?;
    need(tx.statement == s && tx.records.len() == 5)
}
