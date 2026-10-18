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
// The path-included mailbox is nested; shared wire source imports this crate-root alias.
use mailbox::{pndr_publication, store};
use v::wire as w;
type R<T = ()> = mailbox::Result<T>;
const ZERO: [u8; 32] = [0; 32];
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
    let raw = v::request(op, cap, q, body)?;
    let h = v::Header::parse(raw.len() - 4, &raw[4..4 + v::HEADER], &s.pin(), m)?;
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
    catalog: c::Enrollment,
    credentials: j::Credentials,
    permissions: Vec<a::Permission>,
    members: Vec<a::Association>,
    protection: a::Protected,
    reference: [u8; 64],
    extra_references: Vec<[u8; 64]>,
}
struct Fixture {
    d: [Domain; 2],
    pair: w::Pair,
    clock: Arc<Clock>,
    m: Arc<Metrics>,
}
impl Fixture {
    fn new(label: &str) -> R<Self> {
        Self::profile(label, false)
    }
    fn profile(label: &str, full: bool) -> R<Self> {
        let parent =
            PathBuf::from(std::env::var_os("PNDR_S12H_PRIVATE_DIR").ok_or(Error::Invalid)?);
        Self::profile_at(&parent, label, full)
    }
    fn profile_at(parent: &Path, label: &str, full: bool) -> R<Self> {
        Self::profile_at_with_config_binding(parent, label, full, false)
    }
    fn profile_at_with_config_binding(
        parent: &Path,
        label: &str,
        full: bool,
        forward_binding: bool,
    ) -> R<Self> {
        let m = Arc::new(Metrics::default());
        let clock = Arc::new(Clock(AtomicU64::new(100)));
        let network = random()?;
        let session = random()?;
        let d = [
            Self::domain_with_config_binding(
                &parent.join(format!("pub-{label}-a")),
                network,
                session,
                m.clone(),
                clock.clone(),
                full,
                forward_binding,
            )?,
            Self::domain_with_config_binding(
                &parent.join(format!("pub-{label}-b")),
                network,
                session,
                m.clone(),
                clock.clone(),
                full,
                forward_binding,
            )?,
        ];
        let mut original = [0; 160];
        original[..32].copy_from_slice(&network);
        for chunk in original[32..].chunks_exact_mut(32) {
            chunk.copy_from_slice(&random()?)
        }
        let pair = w::Pair {
            capacity: w::Capacity::Legacy,
            original,
            domains: [
                w::Domain {
                    service: *d[0].e.pin.service(),
                    key: *d[0].e.pin.public_key(),
                    enrollment: d[0].e.identity(&m),
                },
                w::Domain {
                    service: *d[1].e.pin.service(),
                    key: *d[1].e.pin.public_key(),
                    enrollment: d[1].e.identity(&m),
                },
            ],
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
        full: bool,
    ) -> R<Domain> {
        Self::domain_with_config_binding(root, network, session, m, clock, full, false)
    }
    fn domain_with_config_binding(
        root: &Path,
        network: p::Id,
        session: p::Id,
        m: Arc<Metrics>,
        clock: Arc<Clock>,
        full: bool,
        forward_binding: bool,
    ) -> R<Domain> {
        let namespace = random()?;
        let stage = random()?;
        let protected_request = random()?;
        let grants = [1, 2]
            .into_iter()
            .map(|right| {
                Ok(p::Grant {
                    capacity: p::Capacity::Legacy,
                    namespace,
                    id: if right == 1 { stage } else { random()? },
                    right,
                    max_object: 65536,
                    max_bytes: 1048576,
                    max_objects: 64,
                    generation: 1,
                })
            })
            .collect::<R<Vec<_>>>()?;
        let mut policy = a::Policy::laboratory(random()?, random()?);
        policy.prepaid = 20000;
        policy.lifetime_reservations = 64;
        policy.protected_sets = 8;
        policy.protected_members = 64;
        policy.protected_bytes = 65536;
        policy.completion_records = 16;
        policy.completion_bytes = 65536;
        if full {
            policy.prepaid = 16000000;
            policy.lifetime_reservations = 128;
            policy.stage_bytes = 524288;
            policy.protected_sets = 32;
            policy.protected_members = 240;
            policy.protected_bytes = 3145728;
            policy.completion_records = 64;
            policy.completion_objects = 8;
            policy.completion_bytes = 524288;
        }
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
            config: if forward_binding {
                w::s18_config_binding(namespace, policy.account, policy.id, lane_id)
            } else {
                random()?
            },
            writer_generation: 1,
            writer_session: session,
            writer_grant: random()?,
            read_grant: random()?,
            recovery_grant: random()?,
        };
        let (funded, e, credentials) = Store::provision_journal(
            root,
            network,
            namespace,
            Limits {
                objects: if full { 256 } else { 128 },
                bytes: if full { 4194304 } else { 262144 },
            },
            grants,
            policy.clone(),
            fields,
            discover,
            reserved,
            lane,
            m.clone(),
        )?;
        let read = funded
            .legacy
            .capabilities
            .iter()
            .find(|c| c.grant().right == 2)
            .ok_or(Error::Invalid)?
            .clone();
        let catalog = mailbox::laboratory::catalog_from_config(
            root,
            &policy,
            funded.legacy.pin.clone(),
            read,
            &m,
        )?;
        let store = Store::open_with_clock(root, m.clone(), clock)?;
        if forward_binding {
            let original = mailbox::laboratory::Original {
                root: root.to_owned(),
                catalog: catalog.clone(),
                enrollment: e.clone(),
                credentials: credentials.clone(),
                puts: funded
                    .legacy
                    .capabilities
                    .iter()
                    .filter(|cap| cap.grant().right == 1)
                    .cloned()
                    .collect(),
                permissions: funded.permissions.clone(),
            };
            need(mailbox::laboratory::original_capacity(&original) == w::Capacity::Legacy)?;
        }
        let stage = &funded.permissions[0];
        let sponsor = &funded.permissions[1];
        let mut members = Vec::new();
        let mut protections = Vec::new();
        let mut references = Vec::new();
        for index in 0..if full { 54 } else { 2 } {
            let q = random()?;
            let bytes = if full {
                let mut b = vec![91; 16384];
                b[..32].copy_from_slice(&random()?);
                b
            } else {
                random()?.into_iter().chain([91; 9]).collect::<Vec<_>>()
            };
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
                    admitted_at: 100,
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
            if full && (index % 8 == 7 || index == 53) {
                let start = (index / 8) * 8;
                let mut group = members[start..].to_vec();
                group.sort_by_key(|a| a.object);
                let q = if index < 8 {
                    protected_request
                } else {
                    random()?
                };
                protections.push(Self::protect(&store, &m, &e, sponsor, q, &group, 100, 130)?);
                let mut r = [0; 64];
                r[..32].copy_from_slice(&sponsor.fields().grant);
                r[32..].copy_from_slice(&q);
                references.push(r);
            }
        }
        members.sort_by_key(|a| a.object);
        let protection = if full {
            protections.remove(0)
        } else {
            Self::protect(
                &store,
                &m,
                &e,
                sponsor,
                protected_request,
                &members,
                100,
                130,
            )?
        };
        let mut reference = [0; 64];
        reference[..32].copy_from_slice(&sponsor.fields().grant);
        reference[32..].copy_from_slice(&protected_request);
        Ok(Domain {
            root: root.to_path_buf(),
            store: Some(store),
            e,
            catalog,
            credentials,
            permissions: funded.permissions,
            members,
            protection,
            reference,
            extra_references: if full {
                references.into_iter().skip(1).collect()
            } else {
                Vec::new()
            },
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
    fn catalog_prefix(&self, i: usize) -> R<c::VerifiedCatalogPrefix> {
        let e = &self.d[i].catalog;
        let challenge = random()?;
        let call = |op, query, body: &[u8]| -> R<Vec<u8>> {
            let raw = c::request(op, e.discover(), query, body)?;
            let h = c::Header11::parse(
                raw.len() - 4,
                &raw[4..4 + c::HEADER],
                &self.s(i)?.pin(),
                &self.m,
            )?;
            self.s(i)?.handle11(&h, &raw[4 + c::HEADER..])
        };
        let raw = call(1, challenge, &[])?;
        let head = c::Head::verify(&raw, e, &challenge, &self.m)?;
        let mut verifier = c::Verifier::begin(e.clone(), &raw, challenge, None, &self.m)
            .map_err(|_| Error::Invalid)?;
        let mut offset = 0;
        while offset < head.count() {
            let query = random()?;
            let limit = e.discover().max_page();
            let raw = call(2, query, &c::page_body(&head, offset, limit))?;
            verifier
                .accept(&raw, query, limit, &self.m)
                .map_err(|_| Error::Invalid)?;
            offset = (offset + u64::from(limit)).min(head.count());
        }
        verifier.finish().map_err(|_| Error::Invalid)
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
                sets: std::iter::once(self.d[0].reference)
                    .chain(self.d[0].extra_references.iter().copied())
                    .collect(),
            },
            w::Closure {
                root: association(&self.d[1].members[0])?,
                members: self.d[1]
                    .members
                    .iter()
                    .map(association)
                    .collect::<R<Vec<_>>>()?,
                sets: std::iter::once(self.d[1].reference)
                    .chain(self.d[1].extra_references.iter().copied())
                    .collect(),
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
            capacity: w::Capacity::Legacy,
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
                180,
            )?;
            let grant = self.d[i].permissions[1].fields().grant;
            self.d[i].reference[..32].copy_from_slice(&grant);
            self.d[i].reference[32..].copy_from_slice(&q);
            self.d[i].protection = p;
        }
        Ok(())
    }
}

fn escape_lookup_fixture(label: &str) -> R<Fixture> {
    let parent = PathBuf::from(std::env::var_os("CEC_PNDR_S17_PRIVATE_DIR").ok_or(Error::Invalid)?);
    mailbox::private_root(&parent)?;
    Fixture::profile_at(&parent, label, false)
}

fn escape_intent(f: &Fixture, committed: &w::Committed) -> R<v::send_wire::EscapeIntent> {
    let statement = committed.statement();
    Ok(v::send_wire::EscapeIntent {
        pair: wire(f.pair.identity())?,
        command: random()?,
        candidate: random()?,
        local_state: random()?,
        native_head: statement.native.head,
        publication: wire(statement.identity())?,
        obligation: random()?,
        coverage: random()?,
        generation: statement.generation,
        session: statement.session,
        until: 120,
    })
}

fn escape_lookup(f: &Fixture, intent: &v::send_wire::EscapeIntent) -> R<Vec<u8>> {
    let mut body = intent.command.to_vec();
    body.extend(intent.candidate);
    request_publication(
        f.s(0)?,
        &f.m,
        v::GET_ESCAPE_FOR,
        &f.d[0].credentials.recovery,
        random()?,
        &body,
    )
}

fn create_escape(f: &Fixture, intent: &v::send_wire::EscapeIntent) -> R<Vec<u8>> {
    let encoded = intent.encode().map_err(|_| Error::Invalid)?;
    let raw = request_publication(
        f.s(0)?,
        &f.m,
        v::ESCAPE,
        &f.d[0].credentials.writer,
        random()?,
        &encoded,
    )?;
    v::send_wire::EscapeDecision::verify(&raw, &f.pair, intent).map_err(|_| Error::Invalid)?;
    Ok(raw)
}

#[test]
#[ignore = "S17 requires a fresh private component parent"]
fn escape_lookup_before_first_decision_is_empty_advisory_data() -> R {
    let f = escape_lookup_fixture("escape-lookup-empty")?;
    let committed = f.bootstrap()?;
    let intent = escape_intent(&f, &committed)?;
    let before = f.s(0)?.test_publication_oracle()?;
    let metadata = f.s(0)?.test_publication_metadata()?;
    need(escape_lookup(&f, &intent)? == [0])?;
    let mut body = intent.command.to_vec();
    body.extend(intent.candidate);
    need(matches!(
        request_publication(
            f.s(0)?,
            &f.m,
            v::GET_ESCAPE_FOR,
            &f.d[0].credentials.writer,
            random()?,
            &body
        ),
        Err(Error::Denied)
    ))?;
    need(
        f.s(0)?.test_publication_oracle()? == before
            && f.s(0)?.test_publication_metadata()? == metadata,
    )
}

#[test]
#[ignore = "S17 requires a fresh private component parent"]
fn escape_lookup_returns_retained_signed_decision_after_fence() -> R {
    let f = escape_lookup_fixture("escape-lookup-signed")?;
    let committed = f.bootstrap()?;
    let intent = escape_intent(&f, &committed)?;
    let decision = create_escape(&f, &intent)?;
    let expected = {
        let mut bytes = vec![1];
        bytes.extend((decision.len() as u32).to_be_bytes());
        bytes.extend(&decision);
        bytes
    };
    need(escape_lookup(&f, &intent)? == expected)?;
    let fence = f.statement(w::FENCE)?;
    f.commit(&fence)?;
    let before = f.s(0)?.test_publication_oracle()?;
    need(escape_lookup(&f, &intent)? == expected)?;
    v::send_wire::EscapeDecision::verify(&decision, &f.pair, &intent)
        .map_err(|_| Error::Invalid)?;
    need(f.s(0)?.test_publication_oracle()? == before)
}

#[test]
#[ignore = "S19 requires a fresh private component parent"]
fn escape_after_fence_uses_and_retains_successor_epoch() -> R {
    eprintln!("S19_ESCAPE_TEST_STAGE=1");
    let mut f = escape_lookup_fixture("s19-successor-escape")?;
    eprintln!("S19_ESCAPE_TEST_STAGE=2");
    f.bootstrap()?;
    eprintln!("S19_ESCAPE_TEST_STAGE=3");
    let fence = f.statement(w::FENCE)?;
    let committed = f.commit(&fence)?;
    eprintln!("S19_ESCAPE_TEST_STAGE=4");
    let writer = f
        .s(0)?
        .publication_writer(&f.d[0].credentials.recovery, &committed)?;
    eprintln!("S19_ESCAPE_TEST_STAGE=5");
    let mut intent = escape_intent(&f, &committed)?;
    intent.generation = fence.generation.checked_add(1).ok_or(Error::Invalid)?;
    intent.session = fence.next_session;
    need(matches!(
        f.s(0)?
            .publication_escape(&f.d[0].credentials.writer, &intent),
        Err(Error::Stale)
    ))?;
    eprintln!("S19_ESCAPE_TEST_STAGE=6");
    let decision = f.s(0)?.publication_escape(&writer, &intent)?;
    eprintln!("S19_ESCAPE_TEST_STAGE=7");
    v::send_wire::EscapeDecision::verify(&decision, &f.pair, &intent)
        .map_err(|_| Error::Invalid)?;
    let oracle = f.s(0)?.test_publication_oracle()?;
    let metadata = f.s(0)?.test_publication_metadata()?;
    need(f.s(0)?.publication_escape(&writer, &intent)? == decision)?;
    need(f.s(0)?.test_publication_oracle()? == oracle)?;
    need(f.s(0)?.test_publication_metadata()? == metadata)?;
    eprintln!("S19_ESCAPE_TEST_STAGE=8");
    f.reopen()?;
    eprintln!("S19_ESCAPE_TEST_STAGE=9");
    need(f.s(0)?.publication_escape(&writer, &intent)? == decision)?;
    let mut expected = vec![1];
    expected.extend((decision.len() as u32).to_be_bytes());
    expected.extend(&decision);
    need(escape_lookup(&f, &intent)? == expected)?;
    let next_fence = f.statement(w::FENCE)?;
    f.commit(&next_fence)?;
    need(matches!(
        f.s(0)?.publication_escape(&writer, &intent),
        Err(Error::Stale)
    ))?;
    f.reopen()?;
    need(escape_lookup(&f, &intent)? == expected)
}

#[test]
#[ignore = "S17 requires a fresh private component parent"]
fn escape_lookup_refuses_missing_or_corrupt_retained_index() -> R {
    for (label, corruption) in [
        ("escape-index-missing", v::EscapeIndexCorruption::Missing),
        ("escape-index-empty", v::EscapeIndexCorruption::Empty),
        (
            "escape-index-malformed",
            v::EscapeIndexCorruption::Malformed,
        ),
    ] {
        let f = escape_lookup_fixture(label)?;
        let committed = f.bootstrap()?;
        let intent = escape_intent(&f, &committed)?;
        let decision = create_escape(&f, &intent)?;
        need(!decision.is_empty() && escape_lookup(&f, &intent)?.first() == Some(&1))?;
        f.s(0)?
            .test_corrupt_escape_index(intent.command, intent.candidate, corruption)?;
        need(matches!(
            escape_lookup(&f, &intent),
            Err(Error::IntegrityFailure)
        ))?;
    }
    Ok(())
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
    f.clock.0.store(131, Ordering::SeqCst);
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
                180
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
    f.clock.0.store(120, Ordering::SeqCst);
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
                180,
            ),
        )?;
        let mut expected = old.fields().clone();
        expected.operation_grant = cap.fields().grant;
        expected.operation_request = q;
        expected.previous = old.body_identity(&f.m);
        expected.recorded_at = 120;
        expected.until = 180;
        expected.charge = a::cost(expected.units, 130, 180)?;
        expected.step = 1;
        a::Protected::verify(&raw, &f.d[i].e.pin, &expected, &f.m)?;
    }
    f.clock.0.store(131, Ordering::SeqCst);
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
fn publication_retry_charges_once_and_capacity_is_finite() -> R {
    let f = Fixture::new("capacity")?;
    let s = f.statement(w::PUBLISH)?;
    let before = f.s(0)?.test_publication_oracle()?;
    let a = f.s(0)?.publication_prepare(f.cap(0, &s), &s, None)?;
    let after = f.s(0)?.test_publication_oracle()?;
    let expected_charge = 1 + (wire(s.encode())?.len() as u64).div_ceil(1024) + 2 + 2;
    need(after[0] - before[0] == expected_charge)?;
    let retry = f.s(0)?.publication_prepare(f.cap(0, &s), &s, None)?;
    need(retry.bytes() == a.bytes() && f.s(0)?.test_publication_oracle()? == after)?;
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
    for _ in 1..w::MAX_TRANSACTIONS {
        f.commit(&f.statement(w::PUBLISH)?)?;
    }
    need(f.s(0)?.test_publication_oracle()?[3] == w::MAX_TRANSACTIONS as u64)?;
    // Logical metadata covers every key/value, including peer signatures and
    // exact retry identity. It is independent of RocksDB physical allocation.
    let marker = 4 + wire(f.pair.encode())?.len() + 1;
    let worst = marker
        + 2
        + 208
        + 2
        + 32
        + 2
        + w::MAX_TRANSACTIONS * (w::MAX_STATEMENT + 184 + 32 + 3 * 34 + 5 * (243 + 34));
    need(worst == 421076 && worst <= w::RESERVED_METADATA)?;
    for domain in 0..2 {
        let measured = f.s(domain)?.test_publication_metadata()?;
        let records = if domain == 0 { 5 } else { 4 };
        need(
            measured[0] == (3 + w::MAX_TRANSACTIONS * (3 + records)) as u64
                && measured[1] <= worst as u64,
        )?;
        println!(
            "PUBLICATION_METADATA domain={domain} rows={} bytes={} ceiling={worst}",
            measured[0], measured[1]
        );
    }
    let next = f.statement(w::PUBLISH)?;
    need(matches!(
        f.s(0)?.publication_prepare(f.cap(0, &next), &next, None),
        Err(Error::Busy)
    ))?;
    need(f.snapshot(0)?.ready && f.snapshot(1)?.ready)
}
#[test]
fn publication_enrollment_refuses_legacy_mutation_and_wrong_right() -> R {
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

#[test]
fn publication_full_54_member_hold_is_deduplicated_durable_and_charged_once() -> R {
    let mut f = Fixture::profile("full-hold", true)?;
    let s = f.statement(w::PUBLISH)?;
    let before = f.s(0)?.test_publication_oracle()?;
    let p = f.prepare(&s)?;
    let held = f.s(0)?.test_publication_oracle()?;
    let charge = 1 + (wire(s.encode())?.len() as u64).div_ceil(1024) + 54 + 54 * 16;
    need(held[1] == 54 && held[2] == 884736 && held[0] - before[0] == charge)?;
    need(f.s(0)?.publication_prepare(f.cap(0, &s), &s, None)?.bytes() == p[0].bytes())?;
    need(f.s(0)?.test_publication_oracle()? == held)?;
    f.clock.0.store(131, Ordering::SeqCst);
    f.reopen()?;
    for i in 0..2 {
        let o = f.s(i)?.test_publication_oracle()?;
        need(o[1] == 54 && o[2] == 884736)?;
    }
    let id = wire(s.identity())?;
    let decision = f
        .s(0)?
        .publication_decide(f.cap(0, &s), id, Some(&p[1]), true)?;
    let resolved =
        f.s(1)?
            .publication_resolve(&f.d[1].credentials.recovery, &s, &p[0], &decision)?;
    f.s(0)?
        .publication_settle(&f.d[0].credentials.recovery, id, &resolved)?;
    f.reopen()?;
    for i in 0..2 {
        need(!f.snapshot(i)?.ready && f.s(i)?.test_publication_oracle()?[1..3] == [0, 0])?;
    }
    Ok(())
}
#[test]
fn publication_full_closure_missing_membership_cannot_consume_hold() -> R {
    let f = Fixture::profile("full-missing", true)?;
    let mut s = f.statement(w::PUBLISH)?;
    let before = f.s(0)?.test_publication_oracle()?;
    s.closure[0].sets.pop();
    need(matches!(
        f.s(0)?.publication_prepare(f.cap(0, &s), &s, None),
        Err(Error::Denied)
    ))?;
    need(f.s(0)?.test_publication_oracle()? == before)?;
    // Deduplication must not relax the original policy's independent hard
    // completion reserve arithmetic. An oversized declared reserve still fails
    // before creating any provider state.
    let mut oversized = a::Policy::laboratory(random()?, random()?);
    oversized.completion_bytes = 4194304;
    let refused = f.d[0]
        .root
        .parent()
        .ok_or(Error::Invalid)?
        .join("pub-old-profile-refused");
    need(matches!(
        Store::provision_funded(
            &refused,
            random()?,
            random()?,
            Limits {
                objects: 256,
                bytes: 4194304
            },
            Vec::new(),
            oversized,
            Vec::new(),
            f.m.clone()
        ),
        Err(Error::Invalid)
    ))?;
    need(!refused.exists())?;
    // The identical original profile and fully covered closure remain usable.
    f.commit(&f.statement(w::PUBLISH)?)?;
    need(f.snapshot(0)?.ready && f.snapshot(1)?.ready)
}

#[test]
fn legacy_forwardhash_config_remains_legacy_after_reopen() -> R {
    let parent = PathBuf::from(std::env::var_os("PNDR_S12H_PRIVATE_DIR").ok_or(Error::Invalid)?);
    let mut f =
        Fixture::profile_at_with_config_binding(&parent, "legacy-forwardhash", false, true)?;
    let pair_bytes = wire(f.pair.encode())?;
    need(
        pair_bytes.starts_with(b"PNDRPUBP\x01")
            && wire(w::Pair::parse(&pair_bytes))?.capacity == w::Capacity::Legacy,
    )?;
    for i in 0..2 {
        let e = &f.d[i].e;
        need(
            e.lane.config == w::s18_config_binding(e.namespace, e.account, e.policy, e.lane.lane)
                && f.s(i)?.publication_capacity()? == w::Capacity::Legacy
                && f.d[i].catalog.read().grant().capacity == w::Capacity::Legacy,
        )?;
    }
    // Genuine old-wire publication still works with the future-looking opaque
    // legacy lane value; it does not acquire the selected profile's budgets.
    let committed = f.bootstrap()?;
    f.reopen()?;
    for i in 0..2 {
        need(f.s(i)?.publication_capacity()? == w::Capacity::Legacy)?;
        let tx = f.s(i)?.publication_current(&f.d[i].credentials.read)?;
        let statement = wire(tx.statement.encode())?;
        need(
            statement.starts_with(b"PNDRPUBT\x01")
                && wire(w::Statement::parse(&statement))?.capacity == w::Capacity::Legacy
                && statement.len() <= w::Capacity::Legacy.max_statement(),
        )?;
        need(statement == wire(committed.statement().encode())?)?;
    }
    Ok(())
}

#[test]
fn selected_capacity_still_rejects_missing_or_wrong_lane_binding() -> R {
    let parent = PathBuf::from(std::env::var_os("PNDR_S12H_PRIVATE_DIR").ok_or(Error::Invalid)?);
    let m = Arc::new(Metrics::default());
    for missing in [true, false] {
        let namespace = random()?;
        let stage = random()?;
        let policy = a::Policy::s18_laboratory(random()?, random()?);
        let grants = [1, 2]
            .into_iter()
            .map(|right| {
                Ok(p::Grant {
                    capacity: w::Capacity::S18LabV1,
                    namespace,
                    id: if right == 1 { stage } else { random()? },
                    right,
                    max_object: 65536,
                    max_bytes: if right == 1 {
                        8 * 1048576
                    } else {
                        17 * 1048576
                    },
                    max_objects: if right == 1 { 128 } else { 256 },
                    generation: 1,
                })
            })
            .collect::<R<Vec<_>>>()?;
        let permissions = (1..=3)
            .map(|right| {
                Ok(a::PermissionFields {
                    namespace,
                    grant: if right == 1 { stage } else { random()? },
                    account: policy.account,
                    policy: policy.id,
                    stage,
                    set_request: if right == 3 { random()? } else { ZERO },
                    generation: 1,
                    right,
                })
            })
            .collect::<R<Vec<_>>>()?;
        let lane_id = random()?;
        let mut wrong = w::s18_config_binding(namespace, policy.account, policy.id, lane_id);
        wrong[0] ^= 1;
        let lane = j::LaneFields {
            lane: lane_id,
            config: if missing { ZERO } else { wrong },
            writer_generation: 1,
            writer_session: random()?,
            writer_grant: random()?,
            read_grant: random()?,
            recovery_grant: random()?,
        };
        let root = parent.join(if missing {
            "selected-missing-binding"
        } else {
            "selected-wrong-binding"
        });
        let result = Store::provision_journal(
            &root,
            random()?,
            namespace,
            Limits {
                objects: 256,
                bytes: 17 * 1048576,
            },
            grants,
            policy.clone(),
            permissions,
            c::DiscoverFields::new(namespace, random()?, random()?, 1, 2)?,
            c::reserved_metadata(&policy)?,
            lane,
            m.clone(),
        );
        need(matches!(result, Err(Error::Invalid)) && !root.exists())?;
    }
    Ok(())
}

#[test]
fn laboratory_original_pair_uses_real_production_provisioning() -> R {
    let parent = PathBuf::from(std::env::var_os("PNDR_S12H_PRIVATE_DIR").ok_or(Error::Invalid)?);
    let root = parent.parent().ok_or(Error::Invalid)?;
    let original = parent.join("native-original");
    let clock = parent.join("logical-clock");
    let mut bytes = Vec::new();
    for _ in 0..5 {
        bytes.extend(random()?);
    }
    mailbox::laboratory::write(&original, &bytes)?;
    mailbox::laboratory::write(&clock, &100u64.to_be_bytes())?;
    let input = parent.join("original-input");
    let writer = parent.join("writer-input");
    let pair = parent.join("original-pair");
    mailbox::laboratory::provision_pair(
        &original,
        {
            let token = random()?;
            let name = token[..6]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            [
                root.join(format!("la{name}")),
                root.join(format!("lb{name}")),
            ]
        },
        &clock,
        &input,
        &writer,
        &pair,
    )?;
    let parsed = wire(w::Pair::parse(&mailbox::laboratory::read(&pair, 2048)?))?;
    need(parsed.original.as_slice() == bytes)?;
    let raw = mailbox::laboratory::read(&input, 24576)?;
    let mut r = mailbox::laboratory::Cursor::new(&raw);
    need(r.take(160)? == bytes)?;
    need(r.blob(8192)?.first() == Some(&2))?;
    need(r.blob(8192)?.first() == Some(&2))?;
    let mut repair = mailbox::laboratory::Cursor::new(r.blob(8192)?);
    need(repair.byte()? == 2)?;
    for domain in 0..2 {
        need(repair.array::<32>()? == parsed.domains[domain].service)?;
        need(repair.byte()? == 3)?;
        repair.take(3 * 226)?;
        need(repair.byte()? == 7)?;
        repair.take(7 * 338)?;
    }
    repair.end()?;
    r.end()?;
    Ok(())
}

#[test]
fn laboratory_schedule_counts_expired_sets_and_strict_profile_boundaries() -> R {
    let f = Fixture::profile("schedule-boundary", true)?;
    f.clock.0.store(131, Ordering::SeqCst);
    let prefix = f.catalog_prefix(0)?;
    need(prefix.retained_sets().len() == 7 && prefix.renewal_count() == 0)?;
    let before = mailbox::laboratory::schedule_preflight(&prefix, &[], 0)?;
    need(before == [7, 54, 884736, 54])?;
    let mut proposals = Vec::new();
    for n in 0..25 {
        proposals.push((random()?, random()?, vec![1; if n < 11 { 8 } else { 7 }]));
    }
    let exact = mailbox::laboratory::schedule_preflight(&prefix, &proposals, 0)?;
    need(exact[0] == 32 && exact[1] == 240)?;
    let mut excess = proposals.clone();
    excess[24].2.push(1);
    need(matches!(
        mailbox::laboratory::schedule_preflight(&prefix, &excess, 0),
        Err(Error::Invalid)
    ))?;
    excess = proposals.clone();
    excess.push((random()?, random()?, vec![1]));
    need(matches!(
        mailbox::laboratory::schedule_preflight(&prefix, &excess, 0),
        Err(Error::Invalid)
    ))?;
    let mut remaining = 3145728u64 - 884736 - 186;
    for proposal in &mut proposals {
        for length in &mut proposal.2 {
            let extra = remaining.min(65535);
            *length += extra as u32;
            remaining -= extra;
        }
    }
    need(
        remaining == 0
            && mailbox::laboratory::schedule_preflight(&prefix, &proposals, 0)?[2] == 3145728,
    )?;
    let length = proposals
        .iter_mut()
        .flat_map(|p| p.2.iter_mut())
        .find(|n| **n < 65536)
        .ok_or(Error::Invalid)?;
    *length += 1;
    need(matches!(
        mailbox::laboratory::schedule_preflight(&prefix, &proposals, 0),
        Err(Error::Invalid)
    ))?;
    need(matches!(
        mailbox::laboratory::schedule_preflight(&prefix, &[], 75),
        Err(Error::Invalid)
    ))?;
    let versions = vec![vec![32768; 24]; 2];
    mailbox::laboratory::cumulative_preflight(&versions, &[38980; 6])?;
    need(matches!(
        mailbox::laboratory::cumulative_preflight(&versions, &[38981; 6]),
        Err(Error::Invalid)
    ))?;
    need(matches!(
        mailbox::laboratory::cumulative_preflight(&vec![vec![65536; 24]; 2], &[38980; 6]),
        Err(Error::Invalid)
    ))?;
    let mut overflow = versions.clone();
    overflow[0][0] = u64::MAX;
    need(matches!(
        mailbox::laboratory::cumulative_preflight(&overflow, &[38980; 6]),
        Err(Error::Invalid)
    ))?;
    Ok(())
}

#[test]
fn node_dispatch_classifies_authenticated_old_writer_before_body_allocation() -> R {
    use std::sync::atomic::AtomicBool;
    let mut f = Fixture::new("n")?;
    let initial = f.bootstrap()?;
    let fence = f.statement(w::FENCE)?;
    let fenced = f.commit(&fence)?;
    let writers = [
        f.s(0)?
            .publication_writer(&f.d[0].credentials.recovery, &fenced)?,
        f.s(1)?
            .publication_writer(&f.d[1].credentials.recovery, &fenced)?,
    ];
    let old_id = wire(initial.statement().identity())?;
    let stale_bodies = [
        (v::PREPARE, v::prepare_body(initial.statement(), None)?),
        (
            v::COMMIT,
            v::decide_body(old_id, Some(&initial.records()[1])),
        ),
        (
            v::RESOLVE,
            v::resolve_body(
                initial.statement(),
                &initial.records()[0],
                &initial.records()[2],
            )?,
        ),
        (v::SETTLE, v::settle_body(old_id, &initial.records()[3])),
    ];
    for domain in &mut f.d {
        drop(domain.store.take());
    }
    for (i, writer) in writers.iter().enumerate() {
        let node = mailbox::Node::open_with_clock(&f.d[i].root, f.m.clone(), f.clock.clone())?;
        let store = node.test_store();
        let endpoint = f.d[i].root.join("m.sock");
        let stop = Arc::new(AtomicBool::new(false));
        std::thread::scope(|scope| -> R {
            let stopped = stop.clone();
            let service = scope.spawn(move || node.serve(stopped));
            let result = (|| -> R {
                let before = store.test_publication_oracle()?;
                let allocations = f.m.snapshot()[mailbox::metric::BODY_ALLOCS];
                for (op, body) in &stale_bodies {
                    let query = random()?;
                    let request = v::request(*op, &f.d[i].credentials.writer, query, body)?;
                    let response = mailbox::laboratory::exchange(&endpoint, &request, v::MAX_WIRE)?;
                    need(matches!(
                        v::response_body(&response, *op, &query),
                        Err(Error::Stale)
                    ))?;
                }
                // Send only the genuine signed header, leaving its declared
                // body absent: stale classification must precede body reads.
                let query = random()?;
                let request = v::request(v::PREPARE, &f.d[i].credentials.writer, query, &[0])?;
                let response = mailbox::laboratory::exchange(
                    &endpoint,
                    &request[..4 + v::HEADER],
                    v::MAX_WIRE,
                )?;
                need(matches!(
                    v::response_body(&response, v::PREPARE, &query),
                    Err(Error::Stale)
                ))?;
                let mut invalid = v::request(v::PREPARE, &f.d[i].credentials.writer, query, &[0])?;
                invalid[4 + 379] ^= 1;
                let response = mailbox::laboratory::exchange(
                    &endpoint,
                    &invalid[..4 + v::HEADER],
                    v::MAX_WIRE,
                )?;
                let error = v::response_body(&response, v::PREPARE, &query);
                need(error.is_err() && !matches!(error, Err(Error::Stale)))?;
                // The legacy P3 dispatcher retains its registered-writer denial.
                let request = j::request(j::OBSERVE, &f.d[i].credentials.writer, query, &[])?;
                let response = mailbox::laboratory::exchange(&endpoint, &request, j::MAX_WIRE)?;
                need(matches!(
                    j::response_body(&response, j::OBSERVE, &query),
                    Err(Error::Denied)
                ))?;
                need(f.m.snapshot()[mailbox::metric::BODY_ALLOCS] == allocations)?;
                for capability in [
                    &f.d[i].credentials.read,
                    &f.d[i].credentials.recovery,
                    writer,
                ] {
                    let query = random()?;
                    let request = v::request(v::CURRENT, capability, query, &[])?;
                    let response = mailbox::laboratory::exchange(&endpoint, &request, v::MAX_WIRE)?;
                    let current = v::Transaction::parse(
                        v::response_body(&response, v::CURRENT, &query)?,
                        &f.pair,
                    )?;
                    need(current.statement == fence)?;
                }
                let query = random()?;
                let request = v::request(
                    v::COMMIT,
                    &f.d[i].credentials.read,
                    query,
                    &v::decide_body(old_id, None),
                )?;
                let response = mailbox::laboratory::exchange(&endpoint, &request, v::MAX_WIRE)?;
                need(matches!(
                    v::response_body(&response, v::COMMIT, &query),
                    Err(Error::Denied)
                ))?;
                need(store.test_publication_oracle()? == before)
            })();
            stop.store(true, Ordering::SeqCst);
            let terminal = service.join().map_err(|_| Error::StorageUnavailable)?;
            terminal?;
            result
        })?;
    }
    Ok(())
}

#[test]
fn current_read_distinguishes_absent_peer_from_postdispatch_failure() -> R {
    use mailbox::laboratory::ObservationExchangeError::{Fault, Unavailable};
    use std::{
        io::Read,
        os::unix::{fs::PermissionsExt, net::UnixListener},
        sync::atomic::AtomicBool,
        time::{Duration, Instant},
    };
    let mut f = Fixture::new("r")?;
    let committed = f.bootstrap()?;
    let query = random()?;
    let request = v::request(v::CURRENT, &f.d[0].credentials.read, query, &[])?;
    let parent = PathBuf::from(std::env::var_os("PNDR_S12H_PRIVATE_DIR").ok_or(Error::Invalid)?);
    let endpoint = parent.join("cr.sock");
    need(matches!(
        mailbox::laboratory::observation_exchange(&endpoint, &request, v::MAX_WIRE),
        Err(Unavailable)
    ))?;
    // A retained socket inode with no listener is also predispatch absence.
    let listener = UnixListener::bind(&endpoint).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::StorageUnavailable)?;
    drop(listener);
    need(matches!(
        mailbox::laboratory::observation_exchange(&endpoint, &request, v::MAX_WIRE),
        Err(Unavailable)
    ))?;
    need(matches!(
        mailbox::laboratory::exchange(&endpoint, &request, v::MAX_WIRE),
        Err(Error::StorageUnavailable)
    ))?;
    std::fs::remove_file(&endpoint).map_err(|_| Error::StorageUnavailable)?;
    let listener = UnixListener::bind(&endpoint).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::StorageUnavailable)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::StorageUnavailable)?;
    std::thread::scope(|scope| -> R {
        let peer = scope.spawn(|| -> R {
            let deadline = Instant::now() + Duration::from_secs(5);
            let (mut stream, _) = loop {
                match listener.accept() {
                    Ok(value) => break value,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => return Err(Error::Busy),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .map_err(|_| Error::StorageUnavailable)?;
            let mut received = vec![0; request.len()];
            stream
                .read_exact(&mut received)
                .map_err(|_| Error::StorageUnavailable)?;
            need(received == request.as_slice())
            // Close only after receiving the exact genuine signed CURRENT.
        });
        let result = mailbox::laboratory::observation_exchange(&endpoint, &request, v::MAX_WIRE);
        peer.join().map_err(|_| Error::StorageUnavailable)??;
        need(matches!(result, Err(Fault(Error::PersistenceUncertain))))
    })?;
    drop(listener);
    std::fs::remove_file(&endpoint).map_err(|_| Error::StorageUnavailable)?;
    drop(f.d[0].store.take());
    let node = mailbox::Node::open_with_clock(&f.d[0].root, f.m.clone(), f.clock.clone())?;
    let endpoint = f.d[0].root.join("m.sock");
    let stop = Arc::new(AtomicBool::new(false));
    std::thread::scope(|scope| -> R {
        let stopped = stop.clone();
        let service = scope.spawn(move || node.serve(stopped));
        let result = (|| -> R {
            let response =
                mailbox::laboratory::observation_exchange(&endpoint, &request, v::MAX_WIRE)
                    .map_err(|_| Error::Invalid)?;
            let tx =
                v::Transaction::parse(v::response_body(&response, v::CURRENT, &query)?, &f.pair)?;
            need(tx.statement == *committed.statement())?;
            let records = [
                w::PREPARED_A,
                w::PREPARED_B,
                w::COMMIT,
                w::RESOLVED_COMMIT,
                w::SETTLED_COMMIT,
            ]
            .into_iter()
            .map(|phase| {
                tx.records
                    .iter()
                    .find(|record| record.fields().phase == phase)
                    .map(|record| record.bytes())
                    .ok_or(Error::Invalid)
            })
            .collect::<R<Vec<_>>>()?;
            wire(w::Committed::verify(
                &f.pair,
                tx.statement.clone(),
                records.try_into().map_err(|_| Error::Invalid)?,
            ))?;
            Ok(())
        })();
        stop.store(true, Ordering::SeqCst);
        service.join().map_err(|_| Error::StorageUnavailable)??;
        result
    })
}

#[test]
fn node_prelock_response_outlives_ten_seconds_and_fence_returns_stale() -> R {
    use std::{
        io::{Read, Write},
        os::unix::{fs::PermissionsExt, net::UnixListener},
        sync::atomic::AtomicBool,
        time::{Duration, Instant},
    };
    let mut f = Fixture::new("w")?;
    f.bootstrap()?;
    let candidate = f.statement(w::PUBLISH)?;
    let candidate_id = wire(candidate.identity())?;
    let fence = f.statement(w::FENCE)?;
    let parent = PathBuf::from(std::env::var_os("PNDR_S12H_PRIVATE_DIR").ok_or(Error::Invalid)?);
    let barrier_endpoint = parent.join("pw.sock");
    let listener = UnixListener::bind(&barrier_endpoint).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(&barrier_endpoint, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::StorageUnavailable)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::StorageUnavailable)?;
    v::configure_s12h_prepare_pause(
        *f.s(0)?.pin().service(),
        barrier_endpoint.clone(),
        candidate.request,
    )?;
    drop(f.d[0].store.take());
    let node = mailbox::Node::open_with_clock(&f.d[0].root, f.m.clone(), f.clock.clone())?;
    let a_store = node.test_store();
    let endpoint = f.d[0].root.join("m.sock");
    let stop = Arc::new(AtomicBool::new(false));
    std::thread::scope(|scope| -> R {
        let stopped = stop.clone();
        let service = scope.spawn(move || node.serve(stopped));
        let result = (|| -> R {
            let worker = scope.spawn(|| -> R {
                let query = random()?;
                let request = v::request(
                    v::PREPARE,
                    &f.d[0].credentials.writer,
                    query,
                    &v::prepare_body(&candidate, None)?,
                )?;
                let response =
                    mailbox::laboratory::exchange_s12h_prelock(&endpoint, &request, v::MAX_WIRE)?;
                need(matches!(
                    v::response_body(&response, v::PREPARE, &query),
                    Err(Error::Stale)
                ))
            });
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut barrier = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => return Err(Error::Busy),
                }
            };
            barrier
                .set_read_timeout(Some(Duration::from_secs(10)))
                .map_err(|_| Error::StorageUnavailable)?;
            let mut raw = Vec::new();
            barrier
                .read_to_end(&mut raw)
                .map_err(|_| Error::StorageUnavailable)?;
            let mut expected = b"PNDR-S12H-PROVIDER-PREPARE-BARRIER-v1\n".to_vec();
            expected.extend(a_store.pin().service());
            expected.extend(candidate.request);
            expected.extend(candidate_id);
            need(raw == expected)?;
            // The real signed request remains in flight beyond the unchanged
            // ordinary 10s timeout, with no Store.write lock held.
            std::thread::sleep(Duration::from_secs(11));
            let a = a_store.publication_prepare(&f.d[0].credentials.recovery, &fence, None)?;
            let b = f
                .s(1)?
                .publication_prepare(&f.d[1].credentials.recovery, &fence, Some(&a))?;
            let id = wire(fence.identity())?;
            let decision =
                a_store.publication_decide(&f.d[0].credentials.recovery, id, Some(&b), true)?;
            let resolved =
                f.s(1)?
                    .publication_resolve(&f.d[1].credentials.recovery, &fence, &a, &decision)?;
            let settled =
                a_store.publication_settle(&f.d[0].credentials.recovery, id, &resolved)?;
            wire(w::Committed::verify(
                &f.pair,
                fence.clone(),
                [
                    a.bytes(),
                    b.bytes(),
                    decision.bytes(),
                    resolved.bytes(),
                    settled.bytes(),
                ],
            ))?;
            let before_release = a_store.test_publication_oracle()?;
            barrier
                .write_all(&[0])
                .map_err(|_| Error::StorageUnavailable)?;
            barrier
                .shutdown(std::net::Shutdown::Write)
                .map_err(|_| Error::StorageUnavailable)?;
            worker.join().map_err(|_| Error::StorageUnavailable)??;
            need(a_store.test_publication_oracle()? == before_release)?;
            need(matches!(
                a_store.publication_get(&f.d[0].credentials.read, candidate_id),
                Err(Error::MissingObject)
            ))?;
            need(
                a_store
                    .publication_current(&f.d[0].credentials.read)?
                    .statement
                    == fence,
            )
        })();
        stop.store(true, Ordering::SeqCst);
        service.join().map_err(|_| Error::StorageUnavailable)??;
        result
    })?;
    drop(listener);
    std::fs::remove_file(barrier_endpoint).map_err(|_| Error::StorageUnavailable)?;
    Ok(())
}

#[test]
fn authenticated_prepare_pauses_before_lock_and_fence_makes_it_stale() -> R {
    use std::{
        io::{Read, Write},
        os::unix::{fs::PermissionsExt, net::UnixListener},
        time::{Duration, Instant},
    };
    need(Error::from_byte(9).is_none())?;
    let query = random()?;
    let stale_response = v::response(v::PREPARE, &query, Err(Error::Stale));
    need(matches!(
        v::response_body(&stale_response, v::PREPARE, &query),
        Err(Error::Stale)
    ))?;
    let f = Fixture::new("prelock-race")?;
    f.bootstrap()?;
    let old = f.statement(w::PUBLISH)?;
    let old_id = wire(old.identity())?;
    let fence = f.statement(w::FENCE)?;
    let parent = PathBuf::from(std::env::var_os("PNDR_S12H_PRIVATE_DIR").ok_or(Error::Invalid)?);
    let endpoint = parent.join("pp.sock");
    let listener = UnixListener::bind(&endpoint).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::StorageUnavailable)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::StorageUnavailable)?;
    v::configure_s12h_prepare_pause(*f.s(0)?.pin().service(), endpoint.clone(), old.request)?;
    let before = f.s(0)?.test_publication_oracle()?;
    std::thread::scope(|scope| -> R {
        let worker = scope.spawn(|| {
            request_publication(
                f.s(0)?,
                &f.m,
                v::PREPARE,
                &f.d[0].credentials.writer,
                random()?,
                &v::prepare_body(&old, None)?,
            )
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut barrier = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(_) => return Err(Error::Busy),
            }
        };
        barrier
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|_| Error::StorageUnavailable)?;
        let mut raw = Vec::new();
        barrier
            .read_to_end(&mut raw)
            .map_err(|_| Error::StorageUnavailable)?;
        let mut expected = b"PNDR-S12H-PROVIDER-PREPARE-BARRIER-v1\n".to_vec();
        expected.extend(f.s(0)?.pin().service());
        expected.extend(old.request);
        expected.extend(old_id);
        need(raw == expected && f.s(0)?.test_publication_oracle()? == before)?;
        // Actual FENCE finishes while the old PREPARE is paused. If the pause
        // held Store.write, this finite test would not reach release.
        let committed = f.commit(&fence)?;
        need(committed.statement().generation + 1 == f.snapshot(0)?.generation)?;
        barrier
            .write_all(&[0])
            .map_err(|_| Error::StorageUnavailable)?;
        barrier
            .shutdown(std::net::Shutdown::Write)
            .map_err(|_| Error::StorageUnavailable)?;
        need(matches!(
            worker.join().map_err(|_| Error::StorageUnavailable)?,
            Err(Error::Stale)
        ))?;
        need(matches!(
            f.s(0)?.publication_get(&f.d[0].credentials.read, old_id),
            Err(Error::MissingObject)
        ))?;
        let tx = f.s(0)?.publication_current(&f.d[0].credentials.read)?;
        need(tx.statement == fence)?;
        Ok(())
    })?;
    drop(listener);
    std::fs::remove_file(endpoint).map_err(|_| Error::StorageUnavailable)?;
    Ok(())
}

#[test]
fn publication_terminal_replication_preserves_b_complete_history() -> R {
    let mut f = Fixture::new("terminal-replication")?;
    let first = f.bootstrap()?;
    let first_id = wire(first.statement().identity())?;
    let terminal = f
        .s(0)?
        .publication_get(&f.d[0].credentials.read, first_id)?;
    need(terminal.records.len() == 5)?;
    need(
        f.s(1)?
            .publication_get(&f.d[1].credentials.read, first_id)?
            .records
            .len()
            == 4,
    )?;
    let before = f.s(1)?.test_publication_oracle()?;
    f.s(1)?
        .publication_retain_terminal(&f.d[1].credentials.recovery, &terminal)?;
    need(f.s(1)?.test_publication_oracle()? == before)?;
    f.s(1)?
        .publication_retain_terminal(&f.d[1].credentials.recovery, &terminal)?;
    f.reopen()?;
    need(
        f.s(1)?
            .publication_get(&f.d[1].credentials.read, first_id)?
            .encode()?
            == terminal.encode()?,
    )?;
    let next = f.statement(w::PUBLISH)?;
    f.commit(&next)?;
    let history = f.s(1)?.publication_history_data()?;
    need(history.len() == 2 && history[0].records.len() == 5 && history[1].records.len() == 4)?;
    let wrong = f
        .s(0)?
        .publication_get(&f.d[0].credentials.read, wire(next.identity())?)?;
    let mut foreign = v::Transaction {
        statement: terminal.statement,
        records: wrong.records,
    };
    need(
        f.s(1)?
            .publication_retain_terminal(&f.d[1].credentials.recovery, &foreign)
            == Err(Error::ImmutableConflict),
    )?;
    foreign.records.clear();
    need(
        f.s(1)?
            .publication_retain_terminal(&f.d[1].credentials.recovery, &foreign)
            == Err(Error::Denied),
    )?;
    Ok(())
}

#[test]
fn publication_abort_preserves_optional_b_prepare_complete_terminal_history() -> R {
    use mailbox::migration::pndr_terminal::{TerminalFloor, TerminalPhase, TerminalPrefix};

    for prepared_b in [false, true] {
        let mut f = Fixture::new(if prepared_b {
            "abort-with-b"
        } else {
            "abort-without-b"
        })?;
        f.bootstrap()?;
        // Independent actual per-domain floors precede this operation. They
        // must not be reconstructed from the candidate ABORT proof itself.
        let snapshots = [f.snapshot(0)?, f.snapshot(1)?];
        let floors = snapshots.map(|snapshot| TerminalFloor {
            revision: snapshot.revision,
            cut: snapshot.cut,
        });
        let statement = f.statement(w::PUBLISH)?;
        let id = wire(statement.identity())?;
        let a = f
            .s(0)?
            .publication_prepare(f.cap(0, &statement), &statement, None)?;
        let b = if prepared_b {
            Some(
                f.s(1)?
                    .publication_prepare(f.cap(1, &statement), &statement, Some(&a))?,
            )
        } else {
            None
        };
        // Exercise the actual authenticated wire dispatcher, including the
        // already supported optional peer field of the ABORT body.
        let body = v::decide_body(id, b.as_ref());
        let abort = wire(w::Record::parse(
            &request_publication(
                f.s(0)?,
                &f.m,
                v::ABORT,
                &f.d[0].credentials.recovery,
                id,
                &body,
            )?,
            &f.pair,
        ))?;
        need(abort.fields().phase == w::ABORT && abort.fields().peer_record == a.identity())?;
        let resolved =
            f.s(1)?
                .publication_resolve(&f.d[1].credentials.recovery, &statement, &a, &abort)?;
        f.s(0)?
            .publication_settle(&f.d[0].credentials.recovery, id, &resolved)?;
        let terminal = f.s(0)?.publication_get(&f.d[0].credentials.read, id)?;
        let records: Vec<_> = terminal
            .records
            .iter()
            .map(|record| record.bytes())
            .collect();
        let prefix = TerminalPrefix::verify(&f.pair, statement.clone(), floors, &records);
        assert!(
            prefix.is_ok(),
            "ABORT proof must retain every authentic per-domain predecessor"
        );
        need(prefix.map_err(|_| Error::Invalid)?.phase() == TerminalPhase::AbortSettled)?;
        need(terminal.records.len() == if prepared_b { 5 } else { 4 })?;
        let before = [
            f.s(0)?.test_publication_oracle()?,
            f.s(1)?.test_publication_oracle()?,
        ];
        need(
            request_publication(
                f.s(0)?,
                &f.m,
                v::ABORT,
                &f.d[0].credentials.recovery,
                id,
                &body,
            )? == abort.bytes(),
        )?;
        if prepared_b {
            // Dropping an admitted peer is a different request, not permission
            // to return or rewrite the original retained ABORT response.
            need(matches!(
                request_publication(
                    f.s(0)?,
                    &f.m,
                    v::ABORT,
                    &f.d[0].credentials.recovery,
                    id,
                    &v::decide_body(id, None),
                ),
                Err(Error::ImmutableConflict)
            ))?;
        }
        let terminal_body = terminal.encode()?;
        for _ in 0..2 {
            need(
                request_publication(
                    f.s(1)?,
                    &f.m,
                    v::RETAIN_TERMINAL,
                    &f.d[1].credentials.recovery,
                    id,
                    &terminal_body,
                )?
                .is_empty(),
            )?;
        }
        need(
            f.s(0)?.test_publication_oracle()? == before[0]
                && f.s(1)?.test_publication_oracle()? == before[1],
        )?;
        f.reopen()?;
        need(
            request_publication(
                f.s(1)?,
                &f.m,
                v::RETAIN_TERMINAL,
                &f.d[1].credentials.recovery,
                id,
                &terminal_body,
            )?
            .is_empty(),
        )?;
        need(
            f.s(0)?.test_publication_oracle()? == before[0]
                && f.s(1)?.test_publication_oracle()? == before[1],
        )?;
        for index in 0..2 {
            let stored = f
                .s(index)?
                .publication_get(&f.d[index].credentials.read, id)?;
            need(stored.encode()? == terminal.encode()?)?;
            let discovered = f.s(index)?.publication_history_data()?;
            let retained = discovered
                .iter()
                .find(|tx| tx.statement == statement)
                .ok_or(Error::Invalid)?;
            need(retained.encode()? == terminal.encode()?)?;
            let records: Vec<_> = retained
                .records
                .iter()
                .map(|record| record.bytes())
                .collect();
            let prefix = TerminalPrefix::verify(&f.pair, statement.clone(), floors, &records)
                .map_err(|_| Error::Invalid)?;
            need(prefix.phase() == TerminalPhase::AbortSettled)?;
            need(
                request_publication(
                    f.s(0)?,
                    &f.m,
                    v::ABORT,
                    &f.d[0].credentials.recovery,
                    id,
                    &body,
                )? == abort.bytes(),
            )?;
        }
    }
    Ok(())
}

#[test]
fn publication_legacy_enrollment_barrier_preserves_exact_marker_retry() -> R {
    use ed25519_dalek::{Signer, SigningKey};
    use mailbox::migration::{self as migration, pndr_directory as directory, wire as arrangement};
    let f = Fixture::new("legacy-enrollment-barrier")?;
    let committed = f.bootstrap()?;
    let parent = f.d[0].root.parent().ok_or(Error::Invalid)?;
    let mut extra = Vec::new();
    for label in ["c", "d"] {
        extra.push(Fixture::domain(
            &parent.join(format!("pub-legacy-enrollment-barrier-{label}")),
            *f.d[0].e.pin.network(),
            f.d[0].e.lane.writer_session,
            f.m.clone(),
            f.clock.clone(),
            false,
        )?);
    }
    // A keeps its real historical A/B marker. C has no legacy marker and is
    // independently provisioned before this additive A/C migration enrollment.
    let domains = [&f.d[0], &extra[0], &f.d[1], &extra[1]];
    let authority = SigningKey::from_bytes(&random()?);
    let enrollment = arrangement::Enrollment {
        original: f.pair.original,
        network: *f.d[0].e.pin.network(),
        directory_key: authority.verifying_key().to_bytes(),
        domains: std::array::from_fn(|slot| w::Domain {
            service: *domains[slot].e.pin.service(),
            key: *domains[slot].e.pin.public_key(),
            enrollment: domains[slot].e.identity(&f.m),
        }),
        namespaces: std::array::from_fn(|slot| domains[slot].e.namespace),
        initial_slots: [0, 1],
        retention_until: 130,
        capacity: w::Capacity::Legacy,
        initial_native: committed.statement().native.clone(),
        initial_writer_generation: f.d[0].e.lane.writer_generation,
        initial_session: f.d[0].e.lane.writer_session,
    };
    let roster = directory::Roster {
        network: enrollment.network,
        directory_key: enrollment.directory_key,
        generation: 1,
        not_before: 99,
        expires_at: 130,
        services: std::array::from_fn(|slot| directory::Descriptor {
            slot: slot as u8,
            service: enrollment.domains[slot].service,
            public_key: enrollment.domains[slot].key,
            protocol: 1,
            suite: 1,
            operator: format!("operator-{slot}"),
            failure_domain: format!("domain-{slot}"),
            endpoint: format!("service-{slot}"),
            limits: directory::Limits {
                objects: 256,
                bytes: 4194304,
                object_bytes: 65536,
                catalog_records: 4096,
                control_records: 4096,
                migration_records: 4096,
                completion_objects: 8,
                completion_bytes: 524288,
                retention_seconds: 1000,
            },
        }),
    };
    let mut signed = roster.encode().map_err(|_| Error::Invalid)?;
    signed.extend(
        authority
            .sign(&directory::signature_message(&signed).map_err(|_| Error::Invalid)?)
            .to_bytes(),
    );
    let proof = arrangement::AnchorProof {
        enrollment: enrollment.clone(),
        directory: signed,
        epochs: vec![arrangement::EpochProof {
            history: Vec::new(),
            transition: None,
        }],
    };
    let mut credentials = Vec::new();
    for (slot, domain) in domains.iter().enumerate() {
        credentials.push(
            domain
                .store
                .as_ref()
                .ok_or(Error::Invalid)?
                .enroll_migration(
                    &enrollment,
                    slot as u8,
                    migration::MigrationProfile {
                        metadata_bytes: migration::FINITE_METADATA_BYTES as u64,
                        metadata_records: 4096,
                    },
                )?,
        );
    }
    let current = arrangement::Arrangement::genesis(&enrollment).map_err(|_| Error::Invalid)?;
    let current_pair = current.pair(&enrollment).map_err(|_| Error::Invalid)?;
    for slot in 0..2 {
        domains[slot]
            .store
            .as_ref()
            .ok_or(Error::Invalid)?
            .migration_activate(&credentials[slot].maintenance, &proof)?;
    }
    let c = domains[1].store.as_ref().ok_or(Error::Invalid)?;
    let before = c.test_publication_metadata()?;
    need(c.enroll_publication(&current_pair, 1, ZERO) == Err(Error::Stale))?;
    need(c.test_publication_metadata()? == before)?;
    f.s(0)?.enroll_publication(&f.pair, 0, ZERO)?;
    let intent = arrangement::MigrationIntent {
        enrollment: enrollment.identity().map_err(|_| Error::Invalid)?,
        request: random()?,
        new: current
            .successor(&enrollment, [1, 3])
            .map_err(|_| Error::Invalid)?,
        old: current,
        survivor: 1,
        target: 3,
        retention_until: 130,
    };
    let view = f
        .s(0)?
        .migration_drain_departing(&credentials[0].maintenance, &intent, &proof)?;
    need(view.inventory.source == 0)?;
    // This retry only returns the already durable, identical historical marker;
    // it cannot bootstrap a replacement namespace or restore currentness.
    f.s(0)?.enroll_publication(&f.pair, 0, ZERO)?;
    need(f.s(0)?.enroll_publication(&current_pair, 0, ZERO) == Err(Error::ImmutableConflict))?;
    f.s(0)?.audit()?;
    c.audit()?;
    Ok(())
}
