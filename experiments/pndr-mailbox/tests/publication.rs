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
use mailbox::{
    Node, Result, admission, authority_renewal, authority_store, catalog, journal, laboratory,
    migration, migration_client, pndr_directory, pndr_private_routes, pndr_publication,
    private_gateway, private_root, protocol, publication, s23_bootstrap, store,
};
use mailbox::{
    Stage, metric, pndr_s28_capacity, pndr_s28_grant, private_read, read_deadline, s25_requests,
    write_deadline,
};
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
    let retained = prefix.retained_sets()[0].fields();
    let mut exact_retained = vec![(
        retained.original_grant,
        retained.original_request,
        retained.members.iter().map(|m| m.length).collect(),
    )];
    need(mailbox::laboratory::schedule_preflight(&prefix, &exact_retained, 0)? == before)?;
    // A prospective upper bound is not the exact signed retained set. Keep
    // this refusal: resumed callers must project the original ciphertext size.
    exact_retained[0].2[0] = 61129;
    need(matches!(
        mailbox::laboratory::schedule_preflight(&prefix, &exact_retained, 0),
        Err(Error::Invalid)
    ))?;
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
fn current_writer_authority_probe_is_bodyless_and_preserves_publication_state() -> R {
    use std::sync::atomic::AtomicBool;
    let mut f = Fixture::new("u")?;
    f.bootstrap()?;
    let fence = f.statement(w::FENCE)?;
    let fenced = f.commit(&fence)?;
    let writer = f
        .s(0)?
        .publication_writer(&f.d[0].credentials.recovery, &fenced)?;
    for domain in &mut f.d {
        drop(domain.store.take());
    }
    let node = mailbox::Node::open_with_clock(&f.d[0].root, f.m.clone(), f.clock.clone())?;
    let store = node.test_store();
    let endpoint = f.d[0].root.join("m.sock");
    let stop = Arc::new(AtomicBool::new(false));
    std::thread::scope(|scope| -> R {
        let stopped = stop.clone();
        let service = scope.spawn(move || node.serve(stopped));
        let result = (|| -> R {
            let before = store.test_publication_oracle()?;
            let current = store
                .publication_current(&f.d[0].credentials.read)?
                .encode()?;
            let allocations = f.m.snapshot()[mailbox::metric::BODY_ALLOCS];
            for cap in [
                &writer,
                &f.d[0].credentials.writer, // genuine previous epoch
                &f.d[0].credentials.read,   // wrong right
                &f.d[1].credentials.writer, // genuine other service/context
            ] {
                let query = random()?;
                let request = v::request(v::CURRENT_WRITER_AUTHORITY, cap, query, &[])?;
                need(request.len() == 420)?;
                let response = mailbox::laboratory::exchange(&endpoint, &request, 47)?;
                if cap.bytes() == writer.bytes() {
                    need(
                        v::response_body(&response, v::CURRENT_WRITER_AUTHORITY, &query)?
                            .is_empty(),
                    )?;
                } else {
                    need(
                        response.as_slice()
                            == p::response(0, &[0; 32], Err(Error::Denied)).as_slice(),
                    )?;
                }
            }
            // A body-bearing authority request is refused before allocation.
            let mut invalid = v::request(v::CURRENT_WRITER_AUTHORITY, &writer, random()?, &[])?;
            invalid[..4].copy_from_slice(&417u32.to_be_bytes());
            invalid[416..420].copy_from_slice(&1u32.to_be_bytes());
            let response = mailbox::laboratory::exchange(&endpoint, &invalid, 47)?;
            need(response.as_slice() == p::response(0, &[0; 32], Err(Error::Denied)).as_slice())?;
            need(
                v::request_for_capacity(
                    v::CURRENT_WRITER_AUTHORITY,
                    &writer,
                    random()?,
                    &[],
                    w::Capacity::DposI5LocalV1,
                )
                .is_err(),
            )?;
            need(f.m.snapshot()[mailbox::metric::BODY_ALLOCS] == allocations)?;
            need(store.test_publication_oracle()? == before)?;
            need(
                store
                    .publication_current(&f.d[0].credentials.read)?
                    .encode()?
                    == current,
            )
        })();
        stop.store(true, Ordering::SeqCst);
        service.join().map_err(|_| Error::StorageUnavailable)??;
        result
    })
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
    let mut first_statement = f.statement(w::PUBLISH)?;
    first_statement.native.command_kind = 2;
    let first = f.commit(&first_statement)?;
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
    let terminal_raw = terminal.encode()?;
    let prefix_raw = f
        .s(1)?
        .publication_current(&f.d[1].credentials.read)?
        .encode()?;
    let mut action = laboratory::S23TerminalRetention {
        attempt_index: 6,
        pins: [[1; 32]; 8],
        allow_already_exact: false,
    };
    action.pins[2] = laboratory::s23_terminal_sha256(&wire(terminal.statement.encode())?);
    action.pins[3] = laboratory::s23_terminal_sha256(&terminal_raw);
    action.pins[4] = laboratory::s23_terminal_sha256(&prefix_raw);
    need(!laboratory::s23_terminal_precheck(
        &f.pair,
        &action,
        &terminal_raw,
        &terminal_raw,
        &prefix_raw,
    )?)?;
    let projection = f
        .s(1)?
        .publication_terminal_retention_projection(&f.d[1].credentials.recovery)?;
    need(
        f.s(1)?
            .publication_terminal_retention_projection(&f.d[1].credentials.read)
            == Err(Error::Denied),
    )?;
    need(
        f.s(1)?
            .publication_terminal_retention_projection(&f.d[1].credentials.writer)
            == Err(Error::Denied),
    )?;
    for index in [2, 3, 4] {
        let mut wrong = action.clone();
        wrong.pins[index][0] ^= 1;
        need(
            laboratory::s23_terminal_precheck(
                &f.pair,
                &wrong,
                &terminal_raw,
                &terminal_raw,
                &prefix_raw,
            )
            .is_err(),
        )?;
    }
    let mut reordered = v::Transaction::parse(&prefix_raw, &f.pair)?;
    reordered.records.swap(0, 1);
    let reordered = reordered.encode()?;
    let mut wrong = action.clone();
    wrong.pins[4] = laboratory::s23_terminal_sha256(&reordered);
    need(
        laboratory::s23_terminal_precheck(
            &f.pair,
            &wrong,
            &terminal_raw,
            &terminal_raw,
            &reordered,
        )
        .is_err(),
    )?;
    let mut corrupt = prefix_raw.clone();
    *corrupt.last_mut().ok_or(Error::Invalid)? ^= 1;
    wrong.pins[4] = laboratory::s23_terminal_sha256(&corrupt);
    need(
        laboratory::s23_terminal_precheck(&f.pair, &wrong, &terminal_raw, &terminal_raw, &corrupt)
            .is_err(),
    )?;
    need(
        laboratory::s23_terminal_precheck(
            &f.pair,
            &action,
            &terminal_raw,
            &prefix_raw,
            &prefix_raw,
        )
        .is_err(),
    )?;
    let before = f.s(1)?.test_publication_oracle()?;
    f.s(1)?
        .publication_retain_terminal(&f.d[1].credentials.recovery, &terminal)?;
    need(f.s(1)?.test_publication_oracle()? == before)?;
    need(
        f.s(1)?
            .publication_terminal_retention_projection(&f.d[1].credentials.recovery)?
            == projection,
    )?;
    need(
        laboratory::s23_terminal_precheck(
            &f.pair,
            &action,
            &terminal_raw,
            &terminal_raw,
            &terminal_raw,
        )
        .is_err(),
    )?;
    action.allow_already_exact = true;
    need(laboratory::s23_terminal_precheck(
        &f.pair,
        &action,
        &terminal_raw,
        &terminal_raw,
        &terminal_raw,
    )?)?;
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

// Deliberately test-local: this is neither a provider open/recovery path nor a
// generic database exporter. The retained entry requires stopped providers and
// the original controller's exclusive lock throughout the inspection.
mod s23_native2_readonly {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{
        collections::BTreeMap,
        fs::{self, File, OpenOptions},
        io::Read,
        os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    };

    const MAX_DB_FILES: usize = 256;
    const MAX_DB_FILE: u64 = 64 * 1024 * 1024;
    const MAX_DB_BYTES: u64 = 256 * 1024 * 1024;
    const PHASES: [u8; 5] = [
        w::PREPARED_A,
        w::PREPARED_B,
        w::COMMIT,
        w::RESOLVED_COMMIT,
        w::SETTLED_COMMIT,
    ];

    fn io<T>(result: std::io::Result<T>) -> R<T> {
        result.map_err(|_| Error::StorageUnavailable)
    }
    fn directory(path: &Path) -> R {
        let m = io(fs::symlink_metadata(path))?;
        need(
            m.is_dir()
                && !m.file_type().is_symlink()
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o777 == 0o700,
        )?;
        need(io(path.canonicalize())? == path)
    }
    fn private_file(path: &Path, max: u64) -> R<File> {
        let file = io(OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path))?;
        let m = io(file.metadata())?;
        need(
            m.is_file()
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o777 == 0o600
                && m.nlink() == 1
                && m.len() <= max,
        )?;
        Ok(file)
    }
    fn bounded_file(path: &Path, max: u64) -> R<Vec<u8>> {
        let mut raw = Vec::new();
        io(private_file(path, max)?.take(max + 1).read_to_end(&mut raw))?;
        need(raw.len() as u64 <= max)?;
        Ok(raw)
    }
    // Includes every original flat DB file, including WAL, LOCK, manifest,
    // options and LOG. Hashes and names are compared privately, never printed.
    fn fingerprint(path: &Path) -> R<BTreeMap<std::ffi::OsString, (u64, [u8; 32])>> {
        directory(path)?;
        let mut result = BTreeMap::new();
        let mut total = 0u64;
        for entry in io(fs::read_dir(path))? {
            need(result.len() < MAX_DB_FILES)?;
            let entry = io(entry)?;
            let mut file = private_file(&entry.path(), MAX_DB_FILE)?;
            let before = io(file.metadata())?;
            total = total.checked_add(before.len()).ok_or(Error::Invalid)?;
            need(total <= MAX_DB_BYTES)?;
            let mut digest = Sha256::new();
            let mut read = 0u64;
            let mut buffer = [0u8; 16384];
            loop {
                let n = io(file.read(&mut buffer))?;
                if n == 0 {
                    break;
                }
                read = read.checked_add(n as u64).ok_or(Error::Invalid)?;
                need(read <= before.len())?;
                digest.update(&buffer[..n]);
            }
            let after = io(file.metadata())?;
            need(
                read == before.len()
                    && before.len() == after.len()
                    && before.dev() == after.dev()
                    && before.ino() == after.ino()
                    && before.mtime() == after.mtime()
                    && before.mtime_nsec() == after.mtime_nsec()
                    && before.ctime() == after.ctime()
                    && before.ctime_nsec() == after.ctime_nsec(),
            )?;
            need(
                result
                    .insert(entry.file_name(), (read, digest.finalize().into()))
                    .is_none(),
            )?;
        }
        Ok(result)
    }
    fn row(db: &rocksdb::DB, key: &[u8], maximum: usize) -> R<Option<Vec<u8>>> {
        let pinned = db.get_pinned(key).map_err(|_| Error::IntegrityFailure)?;
        pinned
            .map(|raw| {
                need(raw.len() <= maximum)?;
                Ok(raw.to_vec())
            })
            .transpose()
    }
    fn exact(db: &rocksdb::DB, key: &[u8], size: usize) -> R<Vec<u8>> {
        let raw = row(db, key, size)?.ok_or(Error::Invalid)?;
        need(raw.len() == size)?;
        Ok(raw)
    }
    fn key(tag: u8, id: &p::Id) -> Vec<u8> {
        [vec![tag, 1], id.to_vec()].concat()
    }
    fn counter(raw: &[u8]) -> R<u64> {
        Ok(u64::from_be_bytes(
            raw.try_into().map_err(|_| Error::Invalid)?,
        ))
    }
    #[derive(Default)]
    struct Projection {
        present: bool,
        phases: u8,
        committed: bool,
        head_matches: bool,
        publication_matches: bool,
        pending_matches: bool,
        charge: u64,
        members: u64,
        bytes: u64,
        spent: u64,
        transactions: u64,
        record_ids: [p::Id; 5],
    }
    fn validate_records(
        pair: &w::Pair,
        statement: &w::Statement,
        records: &[Option<w::Record>; 5],
    ) -> R<bool> {
        for (i, record) in records.iter().enumerate() {
            if let Some(record) = record {
                wire(record.matches(statement, PHASES[i]))?;
                need(record.fields().domain == [0, 1, 0, 1, 0][i])?;
                if i != 0 {
                    let previous = records[i - 1].as_ref().ok_or(Error::Invalid)?;
                    need(record.fields().peer_record == previous.identity())?;
                }
            }
        }
        for (old, new) in [(0, 2), (2, 4), (1, 3)] {
            if let Some(new) = &records[new] {
                let old = records[old].as_ref().ok_or(Error::Invalid)?;
                need(
                    new.fields().previous == old.identity()
                        && old.fields().revision.checked_add(1) == Some(new.fields().revision),
                )?;
            }
        }
        if records.iter().all(Option::is_some) {
            let raw = records
                .each_ref()
                .map(|r| r.as_ref().map(w::Record::bytes).unwrap_or(&[]));
            wire(w::Committed::verify(pair, statement.clone(), raw))?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    fn project(
        db: &rocksdb::DB,
        pair: &w::Pair,
        statement: &w::Statement,
        domain: usize,
    ) -> R<Projection> {
        need(domain < 2 && row(db, b"m\x01\x02", 32)?.is_none())?;
        let pair_bytes = wire(pair.encode())?;
        let mut marker = (pair_bytes.len() as u32).to_be_bytes().to_vec();
        marker.extend(pair_bytes);
        marker.push(domain as u8);
        need(exact(db, b"v\x01", marker.len())? == marker)?;
        let id = wire(statement.identity())?;
        let state = exact(db, b"w\x01", 208)?;
        need(counter(&state[..8])? == statement.generation && state[8..40] == statement.session)?;
        let funding = exact(db, b"h\x01", 32)?;
        let mut out = Projection {
            head_matches: state[40..72] == statement.native.head,
            publication_matches: state[72..104] == id,
            pending_matches: state[144..176] == id,
            spent: counter(&funding[..8])?,
            transactions: counter(&funding[24..])?,
            ..Projection::default()
        };
        let tx = row(db, &key(b't', &id), 184)?;
        let saved = row(db, &key(b'x', &id), pair.capacity.max_statement())?;
        let Some(tx) = tx else {
            need(saved.is_none())?;
            return Ok(out);
        };
        need(tx.len() == 184 && saved.as_deref() == Some(wire(statement.encode())?.as_slice()))?;
        let mut records: [Option<w::Record>; 5] = std::array::from_fn(|_| None);
        for (i, raw_id) in tx[..160].chunks_exact(32).enumerate() {
            if raw_id != ZERO {
                let record_id = raw_id.try_into().map_err(|_| Error::Invalid)?;
                let record = wire(w::Record::parse(
                    &exact(db, &key(b'y', &record_id), 243)?,
                    pair,
                ))?;
                need(record.identity() == record_id)?;
                out.phases |= 1 << i;
                out.record_ids[i] = record_id;
                records[i] = Some(record);
            }
        }
        need(match domain {
            0 => matches!(out.phases, 1 | 7 | 31),
            _ => matches!(out.phases, 3 | 15 | 31),
        })?;
        out.committed = validate_records(pair, statement, &records)?;
        out.present = true;
        out.charge = counter(&tx[160..168])?;
        out.members = counter(&tx[168..176])?;
        out.bytes = counter(&tx[176..184])?;
        Ok(out)
    }
    fn inspect(
        database: &Path,
        diagnostic: &Path,
        pair: &w::Pair,
        statement: &w::Statement,
        domain: usize,
    ) -> R<Projection> {
        inspect_with(database, diagnostic, |db| {
            project(db, pair, statement, domain)
        })
    }
    // The same finite, default-CF, WAL-aware read-only open serves both exact
    // retained inspections. The closure cannot obtain a writable Store.
    fn inspect_with<T>(
        database: &Path,
        diagnostic: &Path,
        project: impl FnOnce(&rocksdb::DB) -> R<T>,
    ) -> R<T> {
        directory(database.parent().ok_or(Error::Invalid)?)?;
        let before = fingerprint(database)?;
        let diagnostic_parent = diagnostic.parent().ok_or(Error::Invalid)?;
        directory(diagnostic_parent)?;
        need(!diagnostic.starts_with(database))?;
        io(fs::DirBuilder::new().mode(0o700).create(diagnostic))?;
        directory(diagnostic)?;
        let result = (|| {
            let mut opts = rocksdb::Options::default();
            opts.create_if_missing(false);
            opts.create_missing_column_families(false);
            opts.set_db_log_dir(diagnostic);
            opts.set_wal_recovery_mode(rocksdb::DBRecoveryMode::AbsoluteConsistency);
            opts.set_paranoid_checks(true);
            opts.set_max_open_files(64);
            let families =
                rocksdb::DB::list_cf(&opts, database).map_err(|_| Error::IntegrityFailure)?;
            need(families == ["default"])?;
            // false reads existing WAL into the read-only view; it does not
            // recover/rewrite it. Missing whole WAL files remain UNKNOWN.
            let db = rocksdb::DB::open_for_read_only(&opts, database, false)
                .map_err(|_| Error::IntegrityFailure)?;
            project(&db)
        })();
        need(before == fingerprint(database)?)?;
        result
    }

    struct CapacityProjection {
        accounting: [u64; 16],
        publication: [u64; 4],
        events: u64,
        objects: u64,
        bytes: u64,
        grants: Vec<(u64, u64, u64, u64)>,
        policy: a::Policy,
        limits: Limits,
    }
    fn ids_key(tag: u8, ids: &[&p::Id]) -> Vec<u8> {
        let mut out = vec![tag, 1];
        for id in ids {
            out.extend_from_slice(*id);
        }
        out
    }
    fn counts12(raw: &[u8]) -> R<(u64, u64)> {
        need(raw.len() == 12)?;
        Ok((
            u64::from(u32::from_be_bytes(
                raw[..4].try_into().map_err(|_| Error::Invalid)?,
            )),
            counter(&raw[4..])?,
        ))
    }
    fn numbers<const N: usize>(raw: &[u8]) -> R<[u64; N]> {
        need(raw.len() == N * 8)?;
        let mut out = [0; N];
        for (dst, raw) in out.iter_mut().zip(raw.chunks_exact(8)) {
            *dst = counter(raw)?;
        }
        Ok(out)
    }
    fn load_catalog(
        r: &mut laboratory::Cursor<'_>,
        pair: &w::Pair,
        domain: usize,
    ) -> R<c::Enrollment> {
        let m = Metrics::default();
        let pin = p::Pin::new(
            pair.original[..32].try_into().map_err(|_| Error::Invalid)?,
            pair.domains[domain].key,
            &m,
        )?;
        need(
            *pin.service() == pair.domains[domain].service
                && r.array::<32>()? == *pin.network()
                && r.array::<32>()? == *pin.public_key(),
        )?;
        let namespace = r.array()?;
        let catalog = r.array()?;
        let config = r.array()?;
        let account = r.array()?;
        let policy = r.array()?;
        let max = u64::from_be_bytes(r.array()?);
        let generation = u64::from_be_bytes(r.array()?);
        let discover = c::Discover::parse(r.take(c::CAP_LEN11)?, &pin, &m)?;
        let read = p::Capability::parse_for_capacity(r.take(p::CAP_LEN)?, &pin, &m, pair.capacity)?;
        c::Enrollment::new(
            pin, namespace, catalog, config, max, account, policy, generation, discover, read, &m,
        )
    }
    fn original_sender_catalogs(kit: &[u8]) -> R<(w::Pair, Vec<c::Enrollment>)> {
        let mut r = laboratory::Cursor::new(kit);
        r.tag(b"PNDRS19SK\x01")?;
        let pair = wire(w::Pair::parse_for_capacity(
            r.blob(4096)?,
            w::Capacity::S18LabV1,
        ))?;
        let recipient = wire(w::Pair::parse_for_capacity(r.blob(4096)?, pair.capacity))?;
        need(pair.original[..128] == recipient.original[..128])?;
        let mut catalogs = Vec::new();
        for domain in 0..2 {
            r.array::<32>()?;
            r.path()?;
            catalogs.push(load_catalog(&mut r, &pair, domain)?);
            r.take(444 + 2 * j::CAP_LEN12)?;
            need(r.byte()? == 3)?;
            r.take(3 * p::CAP_LEN)?;
            let n = usize::from(r.byte()?);
            need((1..=16).contains(&n))?;
            r.take(n * a::PERMISSION_LEN)?;
            r.path()?;
            load_catalog(&mut r, &recipient, domain)?;
            r.take(p::CAP_LEN + 2 * a::PERMISSION_LEN)?;
        }
        r.end()?;
        Ok((pair, catalogs))
    }
    fn catalog_material(raw: &[u8], e: &c::Enrollment) -> R<(Vec<p::Receipt>, Vec<a::Protected>)> {
        let mut r = laboratory::Cursor::new(raw);
        r.tag(b"PNDRS23OBS\x01")?;
        let mut receipts = Vec::new();
        let mut sets = Vec::new();
        let m = Metrics::default();
        // This exact probe format is an uncounted sequence of bounded blobs.
        // Cursor intentionally has no remaining method: consume by exact size.
        let mut offset = b"PNDRS23OBS\x01".len();
        while offset < raw.len() {
            need(receipts.len() + sets.len() < 256 && raw.len() - offset >= 4)?;
            let n = u32::from_be_bytes(
                raw[offset..offset + 4]
                    .try_into()
                    .map_err(|_| Error::Invalid)?,
            ) as usize;
            let item = r.blob(a::MAX_PROTECTED)?;
            offset = offset.checked_add(4 + n).ok_or(Error::Invalid)?;
            if item.starts_with(b"PNDRS09A\x01\x01") {
                need(sets.is_empty() && item.len() == p::RECEIPT_LEN)?;
                let object = item[170..202].try_into().map_err(|_| Error::Invalid)?;
                receipts.push(p::Receipt::verify(
                    item,
                    e.pin(),
                    e.namespace(),
                    &object,
                    &m,
                )?);
            } else {
                let saved = a::Protected::parse(item, e.pin(), &m)?;
                need(saved.fields().namespace == *e.namespace() && saved.fields().step == 0)?;
                sets.push(saved);
            }
        }
        r.end()?;
        need(!receipts.is_empty() && receipts.len() <= 160 && sets.len() <= 32)?;
        Ok((receipts, sets))
    }
    fn validate_capacity_counts(
        actual: [u64; 16],
        expected: [u64; 16],
        publication: [u64; 4],
        events: u64,
        policy: &a::Policy,
        limits: Limits,
    ) -> R {
        // Exact known signed materializations account for EVERY reservation.
        // Unknown active/expired reservations, renewals, drain, or disabled
        // grants cannot be silently treated as free capacity.
        need(actual == expected && actual[1] == 0 && actual[12] == 0 && actual[14] == 0)?;
        need(
            publication[1] == 0
                && publication[2] == 0
                && publication[3] <= w::MAX_TRANSACTIONS as u64,
        )?;
        need(
            actual[0] <= policy.lifetime_reservations
                && actual[3] <= policy.stage_objects
                && actual[4] <= policy.stage_bytes
                && actual[5] <= policy.protected_sets
                && actual[6] <= policy.protected_members
                && actual[7] <= policy.protected_bytes
                && actual[8] <= policy.prepaid
                && actual[9] + publication[3] <= policy.completion_records
                && actual[10] <= u64::from(limits.objects) - policy.completion_objects
                && actual[11] <= limits.bytes - policy.completion_bytes
                && events == actual[10] + actual[5]
                && events <= c::maximum_events(policy)?,
        )
    }
    fn capacity_project(
        db: &rocksdb::DB,
        e: &c::Enrollment,
        config: &[u8],
        material: &[u8],
        pair: &w::Pair,
        statement: &w::Statement,
        certificate: &v::Transaction,
        domain: usize,
    ) -> R<CapacityProjection> {
        let m = Metrics::default();
        need(
            p::hash(config, &m) == *e.config_digest()
                && exact(db, b"N\x01", config.len())? == config,
        )?;
        // S23 has no admitted migration obligations. Do not project around one.
        for k in [b"m\x01\x00", b"m\x01\x01", b"m\x01\x02"] {
            need(row(db, k, 65536)?.is_none())?;
        }
        let selected = project(db, pair, statement, domain)?;
        need(
            selected.present
                && selected.head_matches
                && selected.publication_matches
                && !selected.pending_matches
                && if domain == 0 {
                    selected.phases == 31
                } else {
                    matches!(selected.phases, 15 | 31)
                },
        )?;
        for i in 0..5 {
            if selected.record_ids[i] != ZERO {
                need(selected.record_ids[i] == certificate.records[i].identity())?;
            }
        }
        let state = exact(db, b"w\x01", 208)?;
        need(state[144..176] == ZERO)?;
        let floor = &certificate.records[if domain == 0 { 4 } else { 3 }];
        need(
            counter(&state[104..112])? == floor.fields().revision
                && state[112..144] == floor.identity(),
        )?;
        let (base11, _) = j::config_sections(config)?;
        let (base, funding, _) = c::config_sections(base11)?;
        let (capacity, offset) = store::namespace_config_capacity(base)?;
        need(capacity == w::Capacity::S18LabV1)?;
        let mut r = laboratory::Cursor::new(&base[offset..]);
        need(
            r.array::<32>()? == *e.pin().network()
                && r.array::<32>()? == *e.namespace()
                && r.array::<32>()? == *e.pin().public_key(),
        )?;
        let limits = Limits {
            objects: u32::from_be_bytes(r.array()?),
            bytes: u64::from_be_bytes(r.array()?),
        };
        limits.validate_for_capacity(capacity)?;
        let n = usize::from(r.byte()?);
        need((2..=8).contains(&n))?;
        let mut capabilities = Vec::new();
        for _ in 0..n {
            capabilities.push(p::Capability::parse_for_capacity(
                r.take(p::CAP_LEN)?,
                e.pin(),
                &m,
                capacity,
            )?);
        }
        r.end()?;
        let funded = a::FundedConfig::parse_with_pin(funding, e.pin(), &capabilities, limits, &m)?;
        need(
            funded.encode() == funding
                && funded.policy.account == *e.account()
                && funded.policy.id == *e.policy(),
        )?;
        let (receipts, sets) = catalog_material(material, e)?;
        let mut objects = BTreeMap::new();
        let mut expected_events = std::collections::BTreeSet::new();
        let mut grant_counts = BTreeMap::<p::Id, (u64, u64)>::new();
        let mut expected = [0u64; 16];
        let publication = numbers::<4>(&exact(db, b"h\x01", 32)?)?;
        expected[8] = publication[0];
        for receipt in &receipts {
            let f = receipt.fields();
            need(
                objects
                    .insert(f.object, a::Association::from_receipt(receipt))
                    .is_none(),
            )?;
            need(expected_events.insert((1u8, receipt.bytes().to_vec())))?;
            let ticket_raw = exact(
                db,
                &ids_key(b'V', &[&f.put_grant, &f.put_request]),
                a::TICKET_LEN + 16,
            )?;
            let ticket = a::Ticket::parse(&ticket_raw[..a::TICKET_LEN], e.pin(), &m)?;
            let t = ticket.fields();
            let materialized = counter(&ticket_raw[a::TICKET_LEN..a::TICKET_LEN + 8])?;
            need(
                t.namespace == f.namespace
                    && t.account == *e.account()
                    && t.policy == *e.policy()
                    && t.stage == f.put_grant
                    && t.request == f.put_request
                    && t.object == f.object
                    && t.length == f.length
                    && t.digest == f.digest
                    && t.generation == f.generation
                    && materialized >= t.admitted_at
                    && materialized < t.expires
                    && counter(&ticket_raw[a::TICKET_LEN + 8..])? == 0,
            )?;
            expected[13] = expected[13].max(t.admitted_at).max(materialized);
            for k in [
                ids_key(b'I', &[&f.namespace, &f.object]),
                ids_key(b'R', &[&f.namespace, &f.put_grant, &f.put_request]),
            ] {
                need(exact(db, &k, p::RECEIPT_LEN)? == receipt.bytes())?;
            }
            let count = grant_counts.entry(f.put_grant).or_default();
            count.0 += 1;
            count.1 += u64::from(f.length);
            expected[11] += u64::from(f.length);
        }
        let mut protected = std::collections::BTreeSet::new();
        let mut refs = std::collections::BTreeSet::new();
        for set in &sets {
            let f = set.fields();
            need(
                f.account == *e.account()
                    && f.policy == *e.policy()
                    && f.generation == e.generation()
                    && f.operation_grant == f.original_grant
                    && f.operation_request == f.original_request,
            )?;
            need(
                exact(
                    db,
                    &ids_key(b'P', &[&f.operation_grant, &f.operation_request]),
                    set.bytes().len(),
                )? == set.bytes(),
            )?;
            need(expected_events.insert((2u8, set.bytes().to_vec())))?;
            expected[8] = expected[8].checked_add(f.charge).ok_or(Error::Invalid)?;
            expected[13] = expected[13].max(f.recorded_at);
            for member in &f.members {
                need(objects.get(&member.object) == Some(member))?;
                protected.insert(member.object);
                let reference = ids_key(
                    b'M',
                    &[&member.object, &f.original_grant, &f.original_request],
                );
                need(exact(db, &reference, 1)? == [1])?;
                refs.insert(reference);
                expected[6] += 1;
                expected[7] += u64::from(member.length);
            }
        }
        expected[0] = receipts.len() as u64;
        expected[5] = sets.len() as u64;
        expected[10] = receipts.len() as u64;
        expected[15] = 1 + expected[0] + expected[5] + refs.len() as u64;
        for (id, object) in &objects {
            if !protected.contains(id) {
                expected[3] += 1;
                expected[4] += u64::from(object.length);
            }
        }
        let accounting = numbers::<16>(&exact(db, a::ACCOUNTING, 128)?)?;
        let head = exact(db, b"H\x01", 40)?;
        let events = counter(&head[..8])?;
        validate_capacity_counts(
            accounting,
            expected,
            publication,
            events,
            &funded.policy,
            limits,
        )?;
        need(row(db, a::DRAIN, 8)?.is_none())?;
        let mut previous = e.anchor(&m);
        for seq in 1..=events {
            let event = row(
                db,
                &[b"C\x01".as_slice(), &seq.to_be_bytes()].concat(),
                c::MAX_EVENT,
            )?
            .ok_or(Error::Invalid)?;
            let digest = c::test_event_hash(&event, &m)?;
            need(
                counter(&event[9..17])? == seq
                    && event[17..49] == previous
                    && expected_events.remove(&(event[49], event[54..].to_vec())),
            )?;
            previous = digest;
        }
        need(expected_events.is_empty() && previous == head[8..])?;
        let total = counts12(&exact(db, b"T\x01", 12)?)?;
        need(
            total == (expected[10], expected[11])
                && counts12(&exact(db, &ids_key(b'U', &[e.namespace()]), 12)?)? == total,
        )?;
        let mut grants = Vec::new();
        for cap in capabilities.iter().filter(|cap| cap.grant().right == 1) {
            let g = cap.grant();
            let actual = counts12(&exact(db, &ids_key(b'Q', &[&g.namespace, &g.id]), 12)?)?;
            need(
                g.namespace == *e.namespace()
                    && actual == grant_counts.remove(&g.id).unwrap_or_default()
                    && actual.0 <= u64::from(g.max_objects)
                    && actual.1 <= g.max_bytes,
            )?;
            grants.push((actual.0, actual.1, u64::from(g.max_objects), g.max_bytes));
        }
        need(grant_counts.is_empty() && grants.len() == 3)?;
        Ok(CapacityProjection {
            accounting,
            publication,
            events,
            objects: total.0,
            bytes: total.1,
            grants,
            policy: funded.policy,
            limits,
        })
    }

    // Native5 remains candidate DATA. This validates its retained binding and
    // descriptor bytes, not a native replay seal or publication permission.
    fn native5_binding(
        pair: &w::Pair,
        parent: &w::Statement,
        candidate: &w::Statement,
        binding: &[u8],
        descriptor: &[u8],
        archive: &[u8],
    ) -> R {
        let m = Metrics::default();
        need(
            parent.kind == w::PUBLISH
                && parent.capacity == pair.capacity
                && parent.pair == wire(pair.identity())?
                && candidate.kind == w::PUBLISH
                && candidate.capacity == pair.capacity
                && candidate.pair == wire(pair.identity())?
                && candidate.generation == parent.generation
                && candidate.session == parent.session
                && candidate.native.command_kind == 2
                && candidate.native.parent == parent.native.head
                && candidate.native.head != parent.native.head
                && wire(w::NativeBinding::parse(binding))? == candidate.native
                && !archive.is_empty()
                && archive.len() as u64 == candidate.native.archive_length
                && p::hash(archive, &m) == candidate.native.archive_digest,
        )?;
        let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
        command.extend(candidate.native.parent);
        command.extend(candidate.native.private_manifest);
        command.extend(candidate.native.public_record);
        command.push(2);
        need(p::hash(&command, &m) == candidate.native.command)?;
        need(descriptor.len() <= 24576)?;
        let mut r = laboratory::Cursor::new(descriptor);
        r.tag(b"P4-JOINT-DATA-v1\0")?;
        need(r.array::<160>()? == pair.original)?;
        r.array::<8>()?; // Fee is verified by the retained native archive verifier.
        need(u64::from_be_bytes(r.array()?) > 0)?;
        r.array::<32>()?; // Native context remains the native verifier's duty.
        let head = r.blob(4096)?;
        need(!head.is_empty() && p::hash(head, &m) == candidate.native.head)?;
        need(!r.blob(256)?.is_empty())?; // Never display the retained owner identity.
        r.array::<32>()?;
        r.array::<32>()?;
        need(r.array::<32>()? == candidate.native.archive_digest)?;
        r.array::<8>()?;
        need(u64::from_be_bytes(r.array()?) == candidate.native.archive_length)?;
        r.end()
    }

    fn optional_bounded_file(path: &Path, max: u64) -> R<Option<Vec<u8>>> {
        match fs::symlink_metadata(path) {
            Ok(_) => bounded_file(path, max).map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(Error::StorageUnavailable),
        }
    }

    fn native5_grants(config: &[u8], e: &c::Enrollment) -> R<Vec<(p::Id, p::Id)>> {
        let m = Metrics::default();
        need(p::hash(config, &m) == *e.config_digest())?;
        let (base11, _) = j::config_sections(config)?;
        let (base, funding, _) = c::config_sections(base11)?;
        let (capacity, offset) = store::namespace_config_capacity(base)?;
        need(capacity == w::Capacity::S18LabV1)?;
        let mut r = laboratory::Cursor::new(&base[offset..]);
        need(
            r.array::<32>()? == *e.pin().network()
                && r.array::<32>()? == *e.namespace()
                && r.array::<32>()? == *e.pin().public_key(),
        )?;
        let limits = Limits {
            objects: u32::from_be_bytes(r.array()?),
            bytes: u64::from_be_bytes(r.array()?),
        };
        let count = usize::from(r.byte()?);
        need((2..=8).contains(&count))?;
        let mut caps = Vec::new();
        for _ in 0..count {
            caps.push(p::Capability::parse_for_capacity(
                r.take(p::CAP_LEN)?,
                e.pin(),
                &m,
                capacity,
            )?);
        }
        r.end()?;
        let funded = a::FundedConfig::parse_with_pin(funding, e.pin(), &caps, limits, &m)?;
        let mut grants = Vec::new();
        for cap in caps.iter().filter(|cap| cap.grant().right == 1) {
            let grant = cap.grant();
            need(grant.namespace == *e.namespace())?;
            let sponsors = funded
                .permissions
                .iter()
                .filter(|permission| {
                    permission.fields().right == 2 && permission.fields().stage == grant.id
                })
                .collect::<Vec<_>>();
            need(sponsors.len() == 1)?;
            grants.push((grant.id, sponsors[0].fields().grant));
        }
        need(grants.len() == 3)?;
        Ok(grants)
    }

    fn native5_visible_material(
        db: &rocksdb::DB,
        e: &c::Enrollment,
        config: &[u8],
        baseline: &[u8],
        dir: &Path,
        parent: &w::Statement,
        candidate: &w::Statement,
        blobs: &[Vec<u8>],
        domain: usize,
    ) -> R<(Vec<u8>, bool, bool)> {
        need(domain < 2 && blobs.len() == 17)?;
        let (mut receipts, mut sets) = catalog_material(baseline, e)?;
        let grants = native5_grants(config, e)?;
        let slot_raw = bounded_file(&dir.join(format!("archive-slot-{domain}")), 1)?;
        need(slot_raw.len() == 1 && slot_raw[0] < 2)?;
        let archive_slot = usize::from(slot_raw[0]);
        let mut added = Vec::new();
        for (index, bytes) in blobs.iter().enumerate() {
            let ordinal = if index == 16 { 127 } else { index };
            let slot = if index == 16 { 2 } else { archive_slot };
            let request: p::Id =
                bounded_file(&dir.join(format!("request-{domain}-{ordinal:02}")), 32)?
                    .try_into()
                    .map_err(|_| Error::Invalid)?;
            need(request != ZERO)?;
            let raw = bounded_file(
                &dir.join(format!("receipt-{domain}-{ordinal:02}")),
                p::RECEIPT_LEN as u64,
            )?;
            let receipt =
                p::Receipt::verify(&raw, e.pin(), e.namespace(), &request, &Metrics::default())?;
            receipt.verify_bytes(bytes, &Metrics::default())?;
            need(
                receipt.fields().put_request == request
                    && receipt.fields().put_grant == grants[slot].0
                    && receipt.fields().generation == 1
                    && row(db, &ids_key(b'O', &[e.namespace(), &request]), 65536)?.as_deref()
                        == Some(bytes.as_slice()),
            )?;
            added.push(a::Association::from_receipt(&receipt));
            receipts.push(receipt);
        }
        let closure = &candidate.closure[domain];
        let previous = &parent.closure[domain];
        let expected_members = previous
            .members
            .iter()
            .copied()
            .chain(added.iter().map(association).collect::<R<Vec<_>>>()?)
            .collect::<Vec<_>>();
        need(
            closure.members == expected_members
                && closure.root == association(&added[0])?
                && candidate.intents[domain] == association(&added[16])?
                && closure.sets.len() == previous.sets.len() + 3
                && closure.sets[..previous.sets.len()] == previous.sets,
        )?;
        let mut control_protected = false;
        let mut local_control_present = false;
        for (index, batch) in [0, 1, 127].into_iter().enumerate() {
            let slot = if batch == 127 { 2 } else { archive_slot };
            let set: p::Id = bounded_file(&dir.join(format!("set-{domain}-{batch}")), 32)?
                .try_into()
                .map_err(|_| Error::Invalid)?;
            need(set != ZERO)?;
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&grants[slot].1);
            reference[32..].copy_from_slice(&set);
            need(closure.sets[previous.sets.len() + index] == reference)?;
            let local = optional_bounded_file(
                &dir.join(format!("protected-{domain}-{batch}")),
                a::MAX_PROTECTED as u64,
            )?;
            let stored = row(
                db,
                &ids_key(b'P', &[&grants[slot].1, &set]),
                a::MAX_PROTECTED,
            )?;
            // Only the known B control reply may be absent locally. A missing
            // DB row remains an unprotected materialization in capacity_project.
            need(local.is_some() || (domain == 1 && batch == 127))?;
            if let Some(local) = &local {
                need(stored.as_deref() == Some(local.as_slice()))?;
            }
            let time = counter(&bounded_file(
                &dir.join(format!("set-time-{domain}-{batch}")),
                8,
            )?)?;
            let mut members = if batch == 127 {
                vec![added[16].clone()]
            } else {
                added[batch * 8..batch * 8 + 8].to_vec()
            };
            members.sort_by_key(|member| member.object);
            let units = a::set_units(&members)?;
            let expected = a::ProtectedFields {
                namespace: *e.namespace(),
                account: *e.account(),
                policy: *e.policy(),
                original_grant: grants[slot].1,
                original_request: set,
                operation_grant: grants[slot].1,
                operation_request: set,
                previous: ZERO,
                generation: 1,
                admitted_at: time,
                recorded_at: time,
                until: time.checked_add(80).ok_or(Error::Invalid)?,
                charge: a::cost(units, time, time.checked_add(80).ok_or(Error::Invalid)?)?,
                units,
                step: 0,
                members,
            }
            .expected_body(e.pin())?;
            let retained_expected = optional_bounded_file(
                &dir.join(format!("expected-{domain}-{batch}")),
                a::MAX_PROTECTED as u64,
            )?;
            need(retained_expected.is_some() || (domain == 1 && batch == 127))?;
            if let Some(retained) = retained_expected {
                need(retained == expected)?;
            }
            if let Some(raw) = stored {
                sets.push(a::Protected::verify_saved_body(
                    &raw,
                    e.pin(),
                    &expected,
                    &Metrics::default(),
                )?);
                if batch == 127 {
                    control_protected = true;
                }
            }
            if batch == 127 {
                local_control_present = local.is_some();
            }
        }
        let mut material = b"PNDRS23OBS\x01".to_vec();
        for receipt in receipts {
            laboratory::blob(&mut material, receipt.bytes())?;
        }
        for set in sets {
            laboratory::blob(&mut material, set.bytes())?;
        }
        Ok((material, control_protected, local_control_present))
    }

    #[test]
    #[ignore = "explicit stopped S23 observation; original tree must be mounted read-only"]
    fn s23_inclusion_stopped_observation() -> R {
        let root = Path::new(laboratory::PRIVATE_S23).join("rescue-01");
        let diagnostic = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/inclusion-diagnosis-01/stopped-provider",
        );
        directory(diagnostic)?;
        eprintln!("S23_STOPPED_STAGE BOOTSTRAP");
        let bootstrap = mailbox::s23_bootstrap::Bootstrap::decode(&bounded_file(
            &root.join("control/rescue-provider-retained-02/original-opened"),
            mailbox::s23_bootstrap::MAX_BYTES as u64,
        )?)?;
        let (pair, _) = original_sender_catalogs(bootstrap.original_kit())?;
        eprintln!("S23_STOPPED_STAGE LOCAL_HEAD");
        let head_path = root.join("devices/owner-1/keyring/current-head");
        let head = bounded_file(&head_path, 65536)?;
        let selected: [u8; 32] = Sha256::digest(&head).into();
        let mut statements = Vec::new();
        eprintln!("S23_STOPPED_STAGE STATEMENTS");
        for index in 1..=16 {
            let operation = root.join(format!("p/send/native-{index}"));
            let Some(raw) = optional_bounded_file(
                &operation.join("statement"),
                pair.capacity.max_statement() as u64,
            )?
            else {
                continue;
            };
            let statement = wire(w::Statement::parse_for_capacity(&raw, pair.capacity))?;
            // Early bootstrap has a signed statement but no separate local
            // native-binding file. The statement remains authenticated below.
            if let Some(raw) = optional_bounded_file(&operation.join("native-binding"), 201)? {
                let binding = wire(w::NativeBinding::parse(&raw))?;
                need(statement.native == binding)?;
            }
            statements.push(statement);
        }
        need(!statements.is_empty())?;
        eprintln!("S23_STOPPED_STAGE DATABASE");
        for (domain, name) in ["sa", "sb"].into_iter().enumerate() {
            let observations = inspect_with(
                &root.join("p").join(name).join("db"),
                &diagnostic.join(name),
                |db| {
                    statements
                        .iter()
                        .map(|s| project(db, &pair, s, domain))
                        .collect::<R<Vec<_>>>()
                },
            )?;
            for (statement, out) in statements.iter().zip(observations) {
                // No identifiers, filenames, payloads or private hashes leave
                // this reader. Signed record chains are verified by project.
                println!(
                    "S23_STOPPED_OPERATION domain={} kind={} local_parent={} local_target={} present={} phase_bits={} committed={} provider_target={} provider_pending={} charge={} spent={} transactions={}",
                    domain,
                    statement.native.command_kind,
                    selected == statement.native.parent,
                    selected == statement.native.head,
                    out.present,
                    out.phases,
                    out.committed,
                    out.head_matches,
                    out.pending_matches,
                    out.charge,
                    out.spent,
                    out.transactions
                );
            }
        }
        need(head == bounded_file(&head_path, 65536)?)?;
        println!(
            "S23_STOPPED_OBSERVATION PASS db_bytes_unchanged=true local_head_unchanged=true wal_aware=true remote_observation=false"
        );
        Ok(())
    }

    fn native5_no_decision(projection: &Projection) -> R {
        need(
            !projection.present
                && projection.phases == 0
                && !projection.committed
                && !projection.head_matches
                && !projection.publication_matches
                && !projection.pending_matches
                && projection.record_ids == [ZERO; 5],
        )
    }

    #[test]
    #[ignore = "Explicit stopped original S23 native5/current4 readback; no writer admission"]
    fn s23_native5_retained_current4_readback() -> R {
        let root = Path::new(laboratory::PRIVATE_S23).join("rescue-01");
        let control = root.join("control");
        directory(&control)?;
        let lock = private_file(&control.join("rescue-continuation.lock"), 0)?;
        need(
            unsafe {
                libc::flock(
                    std::os::fd::AsRawFd::as_raw_fd(&lock),
                    libc::LOCK_EX | libc::LOCK_NB,
                )
            } == 0,
        )?;
        let leaf = match std::env::var("CEC_S23_NATIVE5_AUDIT_LEAF") {
            Ok(leaf) => leaf,
            Err(std::env::VarError::NotPresent) => "publication-native5-readback-01".to_owned(),
            Err(_) => return Err(Error::Invalid),
        };
        let suffix = leaf
            .strip_prefix("publication-native5-readback-")
            .ok_or(Error::Invalid)?;
        need(suffix.len() == 2 && suffix.bytes().all(|byte| byte.is_ascii_digit()))?;
        let diagnostic = control.join(leaf);
        io(fs::DirBuilder::new().mode(0o700).create(&diagnostic))?;
        let bootstrap = mailbox::s23_bootstrap::Bootstrap::decode(&bounded_file(
            &control.join("rescue-provider-retained-02/original-opened"),
            mailbox::s23_bootstrap::MAX_BYTES as u64,
        )?)?;
        let (pair, catalogs) = original_sender_catalogs(bootstrap.original_kit())?;
        let p = root.join("p");
        let dir = p.join("send/native-5");
        directory(&dir)?;
        let parent = wire(w::Statement::parse_for_capacity(
            &bounded_file(
                &p.join("send/native-4/statement"),
                pair.capacity.max_statement() as u64,
            )?,
            pair.capacity,
        ))?;
        let certificate = v::Transaction::parse(
            &bounded_file(
                &p.join("send/native-4/committed"),
                pair.capacity.max_body() as u64,
            )?,
            &pair,
        )?;
        need(
            certificate.statement == parent
                && certificate.records.len() == 5
                && parent.pair == wire(pair.identity())?,
        )?;
        wire(w::Committed::verify(
            &pair,
            parent.clone(),
            std::array::from_fn(|index| certificate.records[index].bytes()),
        ))?;
        let candidate = wire(w::Statement::parse_for_capacity(
            &bounded_file(&dir.join("statement"), pair.capacity.max_statement() as u64)?,
            pair.capacity,
        ))?;
        let intent = bounded_file(&dir.join("intent"), pair.capacity.max_statement() as u64)?;
        need(
            wire(wire(candidate.intent())?.encode())? == intent
                && bounded_file(
                    &dir.join("control-restored"),
                    pair.capacity.max_statement() as u64,
                )? == intent,
        )?;
        let descriptor = bounded_file(&dir.join("descriptor"), 24576)?;
        let archive = bounded_file(&dir.join("archive"), 4 * 1024 * 1024)?;
        native5_binding(
            &pair,
            &parent,
            &candidate,
            &bounded_file(&dir.join("native-binding"), 201)?,
            &descriptor,
            &archive,
        )?;
        need(
            optional_bounded_file(&dir.join("committed"), pair.capacity.max_body() as u64)?
                .is_none(),
        )?;
        need(
            bounded_file(&dir.join("restored-descriptor"), 24576)? == descriptor
                && bounded_file(&dir.join("restored-archive"), 4 * 1024 * 1024)? == archive,
        )?;
        let capsule = bounded_file(&dir.join("capsule"), 5623)?;
        let stream = bounded_file(&dir.join("stream"), 1500000)?;
        let mut blobs = vec![capsule];
        blobs.extend(stream.chunks(65536).map(<[u8]>::to_vec));
        need(blobs.len() == 16 && blobs.iter().all(|blob| !blob.is_empty()))?;
        blobs.push(bounded_file(&dir.join("control"), 65536)?);
        need(!blobs[16].is_empty())?;
        let mut outputs = Vec::new();
        for (domain, name) in ["sa", "sb"].into_iter().enumerate() {
            let config = bounded_file(&p.join(name).join("config"), j::MAX_CONFIG12 as u64)?;
            let baseline = bounded_file(
                &control.join(format!(
                    "rescue-provider-scope-probe-01/catalog-material-{domain}-1"
                )),
                256 * (a::MAX_PROTECTED as u64 + 4) + 16,
            )?;
            outputs.push(inspect_with(
                &p.join(name).join("db"),
                &diagnostic.join(name),
                |db| {
                    let unpublished = project(db, &pair, &candidate, domain)?;
                    native5_no_decision(&unpublished)?;
                    need(row(db, &key(b'i', &candidate.request), 32)?.is_none())?;
                    let (material, protected, local) = native5_visible_material(
                        db,
                        &catalogs[domain],
                        &config,
                        &baseline,
                        &dir,
                        &parent,
                        &candidate,
                        &blobs,
                        domain,
                    )?;
                    let capacity = capacity_project(
                        db,
                        &catalogs[domain],
                        &config,
                        &material,
                        &pair,
                        &parent,
                        &certificate,
                        domain,
                    )?;
                    Ok((capacity, protected, local))
                },
            )?);
        }
        for (domain, (out, protected, local)) in outputs.iter().enumerate() {
            println!(
                "S23_NATIVE5_CURRENT4_READONLY domain={} visible_view_only=1 historical_coverage_known=0 db_bytes_unchanged=1 current4_certificate_valid=1 native5_binding_checked=1 native5_candidate_data_only=1 native_replay_verified=0 native5_tx_present=0 native5_phase_bits=0 current4_pending=0 native5_receipts=17 native5_archive_sets=2 native5_control_sets={} local_control_protection_present={} future_admission_proven=0 events={} event_limit={} objects={} object_limit={} bytes={} byte_limit={} publication_spent={} publication_members_held={} publication_bytes_held={} publication_transactions={} publication_transaction_limit={} prepaid_limit={} reservations_limit={} protected_sets_limit={} protected_members_limit={} protected_bytes_limit={} completion_records_limit={} completion_objects_reserved={} completion_bytes_reserved={}",
                domain,
                u8::from(*protected),
                u8::from(*local),
                out.events,
                c::maximum_events(&out.policy)?,
                out.objects,
                out.limits.objects,
                out.bytes,
                out.limits.bytes,
                out.publication[0],
                out.publication[1],
                out.publication[2],
                out.publication[3],
                w::MAX_TRANSACTIONS,
                out.policy.prepaid,
                out.policy.lifetime_reservations,
                out.policy.protected_sets,
                out.policy.protected_members,
                out.policy.protected_bytes,
                out.policy.completion_records,
                out.policy.completion_objects,
                out.policy.completion_bytes
            );
            for (counter, value) in out.accounting.iter().enumerate() {
                println!(
                    "S23_NATIVE5_CURRENT4_ACCOUNTING domain={domain} counter={counter} value={value}"
                );
            }
            for (index, (objects, bytes, maximum_objects, maximum_bytes)) in
                out.grants.iter().enumerate()
            {
                println!(
                    "S23_NATIVE5_CURRENT4_GRANT domain={domain} index={index} objects={objects} bytes={bytes} object_limit={maximum_objects} byte_limit={maximum_bytes}"
                );
            }
        }
        drop(lock);
        Ok(())
    }

    #[test]
    fn s23_native5_readback_refuses_any_publication_decision_or_selection() -> R {
        native5_no_decision(&Projection::default())?;
        for changed in [
            Projection {
                present: true,
                ..Projection::default()
            },
            Projection {
                phases: 1,
                ..Projection::default()
            },
            Projection {
                committed: true,
                ..Projection::default()
            },
            Projection {
                head_matches: true,
                ..Projection::default()
            },
            Projection {
                publication_matches: true,
                ..Projection::default()
            },
            Projection {
                pending_matches: true,
                ..Projection::default()
            },
            Projection {
                record_ids: [[1; 32]; 5],
                ..Projection::default()
            },
        ] {
            need(native5_no_decision(&changed).is_err())?;
        }
        Ok(())
    }

    #[test]
    fn s23_native5_candidate_data_binding_refuses_changed_original_parent_kind_or_archive() -> R {
        let m = Metrics::default();
        let pair = w::Pair {
            capacity: w::Capacity::S18LabV1,
            original: [7; 160],
            domains: [
                w::Domain {
                    service: [1; 32],
                    key: ed25519_dalek::SigningKey::from_bytes(&[2; 32])
                        .verifying_key()
                        .to_bytes(),
                    enrollment: [3; 32],
                },
                w::Domain {
                    service: [4; 32],
                    key: ed25519_dalek::SigningKey::from_bytes(&[5; 32])
                        .verifying_key()
                        .to_bytes(),
                    enrollment: [6; 32],
                },
            ],
        };
        let parent = w::Statement {
            capacity: pair.capacity,
            pair: wire(pair.identity())?,
            request: [8; 32],
            kind: w::PUBLISH,
            generation: 1,
            session: [9; 32],
            native: w::NativeBinding {
                parent: [10; 32],
                head: [11; 32],
                private_manifest: [12; 32],
                public_record: [13; 32],
                command: [14; 32],
                command_kind: 2,
                archive_digest: [15; 32],
                archive_length: 1,
            },
            intents: [[1; 140]; 2],
            closure: std::array::from_fn(|_| w::Closure {
                root: [1; 140],
                members: vec![[1; 140]],
                sets: vec![[2; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: ZERO,
            next_grants: [ZERO; 2],
        };
        let archive = b"disposable structural archive DATA";
        let head = b"disposable structural head DATA";
        let mut candidate = parent.clone();
        candidate.native.parent = parent.native.head;
        candidate.native.head = p::hash(head, &m);
        candidate.native.archive_digest = p::hash(archive, &m);
        candidate.native.archive_length = archive.len() as u64;
        let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
        command.extend(candidate.native.parent);
        command.extend(candidate.native.private_manifest);
        command.extend(candidate.native.public_record);
        command.push(2);
        candidate.native.command = p::hash(&command, &m);
        let mut descriptor = b"P4-JOINT-DATA-v1\0".to_vec();
        descriptor.extend(pair.original);
        descriptor.extend(1u64.to_be_bytes());
        descriptor.extend(2u64.to_be_bytes());
        descriptor.extend([16; 32]);
        laboratory::blob(&mut descriptor, head)?;
        laboratory::blob(&mut descriptor, b"disposable structural identity")?;
        descriptor.extend([17; 32]);
        descriptor.extend([18; 32]);
        descriptor.extend(candidate.native.archive_digest);
        descriptor.extend(1u64.to_be_bytes());
        descriptor.extend(candidate.native.archive_length.to_be_bytes());
        native5_binding(
            &pair,
            &parent,
            &candidate,
            &candidate.native.encode(),
            &descriptor,
            archive,
        )?;
        for change in 0..3 {
            let mut changed = candidate.clone();
            match change {
                0 => changed.native.parent = [19; 32],
                1 => changed.native.command_kind = 1,
                _ => changed.kind = w::FENCE,
            }
            need(
                native5_binding(
                    &pair,
                    &parent,
                    &changed,
                    &changed.native.encode(),
                    &descriptor,
                    archive,
                )
                .is_err(),
            )?;
        }
        let mut wrong_descriptor = descriptor.clone();
        wrong_descriptor[b"P4-JOINT-DATA-v1\0".len()] ^= 1;
        need(
            native5_binding(
                &pair,
                &parent,
                &candidate,
                &candidate.native.encode(),
                &wrong_descriptor,
                archive,
            )
            .is_err(),
        )?;
        need(
            native5_binding(
                &pair,
                &parent,
                &candidate,
                &candidate.native.encode(),
                &descriptor,
                b"changed",
            )
            .is_err(),
        )?;
        need(
            native5_binding(
                &pair,
                &parent,
                &candidate,
                &candidate.native.encode(),
                &descriptor[..descriptor.len() - 1],
                archive,
            )
            .is_err(),
        )?;
        Ok(())
    }

    #[test]
    #[ignore = "Owner-authorized stopped S23 selected4 capacity inspection; independent source review required"]
    fn s23_selected4_retained_capacity_preflight() -> R {
        let root = Path::new(laboratory::PRIVATE_S23).join("rescue-01");
        let control = root.join("control");
        directory(&control)?;
        let lock = private_file(&control.join("rescue-continuation.lock"), 0)?;
        need(
            unsafe {
                libc::flock(
                    std::os::fd::AsRawFd::as_raw_fd(&lock),
                    libc::LOCK_EX | libc::LOCK_NB,
                )
            } == 0,
        )?;
        // A later owner-authorized DATA inspection must preserve the prior
        // capture. Only a fresh diagnostic leaf is selectable; all input
        // roots and the exact signed selected4 audit remain fixed below.
        let leaf = match std::env::var("CEC_S23_CAPACITY_AUDIT_LEAF") {
            Ok(leaf) => {
                let suffix = leaf
                    .strip_prefix("publication-capacity-pre-native-")
                    .ok_or(Error::Invalid)?;
                need(suffix.len() == 2 && suffix.bytes().all(|b| b.is_ascii_digit()))?;
                leaf
            }
            Err(std::env::VarError::NotPresent) => "publication-capacity-09-01".to_owned(),
            Err(_) => return Err(Error::Invalid),
        };
        let diagnostic = control.join(leaf);
        io(fs::DirBuilder::new().mode(0o700).create(&diagnostic))?;
        let bootstrap = mailbox::s23_bootstrap::Bootstrap::decode(&bounded_file(
            &control.join("rescue-provider-retained-02/original-opened"),
            mailbox::s23_bootstrap::MAX_BYTES as u64,
        )?)?;
        let (pair, catalogs) = original_sender_catalogs(bootstrap.original_kit())?;
        let p = root.join("p");
        let statement = wire(w::Statement::parse_for_capacity(
            &bounded_file(
                &p.join("send/native-4/statement"),
                pair.capacity.max_statement() as u64,
            )?,
            pair.capacity,
        ))?;
        need(statement.kind == w::PUBLISH && statement.pair == wire(pair.identity())?)?;
        let certificate = v::Transaction::parse(
            &bounded_file(
                &p.join("send/native-4/committed"),
                pair.capacity.max_body() as u64,
            )?,
            &pair,
        )?;
        need(certificate.statement == statement && certificate.records.len() == 5)?;
        wire(w::Committed::verify(
            &pair,
            statement.clone(),
            std::array::from_fn(|i| certificate.records[i].bytes()),
        ))?;
        let mut outputs = Vec::new();
        for (domain, name) in ["sa", "sb"].iter().enumerate() {
            directory(&p.join(name))?;
            let config = bounded_file(&p.join(name).join("config"), j::MAX_CONFIG12 as u64)?;
            let material = bounded_file(
                &control.join(format!(
                    "rescue-provider-scope-probe-01/catalog-material-{domain}-1"
                )),
                256 * (a::MAX_PROTECTED as u64 + 4) + 16,
            )?;
            outputs.push(inspect_with(
                &p.join(name).join("db"),
                &diagnostic.join(name),
                |db| {
                    capacity_project(
                        db,
                        &catalogs[domain],
                        &config,
                        &material,
                        &pair,
                        &statement,
                        &certificate,
                        domain,
                    )
                },
            )?);
        }
        for (domain, out) in outputs.iter().enumerate() {
            println!(
                "S23_SELECTED4_CAPACITY domain={} visible_view_only=1 historical_coverage_known=0 db_bytes_unchanged=1 current4_certificate_valid=1 known_reservations_complete=1 future_admission_proven=0 events={} event_limit={} objects={} object_limit={} bytes={} byte_limit={} publication_spent={} publication_members_held={} publication_bytes_held={} publication_transactions={} publication_transaction_limit={} prepaid_limit={} reservations_limit={} protected_sets_limit={} protected_members_limit={} protected_bytes_limit={} completion_records_limit={} completion_objects_reserved={} completion_bytes_reserved={}",
                domain,
                out.events,
                c::maximum_events(&out.policy)?,
                out.objects,
                out.limits.objects,
                out.bytes,
                out.limits.bytes,
                out.publication[0],
                out.publication[1],
                out.publication[2],
                out.publication[3],
                w::MAX_TRANSACTIONS,
                out.policy.prepaid,
                out.policy.lifetime_reservations,
                out.policy.protected_sets,
                out.policy.protected_members,
                out.policy.protected_bytes,
                out.policy.completion_records,
                out.policy.completion_objects,
                out.policy.completion_bytes
            );
            for (index, count) in out.accounting.iter().enumerate() {
                println!(
                    "S23_SELECTED4_ACCOUNTING domain={} counter={} value={}",
                    domain, index, count
                );
            }
            for (index, (objects, bytes, maximum_objects, maximum_bytes)) in
                out.grants.iter().enumerate()
            {
                println!(
                    "S23_SELECTED4_GRANT domain={} index={} objects={} bytes={} object_limit={} byte_limit={}",
                    domain, index, objects, bytes, maximum_objects, maximum_bytes
                );
            }
        }
        drop(lock);
        Ok(())
    }

    #[test]
    fn s23_selected4_capacity_rejects_unknown_reservations_and_exhaustion() -> R {
        let policy = a::Policy::s18_laboratory([1; 32], [2; 32]);
        let limits = Limits {
            objects: 256,
            bytes: 17 * 1048576,
        };
        let mut counts = [0; 16];
        counts[0] = 1;
        counts[10] = 1;
        counts[11] = 64;
        counts[15] = 2;
        let publication = [2, 0, 0, 1];
        validate_capacity_counts(counts, counts, publication, 1, &policy, limits)?;
        for index in [0, 1, 2, 9, 12, 14, 15] {
            let mut changed = counts;
            changed[index] += 1;
            need(
                validate_capacity_counts(changed, counts, publication, 1, &policy, limits).is_err(),
            )?;
        }
        need(validate_capacity_counts(counts, counts, [2, 1, 0, 1], 1, &policy, limits).is_err())?;
        need(validate_capacity_counts(counts, counts, [2, 0, 0, 17], 1, &policy, limits).is_err())?;
        need(validate_capacity_counts(counts, counts, publication, 2, &policy, limits).is_err())?;
        let mut exhausted = counts;
        exhausted[6] = 161;
        need(
            validate_capacity_counts(exhausted, exhausted, publication, 1, &policy, limits)
                .is_err(),
        )?;
        Ok(())
    }

    #[test]
    #[ignore = "Owner-authorized offline S23 native-2 inspection; providers stopped and independent source review required"]
    fn s23_native2_retained_publication_readback() -> R {
        let root = Path::new(mailbox::laboratory::PRIVATE_S23).join("rescue-01");
        let control = root.join("control");
        directory(&control)?;
        let lock = private_file(&control.join("rescue-continuation.lock"), 0)?;
        need(
            unsafe {
                libc::flock(
                    std::os::fd::AsRawFd::as_raw_fd(&lock),
                    libc::LOCK_EX | libc::LOCK_NB,
                )
            } == 0,
        )?;
        let diagnostic = control.join("publication-readback-07-01");
        io(fs::DirBuilder::new().mode(0o700).create(&diagnostic))?;
        let bootstrap = mailbox::s23_bootstrap::Bootstrap::decode(&bounded_file(
            &control.join("rescue-provider-retained-02/original-opened"),
            mailbox::s23_bootstrap::MAX_BYTES as u64,
        )?)?;
        let kit = bootstrap.original_kit();
        let tag = b"PNDRS19SK\x01";
        need(kit.starts_with(tag) && kit.len() >= tag.len() + 4)?;
        let start = tag.len() + 4;
        let length = u32::from_be_bytes(
            kit[tag.len()..start]
                .try_into()
                .map_err(|_| Error::Invalid)?,
        ) as usize;
        need(length <= 4096)?;
        let pair = wire(w::Pair::parse_for_capacity(
            kit.get(start..start.checked_add(length).ok_or(Error::Invalid)?)
                .ok_or(Error::Invalid)?,
            w::Capacity::S18LabV1,
        ))?;
        let p = root.join("p");
        let statement = wire(w::Statement::parse_for_capacity(
            &bounded_file(
                &p.join("send/native-2/statement"),
                pair.capacity.max_statement() as u64,
            )?,
            pair.capacity,
        ))?;
        need(statement.kind == w::PUBLISH && statement.pair == wire(pair.identity())?)?;
        let mut projections = Vec::new();
        for (domain, name) in ["sa", "sb"].iter().enumerate() {
            projections.push(inspect(
                &p.join(name).join("db"),
                &diagnostic.join(name),
                &pair,
                &statement,
                domain,
            )?);
        }
        for i in 0..5 {
            let [a, b] = [projections[0].record_ids[i], projections[1].record_ids[i]];
            need(a == ZERO || b == ZERO || a == b)?;
        }
        for (domain, out) in projections.iter().enumerate() {
            println!(
                "S23_NATIVE2_READONLY domain={} visible_view_only=1 historical_coverage_known=0 db_bytes_unchanged=1 rows_valid=1 overlap_matches=1 tx_present={} phase_bits={}{}{}{}{} certificate_valid={} head_matches={} publication_matches={} pending_matches={} charge={} members={} bytes={} spent={} transactions={}",
                domain,
                u8::from(out.present),
                out.phases & 1,
                (out.phases >> 1) & 1,
                (out.phases >> 2) & 1,
                (out.phases >> 3) & 1,
                (out.phases >> 4) & 1,
                u8::from(out.committed),
                u8::from(out.head_matches),
                u8::from(out.publication_matches),
                u8::from(out.pending_matches),
                out.charge,
                out.members,
                out.bytes,
                out.spent,
                out.transactions
            );
        }
        drop(lock);
        Ok(())
    }

    #[test]
    fn s23_retained_readonly_wal_fixture_child() -> R {
        if std::env::var_os("PNDR_S23_READONLY_FIXTURE_CHILD").as_deref()
            != Some(std::ffi::OsStr::new("1"))
        {
            return Ok(());
        }
        let fixture = Fixture::new("s23-readonly")?;
        let committed = fixture.bootstrap()?;
        let parent = fixture.d[0].root.parent().ok_or(Error::Invalid)?;
        for (name, raw) in [
            ("s23-readonly-pair", wire(fixture.pair.encode())?),
            (
                "s23-readonly-statement",
                wire(committed.statement().encode())?,
            ),
        ] {
            use std::io::Write;
            let mut file = io(OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(parent.join(name)))?;
            io(file.write_all(&raw))?;
            io(file.sync_all())?;
        }
        // Deliberately retain genuine durable, unflushed WAL in this disposable
        // component fixture. No original provider or signing state is opened.
        std::process::exit(0);
    }

    #[test]
    fn s23_retained_readonly_publication_regression() -> R {
        let approved_parent =
            PathBuf::from(std::env::var_os("PNDR_S12H_PRIVATE_DIR").ok_or(Error::Invalid)?);
        directory(&approved_parent)?;
        // Keep every previous fixture intact. Directory creation is exclusive:
        // a collision fails rather than reusing or overwriting old evidence.
        let nonce = u64::from_be_bytes(random()?[..8].try_into().map_err(|_| Error::Invalid)?);
        let parent = approved_parent.join(format!(
            "s23-readonly-regression-{}-{nonce:016x}",
            std::process::id()
        ));
        io(fs::DirBuilder::new().mode(0o700).create(&parent))?;
        directory(&parent)?;
        // O_NONBLOCK lets metadata reject a FIFO without waiting for a writer.
        // This leaf belongs only to the disposable component parent.
        use std::os::unix::ffi::OsStrExt;
        let fifo = parent.join("s23-readonly-fifo");
        let fifo_name =
            std::ffi::CString::new(fifo.as_os_str().as_bytes()).map_err(|_| Error::Invalid)?;
        need(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) } == 0)?;
        need(private_file(&fifo, 1).is_err())?;
        let mut child = io(std::process::Command::new(io(std::env::current_exe())?)
            .args([
                "--exact",
                "s23_native2_readonly::s23_retained_readonly_wal_fixture_child",
                "--nocapture",
            ])
            .env("PNDR_S23_READONLY_FIXTURE_CHILD", "1")
            .env("PNDR_S12H_PRIVATE_DIR", &parent)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn())?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            if let Some(status) = io(child.try_wait())? {
                need(status.success())?;
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Busy);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let pair = wire(w::Pair::parse(&bounded_file(
            &parent.join("s23-readonly-pair"),
            4096,
        )?))?;
        let statement = wire(w::Statement::parse(&bounded_file(
            &parent.join("s23-readonly-statement"),
            51200,
        )?))?;
        let a_db = parent.join("pub-s23-readonly-a/db");
        let b_db = parent.join("pub-s23-readonly-b/db");
        let before = fingerprint(&a_db)?;
        need(before.iter().any(|(name, (size, _))| {
            Path::new(name)
                .extension()
                .is_some_and(|extension| extension == "log")
                && *size > 0
        }))?;
        let a = inspect(&a_db, &parent.join("s23-readonly-a"), &pair, &statement, 0)?;
        need(
            a.phases == 31
                && a.committed
                && a.head_matches
                && a.publication_matches
                && !a.pending_matches,
        )?;
        let b = inspect(&b_db, &parent.join("s23-readonly-b"), &pair, &statement, 1)?;
        need(b.phases == 15 && !b.committed && b.head_matches && b.publication_matches)?;
        need(before == fingerprint(&a_db)?)?;
        let opts = rocksdb::Options::default();
        let tx_key = key(b't', &wire(statement.identity())?);
        // Corruption is introduced only in this disposable component fixture.
        let mut db = rocksdb::DB::open(&opts, &a_db).map_err(|_| Error::Invalid)?;
        let original_tx = db
            .get(&tx_key)
            .map_err(|_| Error::Invalid)?
            .ok_or(Error::Invalid)?;
        // Real signatures are checked before peer-chain coherence. Re-sign a
        // copied fixture chain with disposable public test keys, deliberately
        // breaking one peer link while preserving each signature and binding.
        {
            use ed25519_dalek::{Signer, SigningKey};
            let signers = [
                SigningKey::from_bytes(&[91; 32]),
                SigningKey::from_bytes(&[92; 32]),
            ];
            let mut test_pair = pair.clone();
            for i in 0..2 {
                test_pair.domains[i].key = signers[i].verifying_key().to_bytes();
                test_pair.domains[i].service = *p::Pin::new(
                    pair.original[..32].try_into().map_err(|_| Error::Invalid)?,
                    test_pair.domains[i].key,
                    &Metrics::default(),
                )?
                .service();
            }
            let mut test_statement = statement.clone();
            test_statement.pair = wire(test_pair.identity())?;
            let mut records: [Option<w::Record>; 5] = std::array::from_fn(|_| None);
            for i in 0..5 {
                let id = original_tx[i * 32..(i + 1) * 32]
                    .try_into()
                    .map_err(|_| Error::Invalid)?;
                let old = wire(w::Record::parse(&exact(&db, &key(b'y', &id), 243)?, &pair))?;
                let mut fields = old.fields().clone();
                fields.pair = test_statement.pair;
                fields.statement = wire(test_statement.identity())?;
                fields.peer_record = if i == 0 {
                    ZERO
                } else {
                    records[i - 1].as_ref().ok_or(Error::Invalid)?.identity()
                };
                if let Some(previous) = match i {
                    2 => Some(0),
                    3 => Some(1),
                    4 => Some(2),
                    _ => None,
                } {
                    fields.previous = records[previous].as_ref().ok_or(Error::Invalid)?.identity();
                }
                if i == 3 {
                    fields.peer_record = [99; 32];
                }
                let mut raw = wire(fields.body())?;
                raw.extend(
                    signers[fields.domain as usize]
                        .sign(&w::signature_message(&raw))
                        .to_bytes(),
                );
                records[i] = Some(wire(w::Record::parse(&raw, &test_pair))?);
            }
            need(validate_records(&test_pair, &test_statement, &records).is_err())?;
        }
        let record_key = key(
            b'y',
            &original_tx[..32].try_into().map_err(|_| Error::Invalid)?,
        );
        let original = db
            .get(&record_key)
            .map_err(|_| Error::Invalid)?
            .ok_or(Error::Invalid)?;
        let mut corrupt = original.clone();
        *corrupt.last_mut().ok_or(Error::Invalid)? ^= 1;
        db.put(&record_key, corrupt).map_err(|_| Error::Invalid)?;
        drop(db);
        need(
            inspect(
                &a_db,
                &parent.join("s23-readonly-signature"),
                &pair,
                &statement,
                0,
            )
            .is_err(),
        )?;
        db = rocksdb::DB::open(&opts, &a_db).map_err(|_| Error::Invalid)?;
        db.put(&record_key, original).map_err(|_| Error::Invalid)?;
        db.put(&tx_key, vec![0; 185]).map_err(|_| Error::Invalid)?;
        drop(db);
        need(
            inspect(
                &a_db,
                &parent.join("s23-readonly-bound"),
                &pair,
                &statement,
                0,
            )
            .is_err(),
        )?;
        db = rocksdb::DB::open(&opts, &a_db).map_err(|_| Error::Invalid)?;
        db.put(&tx_key, original_tx).map_err(|_| Error::Invalid)?;
        db.put(b"m\x01\x02", [1; 32]).map_err(|_| Error::Invalid)?;
        drop(db);
        need(
            inspect(
                &a_db,
                &parent.join("s23-readonly-active"),
                &pair,
                &statement,
                0,
            )
            .is_err(),
        )?;
        db = rocksdb::DB::open(&opts, &a_db).map_err(|_| Error::Invalid)?;
        db.delete(b"m\x01\x02").map_err(|_| Error::Invalid)?;
        db.create_cf("unapproved", &opts)
            .map_err(|_| Error::Invalid)?;
        drop(db);
        need(inspect(&a_db, &parent.join("s23-readonly-cf"), &pair, &statement, 0).is_err())?;
        Ok(())
    }
}
