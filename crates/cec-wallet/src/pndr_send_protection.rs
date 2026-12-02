//! S17 complete two-copy gate. No public Boolean or deserialized status grants
//! release. Evidence is checked against the immutable independently saved plan.
use cec_core::pndr_publication::{Capacity, Id, Pair, S28Local};
pub use cec_core::pndr_send_protection::{EscapeDecision, EscapeIntent};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Incomplete,
    Receipt,
    Readback,
    Catalog,
    Retention,
    Domain,
    Changed,
    Authority,
}
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    Recipient(Id),
    Sender,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Role {
    Note = 0,
    /// Protected C and its typed participant package; never an ordinary note.
    Escrow = 6,
    RecoveryKey = 2,
    FinancialArchive = 3,
    OwnerCapsule = 4,
    OwnerControl = 5,
}
/// Nodes contain ciphertext associations only. Secret authority never enters
/// this verifier. Every node dependency is a lower index: finite, acyclic graph.
#[derive(Clone)]
pub struct Dependency {
    pub scope: Scope,
    pub role: Role,
    pub digest: Id,
    pub length: u32,
    pub generation: u64,
    pub ancestors: Vec<usize>,
}
#[derive(Clone)]
pub struct OutputBinding {
    /// Canonical output index in the retained operation. Per-route projections
    /// preserve this index rather than renumbering the real output collection.
    pub index: u16,
    pub scope: Scope,
    pub digest: Id,
}
#[derive(Clone)]
pub struct Obligation {
    pub command: Id,
    pub candidate: Id,
    pub local_state: Id,
    pub outputs: Vec<OutputBinding>,
    pub nodes: Vec<Dependency>,
}
impl Obligation {
    pub fn identity(&self) -> Result<Id> {
        self.identity_for_capacity(Capacity::S28LocalV1)
    }
    pub fn identity_for_capacity(&self, capacity: Capacity) -> Result<Id> {
        if self.command == [0; 32]
            || self.candidate == [0; 32]
            || self.local_state == [0; 32]
            || self.nodes.is_empty()
            || self.nodes.len() > capacity.max_members() + 3
        {
            return Err(Error::Incomplete);
        }
        if self
            .nodes
            .iter()
            .filter(|n| matches!(n.scope, Scope::Recipient(_)))
            .count()
            > capacity.max_members()
            || self
                .nodes
                .iter()
                .filter(|n| n.scope == Scope::Sender)
                .count()
                > capacity.max_members()
        {
            return Err(Error::Incomplete);
        }
        if self.outputs.len() > cec_nam::note::OUTPUTS
            || self.outputs.windows(2).any(|p| p[0].index >= p[1].index)
            || self.outputs.iter().any(|o| {
                usize::from(o.index) >= cec_nam::note::OUTPUTS
                    || o.digest == [0; 32]
                    || self
                        .nodes
                        .iter()
                        .filter(|n| {
                            matches!(n.role, Role::Note | Role::Escrow)
                                && n.scope == o.scope
                                && n.digest == o.digest
                        })
                        .count()
                        != 1
            })
            || self
                .nodes
                .iter()
                .filter(|n| matches!(n.role, Role::Note | Role::Escrow))
                .count()
                != self.outputs.len()
            || self
                .outputs
                .iter()
                .enumerate()
                .any(|(i, o)| self.outputs[..i].iter().any(|p| p.digest == o.digest))
        {
            return Err(Error::Incomplete);
        }
        let mut roles = BTreeSet::new();
        let mut bytes = {
            let mut bytes = b"PNDRS17-OBLIGATION\x05".to_vec();
            bytes.extend(capacity.identity());
            bytes
        };
        bytes.extend(self.command);
        bytes.extend(self.candidate);
        bytes.extend(self.local_state);
        bytes.extend((self.outputs.len() as u16).to_be_bytes());
        for output in &self.outputs {
            bytes.extend(output.index.to_be_bytes());
            match output.scope {
                Scope::Recipient(route) => {
                    bytes.push(0);
                    bytes.extend(route);
                }
                Scope::Sender => bytes.push(1),
            }
            bytes.extend(output.digest);
        }
        for (i, n) in self.nodes.iter().enumerate() {
            if n.digest == [0; 32]
                || n.length == 0
                || n.length as usize > capacity.max_object()
                || n.generation == 0
                || (n.role == Role::Escrow && n.scope == Scope::Sender)
                || n.ancestors.len() > capacity.max_members()
                || n.ancestors.windows(2).any(|p| p[0] >= p[1])
                || n.ancestors
                    .iter()
                    .any(|a| *a >= i || self.nodes[*a].scope != n.scope)
            {
                return Err(Error::Incomplete);
            }
            if matches!(n.role, Role::Note | Role::Escrow)
                && !n.ancestors.iter().any(|a| {
                    self.nodes[*a].role == Role::RecoveryKey
                        && self.nodes[*a].generation == n.generation
                })
            {
                return Err(Error::Incomplete);
            }
            roles.insert((n.scope, n.role));
            match n.scope {
                Scope::Recipient(route) => {
                    bytes.push(0);
                    bytes.extend(route);
                }
                Scope::Sender => bytes.push(1),
            }
            bytes.push(n.role as u8);
            bytes.extend(n.digest);
            bytes.extend(n.length.to_be_bytes());
            bytes.extend(n.generation.to_be_bytes());
            {
                bytes.extend((n.ancestors.len() as u16).to_be_bytes());
                for a in &n.ancestors {
                    bytes.extend((*a as u16).to_be_bytes());
                }
            }
        }
        let recipients = self
            .nodes
            .iter()
            .filter_map(|node| match node.scope {
                Scope::Recipient(route) => Some(route),
                Scope::Sender => None,
            })
            .collect::<BTreeSet<_>>();
        if recipients.len() > cec_nam::note::OUTPUTS {
            return Err(Error::Incomplete);
        }
        for route in recipients {
            if !roles.contains(&(Scope::Recipient(route), Role::RecoveryKey))
                || ![Role::Note, Role::Escrow]
                    .iter()
                    .any(|role| roles.contains(&(Scope::Recipient(route), *role)))
            {
                return Err(Error::Incomplete);
            }
        }
        if !roles.contains(&(Scope::Sender, Role::RecoveryKey)) {
            return Err(Error::Incomplete);
        }
        // Exact every-output coverage is joined to the retained outbox at release.

        for role in [Role::FinancialArchive, Role::OwnerCapsule] {
            if !roles.contains(&(Scope::Sender, role)) {
                return Err(Error::Incomplete);
            }
        }
        Ok(hash(&bytes))
    }
}
/// Independently enrolled S11 context, never installed from the response.
#[derive(Clone, PartialEq, Eq)]
pub struct CatalogEnrollment {
    pub network: Id,
    pub service: Id,
    pub key: Id,
    pub failure_domain: Id,
    pub namespace: Id,
    pub account: Id,
    pub policy: Id,
    pub catalog: Id,
    pub config: Id,
    pub max_events: u64,
}
/// Exact S10 protection BODY retained before dispatch. It includes the complete
/// intended namespace/grant/request/member/retention/cost fields.
pub struct SetReadback {
    pub expected_body: Vec<u8>,
    pub receipt: Vec<u8>,
}
pub struct ScopeEvidence {
    pub scope: Scope,
    pub enrollment: CatalogEnrollment,
    pub challenge: Id,
    pub head: Vec<u8>,
    pub events: Vec<Vec<u8>>,
    pub sets: Vec<SetReadback>,
    pub objects: Vec<([u8; 140], Vec<u8>)>,
}
pub struct ProviderEvidence {
    pub scopes: Vec<ScopeEvidence>,
}
pub struct CheckedProtection {
    obligation: Obligation,
    identity: Id,
    coverage: Id,
    until: u64,
    pair: Pair,
    contact_references: BTreeMap<Scope, EnrolledContactReferences>,
    original_nam_sender: Option<crate::pndr_owner_services::NamOriginalSenderBinding>,
}
impl CheckedProtection {
    pub(crate) fn verify(
        obligation: Obligation,
        pair: Pair,
        recipient_pair: &Pair,
        providers: [ProviderEvidence; 2],
        now: u64,
        required_until: u64,
        archive: &crate::wallet_store::pndr_recovery::CheckedSenderArchive,
        contact_references: [EnrolledContactReferences; 2],
    ) -> Result<Self> {
        let identity = obligation.identity_for_capacity(pair.capacity)?;
        if archive.command() != obligation.command
            || archive.candidate() != obligation.candidate
            || archive.local_state() != obligation.local_state
        {
            return Err(Error::Changed);
        }
        for (index, digest) in archive.archive_digests().iter().enumerate() {
            let bytes = &archive.objects()[index];
            if !obligation.nodes.iter().any(|n| {
                n.scope == Scope::Sender
                    && n.role
                        == if index == 0 {
                            Role::OwnerCapsule
                        } else {
                            Role::FinancialArchive
                        }
                    && n.digest == *digest
                    && n.length as usize == bytes.len()
            }) {
                return Err(Error::Incomplete);
            }
        }
        if now == 0 || required_until <= now {
            return Err(Error::Retention);
        }
        let recipient_scopes = obligation
            .nodes
            .iter()
            .filter_map(|node| match node.scope {
                Scope::Recipient(route) => Some(Scope::Recipient(route)),
                Scope::Sender => None,
            })
            .collect::<BTreeSet<_>>();
        if recipient_scopes.len() > 1 {
            return Err(Error::Incomplete);
        }
        let recipient_scope = recipient_scopes.first().copied();
        let mut expected_scopes = recipient_scopes;
        expected_scopes.insert(Scope::Sender);
        check_scope_domains(&pair, recipient_pair, &providers)?;
        let mut coverage = b"PNDRS17-COVERAGE\x01".to_vec();
        coverage.extend(identity);
        for (i, p) in providers.iter().enumerate() {
            if p.scopes.len() != expected_scopes.len() {
                return Err(Error::Incomplete);
            }
            let mut scopes = BTreeSet::new();
            for s in &p.scopes {
                if !scopes.insert(s.scope) {
                    return Err(Error::Incomplete);
                }
                verify_scope(s, &obligation, now, required_until, pair.capacity).inspect_err(|_error| {
                    #[cfg(test)] eprintln!("PNDR_PROTECTION_FAILURE stage=STRICT_SCOPE domain_index={i} scope_index={} class={_error:?}",usize::from(s.scope==Scope::Sender));
                })?;
                coverage.extend(catalog_binding(&s.head)?);
                for set in &s.sets {
                    coverage.extend(hash(&set.receipt));
                }
            }
            if scopes != expected_scopes {
                return Err(Error::Incomplete);
            }
        }
        let mut references = BTreeMap::from([(Scope::Sender, contact_references[1])]);
        if let Some(scope) = recipient_scope {
            references.insert(scope, contact_references[0]);
        }
        Ok(Self {
            obligation,
            identity,
            coverage: hash(&coverage),
            until: required_until,
            pair,
            contact_references: references,
            original_nam_sender: None,
        })
    }
    pub(crate) fn contact_references(&self, scope: Scope) -> Result<&EnrolledContactReferences> {
        self.contact_references.get(&scope).ok_or(Error::Incomplete)
    }
    pub(crate) fn attach_original_nam_sender(
        &mut self,
        binding: crate::pndr_owner_services::NamOriginalSenderBinding,
    ) -> Result<()> {
        if self.original_nam_sender.is_some() {
            return Err(Error::Changed);
        }
        binding.authorize(
            &self.pair,
            &self.obligation,
            self.contact_references(Scope::Sender)?,
        )?;
        self.original_nam_sender = Some(binding);
        Ok(())
    }
    /// Actual selected references remain available above. The original sender
    /// policy is accepted only with the separately authenticated NAM mapping;
    /// recipient scopes always use their exact selected references.
    pub(crate) fn authorized_contact_references(
        &self,
        scope: Scope,
    ) -> Result<&EnrolledContactReferences> {
        let selected = self.contact_references(scope)?;
        match (&self.original_nam_sender, scope) {
            (Some(binding), Scope::Sender) => {
                binding.authorize(&self.pair, &self.obligation, selected)
            }
            _ => Ok(selected),
        }
    }
    pub fn escape_intent(
        &self,
        native_head: Id,
        publication: Id,
        generation: u64,
        session: Id,
    ) -> Result<EscapeIntent> {
        let intent = EscapeIntent {
            pair: self.pair.identity().map_err(|_| Error::Authority)?,
            command: self.obligation.command,
            candidate: self.obligation.candidate,
            local_state: self.obligation.local_state,
            native_head,
            publication,
            obligation: self.identity,
            coverage: self.coverage,
            generation,
            session,
            until: self.until,
        };
        intent.encode().map_err(|_| Error::Authority)?;
        Ok(intent)
    }
    pub fn pair(&self) -> &Pair {
        &self.pair
    }
    pub fn obligation(&self) -> &Obligation {
        &self.obligation
    }
    pub fn identity(&self) -> Id {
        self.identity
    }
}
fn hash(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
fn id(bytes: &[u8], at: usize) -> Result<Id> {
    bytes
        .get(at..at + 32)
        .ok_or(Error::Receipt)?
        .try_into()
        .map_err(|_| Error::Receipt)
}
fn number(bytes: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_be_bytes(
        bytes
            .get(at..at + 8)
            .ok_or(Error::Receipt)?
            .try_into()
            .map_err(|_| Error::Receipt)?,
    ))
}
fn verify_signature(key: Id, prefix: &[u8], kind: u8, body: &[u8], signature: &[u8]) -> Result<()> {
    // Core's existing strict verifier is shared through its publication wire.
    cec_core::pndr_send_protection::verify_service_signature(key, prefix, kind, body, signature)
        .map_err(|_| Error::Receipt)
}
fn independent_scope_pairs(sender: &Pair, recipient: &Pair) -> Result<bool> {
    if sender.capacity != Capacity::S28LocalV1 {
        return Ok(false);
    }
    if recipient.capacity != sender.capacity || sender.original[..128] != recipient.original[..128]
    {
        return Err(Error::Domain);
    }
    // Pair's canonical parser authenticates two different service keys/IDs.
    sender.encode().map_err(|_| Error::Domain)?;
    recipient.encode().map_err(|_| Error::Domain)?;
    Ok(true)
}
fn check_scope_domains(
    sender: &Pair,
    recipient: &Pair,
    providers: &[ProviderEvidence; 2],
) -> Result<()> {
    let independent = independent_scope_pairs(sender, recipient)?;
    let mut by_scope = BTreeMap::<Scope, (BTreeSet<Id>, BTreeSet<Id>, BTreeSet<Id>)>::new();
    for (domain, provider) in providers.iter().enumerate() {
        let mut local = BTreeSet::new();
        let mut shared_domain = None;
        for scope in &provider.scopes {
            if !local.insert(scope.scope) {
                return Err(Error::Incomplete);
            }
            let selected = if independent && matches!(scope.scope, Scope::Recipient(_)) {
                recipient
            } else {
                sender
            };
            let e = &scope.enrollment;
            if e.service != selected.domains[domain].service
                || e.key != selected.domains[domain].key
                || e.failure_domain == [0; 32]
                || (!independent && shared_domain.is_some_and(|d| d != e.failure_domain))
                || (independent && e.network.as_slice() != &sender.original[..32])
            {
                return Err(Error::Domain);
            }
            shared_domain = Some(e.failure_domain);
            let (services, keys, failures) = by_scope.entry(scope.scope).or_default();
            if !services.insert(e.service)
                || !keys.insert(e.key)
                || !failures.insert(e.failure_domain)
            {
                return Err(Error::Domain);
            }
        }
    }
    if by_scope.values().any(|(services, keys, failures)| {
        services.len() != 2 || keys.len() != 2 || failures.len() != 2
    }) {
        return Err(Error::Domain);
    }
    Ok(())
}

fn verify_scope(
    s: &ScopeEvidence,
    o: &Obligation,
    now: u64,
    until: u64,
    capacity: Capacity,
) -> Result<()> {
    let e = &s.enrollment;
    // S28 evidence retains every physical catalog association, including
    // ciphertext aliases. The obligation below still owns the logical set.
    if e.max_events == 0
        || e.max_events > capacity.max_catalog_events() as u64
        || s.events.len() > e.max_events as usize
        || s.sets.is_empty()
        || s.sets.len() > capacity.max_sets()
        || s.objects.len() > capacity.max_members()
    {
        return Err(Error::Incomplete);
    }
    if s.head.len() != 307 || !s.head.starts_with(b"PNDRS11H\x01") || s.challenge == [0; 32] {
        return Err(Error::Catalog);
    }
    for (at, want) in [
        (9, e.network),
        (41, e.service),
        (73, e.namespace),
        (105, e.catalog),
        (137, e.config),
        (169, s.challenge),
    ] {
        if id(&s.head, at)? != want {
            return Err(Error::Catalog);
        }
    }
    verify_signature(
        e.key,
        b"CEC-PNDR-S11-AUTH\x01",
        2,
        &s.head[..243],
        &s.head[243..],
    )?;
    if number(&s.head, 201)? != s.events.len() as u64 || s.head[241..243] != [1, 1] {
        return Err(Error::Catalog);
    }
    let mut anchor = b"CEC-PNDR-S11-EMPTY\x01".to_vec();
    for v in [e.network, e.service, e.namespace, e.catalog, e.config] {
        anchor.extend(v)
    }
    let mut previous = hash(&anchor);
    let mut catalog = BTreeSet::new();
    for (index, event) in s.events.iter().enumerate() {
        if event.len() < 54
            || event.len() > 1619
            || !event.starts_with(b"PNDRS11E\x01")
            || number(event, 9)? != index as u64 + 1
            || id(event, 17)? != previous
            || !matches!(event[49], 1..=3)
        {
            return Err(Error::Catalog);
        }
        let n = u32::from_be_bytes(event[50..54].try_into().unwrap()) as usize;
        if event.len() != 54 + n {
            return Err(Error::Catalog);
        }
        catalog.insert(event[54..].to_vec());
        let mut b = b"CEC-PNDR-S11-ENTRY\x01".to_vec();
        b.extend((event.len() as u32).to_be_bytes());
        b.extend(event);
        previous = hash(&b);
    }
    if id(&s.head, 209)? != previous {
        return Err(Error::Catalog);
    }
    let mut expected = BTreeMap::new();
    for n in o.nodes.iter().filter(|n| n.scope == s.scope) {
        if expected.insert((n.digest, n.length), false).is_some() {
            return Err(Error::Incomplete);
        }
    }
    let mut associations = BTreeSet::new();
    for (a, bytes) in &s.objects {
        let length = u32::from_be_bytes(a[32..36].try_into().unwrap());
        let digest = id(a, 36)?;
        if bytes.len() != length as usize || hash(bytes) != digest || !associations.insert(*a) {
            return Err(Error::Readback);
        }
        *expected.get_mut(&(digest, length)).ok_or_else(|| {
            #[cfg(test)]
            eprintln!("PNDR_PROTECTION_FAILURE stage=STRICT_EXTRA_OBJECT");
            Error::Incomplete
        })? = true;
    }
    if expected.values().any(|v| !*v) {
        #[cfg(test)]
        {
            eprintln!("PNDR_PROTECTION_FAILURE stage=STRICT_MISSING_OBJECT");
            for (node_index, node) in o
                .nodes
                .iter()
                .enumerate()
                .filter(|(_, node)| node.scope == s.scope)
            {
                if expected.get(&(node.digest, node.length)) == Some(&false) {
                    eprintln!(
                        "PNDR_PROTECTION_FAILURE stage=MISSING_NODE node_index={node_index} role={} length={} generation={} actual_objects={} expected_objects={}",
                        node.role as u8,
                        node.length,
                        node.generation,
                        s.objects.len(),
                        expected.len()
                    );
                }
            }
        }
        return Err(Error::Incomplete);
    }
    let mut covered = BTreeSet::new();
    for set in &s.sets {
        let body = &set.expected_body;
        if set.receipt.len() != body.len() + 64
            || set.receipt[..body.len()] != *body
            || body.len() < 381 + 140
            || !body.starts_with(b"PNDRS10P\x01\x02\x01")
            || !catalog.contains(&set.receipt)
        {
            return Err(Error::Receipt);
        }
        for (at, want) in [
            (11, e.network),
            (43, e.service),
            (75, e.namespace),
            (107, e.account),
            (139, e.policy),
        ] {
            if id(body, at)? != want {
                return Err(Error::Receipt);
            }
        }
        let recorded = number(body, 347)?;
        let term = number(body, 355)?;
        if now < recorded || now >= term || term < until {
            return Err(Error::Retention);
        }
        verify_signature(
            e.key,
            b"CEC-PNDR-S10-AUTH\x01",
            3,
            body,
            &set.receipt[body.len()..],
        )?;
        let count = *body.get(380).ok_or(Error::Receipt)? as usize;
        if count == 0 || count > 8 || body.len() != 381 + count * 140 {
            return Err(Error::Receipt);
        }
        for a in body[381..].chunks_exact(140) {
            let a: [u8; 140] = a.try_into().unwrap();
            if !associations.contains(&a) {
                return Err(Error::Incomplete);
            }
            covered.insert(a);
        }
    }
    if covered != associations {
        return Err(Error::Incomplete);
    }
    Ok(())
}
/// Implementations must commit against the genuine shared publication writer
/// fence. A precheck or status query is not an implementation of this trait.
pub trait EscapeAuthority {
    fn commit_escape(
        &mut self,
        protection: &CheckedProtection,
        intent: &EscapeIntent,
    ) -> Result<EscapeDecision>;
}

/// Actual shared-authority adapter. This type has no caller-controlled permit.
pub struct NativeEscapeAuthority<'a> {
    pub authority: &'a cec_abci::pndr_publication::Authority,
}
impl NativeEscapeAuthority<'_> {
    pub fn intent(&self, protection: &CheckedProtection, native_head: Id) -> Result<EscapeIntent> {
        let (publication, generation, session) = self
            .authority
            .escape_context(native_head)
            .map_err(|_| Error::Authority)?;
        protection.escape_intent(native_head, publication, generation, session)
    }
}
impl EscapeAuthority for NativeEscapeAuthority<'_> {
    fn commit_escape(
        &mut self,
        protection: &CheckedProtection,
        intent: &EscapeIntent,
    ) -> Result<EscapeDecision> {
        if intent.command != protection.obligation.command
            || intent.candidate != protection.obligation.candidate
            || intent.local_state != protection.obligation.local_state
            || intent.obligation != protection.identity
            || intent.coverage != protection.coverage
            || intent.until != protection.until
        {
            return Err(Error::Changed);
        }
        #[cfg(test)]
        let started = std::time::Instant::now();
        self.authority
            .commit_escape(intent)
            .inspect_err(|_error| {
                #[cfg(test)]
                eprintln!(
                    "PNDR_RELEASE_REFUSAL stage=ESCAPE_AUTHORITY error={_error:?} elapsed_ms={}",
                    started.elapsed().as_millis()
                );
            })
            .map_err(|_| Error::Authority)
    }
}

fn catalog_binding(head: &[u8]) -> Result<Id> {
    if head.len() != 307 {
        return Err(Error::Catalog);
    }
    let mut body = head[..243].to_vec();
    body[169..201].fill(0);
    Ok(hash(&body))
}
/// The coordinator asks this source for newly challenged complete evidence on
/// every outward attempt. A cached successful object never implements freshness.
pub(crate) trait ProtectionSource: Send {
    fn refresh(&mut self) -> Result<CheckedProtection>;
}
struct RecipientProtectionSource {
    endpoint: std::path::PathBuf,
    routed: bool,
    route: Id,
    pair: Pair,
    recipient_pair: Pair,
    enrollments: Vec<CatalogEnrollment>,
    obligation: Obligation,
    archive: crate::wallet_store::pndr_recovery::CheckedSenderArchive,
    clock: std::path::PathBuf,
    until: u64,
    floors: [Option<(u64, Id)>; 4],
    contact_references: [EnrolledContactReferences; 2],
    receiver_evidence: Option<crate::receiver_endpoint::Evidence>,
}
impl RecipientProtectionSource {
    fn enrolled(
        endpoint: std::path::PathBuf,
        route: Id,
        enrollment: &[u8],
        obligation: Obligation,
        archive: crate::wallet_store::pndr_recovery::CheckedSenderArchive,
        clock: std::path::PathBuf,
        until: u64,
    ) -> Result<Self> {
        let (_, recipient_refs, sender_refs) = enrollment_context(enrollment)?;
        let mut r = EvidenceReader {
            bytes: enrollment,
            at: 0,
        };
        r.tag(b"PNDRS17EN\x01")?;
        let pair = Pair::parse_any(r.blob(4096)?).map_err(|_| Error::Domain)?;
        let recipient_pair = Pair::parse_any(r.blob(4096)?).map_err(|_| Error::Domain)?;
        let mut enrollments = Vec::new();
        for _ in 0..4 {
            enrollments.push(r.enrollment()?);
        }
        r.end()?;
        Ok(Self {
            endpoint,
            routed: true,
            route,
            pair,
            recipient_pair,
            enrollments,
            obligation,
            archive,
            clock,
            until,
            floors: [None; 4],
            contact_references: [recipient_refs, sender_refs],
            receiver_evidence: None,
        })
    }
}
impl ProtectionSource for RecipientProtectionSource {
    fn refresh(&mut self) -> Result<CheckedProtection> {
        self.refresh_with_dispatch(None)
    }
}

impl RecipientProtectionSource {
    fn refresh_with_dispatch(
        &mut self,
        dispatch: Option<&CopyDispatch<'_>>,
    ) -> Result<CheckedProtection> {
        use std::io::Read;
        let mut challenges = [[0; 32]; 4];
        let mut entropy = std::fs::File::open("/dev/urandom").map_err(|_| Error::Authority)?;
        for (index, challenge) in challenges.iter_mut().enumerate() {
            if self.route == [0; 32] && index % 2 == 0 {
                continue;
            }
            entropy
                .read_exact(challenge)
                .map_err(|_| Error::Authority)?;
        }
        let request = challenges.concat();
        let response = if let Some(dispatch) = dispatch {
            self.guarded_exchange(21, &request, dispatch)
        } else if self.routed {
            coordinator_route_request_with_receiver_evidence(
                &self.endpoint,
                self.route,
                self.obligation.command,
                21,
                &request,
                self.pair.capacity,
                self.receiver_evidence.as_ref(),
            )
        } else {
            coordinator_request_with_receiver_evidence(
                &self.endpoint,
                21,
                &request,
                self.pair.capacity,
                self.receiver_evidence.as_ref(),
            )
        };
        let raw = response.inspect_err(|_error| {
            #[cfg(test)]
            eprintln!("PNDR_PROTECTION_FAILURE stage=CHILD_TRANSPORT subop=21 class={_error:?}");
        })?;
        let mut providers = decode_evidence_scopes(
            &raw,
            &self.pair,
            &self.enrollments,
            &challenges,
            self.route == [0; 32],
        )
        .inspect_err(|_error| {
            #[cfg(test)]
            eprintln!("PNDR_PROTECTION_FAILURE stage=BODY_DECODE class={_error:?}");
        })?;
        let routes = self
            .obligation
            .nodes
            .iter()
            .filter_map(|node| match node.scope {
                Scope::Recipient(route) => Some(route),
                Scope::Sender => None,
            })
            .collect::<BTreeSet<_>>();
        if routes.len() > 1 || (self.route == [0; 32]) != routes.is_empty() {
            return Err(Error::Incomplete);
        }
        let route = routes.first().copied();
        for provider in &mut providers {
            for scope in &mut provider.scopes {
                if matches!(scope.scope, Scope::Recipient(_)) {
                    scope.scope = Scope::Recipient(route.ok_or(Error::Incomplete)?);
                }
            }
        }
        let mut next = self.floors;
        for (domain, provider) in providers.iter().enumerate() {
            for evidence in &provider.scopes {
                let i = domain * 2 + usize::from(evidence.scope == Scope::Sender);
                if let Some((count, tail)) = self.floors[i] {
                    if evidence.events.len() < (count as usize) {
                        return Err(Error::Catalog);
                    }
                    if count > 0 {
                        let event = &evidence.events[count as usize - 1];
                        let mut bytes = b"CEC-PNDR-S11-ENTRY\x01".to_vec();
                        bytes.extend((event.len() as u32).to_be_bytes());
                        bytes.extend(event);
                        if hash(&bytes) != tail {
                            return Err(Error::Catalog);
                        }
                    }
                }
                next[i] = Some((number(&evidence.head, 201)?, id(&evidence.head, 209)?));
            }
        }
        let checked = CheckedProtection::verify(
            self.obligation.clone(),
            self.pair.clone(),
            &self.recipient_pair,
            providers,
            {
                let raw = crate::secret_store::read_private(&self.clock, 8)
                    .map_err(|_| Error::Authority)?;
                u64::from_be_bytes(raw.as_slice().try_into().map_err(|_| Error::Authority)?)
            },
            self.until,
            &self.archive,
            self.contact_references,
        )
        .inspect_err(|_error| {
            #[cfg(test)]
            eprintln!("PNDR_PROTECTION_FAILURE stage=STRICT_VERIFY class={_error:?}");
        })?;
        self.floors = next;
        Ok(checked)
    }
}

/// Signed state of one exact previously funded allocation. A missing
/// observation additionally carries a checked surviving copy.
pub(crate) struct CheckedCopy {
    pub(crate) domain: usize,
    pub(crate) allocation: Id,
    pub(crate) obligation: Id,
    pub(crate) digest: Id,
    pub(crate) length: usize,
    pub(crate) checked_at: u64,
    pub(crate) retained_until: u64,
    pub(crate) available: bool,
    selector: [u8; 96],
}

const COPY_PROBE: u8 = 52;
const COPY_RESTORE: u8 = 53;
const COPY_EVIDENCE_BODY: usize = 558;
const COPY_EVIDENCE_LEN: usize = COPY_EVIDENCE_BODY + 64;
pub(crate) type CopyDispatch<'a> = dyn Fn(&mut dyn FnMut() -> Result<()>) -> Result<()> + 'a;

fn new_challenges<const N: usize>() -> Result<[Id; N]> {
    use std::io::Read;
    let mut challenges = [[0; 32]; N];
    let mut entropy = std::fs::File::open("/dev/urandom").map_err(|_| Error::Authority)?;
    for challenge in &mut challenges {
        entropy.read_exact(challenge).map_err(|_| Error::Authority)?;
        if *challenge == [0; 32] {
            return Err(Error::Authority);
        }
    }
    Ok(challenges)
}

impl RecipientProtectionSource {
    fn trusted_now(&self) -> Result<u64> {
        let raw =
            crate::secret_store::read_private(&self.clock, 8).map_err(|_| Error::Authority)?;
        let now = number(&raw, 0)?;
        if raw.len() != 8 || now == 0 {
            return Err(Error::Authority);
        }
        Ok(now)
    }

    fn check_repair_profile(&self) -> Result<()> {
        if !self.routed
            || self.route == [0; 32]
            || !independent_scope_pairs(&self.pair, &self.recipient_pair)?
        {
            return Err(Error::Domain);
        }
        for (role, pair) in [&self.recipient_pair, &self.pair].into_iter().enumerate() {
            let a = &self.enrollments[role];
            let b = &self.enrollments[role + 2];
            if a.failure_domain == b.failure_domain {
                return Err(Error::Domain);
            }
            for (domain, entry) in [a, b].into_iter().enumerate() {
                if entry.service != pair.domains[domain].service
                    || entry.key != pair.domains[domain].key
                    || entry.failure_domain == [0; 32]
                    || entry.network.as_slice() != &pair.original[..32]
                {
                    return Err(Error::Domain);
                }
            }
        }
        Ok(())
    }

    fn guarded_exchange(&self, op: u8, request: &[u8], dispatch: &CopyDispatch<'_>) -> Result<Vec<u8>> {
        if !self.routed || self.pair.capacity != Capacity::S28LocalV1 || self.receiver_evidence.is_some() {
            return Err(Error::Domain);
        }
        cec_abci::pndr_transport::UnixTransport::new_for_capacity_with_archive_codec(
            &self.endpoint,
            self.pair.capacity,
            cec_abci::pndr_transport::ArchiveCodec::S28LocalV1,
        )
        .map_err(|_| Error::Authority)?;
        crate::wallet_store::pndr_recovery::verify_s28_endpoint_authority(&self.endpoint)
            .map_err(|_| Error::Authority)?;
        let mut body = zeroize::Zeroizing::new(self.route.to_vec());
        body.push(op);
        body.extend(self.obligation.command);
        body.extend(request);
        let budget = coordinator_remaining_budget(coordinator_timeout(op, self.pair.capacity))?;
        let stream = cec_abci::pndr_transport::connect_owner_nonblocking(&self.endpoint)
            .map_err(|_| Error::Authority)?;
        coordinator_exchange_checked(
            stream, 45, &body, self.pair.capacity, budget, true, None, Some(dispatch),
        )
    }

    fn inspect_copy(&self, current: &[u8; 72], dispatch: &CopyDispatch<'_>) -> Result<CheckedCopy> {
        self.check_repair_profile()?;
        let started_at = self.trusted_now()?;
        let challenges = new_challenges::<4>()?;
        let mut request = current.to_vec();
        request.extend(challenges.concat());
        let raw = self.guarded_exchange(COPY_PROBE, &request, dispatch)?;
        let mut r = EvidenceReader { bytes: &raw, at: 0 };
        r.tag(b"PNDRS04OBS\x01")?;
        let index = usize::from(r.byte()?);
        if !matches!(index, 0 | 2) {
            return Err(Error::Domain);
        }
        let loss = r.take(COPY_EVIDENCE_LEN)?;
        let e = &self.enrollments[index];
        if !loss.starts_with(b"PNDRS04A\x01") || &loss[265..337] != current {
            return Err(Error::Readback);
        }
        let available = match loss[525] {
            0 => false,
            1 => true,
            _ => return Err(Error::Readback),
        };
        for (at, expected) in [
            (9, e.network),
            (41, e.service),
            (73, e.namespace),
            (105, e.account),
            (137, e.policy),
            (169, challenges[index]),
            (526, e.config),
        ] {
            if id(loss, at)? != expected {
                return Err(Error::Domain);
            }
        }
        verify_signature(
            e.key,
            b"CEC-PNDR-S10-AUTH\x01",
            5,
            &loss[..COPY_EVIDENCE_BODY],
            &loss[COPY_EVIDENCE_BODY..],
        )?;
        let checked_at = number(loss, 509)?;
        let retained_until = number(loss, 517)?;
        let now = self.trusted_now()?;
        if checked_at < started_at || checked_at > now || now >= self.until
            || retained_until < self.until
        {
            return Err(Error::Retention);
        }
        let mut selector = [0; 96];
        selector[..64].copy_from_slice(&loss[201..265]);
        selector[64..].copy_from_slice(&loss[337..369]);
        if selector.chunks_exact(32).any(|part| part == [0; 32]) || id(loss, 477)? == [0; 32] {
            return Err(Error::Receipt);
        }
        let digest = id(loss, 373)?;
        let length = u32::from_be_bytes(loss[369..373].try_into().unwrap());
        let recipient = Scope::Recipient(self.route);
        let eligible = self.obligation.nodes.iter().any(|node| {
            node.scope == recipient
                && node.role == Role::Note
                && node.digest == digest
                && node.length == length
        });
        if !eligible {
            return Err(Error::Changed);
        }
        // The other three roles must pass all ordinary challenge, catalog,
        // receipt, ciphertext and retention checks. Only this single signed
        // missing recipient copy is accepted as a special case.
        if available {
            r.end()?;
        } else {
            let evidence = decode_evidence_mask(
                &raw[r.at..],
                &self.pair,
                &self.enrollments,
                &challenges,
                0b1111 & !(1 << index),
            )?;
            for scope in evidence.into_iter().flat_map(|provider| provider.scopes) {
                let mut scope = scope;
                if matches!(scope.scope, Scope::Recipient(_)) {
                    scope.scope = recipient;
                }
                verify_scope(&scope, &self.obligation, now, self.until, self.pair.capacity)?;
            }
        }
        let mut allocation = Sha256::new();
        allocation.update(b"CEC-PNDR-S04-EXACT-ALLOCATION-v1");
        allocation.update(&loss[9..169]);
        allocation.update(selector);
        allocation.update(&loss[337..509]);
        allocation.update(e.config);
        allocation.update(retained_until.to_be_bytes());
        Ok(CheckedCopy {
            domain: index / 2,
            allocation: allocation.finalize().into(),
            obligation: self.obligation.identity_for_capacity(self.pair.capacity)?,
            digest,
            length: length as usize,
            checked_at,
            retained_until,
            available,
            selector,
        })
    }

    fn restore_copy(
        &self,
        current: &[u8; 72],
        target: &CheckedCopy,
        ciphertext: &[u8],
        repair_id: Id,
        dispatch: &CopyDispatch<'_>,
    ) -> Result<()> {
        self.check_repair_profile()?;
        if repair_id == [0; 32]
            || target.available
            || target.obligation != self.obligation.identity_for_capacity(self.pair.capacity)?
            || ciphertext.len() != target.length
            || hash(ciphertext) != target.digest
            || self.trusted_now()? >= self.until
        {
            return Err(Error::Changed);
        }
        let mut request = zeroize::Zeroizing::new(Vec::with_capacity(201 + ciphertext.len()));
        request.push((target.domain * 2) as u8);
        request.extend(target.selector);
        request.extend(current);
        request.extend(repair_id);
        request.extend(ciphertext);
        let raw = self.guarded_exchange(COPY_RESTORE, &request, dispatch)?;
        if raw != b"PNDRS04REPAIR\x01" {
            return Err(Error::Authority);
        }
        Ok(())
    }
}
/// A single enrolled receiving pair uses the same complete challenged evidence
/// validator as routed sends. The scalar coordinator repeats this exact
/// coverage at ESCAPE; no aggregate route registration is needed.
pub(crate) struct ScalarProtectionSource(RecipientProtectionSource);
impl ScalarProtectionSource {
    pub(crate) fn enrolled(
        endpoint: std::path::PathBuf,
        enrollment: &[u8],
        obligation: Obligation,
        archive: crate::wallet_store::pndr_recovery::CheckedSenderArchive,
        clock: std::path::PathBuf,
        until: u64,
    ) -> Result<Self> {
        let routes = obligation
            .nodes
            .iter()
            .filter_map(|node| match node.scope {
                Scope::Recipient(route) => Some(route),
                Scope::Sender => None,
            })
            .collect::<BTreeSet<_>>();
        if routes.len() != 1 || routes.contains(&[0; 32]) {
            return Err(Error::Domain);
        }
        let mut source = RecipientProtectionSource::enrolled(
            endpoint,
            *routes.first().unwrap(),
            enrollment,
            obligation,
            archive,
            clock,
            until,
        )?;
        source.routed = false;
        Ok(Self(source))
    }
}
impl ProtectionSource for ScalarProtectionSource {
    fn refresh(&mut self) -> Result<CheckedProtection> {
        self.0.refresh()
    }
}
/// All routes share one sender, financial archive and release obligation. Each
/// independently authenticated receiving scope supplies its own challenged evidence.
pub(crate) struct SocketProtectionSource {
    sources: Vec<RecipientProtectionSource>,
    obligation: Obligation,
}
impl SocketProtectionSource {
    pub(crate) fn with_receiver_endpoint_evidence(
        mut self,
        evidence: Option<crate::receiver_endpoint::Evidence>,
    ) -> crate::Result<Self> {
        if let Some(evidence) = &evidence {
            evidence.verify()?;
        }
        for source in &mut self.sources {
            source.receiver_evidence = evidence.clone();
        }
        Ok(self)
    }
    #[cfg(test)]
    pub(crate) fn test_obligation(&self) -> &Obligation {
        &self.obligation
    }
    pub(crate) fn enrolled_routes(
        endpoint: std::path::PathBuf,
        routes: &BTreeMap<Id, Vec<u8>>,
        obligation: Obligation,
        archive: crate::wallet_store::pndr_recovery::CheckedSenderArchive,
        clock: std::path::PathBuf,
        until: u64,
    ) -> Result<Self> {
        let expected = obligation
            .nodes
            .iter()
            .filter_map(|node| match node.scope {
                Scope::Recipient(route) => Some(route),
                Scope::Sender => None,
            })
            .collect::<BTreeSet<_>>();
        let transport_routes = if expected.is_empty() {
            BTreeSet::from([[0; 32]])
        } else {
            expected
        };
        if transport_routes != routes.keys().copied().collect() {
            return Err(Error::Incomplete);
        }
        let mut sources = Vec::new();
        let mut sender_pair = None;
        let mut sender_references = None;
        for (route, enrollment) in routes {
            let (pair, _, refs) = enrollment_context(enrollment)?;
            if sender_pair.as_ref().is_some_and(|p| p != &pair)
                || sender_references.as_ref().is_some_and(|p| p != &refs)
            {
                return Err(Error::Domain);
            }
            sender_pair = Some(pair);
            sender_references = Some(refs);
            let mut positions = BTreeMap::new();
            let mut nodes = Vec::new();
            for (old, node) in obligation.nodes.iter().enumerate() {
                if node.scope == Scope::Sender || node.scope == Scope::Recipient(*route) {
                    let mut node = node.clone();
                    node.ancestors = node
                        .ancestors
                        .iter()
                        .map(|a| positions.get(a).copied().ok_or(Error::Incomplete))
                        .collect::<Result<_>>()?;
                    positions.insert(old, nodes.len());
                    nodes.push(node);
                }
            }
            let projected = Obligation {
                nodes,
                outputs: obligation
                    .outputs
                    .iter()
                    .filter(|o| o.scope == Scope::Sender || o.scope == Scope::Recipient(*route))
                    .cloned()
                    .collect(),
                ..obligation.clone()
            };
            projected.identity_for_capacity(sender_pair.as_ref().ok_or(Error::Domain)?.capacity)?;
            let source = RecipientProtectionSource::enrolled(
                endpoint.clone(),
                *route,
                enrollment,
                projected,
                archive.clone(),
                clock.clone(),
                until,
            )?;
            sources.push(source);
        }
        Ok(Self {
            sources,
            obligation,
        })
    }
    /// Observe current retained evidence without registering for financial ESCAPE.
    pub(crate) fn refresh_passive(&mut self, dispatch: &CopyDispatch<'_>) -> Result<CheckedProtection> {
        self.refresh_checked(false, Some(dispatch))
    }

    pub(crate) fn inspect_copy(&self, current: &[u8; 72], dispatch: &CopyDispatch<'_>) -> Result<CheckedCopy> {
        let [source] = self.sources.as_slice() else {
            return Err(Error::Domain);
        };
        source.inspect_copy(current, dispatch)
    }

    pub(crate) fn restore_copy(
        &self,
        current: &[u8; 72],
        target: &CheckedCopy,
        ciphertext: &[u8],
        repair_id: Id,
        dispatch: &CopyDispatch<'_>,
    ) -> Result<()> {
        let [source] = self.sources.as_slice() else {
            return Err(Error::Domain);
        };
        source.restore_copy(current, target, ciphertext, repair_id, dispatch)
    }

    fn refresh_checked(
        &mut self,
        register_for_escape: bool,
        dispatch: Option<&CopyDispatch<'_>>,
    ) -> Result<CheckedProtection> {
        let mut checked = Vec::new();
        for (_ordinal, source) in self.sources.iter_mut().enumerate() {
            checked.push(source.refresh_with_dispatch(dispatch).inspect_err(|_error| {
                #[cfg(test)] eprintln!("PNDR_PROTECTION_FAILURE stage=CHILD_REFRESH ordinal={_ordinal} class={_error:?}");
            })?);
        }
        let first = checked.first().ok_or(Error::Incomplete)?;
        let identity = self.obligation.identity_for_capacity(first.pair.capacity)?;
        let mut coverage = b"PNDR-NAM-MULTI-COVERAGE\x01".to_vec();
        coverage.extend(identity);
        let mut registration = identity.to_vec();
        registration.extend(self.obligation.command);
        registration.extend((checked.len() as u16).to_be_bytes());
        let mut references = BTreeMap::new();
        for (source, item) in self.sources.iter().zip(&checked) {
            if item.pair != first.pair || item.until != first.until {
                return Err(Error::Domain);
            }
            let route = source.route;
            coverage.extend(route);
            coverage.extend(item.identity);
            coverage.extend(item.coverage);
            registration.extend(route);
            registration.extend(item.identity);
            for (scope, refs) in &item.contact_references {
                if references
                    .insert(*scope, *refs)
                    .is_some_and(|old| old != *refs)
                {
                    return Err(Error::Domain);
                }
            }
        }
        // Volatile registration gives the shared writer enough exact route
        // information to repeat current coverage authentication at ESCAPE.
        if register_for_escape {
            let response = coordinator_request_with_receiver_evidence(
            &self.sources[0].endpoint,
            46,
            &registration,
            first.pair.capacity,
            self.sources[0].receiver_evidence.as_ref(),
        )
        .inspect_err(|_error| {
            #[cfg(test)]
            eprintln!("PNDR_PROTECTION_FAILURE stage=REGISTER subop=46 class={_error:?}");
        })?;
        if response != b"PNDRNAMROUTES\x01" {
            #[cfg(test)]
            eprintln!("PNDR_PROTECTION_FAILURE stage=REGISTER_ACK subop=46");
                return Err(Error::Authority);
            }
        }
        Ok(CheckedProtection {
            obligation: self.obligation.clone(),
            identity,
            coverage: hash(&coverage),
            until: first.until,
            pair: first.pair.clone(),
            contact_references: references,
            original_nam_sender: None,
        })
    }
}

impl ProtectionSource for SocketProtectionSource {
    fn refresh(&mut self) -> Result<CheckedProtection> {
        self.refresh_checked(true, None)
    }
}

pub(crate) fn coordinator_route_request(
    endpoint: &std::path::Path,
    route: Id,
    command: Id,
    op: u8,
    body: &[u8],
    capacity: Capacity,
) -> Result<Vec<u8>> {
    coordinator_route_request_with_receiver_evidence(
        endpoint, route, command, op, body, capacity, None,
    )
}
pub(crate) fn coordinator_route_request_with_receiver_evidence(
    endpoint: &std::path::Path,
    route: Id,
    command: Id,
    op: u8,
    body: &[u8],
    capacity: Capacity,
    evidence: Option<&crate::receiver_endpoint::Evidence>,
) -> Result<Vec<u8>> {
    if !matches!(op, 21 | 34 | 35) {
        return Err(Error::Authority);
    }
    let mut request = route.to_vec();
    request.push(op);
    if matches!(op, 21 | 34) {
        if command == [0; 32] {
            return Err(Error::Authority);
        }
        request.extend(command);
    }
    request.extend(body);
    coordinator_request_with_receiver_evidence(endpoint, 45, &request, capacity, evidence)
}

struct EvidenceReader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> EvidenceReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Incomplete)?;
        let out = self.bytes.get(self.at..end).ok_or(Error::Incomplete)?;
        self.at = end;
        Ok(out)
    }
    fn tag(&mut self, tag: &[u8]) -> Result<()> {
        if self.take(tag.len())? != tag {
            return Err(Error::Incomplete);
        }
        Ok(())
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn id(&mut self) -> Result<Id> {
        self.take(32)?.try_into().map_err(|_| Error::Incomplete)
    }
    fn count(&mut self, capacity: Capacity) -> Result<usize> {
        {
            Ok(
                u16::from_be_bytes(self.take(2)?.try_into().map_err(|_| Error::Incomplete)?)
                    as usize,
            )
        }
    }
    fn number(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| Error::Incomplete)?,
        ))
    }
    fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let n =
            u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Incomplete)?) as usize;
        if n > max {
            return Err(Error::Incomplete);
        }
        self.take(n)
    }
    fn enrollment(&mut self) -> Result<CatalogEnrollment> {
        Ok(CatalogEnrollment {
            network: self.id()?,
            service: self.id()?,
            key: self.id()?,
            failure_domain: self.id()?,
            namespace: self.id()?,
            account: self.id()?,
            policy: self.id()?,
            catalog: self.id()?,
            config: self.id()?,
            max_events: self.number()?,
        })
    }
    fn end(&self) -> Result<()> {
        if self.at != self.bytes.len() {
            Err(Error::Incomplete)
        } else {
            Ok(())
        }
    }
}
fn decode_evidence(
    raw: &[u8],
    pair: &Pair,
    enrollments: &[CatalogEnrollment],
    challenges: &[Id; 4],
) -> Result<[ProviderEvidence; 2]> {
    decode_evidence_scopes(raw, pair, enrollments, challenges, false)
}
fn decode_evidence_scopes(
    raw: &[u8],
    pair: &Pair,
    enrollments: &[CatalogEnrollment],
    challenges: &[Id; 4],
    sender_only: bool,
) -> Result<[ProviderEvidence; 2]> {
    if sender_only && (challenges[0] != [0; 32] || challenges[2] != [0; 32]) {
        return Err(Error::Domain);
    }
    decode_evidence_mask(raw, pair, enrollments, challenges, if sender_only { 0b1010 } else { 0b1111 })
}

fn decode_evidence_mask(
    raw: &[u8],
    pair: &Pair,
    enrollments: &[CatalogEnrollment],
    challenges: &[Id; 4],
    mask: u8,
) -> Result<[ProviderEvidence; 2]> {
    if enrollments.len() != 4 {
        return Err(Error::Domain);
    }
    if raw.len() > S28Local::MAX_INVENTORY_BYTES {
        return Err(Error::Incomplete);
    }
    let mut r = EvidenceReader { bytes: raw, at: 0 };
    {
        r.tag(b"PNDRS17CV\x02")?;
        if r.id()? != pair.capacity.identity() {
            return Err(Error::Domain);
        }
    }
    if &Pair::parse_for_capacity(r.blob(4096)?, pair.capacity).map_err(|_| Error::Domain)? != pair {
        return Err(Error::Domain);
    }
    let mut providers = Vec::new();
    for domain in 0..2 {
        let mut scopes = Vec::new();
        for scope in 0..2 {
            if mask & (1 << (domain * 2 + usize::from(scope))) == 0 {
                continue;
            }
            if r.byte()? != scope {
                return Err(Error::Domain);
            }
            let enrollment = r.enrollment()?;
            if enrollment != enrollments[domain * 2 + scope as usize] {
                return Err(Error::Domain);
            }
            let challenge = r.id()?;
            if challenge != challenges[domain * 2 + scope as usize] {
                return Err(Error::Catalog);
            }
            let head = r.blob(307)?.to_vec();
            let count =
                u16::from_be_bytes(r.take(2)?.try_into().map_err(|_| Error::Catalog)?) as usize;
            if count > pair.capacity.max_catalog_events() {
                return Err(Error::Catalog);
            }
            let mut events = Vec::new();
            for _ in 0..count {
                events.push(r.blob(1619)?.to_vec())
            }
            let count = r.count(pair.capacity)?;
            if count > pair.capacity.max_sets() {
                return Err(Error::Incomplete);
            }
            let mut sets = Vec::new();
            for _ in 0..count {
                sets.push(SetReadback {
                    expected_body: r.blob(381 + 8 * 140)?.to_vec(),
                    receipt: r.blob(1619)?.to_vec(),
                })
            }
            let count = r.count(pair.capacity)?;
            if count > pair.capacity.max_members() {
                return Err(Error::Incomplete);
            }
            let mut objects = Vec::new();
            for _ in 0..count {
                let a = r.take(140)?.try_into().map_err(|_| Error::Readback)?;
                objects.push((a, r.blob(pair.capacity.max_object())?.to_vec()))
            }
            scopes.push(ScopeEvidence {
                scope: if scope == 0 {
                    Scope::Recipient([0; 32])
                } else {
                    Scope::Sender
                },
                enrollment,
                challenge,
                head,
                events,
                sets,
                objects,
            });
        }
        providers.push(ProviderEvidence { scopes });
    }
    r.end()?;
    providers.try_into().map_err(|_| Error::Incomplete)
}
pub(crate) fn coordinator_request(
    endpoint: &std::path::Path,
    op: u8,
    body: &[u8],
) -> Result<Vec<u8>> {
    coordinator_request_for_capacity(endpoint, op, body, Capacity::S28LocalV1)
}
pub(crate) fn coordinator_request_for_capacity(
    endpoint: &std::path::Path,
    op: u8,
    body: &[u8],
    capacity: Capacity,
) -> Result<Vec<u8>> {
    coordinator_request_with_receiver_evidence(endpoint, op, body, capacity, None)
}
pub(crate) fn coordinator_request_with_receiver_evidence(
    endpoint: &std::path::Path,
    op: u8,
    body: &[u8],
    capacity: Capacity,
    evidence: Option<&crate::receiver_endpoint::Evidence>,
) -> Result<Vec<u8>> {
    use cec_core::pndr_publication::device_fence::{
        DeviceFenceRequest, OPERATION, RECONCILE_OPERATION,
    };
    let device_fence = matches!(op, OPERATION | RECONCILE_OPERATION);
    if device_fence
        && (capacity != Capacity::DposI5LocalV1 || body.len() != DeviceFenceRequest::SIGNED_BYTES)
    {
        return Err(Error::Incomplete);
    }
    if capacity == Capacity::DposI5LocalV1 && op == 43 {
        // All-copy provider replacement/migration remains outside I5.
        return Err(Error::Domain);
    }
    if matches!(op, 40..=42)
        && match op {
            40 | 42 => !body.is_empty(),
            // Native binding, arrangement, writer epoch, session and
            // publication: the existing exact selected-owner FENCE input.
            41 => body.len() != cec_core::pndr_publication::NATIVE_BINDING_BYTES + 32 + 8 + 32 + 32,
            _ => unreachable!(),
        }
    {
        return Err(Error::Incomplete);
    }
    let request_limit = S28Local::MAX_INVENTORY_BYTES;
    if body.len() > request_limit {
        return Err(Error::Incomplete);
    }
    let timeout = coordinator_timeout(
        if op == 45 {
            *body.get(32).ok_or(Error::Incomplete)?
        } else {
            op
        },
        capacity,
    );
    if let Some(result) = cec_abci::pndr_transport::in_process_request(
        endpoint,
        op,
        body,
        capacity,
        S28Local::MAX_INVENTORY_BYTES,
        timeout,
    ) {
        return result.map_err(|_| Error::Authority);
    }
    if crate::receiver_endpoint::operational_endpoint(endpoint) {
        let evidence = evidence.ok_or(Error::Authority)?;
        cec_abci::pndr_transport::UnixTransport::new_operational_receiver_endpoint(
            endpoint, capacity, cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1,
            &evidence.bytes, evidence.expected,
        ).map_err(|_| Error::Authority)?;
    } else if let Some(evidence) = evidence {
        cec_abci::pndr_transport::UnixTransport::new_for_capacity_with_receiver_evidence(
            endpoint,
            capacity,
            cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1,
            std::sync::Arc::from(evidence.bytes.as_slice()),
            evidence.expected,
        )
        .map_err(|_| Error::Authority)?;
    } else {
        cec_abci::pndr_transport::UnixTransport::new_for_capacity_with_archive_codec(
            endpoint,
            capacity,
            if capacity == Capacity::DposI5LocalV1 {
                cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1
            } else {
                cec_abci::pndr_transport::ArchiveCodec::S28LocalV1
            },
        )
        .map_err(|_| Error::Authority)?;
        crate::wallet_store::pndr_recovery::verify_s28_endpoint_authority(endpoint)
            .map_err(|_| Error::Authority)?;
    }
    if device_fence {
        let deadline = std::time::Instant::now()
            .checked_add(timeout)
            .ok_or(Error::Authority)?;
        let deadline =
            coordinator_parent_deadline().map_or(deadline, |parent| parent.min(deadline));
        let budget = coordinator_budget_until(deadline)?;
        let stream = cec_abci::pndr_transport::connect_owner_nonblocking(endpoint)
            .map_err(|_| Error::Authority)?;
        coordinator_exchange_with_deadline(stream, op, body, capacity, budget, true, Some(deadline))
    } else if let Some(deadline) = coordinator_s06_fence_deadline(endpoint, op, capacity) {
        // Original-pair takeover authenticates the complete inventory before
        // and after FENCE. Keep the restore invocation's original expiry;
        // neither a connection nor incremental I/O grants another interval.
        let budget = coordinator_budget_until(deadline)?;
        let stream = cec_abci::pndr_transport::connect_owner_nonblocking(endpoint)
            .map_err(|_| Error::Authority)?;
        coordinator_exchange_with_deadline(stream, op, body, capacity, budget, true, Some(deadline))
    } else if matches!(op, 40..=42)
        || capacity == Capacity::S28LocalV1 && op == 43
        || matches!(op, 45 | 46)
    {
        let budget = coordinator_remaining_budget(timeout)?;
        let stream = cec_abci::pndr_transport::connect_owner_nonblocking(endpoint)
            .map_err(|_| Error::Authority)?;
        coordinator_exchange_with_deadline(stream, op, body, capacity, budget, true, None)
    } else {
        let stream = cec_abci::pndr_transport::connect_owner_nonblocking(endpoint)
            .map_err(|_| Error::Authority)?;
        coordinator_exchange(stream, op, body, capacity, timeout)
    }
}
fn coordinator_s06_fence_deadline(
    endpoint: &std::path::Path,
    op: u8,
    capacity: Capacity,
) -> Option<std::time::Instant> {
    if capacity != Capacity::DposI5LocalV1
        || op != 33
        || ![
            cec_core::pndr_dpos_s06_binding::RUN_ROOT,
            cec_core::pndr_dpos_s06_binding::PREFLIGHT_ROOT,
            cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS[0],
        ]
        .into_iter()
        .chain(cec_core::pndr_swaps_s04_binding::ROOTS)
        .any(|root| {
            endpoint.as_os_str() == std::path::Path::new(root).join("q/c.sock").as_os_str()
                || (cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS.contains(&root)
                    || cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS.contains(&root))
                    && endpoint.as_os_str()
                        == std::path::Path::new(root).join("p/c.sock").as_os_str()
        })
    {
        return None;
    }
    coordinator_parent_deadline()
}
fn coordinator_budget_until(deadline: std::time::Instant) -> Result<std::time::Duration> {
    deadline
        .checked_duration_since(std::time::Instant::now())
        .filter(|budget| !budget.is_zero())
        .ok_or(Error::Authority)
}
fn coordinator_remaining_budget(timeout: std::time::Duration) -> Result<std::time::Duration> {
    let budget = coordinator_parent_deadline()
        .map(|deadline| {
            deadline
                .saturating_duration_since(std::time::Instant::now())
                .min(timeout)
        })
        .unwrap_or(timeout);
    if budget.is_zero() {
        return Err(Error::Authority);
    }
    Ok(budget)
}
fn coordinator_admit_budget(budget: std::time::Duration) -> Result<()> {
    if coordinator_parent_deadline().is_some_and(|deadline| {
        deadline
            .checked_duration_since(std::time::Instant::now())
            .is_none_or(|left| left < budget)
    }) {
        return Err(Error::Authority);
    }
    Ok(())
}
pub(crate) fn coordinator_request_scope(deadline: std::time::Instant) -> impl Drop {
    cec_abci::pndr_transport::request_deadline_scope(deadline)
}
pub(crate) fn coordinator_parent_deadline() -> Option<std::time::Instant> {
    cec_abci::pndr_transport::current_request_deadline()
}
const S23_UPLOAD_ACK: &[u8] = b"PNDRS23UPLOAD\x01";
fn check_upload_only_ack(raw: &[u8]) -> Result<()> {
    if raw == S23_UPLOAD_ACK {
        Ok(())
    } else {
        Err(Error::Authority)
    }
}
/// An acknowledgement is not protection evidence. The caller still refreshes
/// its independently challenged SocketProtectionSource before release.
pub(crate) fn coordinator_upload_only(
    endpoint: &std::path::Path,
    body: &[u8],
    capacity: Capacity,
) -> Result<()> {
    check_upload_only_ack(&coordinator_request_for_capacity(
        endpoint, 34, body, capacity,
    )?)
}
fn coordinator_timeout(op: u8, capacity: Capacity) -> std::time::Duration {
    use cec_core::pndr_publication::device_fence::{OPERATION, RECONCILE_OPERATION};
    // The extended profile's upload reply, challenged evidence and discovery
    // all read the complete finite provider catalogs/objects through Tor.
    // S28 all-copy verification covers five complete migrated namespaces and
    // their native epochs. Its finite reply allowance extends no signed term.
    // S28 full-workflow capacity (including routed op35) reads those catalogs
    // before replying and shares the existing catalog allowance.
    // Keep the established finite native-publication budget.
    std::time::Duration::from_secs(if capacity == Capacity::S28LocalV1 && op == 43 {
        7200
    } else if matches!(
        op,
        18 | 21 | 32 | 34 | 35 | 40 | 44 | OPERATION | RECONCILE_OPERATION
    ) {
        600
    } else {
        120
    })
}
fn coordinator_exchange(
    stream: std::os::unix::net::UnixStream,
    op: u8,
    body: &[u8],
    capacity: Capacity,
    timeout: std::time::Duration,
) -> Result<Vec<u8>> {
    coordinator_exchange_with_deadline(stream, op, body, capacity, timeout, false, None)
}

struct CoordinatorDeadlineStream {
    inner: std::os::unix::net::UnixStream,
    deadline: Option<std::time::Instant>,
    write_deadline: Option<std::time::Instant>,
}
impl CoordinatorDeadlineStream {
    fn remaining(&self) -> std::io::Result<Option<std::time::Duration>> {
        self.deadline
            .map(|deadline| {
                deadline
                    .checked_duration_since(std::time::Instant::now())
                    .filter(|remaining| !remaining.is_zero())
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::TimedOut))
            })
            .transpose()
    }
}
impl std::io::Read for CoordinatorDeadlineStream {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        if let Some(remaining) = self.remaining()? {
            self.inner.set_read_timeout(Some(remaining))?;
        }
        let result = std::io::Read::read(&mut self.inner, bytes);
        #[cfg(any(
            feature = "local-fault-tests",
            feature = "pndr-local-network-candidate"
        ))]
        if let Ok(count) = &result {
            cec_abci::pndr_call_metrics::coordinator_read(*count);
        }
        result
    }
}
impl std::io::Write for CoordinatorDeadlineStream {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let result = if let Some(deadline) = self.write_deadline {
            cec_abci::pndr_transport::write_owner_before(&self.inner, bytes, deadline)
        } else {
            std::io::Write::write(&mut self.inner, bytes)
        };
        #[cfg(any(
            feature = "local-fault-tests",
            feature = "pndr-local-network-candidate"
        ))]
        if let Ok(count) = &result {
            cec_abci::pndr_call_metrics::coordinator_written(*count);
        }
        result
    }
    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.inner)
    }
}
fn coordinator_exchange_io_failure(
    op: u8,
    body: &[u8],
    stage: &'static str,
    error: &std::io::Error,
    started: std::time::Instant,
    budget: std::time::Duration,
    deadline: Option<std::time::Instant>,
) {
    use std::io::Write;

    // Only the closed routed-operation selector is inspected. No request,
    // response, endpoint or raw operating-system error text enters diagnostics.
    let logical_op = if op == 45 {
        match body.get(32) {
            Some(21) => "21".to_owned(),
            Some(34) => "34".to_owned(),
            Some(35) => "35".to_owned(),
            _ => "INVALID_ROUTE".to_owned(),
        }
    } else {
        op.to_string()
    };
    let now = std::time::Instant::now();
    // Per-I/O waits have no whole-exchange deadline to report.
    let remaining = deadline
        .map(|end| end.saturating_duration_since(now).as_millis().to_string())
        .unwrap_or_else(|| "none".to_owned());
    let _ = writeln!(
        std::io::stderr().lock(),
        "PNDR_COORDINATOR_IO_FAILURE op={logical_op} wire_op={op} stage={stage} kind={:?} elapsed_ms={} selected_budget_ms={} remaining_budget_ms={remaining}",
        error.kind(),
        now.saturating_duration_since(started).as_millis(),
        budget.as_millis(),
    );
}
fn coordinator_exchange_with_deadline(
    stream: std::os::unix::net::UnixStream,
    op: u8,
    body: &[u8],
    capacity: Capacity,
    budget: std::time::Duration,
    absolute: bool,
    original_deadline: Option<std::time::Instant>,
) -> Result<Vec<u8>> {
    coordinator_exchange_checked(stream, op, body, capacity, budget, absolute, original_deadline, None)
}

fn coordinator_exchange_checked(
    stream: std::os::unix::net::UnixStream,
    op: u8,
    body: &[u8],
    capacity: Capacity,
    budget: std::time::Duration,
    absolute: bool,
    original_deadline: Option<std::time::Instant>,
    dispatch: Option<&CopyDispatch<'_>>,
) -> Result<Vec<u8>> {
    use std::io::{Read, Write};
    // Re-admit after connect, before setup or any request bytes. Only the exact
    // S06 FENCE caller supplies this fixed parent; other paths keep their waits.
    let budget = match original_deadline {
        Some(deadline) => coordinator_budget_until(deadline)?,
        None => budget,
    };
    let timeout = Some(budget);
    let diagnostic = cfg!(test)
        || original_deadline.is_some()
        || (capacity == Capacity::DposI5LocalV1 && op == 45 && body.get(32) == Some(&35));
    let setup_started = std::time::Instant::now();
    stream
        .set_read_timeout(timeout)
        .and_then(|_| stream.set_write_timeout(timeout))
        .map_err(|_error| {
            if diagnostic {
                coordinator_exchange_io_failure(
                    op,
                    body,
                    "SET_TIMEOUT",
                    &_error,
                    setup_started,
                    budget,
                    None,
                );
            }
            Error::Authority
        })?;
    let started = std::time::Instant::now();
    let deadline = match original_deadline {
        Some(deadline) => {
            coordinator_budget_until(deadline)?;
            Some(deadline)
        }
        None => absolute.then(|| started + budget),
    };
    let mut stream = CoordinatorDeadlineStream {
        inner: stream,
        deadline,
        write_deadline: if dispatch.is_some() {
            None
        } else {
            deadline.map(|end| end.min(started + std::time::Duration::from_secs(10)))
        },
    };
    let exchange_deadline = stream.deadline;
    let io_failure = |stage, error: &std::io::Error| {
        if diagnostic {
            coordinator_exchange_io_failure(
                op,
                body,
                stage,
                error,
                started,
                budget,
                exchange_deadline,
            );
        }
    };
    if dispatch.is_some() {
        stream.inner.set_nonblocking(true).map_err(|_| Error::Authority)?;
    }
    let mut send = || {
        #[cfg(any(
            feature = "local-fault-tests",
            feature = "pndr-local-network-candidate"
        ))]
        cec_abci::pndr_call_metrics::coordinator_started();
        stream
        .write_all(b"PNDR-NATIVE-COORD-v1\n")
        .and_then(|_| stream.write_all(&[op]))
        .and_then(|_| stream.write_all(&(body.len() as u64).to_be_bytes()))
        .and_then(|_| stream.write_all(body))
        .map_err(|_error| {
            io_failure("WRITE_REQUEST", &_error);
            Error::Authority
        })?;
        stream
        .inner
        .shutdown(std::net::Shutdown::Write)
        .map_err(|_error| {
            io_failure("SHUTDOWN_WRITE", &_error);
            Error::Authority
        })
    };
    if let Some(dispatch) = dispatch {
        // The protected admission callback holds the session mutex only
        // while handing this small frame to the nonblocking Unix socket.
        // WouldBlock leaves the original durable repair unresolved.
        if exchange_deadline.is_some_and(|end| std::time::Instant::now() >= end) {
            return Err(Error::Authority);
        }
        dispatch(&mut send)?;
        stream.inner.set_nonblocking(false).map_err(|_| Error::Authority)?;
    } else {
        send()?;
    }
    let mut magic = [0; b"PNDR-NATIVE-COORD-RESULT-v1\n".len()];
    stream.read_exact(&mut magic).map_err(|error| {
        io_failure("READ_MAGIC", &error);
        if op == 32
            && matches!(
                error.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            )
        {
            eprintln!("S19_DISCOVERY_IO_TIMEOUT=HEADER");
        }
        Error::Authority
    })?;
    if &magic != b"PNDR-NATIVE-COORD-RESULT-v1\n" {
        if diagnostic {
            eprintln!(
                "PNDR_COORDINATOR_FRAME_FAILURE wire_op={op} stage=READ_MAGIC class=INVALID_MAGIC"
            );
        }
        return Err(Error::Authority);
    }
    let mut status = [0];
    let mut len = [0; 8];
    stream.read_exact(&mut status).map_err(|_error| {
        io_failure("READ_STATUS", &_error);
        Error::Authority
    })?;
    stream.read_exact(&mut len).map_err(|_error| {
        io_failure("READ_LENGTH", &_error);
        Error::Authority
    })?;
    let n = usize::try_from(u64::from_be_bytes(len)).map_err(|_| {
        if diagnostic {
            eprintln!(
                "PNDR_COORDINATOR_FRAME_FAILURE wire_op={op} stage=READ_LENGTH class=LENGTH_NOT_REPRESENTABLE"
            );
        }
        Error::Authority
    })?;
    // Includes both domains, recipient objects, sender closure, and bounded catalog/set metadata.
    let response_limit = {
        match op {
            // Five authenticated namespace proofs and exact selected service
            // enrollment; no archive/catalog object inventory in this reply.
            42 => (5 * (cec_core::pndr_arrangement::MAX_PROOF_BYTES + 4 + 4 + 32) + 16_384 + 128)
                .min(S28Local::MAX_INVENTORY_BYTES),
            // The FENCE reply is one ordinary complete publication certificate.
            41 => capacity.max_body(),
            // op40 carries the original complete archive inventory in addition
            // to its scope proofs, under the already admitted inventory bound.
            _ => S28Local::MAX_INVENTORY_BYTES,
        }
    };
    if status[0] != 0 || n > response_limit {
        if diagnostic && op == 45 && body.get(32) == Some(&35) {
            eprintln!(
                "PNDR_CAPACITY stage=6 phase={} remote_status={} response_bytes={n} response_limit={response_limit}",
                if status[0] != 0 {
                    "REMOTE_STATUS"
                } else {
                    "FRAME_BOUND"
                },
                status[0]
            );
        }
        #[cfg(test)]
        if (op == 45 && matches!(body.get(32), Some(21 | 34))) || op == 46 {
            eprintln!(
                "PNDR_PROTECTION_FAILURE stage=REMOTE_STATUS op={op} subop={} status={} response_bytes={n}",
                if op == 45 { body[32] } else { 46 },
                status[0]
            );
        }
        return Err(Error::Authority);
    }
    let mut raw = vec![0; n];
    stream.read_exact(&mut raw).map_err(|_error| {
        io_failure("READ_BODY", &_error);
        Error::Authority
    })?;
    let mut extra = [0];
    if stream.read(&mut extra).map_err(|_error| {
        io_failure("READ_EOF", &_error);
        Error::Authority
    })? != 0
    {
        if diagnostic {
            eprintln!(
                "PNDR_COORDINATOR_FRAME_FAILURE wire_op={op} stage=READ_EOF class=TRAILING_BYTES"
            );
        }
        return Err(Error::Authority);
    }
    Ok(raw)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct EnrolledContactReferences {
    pub directory: Id,
    pub arrangement: Id,
    pub policy: Id,
}
pub(crate) fn enrollment_context(
    raw: &[u8],
) -> Result<(Pair, EnrolledContactReferences, EnrolledContactReferences)> {
    let mut r = EvidenceReader { bytes: raw, at: 0 };
    r.tag(b"PNDRS17EN\x01")?;
    let sender = Pair::parse_any(r.blob(4096)?).map_err(|_| Error::Domain)?;
    let recipient = Pair::parse_any(r.blob(4096)?).map_err(|_| Error::Domain)?;
    let mut contexts = Vec::new();
    for _ in 0..4 {
        contexts.push(r.enrollment()?)
    }
    r.end()?;
    let independent = independent_scope_pairs(&sender, &recipient)?;
    for domain in 0..2 {
        for scope in 0..2 {
            let e = &contexts[domain * 2 + scope];
            let selected = if independent && scope == 0 {
                &recipient
            } else {
                &sender
            };
            if e.service != selected.domains[domain].service
                || e.key != selected.domains[domain].key
                || (!independent
                    && (e.service != recipient.domains[domain].service
                        || e.key != recipient.domains[domain].key))
                || (independent && e.network.as_slice() != &sender.original[..32])
            {
                return Err(Error::Domain);
            }
        }
        if contexts[domain * 2].namespace == contexts[domain * 2 + 1].namespace {
            return Err(Error::Domain);
        }
    }
    let references = |scope: usize, pair: &Pair| -> Result<EnrolledContactReferences> {
        let mut directory = b"PNDRS17-CONTACT-DIRECTORY\x01".to_vec();
        let mut policy = b"PNDRS17-CONTACT-POLICY\x01".to_vec();
        for domain in 0..2 {
            let e = &contexts[domain * 2 + scope];
            for id in [
                e.network,
                e.service,
                e.key,
                e.failure_domain,
                e.namespace,
                e.account,
                e.policy,
                e.catalog,
                e.config,
            ] {
                directory.extend(id)
            }
            directory.extend(e.max_events.to_be_bytes());
            for id in [e.account, e.policy, e.config] {
                policy.extend(id)
            }
            policy.extend(e.max_events.to_be_bytes());
        }
        Ok(EnrolledContactReferences {
            directory: hash(&directory),
            arrangement: pair.identity().map_err(|_| Error::Domain)?,
            policy: hash(&policy),
        })
    };
    let recip = references(0, &recipient)?;
    let send = references(1, &sender)?;
    Ok((sender, recip, send))
}

/// Enrollment readiness only. Challenge both original catalogs, authenticate
/// every retained receipt/object and require the two original recovery keys.
/// This deliberately produces no financial release or payment-status token.
pub(crate) fn check_enrollment_protection(
    endpoint: &std::path::Path,
    enrollment: &[u8],
    now: u64,
    until: u64,
    receive_key: &[u8],
    change_key: &[u8],
) -> Result<()> {
    check_enrollment_protection_at(
        endpoint,
        enrollment,
        now,
        until,
        receive_key,
        change_key,
        21,
    )
}

/// Same complete challenge verification for the selected owner's receiving pair.
pub(crate) fn check_enrollment_protection_at(
    endpoint: &std::path::Path,
    enrollment: &[u8],
    now: u64,
    until: u64,
    receive_key: &[u8],
    change_key: &[u8],
    op: u8,
) -> Result<()> {
    check_enrollment_protection_with_endpoint_evidence(
        endpoint, enrollment, now, until, receive_key, change_key, op, None,
    )
}

pub(crate) fn check_enrollment_protection_with_endpoint_evidence(
    endpoint: &std::path::Path,
    enrollment: &[u8],
    now: u64,
    until: u64,
    receive_key: &[u8],
    change_key: &[u8],
    op: u8,
    evidence: Option<&crate::receiver_endpoint::Evidence>,
) -> Result<()> {
    if !matches!(op, 21 | 44) {
        return Err(Error::Authority);
    }
    use rand_core::{OsRng, RngCore};
    if now == 0 || until <= now || receive_key.is_empty() || change_key.is_empty() {
        return Err(Error::Retention);
    }
    let (pair, _, _) = enrollment_context(enrollment)?;
    let mut r = EvidenceReader {
        bytes: enrollment,
        at: 0,
    };
    r.tag(b"PNDRS17EN\x01")?;
    r.blob(4096)?;
    let recipient_pair = Pair::parse_any(r.blob(4096)?).map_err(|_| Error::Domain)?;
    let mut contexts = Vec::new();
    for _ in 0..4 {
        contexts.push(r.enrollment()?);
    }
    r.end()?;
    let mut challenges = [[0; 32]; 4];
    for challenge in &mut challenges {
        OsRng
            .try_fill_bytes(challenge)
            .map_err(|_| Error::Authority)?;
    }
    let raw = coordinator_request_with_receiver_evidence(
        endpoint, op, &challenges.concat(), pair.capacity, evidence,
    )?;
    let providers = decode_evidence(&raw, &pair, &contexts, &challenges)?;
    check_scope_domains(&pair, &recipient_pair, &providers)?;
    for provider in &providers {
        if provider.scopes.len() != 2 {
            return Err(Error::Incomplete);
        }
        for scope in &provider.scopes {
            let required = if scope.scope == Scope::Recipient([0; 32]) {
                receive_key
            } else {
                change_key
            };
            if scope
                .objects
                .iter()
                .filter(|(_, b)| b.as_slice() == required)
                .count()
                != 1
            {
                return Err(Error::Incomplete);
            }
            // The authenticated inventory is not a completeness oracle. Required
            // key presence is independently fixed above; native archive closure
            // is separately checked by the publication Authority.
            let nodes = scope
                .objects
                .iter()
                .map(|(_, b)| Dependency {
                    scope: scope.scope,
                    role: Role::RecoveryKey,
                    digest: hash(b),
                    length: b.len() as u32,
                    generation: 1,
                    ancestors: Vec::new(),
                })
                .collect();
            let obligation = Obligation {
                command: [0; 32],
                candidate: [0; 32],
                local_state: [0; 32],
                outputs: Vec::new(),
                nodes,
            };
            verify_scope(scope, &obligation, now, until, pair.capacity)?;
        }
    }
    Ok(())
}

/// Owned real shared-authority adapter used by the actual actor coordinator.
pub(crate) struct SharedNativeEscapeAuthority {
    pub authority: std::sync::Arc<cec_abci::pndr_publication::Authority>,
}
impl EscapeAuthority for SharedNativeEscapeAuthority {
    fn commit_escape(
        &mut self,
        protection: &CheckedProtection,
        intent: &EscapeIntent,
    ) -> Result<EscapeDecision> {
        NativeEscapeAuthority {
            authority: &self.authority,
        }
        .commit_escape(protection, intent)
    }
}

#[cfg(test)]
mod evidence_wire_tests {
    use super::*;
    use cec_core::pndr_publication::Domain;

    // These public synthetic values test the wire decoder only. No signature,
    // object readback, or complete-protection authority is asserted here.
    fn packet(body_length: usize) -> (Vec<u8>, Pair, Vec<CatalogEnrollment>, [Id; 4]) {
        packet_for_capacity(body_length, Capacity::S28LocalV1, [0, 0])
    }
    fn packet_for_capacity(
        body_length: usize,
        capacity: Capacity,
        object_counts: [usize; 2],
    ) -> (Vec<u8>, Pair, Vec<CatalogEnrollment>, [Id; 4]) {
        packet_for_scopes(body_length, capacity, object_counts, false)
    }
    fn packet_for_scopes(
        body_length: usize,
        capacity: Capacity,
        object_counts: [usize; 2],
        sender_only: bool,
    ) -> (Vec<u8>, Pair, Vec<CatalogEnrollment>, [Id; 4]) {
        let keys = [7u8, 8u8].map(|seed| {
            ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes()
        });
        let pair = Pair {
            capacity,
            original: [9; 160],
            domains: [
                Domain {
                    service: [1; 32],
                    key: keys[0],
                    enrollment: [3; 32],
                },
                Domain {
                    service: [2; 32],
                    key: keys[1],
                    enrollment: [4; 32],
                },
            ],
        };
        let encoded_pair = pair.encode().unwrap();
        assert!(Pair::parse_for_capacity(&encoded_pair, capacity).unwrap() == pair);
        let challenges = [
            if sender_only { [0; 32] } else { [81; 32] },
            [82; 32],
            if sender_only { [0; 32] } else { [83; 32] },
            [84; 32],
        ];
        let mut enrollments = Vec::new();
        let mut raw = {
            let mut raw = b"PNDRS17CV\x02".to_vec();
            raw.extend(capacity.identity());
            raw
        };
        fn count(raw: &mut Vec<u8>, n: usize, capacity: Capacity) {
            {
                raw.extend((n as u16).to_be_bytes());
            }
        }
        fn blob(raw: &mut Vec<u8>, bytes: &[u8]) {
            raw.extend((bytes.len() as u32).to_be_bytes());
            raw.extend(bytes);
        }
        blob(&mut raw, &encoded_pair);
        for domain in 0..2 {
            for scope in 0..2 {
                let index = domain * 2 + scope;
                let enrollment = CatalogEnrollment {
                    network: [11; 32],
                    service: pair.domains[domain].service,
                    key: pair.domains[domain].key,
                    failure_domain: [20 + domain as u8; 32],
                    namespace: [30 + scope as u8; 32],
                    account: [40 + index as u8; 32],
                    policy: [50; 32],
                    catalog: [60 + index as u8; 32],
                    config: [70; 32],
                    max_events: 256,
                };
                if sender_only && scope == 0 {
                    enrollments.push(enrollment);
                    continue;
                }
                raw.push(scope as u8);
                for id in [
                    enrollment.network,
                    enrollment.service,
                    enrollment.key,
                    enrollment.failure_domain,
                    enrollment.namespace,
                    enrollment.account,
                    enrollment.policy,
                    enrollment.catalog,
                    enrollment.config,
                ] {
                    raw.extend(id);
                }
                raw.extend(enrollment.max_events.to_be_bytes());
                raw.extend(challenges[index]);
                blob(&mut raw, &[0; 307]);
                raw.extend(0u16.to_be_bytes()); // No catalog events in this decoder-only packet.
                count(&mut raw, 1, capacity);
                let mut body = vec![0; body_length];
                body[..11].copy_from_slice(b"PNDRS10P\x01\x02\x01");
                let grant = [91; 32];
                let request = [92; 32];
                for (field, value) in body[11..331].chunks_exact_mut(32).zip([
                    enrollment.network,
                    enrollment.service,
                    enrollment.namespace,
                    enrollment.account,
                    enrollment.policy,
                    grant,
                    request,
                    grant,
                    request,
                    [0; 32],
                ]) {
                    field.copy_from_slice(&value);
                }
                for (index, value) in [1u64, 100, 100, 180, 1360, 17].into_iter().enumerate() {
                    body[331 + index * 8..339 + index * 8].copy_from_slice(&value.to_be_bytes());
                }
                body[379] = 0;
                body[380] = 8;
                for (index, member) in body[381..381 + 8 * 140].chunks_exact_mut(140).enumerate() {
                    member.fill(index as u8 + 1);
                    member[32..36].copy_from_slice(&1u32.to_be_bytes());
                    member[100..108].copy_from_slice(&1u64.to_be_bytes());
                }
                blob(&mut raw, &body);
                let mut receipt = body;
                receipt.extend([0; 64]); // Deliberately unsigned; verify_scope is not bypassed.
                blob(&mut raw, &receipt);
                count(&mut raw, object_counts[scope], capacity);
                for index in 0..object_counts[scope] {
                    let mut association = [0; 140];
                    association[0] = index as u8;
                    raw.extend(association);
                    blob(&mut raw, &[1]);
                }
                enrollments.push(enrollment);
            }
        }
        (raw, pair, enrollments, challenges)
    }

    #[test]
    fn sender_only_evidence_has_exactly_two_real_sender_scopes() {
        let (raw, pair, enrollments, challenges) =
            packet_for_scopes(1501, Capacity::S28LocalV1, [0, 1], true);
        let providers =
            decode_evidence_scopes(&raw, &pair, &enrollments, &challenges, true).unwrap();
        assert!(
            providers
                .iter()
                .all(|p| p.scopes.len() == 1 && p.scopes[0].scope == Scope::Sender)
        );
        assert!(decode_evidence(&raw, &pair, &enrollments, &challenges).is_err());
        let mut changed = challenges;
        changed[1][0] ^= 1;
        assert!(decode_evidence_scopes(&raw, &pair, &enrollments, &changed, true).is_err());
        let (four, _, _, _) = packet_for_capacity(1501, Capacity::S28LocalV1, [0, 1]);
        assert!(decode_evidence_scopes(&four, &pair, &enrollments, &challenges, true).is_err());
    }

    #[test]
    fn dpos_i5_and_s28_sender_only_obligations_bind_exact_real_notes() {
        let nodes = [
            Role::RecoveryKey,
            Role::FinancialArchive,
            Role::OwnerCapsule,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, role)| Dependency {
            scope: Scope::Sender,
            role,
            digest: [index as u8 + 1; 32],
            length: 100,
            generation: 1,
            ancestors: vec![],
        })
        .collect::<Vec<_>>();
        let empty = Obligation {
            command: [8; 32],
            candidate: [9; 32],
            local_state: [7; 32],
            outputs: vec![],
            nodes,
        };
        let empty_id = empty.identity_for_capacity(Capacity::S28LocalV1).unwrap();
        let i5_empty_id = empty
            .identity_for_capacity(Capacity::DposI5LocalV1)
            .unwrap();
        assert_ne!(empty_id, i5_empty_id);
        let mut one = empty.clone();
        one.nodes.push(Dependency {
            scope: Scope::Sender,
            role: Role::Note,
            digest: [6; 32],
            length: 2048,
            generation: 1,
            ancestors: vec![0],
        });
        assert!(one.identity_for_capacity(Capacity::S28LocalV1).is_err());
        one.outputs.push(OutputBinding {
            index: 0,
            scope: Scope::Sender,
            digest: [6; 32],
        });
        let one_id = one.identity_for_capacity(Capacity::S28LocalV1).unwrap();
        let i5_one_id = one.identity_for_capacity(Capacity::DposI5LocalV1).unwrap();
        assert_ne!(empty_id, one_id);
        assert_ne!(i5_empty_id, i5_one_id);
        assert_ne!(one_id, i5_one_id);
        let mut changed = one.clone();
        changed.outputs[0].index = 1;
        assert_ne!(
            one_id,
            changed.identity_for_capacity(Capacity::S28LocalV1).unwrap()
        );
        changed = one.clone();
        changed.outputs[0].scope = Scope::Recipient([5; 32]);
        assert!(changed.identity_for_capacity(Capacity::S28LocalV1).is_err());
        changed = one.clone();
        changed.outputs.push(changed.outputs[0].clone());
        assert!(changed.identity_for_capacity(Capacity::S28LocalV1).is_err());
        let mut missing_archive = empty;
        missing_archive.nodes.remove(1);
        assert!(
            missing_archive
                .identity_for_capacity(Capacity::S28LocalV1)
                .is_err()
        );
    }

    #[test]
    fn s04_escrow_complete_graph_requires_exact_output_and_recovery_ancestor() {
        let route = Scope::Recipient([1; 32]);
        let mut nodes = Vec::new();
        for (scope, role, ancestors) in [
            (Scope::Sender, Role::RecoveryKey, vec![]),
            (route, Role::RecoveryKey, vec![]),
            (route, Role::Escrow, vec![1]),
            (Scope::Sender, Role::Note, vec![0]),
            (Scope::Sender, Role::FinancialArchive, vec![]),
            (Scope::Sender, Role::OwnerCapsule, vec![]),
        ] {
            nodes.push(Dependency {
                scope,
                role,
                ancestors,
                digest: [nodes.len() as u8 + 10; 32],
                length: 2048,
                generation: 1,
            });
        }
        let original = Obligation {
            command: [8; 32],
            candidate: [9; 32],
            local_state: [7; 32],
            outputs: vec![
                OutputBinding {
                    index: 0,
                    scope: route,
                    digest: nodes[2].digest,
                },
                OutputBinding {
                    index: 1,
                    scope: Scope::Sender,
                    digest: nodes[3].digest,
                },
            ],
            nodes,
        };
        let identity = original.identity().unwrap();
        let mut changed = original.clone();
        changed.nodes[2].ancestors.clear();
        assert!(changed.identity().is_err());
        changed = original.clone();
        changed.nodes[2].ancestors = vec![0];
        assert!(changed.identity().is_err());
        changed = original.clone();
        changed.nodes[2].generation += 1;
        assert!(changed.identity().is_err());
        changed = original.clone();
        changed.outputs.remove(0);
        assert!(changed.identity().is_err());
        changed = original.clone();
        changed.nodes.push(changed.nodes[2].clone());
        assert!(changed.identity().is_err());
        changed = original.clone();
        changed.nodes[2].role = Role::Note;
        assert_ne!(identity, changed.identity().unwrap());
        changed = original.clone();
        changed.outputs[1].index = 2;
        assert_ne!(identity, changed.identity().unwrap());
        changed = original.clone();
        changed.candidate = [99; 32];
        assert_ne!(identity, changed.identity().unwrap());
        changed = original.clone();
        changed.nodes.pop();
        assert!(changed.identity().is_err());
    }

    #[test]
    fn all_recipient_scope_identities_bind_obligation_and_key_dependencies() {
        let recipient_a = Scope::Recipient([1; 32]);
        let recipient_b = Scope::Recipient([2; 32]);
        let mut nodes = Vec::new();
        for (scope, role, ancestors) in [
            (Scope::Sender, Role::RecoveryKey, vec![]),
            (recipient_a, Role::RecoveryKey, vec![]),
            (recipient_a, Role::Note, vec![1]),
            (recipient_b, Role::RecoveryKey, vec![]),
            (recipient_b, Role::Note, vec![3]),
            (Scope::Sender, Role::FinancialArchive, vec![]),
            (Scope::Sender, Role::OwnerCapsule, vec![]),
        ] {
            nodes.push(Dependency {
                scope,
                role,
                digest: [nodes.len() as u8 + 10; 32],
                length: 2048,
                generation: 1,
                ancestors,
            });
        }
        let original = Obligation {
            command: [8; 32],
            candidate: [9; 32],
            local_state: [7; 32],
            outputs: vec![
                OutputBinding {
                    index: 0,
                    scope: recipient_a,
                    digest: nodes[2].digest,
                },
                OutputBinding {
                    index: 1,
                    scope: recipient_b,
                    digest: nodes[4].digest,
                },
            ],
            nodes,
        };
        let identity = original
            .identity_for_capacity(Capacity::S28LocalV1)
            .unwrap();
        let mut changed = original.clone();
        changed.nodes[3].scope = Scope::Recipient([3; 32]);
        changed.nodes[4].scope = Scope::Recipient([3; 32]);
        changed.outputs[1].scope = Scope::Recipient([3; 32]);
        assert_ne!(
            identity,
            changed.identity_for_capacity(Capacity::S28LocalV1).unwrap()
        );
        changed = original.clone();
        changed.nodes[4].ancestors = vec![1];
        assert!(changed.identity_for_capacity(Capacity::S28LocalV1).is_err());
        changed = original.clone();
        changed.nodes[4].scope = Scope::Sender;
        assert!(changed.identity_for_capacity(Capacity::S28LocalV1).is_err());
    }

    #[test]
    fn s28_inventory_envelope_requires_exact_original_profile() {
        let (mut raw, pair, enrollments, challenges) =
            packet_for_capacity(1501, Capacity::S28LocalV1, [3, 300]);
        assert!(decode_evidence(&raw, &pair, &enrollments, &challenges).is_ok());
        raw[b"PNDRS17CV\x02".len()] ^= 1;
        assert!(decode_evidence(&raw, &pair, &enrollments, &challenges).is_err());
        let (mut predecessor, _, _, _) = packet_for_capacity(1501, Capacity::S28LocalV1, [3, 3]);
        predecessor[b"PNDRS17CV".len()] = 1;
        assert!(decode_evidence(&predecessor, &pair, &enrollments, &challenges).is_err());
    }

    #[test]
    fn dpos_i5_inventory_identity_counts_and_old_format_refusal() {
        let (raw, pair, enrollments, challenges) =
            packet_for_capacity(1501, Capacity::DposI5LocalV1, [4, 300]);
        let decoded = decode_evidence(&raw, &pair, &enrollments, &challenges).unwrap();
        assert_eq!(decoded[0].scopes[0].objects.len(), 4);
        assert_eq!(decoded[0].scopes[1].objects.len(), 300);
        let mut wrong_identity = raw.clone();
        let identity_at = b"PNDRS17CV\x02".len();
        wrong_identity[identity_at..identity_at + 32]
            .copy_from_slice(&Capacity::S28LocalV1.identity());
        assert!(decode_evidence(&wrong_identity, &pair, &enrollments, &challenges).is_err());
        let mut wrong_challenge = challenges;
        wrong_challenge[1][0] ^= 1;
        assert!(decode_evidence(&raw, &pair, &enrollments, &wrong_challenge).is_err());
        let mut v1 = raw.clone();
        v1[b"PNDRS17CV".len()] = 1;
        assert!(decode_evidence(&v1, &pair, &enrollments, &challenges).is_err());
        // Parsing the selected format never grants unsigned fixture authority.
        let obligation = Obligation {
            command: [1; 32],
            candidate: [2; 32],
            local_state: [3; 32],
            outputs: vec![],
            nodes: vec![],
        };
        assert!(
            verify_scope(
                &decoded[0].scopes[0],
                &obligation,
                120,
                160,
                Capacity::DposI5LocalV1,
            )
            .is_err()
        );
    }

    #[test]
    fn dpos_i5_migration_refuses_without_endpoint_and_preserves_budget() {
        assert_eq!(
            coordinator_request_for_capacity(
                std::path::Path::new("/absent/dpos-i5-coordinator.sock"),
                43,
                &[],
                Capacity::DposI5LocalV1,
            ),
            Err(Error::Domain)
        );
        assert_eq!(
            coordinator_timeout(43, Capacity::DposI5LocalV1),
            std::time::Duration::from_secs(120)
        );
        for op in [18, 21, 24, 32, 34, 35, 40, 41, 42, 44, 45, 46] {
            assert_eq!(
                coordinator_timeout(op, Capacity::DposI5LocalV1),
                coordinator_timeout(op, Capacity::S28LocalV1)
            );
        }
    }

    #[test]
    fn s28_independent_scope_pairs_keep_genuine_complete_signed_protection() {
        use ed25519_dalek::{Signer, SigningKey};
        fn signature(key: &SigningKey, prefix: &[u8], kind: u8, body: &[u8]) -> Vec<u8> {
            let mut message = prefix.to_vec();
            message.push(kind);
            message.extend((body.len() as u32).to_be_bytes());
            message.extend(body);
            key.sign(&message).to_bytes().to_vec()
        }
        fn fixture(capacity: Capacity) -> (Pair, Pair, [ProviderEvidence; 2], Obligation, Vec<u8>) {
            let (raw, mut sender, enrollments, challenges) =
                packet_for_capacity(1501, capacity, [1, 1]);
            let mut providers = decode_evidence(&raw, &sender, &enrollments, &challenges).unwrap();
            sender.original[..32].fill(11);
            let keys = [41, 42, 43].map(|seed| SigningKey::from_bytes(&[seed; 32]));
            let domains = [0, 1, 2].map(|i| Domain {
                service: [i as u8 + 1; 32],
                key: keys[i].verifying_key().to_bytes(),
                enrollment: [i as u8 + 10; 32],
            });
            sender.domains = [domains[1].clone(), domains[2].clone()];
            let mut recipient = sender.clone();
            recipient.original[128..].fill(12);
            recipient.domains = [domains[0].clone(), domains[1].clone()];
            let mut nodes = Vec::new();
            for (domain, provider) in providers.iter_mut().enumerate() {
                for (scope_index, scope) in provider.scopes.iter_mut().enumerate() {
                    let physical = if scope_index == 0 { domain } else { domain + 1 };
                    let selected = if scope_index == 0 {
                        &recipient
                    } else {
                        &sender
                    };
                    scope.enrollment.network = [11; 32];
                    scope.enrollment.service = selected.domains[domain].service;
                    scope.enrollment.key = selected.domains[domain].key;
                    scope.enrollment.failure_domain = [physical as u8 + 21; 32];
                    let payload = if scope_index == 0 {
                        b"incoming-key".as_slice()
                    } else {
                        b"sender-key".as_slice()
                    };
                    let (association, bytes) = &mut scope.objects[0];
                    *bytes = payload.to_vec();
                    association[32..36].copy_from_slice(&(payload.len() as u32).to_be_bytes());
                    association[36..68].copy_from_slice(&hash(payload));
                    let e = &scope.enrollment;
                    let mut body = scope.sets[0].expected_body[..381].to_vec();
                    for (at, value) in [
                        (11, e.network),
                        (43, e.service),
                        (75, e.namespace),
                        (107, e.account),
                        (139, e.policy),
                    ] {
                        body[at..at + 32].copy_from_slice(&value);
                    }
                    body[380] = 1;
                    body.extend(*association);
                    let mut receipt = body.clone();
                    receipt.extend(signature(
                        &keys[physical],
                        b"CEC-PNDR-S10-AUTH\x01",
                        3,
                        &body,
                    ));
                    scope.sets = vec![SetReadback {
                        expected_body: body,
                        receipt,
                    }];
                    let mut anchor = b"CEC-PNDR-S11-EMPTY\x01".to_vec();
                    for value in [e.network, e.service, e.namespace, e.catalog, e.config] {
                        anchor.extend(value);
                    }
                    let mut event = b"PNDRS11E\x01".to_vec();
                    event.extend(1u64.to_be_bytes());
                    event.extend(hash(&anchor));
                    event.push(3);
                    event.extend((scope.sets[0].receipt.len() as u32).to_be_bytes());
                    event.extend(&scope.sets[0].receipt);
                    let mut entry = b"CEC-PNDR-S11-ENTRY\x01".to_vec();
                    entry.extend((event.len() as u32).to_be_bytes());
                    entry.extend(&event);
                    let mut head = b"PNDRS11H\x01".to_vec();
                    for value in [
                        e.network,
                        e.service,
                        e.namespace,
                        e.catalog,
                        e.config,
                        scope.challenge,
                    ] {
                        head.extend(value);
                    }
                    head.extend(1u64.to_be_bytes());
                    head.extend(hash(&entry));
                    head.extend([1, 1]);
                    head.extend(signature(
                        &keys[physical],
                        b"CEC-PNDR-S11-AUTH\x01",
                        2,
                        &head,
                    ));
                    scope.head = head;
                    scope.events = vec![event];
                    if domain == 0 {
                        nodes.push(Dependency {
                            scope: scope.scope,
                            role: Role::RecoveryKey,
                            digest: hash(payload),
                            length: payload.len() as u32,
                            generation: 1,
                            ancestors: vec![],
                        });
                    }
                }
            }
            fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
                out.extend((bytes.len() as u32).to_be_bytes());
                out.extend(bytes);
            }
            let mut enrollment = b"PNDRS17EN\x01".to_vec();
            blob(&mut enrollment, &sender.encode().unwrap());
            blob(&mut enrollment, &recipient.encode().unwrap());
            for provider in &providers {
                for scope in &provider.scopes {
                    let e = &scope.enrollment;
                    for value in [
                        e.network,
                        e.service,
                        e.key,
                        e.failure_domain,
                        e.namespace,
                        e.account,
                        e.policy,
                        e.catalog,
                        e.config,
                    ] {
                        enrollment.extend(value);
                    }
                    enrollment.extend(e.max_events.to_be_bytes());
                }
            }
            (
                sender,
                recipient,
                providers,
                Obligation {
                    command: [1; 32],
                    candidate: [2; 32],
                    local_state: [3; 32],
                    outputs: vec![],
                    nodes,
                },
                enrollment,
            )
        }
        fn verify(
            sender: &Pair,
            recipient: &Pair,
            providers: &[ProviderEvidence; 2],
            obligation: &Obligation,
        ) -> Result<()> {
            check_scope_domains(sender, recipient, providers)?;
            for provider in providers {
                for scope in &provider.scopes {
                    verify_scope(scope, obligation, 120, 160, sender.capacity)?;
                }
            }
            Ok(())
        }
        let (sender, recipient, providers, obligation, enrollment) = fixture(Capacity::S28LocalV1);
        assert!(enrollment_context(&enrollment).is_ok());
        assert!(verify(&sender, &recipient, &providers, &obligation).is_ok());
        for case in 0..7 {
            let (sender, mut recipient, mut providers, obligation, _) =
                fixture(Capacity::S28LocalV1);
            match case {
                0 => {
                    providers[0].scopes[0].enrollment.key =
                        SigningKey::from_bytes(&[99; 32]).verifying_key().to_bytes()
                }
                1 => {
                    providers[1].scopes.remove(0);
                }
                2 => {
                    providers[1].scopes[0].enrollment.failure_domain =
                        providers[0].scopes[0].enrollment.failure_domain
                }
                3 => {
                    *providers[0].scopes[0].sets[0].receipt.last_mut().unwrap() ^= 1;
                }
                4 => providers[0].scopes[0].objects.clear(),
                5 => providers[0].scopes[0].enrollment.network = [88; 32],
                _ => recipient.original[32] ^= 1,
            }
            assert!(
                verify(&sender, &recipient, &providers, &obligation).is_err(),
                "case {case}"
            );
        }
        let (sender, recipient, providers, obligation, enrollment) =
            fixture(Capacity::DposI5LocalV1);
        assert!(enrollment_context(&enrollment).is_err());
        assert!(verify(&sender, &recipient, &providers, &obligation).is_err());
    }

    #[test]
    fn dpos_i5_and_s28_recipient_aliases_preserve_signed_readbacks_and_exact_obligation() {
        use ed25519_dalek::{Signer, SigningKey};
        fn sign(key: &SigningKey, prefix: &[u8], kind: u8, body: &[u8]) -> Vec<u8> {
            let mut message = prefix.to_vec();
            message.push(kind);
            message.extend((body.len() as u32).to_be_bytes());
            message.extend(body);
            key.sign(&message).to_bytes().to_vec()
        }
        fn catalog(scope: &mut ScopeEvidence) {
            let e = &scope.enrollment;
            let mut anchor = b"CEC-PNDR-S11-EMPTY\x01".to_vec();
            for id in [e.network, e.service, e.namespace, e.catalog, e.config] {
                anchor.extend(id);
            }
            let mut event = b"PNDRS11E\x01".to_vec();
            event.extend(1u64.to_be_bytes());
            event.extend(hash(&anchor));
            event.push(3);
            let receipt = &scope.sets[0].receipt;
            event.extend((receipt.len() as u32).to_be_bytes());
            event.extend(receipt);
            let mut entry = b"CEC-PNDR-S11-ENTRY\x01".to_vec();
            entry.extend((event.len() as u32).to_be_bytes());
            entry.extend(&event);
            let mut head = b"PNDRS11H\x01".to_vec();
            for id in [
                e.network,
                e.service,
                e.namespace,
                e.catalog,
                e.config,
                scope.challenge,
            ] {
                head.extend(id);
            }
            head.extend(1u64.to_be_bytes());
            head.extend(hash(&entry));
            head.extend([1, 1]);
            head.extend(sign(
                &SigningKey::from_bytes(&[7; 32]),
                b"CEC-PNDR-S11-AUTH\x01",
                2,
                &head,
            ));
            scope.head = head;
            scope.events = vec![event];
        }
        fn fixture(capacity: Capacity) -> (ScopeEvidence, Obligation) {
            let (raw, pair, enrollments, challenges) = packet_for_capacity(1501, capacity, [4, 1]);
            let mut providers = decode_evidence(&raw, &pair, &enrollments, &challenges).unwrap();
            let mut scope = providers[0].scopes.remove(0);
            let payloads = [b"key".as_slice(), b"key", b"note", b"note"];
            for ((association, bytes), payload) in scope.objects.iter_mut().zip(payloads) {
                *bytes = payload.to_vec();
                association[32..36].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
                association[36..68].copy_from_slice(&hash(bytes));
            }
            let mut body = scope.sets[0].expected_body[..381].to_vec();
            body[380] = 4;
            for (association, _) in &scope.objects {
                body.extend(association);
            }
            let signature = sign(
                &SigningKey::from_bytes(&[7; 32]),
                b"CEC-PNDR-S10-AUTH\x01",
                3,
                &body,
            );
            let mut receipt = body.clone();
            receipt.extend(signature);
            scope.sets = vec![SetReadback {
                expected_body: body,
                receipt,
            }];
            catalog(&mut scope);
            let nodes = [Role::RecoveryKey, Role::Note]
                .into_iter()
                .zip([b"key".as_slice(), b"note"])
                .map(|(role, bytes)| Dependency {
                    scope: Scope::Recipient([0; 32]),
                    role,
                    digest: hash(bytes),
                    length: bytes.len() as u32,
                    generation: 1,
                    ancestors: if role == Role::RecoveryKey {
                        vec![]
                    } else {
                        vec![0]
                    },
                })
                .collect();
            (
                scope,
                Obligation {
                    command: [1; 32],
                    candidate: [2; 32],
                    local_state: [3; 32],
                    outputs: vec![OutputBinding {
                        index: 0,
                        scope: Scope::Recipient([0; 32]),
                        digest: hash(b"note"),
                    }],
                    nodes,
                },
            )
        }
        // Component scope verification with real service/catalog signatures;
        // this does not construct complete two-provider protection or release.
        for capacity in [Capacity::S28LocalV1, Capacity::DposI5LocalV1] {
            let (scope, obligation) = fixture(capacity);
            assert!(verify_scope(&scope, &obligation, 120, 160, capacity).is_ok());
            let mut escrow = obligation.clone();
            escrow.nodes[1].role = Role::Escrow;
            assert!(verify_scope(&scope, &escrow, 120, 160, capacity).is_ok());
            let (mut missing_escrow, _) = fixture(capacity);
            missing_escrow
                .objects
                .retain(|(_, bytes)| bytes.as_slice() != b"note");
            assert!(verify_scope(&missing_escrow, &escrow, 120, 160, capacity).is_err());
            // Scope verification checks the shared numerical envelope. The
            // complete pair packet below owns the signed capacity identity.
            for case in 0..7 {
                let (mut scope, obligation) = fixture(capacity);
                match case {
                    0 => {
                        scope.objects.remove(0);
                    } // One alias still supplies key bytes, but not the full signed set.
                    1 => {
                        scope.objects.retain(|(_, bytes)| bytes != b"note");
                    }
                    2 => {
                        let (association, bytes) = &mut scope.objects[1];
                        *bytes = b"unknown-fourth-content".to_vec();
                        association[32..36].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
                        association[36..68].copy_from_slice(&hash(bytes));
                    }
                    3 => {
                        *scope.sets[0].receipt.last_mut().unwrap() ^= 1;
                        catalog(&mut scope);
                    }
                    4 => {
                        *scope.head.last_mut().unwrap() ^= 1;
                    }
                    5 => {
                        scope.objects[0].1[0] ^= 1;
                    }
                    _ => {
                        scope.enrollment.max_events = capacity.max_catalog_events() as u64 + 1;
                    }
                }
                assert!(verify_scope(&scope, &obligation, 120, 160, capacity).is_err());
            }
        }
        for (capacity, count, accepted) in [
            (
                Capacity::S28LocalV1,
                Capacity::S28LocalV1.max_members() + 1,
                false,
            ),
            (
                Capacity::DposI5LocalV1,
                Capacity::DposI5LocalV1.max_members() + 1,
                false,
            ),
        ] {
            let (raw, pair, enrollments, challenges) =
                packet_for_capacity(1501, capacity, [count, 1]);
            assert_eq!(
                decode_evidence(&raw, &pair, &enrollments, &challenges).is_ok(),
                accepted
            );
        }
    }

    #[test]
    fn sender_object_limits_require_original_selected_capacity() {
        for (capacity, count, accepted) in [
            (
                Capacity::S28LocalV1,
                Capacity::S28LocalV1.max_members(),
                true,
            ),
            (
                Capacity::S28LocalV1,
                Capacity::S28LocalV1.max_members() + 1,
                false,
            ),
        ] {
            let (raw, pair, enrollments, challenges) =
                packet_for_capacity(1501, capacity, [3, count]);
            assert_eq!(
                decode_evidence(&raw, &pair, &enrollments, &challenges).is_ok(),
                accepted
            );
        }
        let (raw, pair, enrollments, challenges) = packet_for_capacity(
            1501,
            Capacity::S28LocalV1,
            [Capacity::S28LocalV1.max_members() + 1, 1],
        );
        assert!(matches!(
            decode_evidence(&raw, &pair, &enrollments, &challenges),
            Err(Error::Incomplete)
        ));
    }

    #[test]
    fn canonical_limit_eight_member_body_decodes() {
        let (raw, pair, enrollments, challenges) = packet(381 + 8 * 140);
        let decoded = decode_evidence(&raw, &pair, &enrollments, &challenges).unwrap();
        for provider in decoded {
            assert_eq!(provider.scopes.len(), 2);
            for scope in provider.scopes {
                assert_eq!(scope.sets.len(), 1);
                assert_eq!(scope.sets[0].expected_body.len(), 1501);
                assert_eq!(scope.sets[0].receipt.len(), 1565);
            }
        }
    }

    #[test]
    fn protection_body_above_canonical_eight_member_limit_refuses() {
        let (raw, pair, enrollments, challenges) = packet(1502);
        assert!(matches!(
            decode_evidence(&raw, &pair, &enrollments, &challenges),
            Err(Error::Incomplete)
        ));
    }
    #[test]
    fn coordinator_upload_only_ack_is_exact_and_cannot_replace_challenged_evidence() {
        assert_eq!(check_upload_only_ack(S23_UPLOAD_ACK), Ok(()));
        for length in 0..S23_UPLOAD_ACK.len() {
            assert_eq!(
                check_upload_only_ack(&S23_UPLOAD_ACK[..length]),
                Err(Error::Authority)
            );
        }
        let mut extended = S23_UPLOAD_ACK.to_vec();
        extended.push(0);
        assert_eq!(check_upload_only_ack(&extended), Err(Error::Authority));
        for index in 0..S23_UPLOAD_ACK.len() {
            let mut changed = S23_UPLOAD_ACK.to_vec();
            changed[index] ^= 1;
            assert_eq!(check_upload_only_ack(&changed), Err(Error::Authority));
        }
        let (evidence, pair, enrollments, challenges) =
            packet_for_capacity(1501, Capacity::S28LocalV1, [0, 0]);
        assert!(decode_evidence(&evidence, &pair, &enrollments, &challenges).is_ok());
        assert_eq!(check_upload_only_ack(&evidence), Err(Error::Authority));
        assert!(decode_evidence(S23_UPLOAD_ACK, &pair, &enrollments, &challenges).is_err());
    }
    #[test]
    fn actual_long_endpoint_transport_frames_and_authority_refusal() {
        use std::{
            io::{Read, Write},
            os::unix::{
                fs::{DirBuilderExt, PermissionsExt},
                net::UnixListener,
            },
        };
        let root = crate::tests::scratch();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let parent = root.join(format!("coordinator-parent-{}", "x".repeat(100)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&parent)
            .unwrap();
        let endpoint = parent.join("c.sock");
        assert!(endpoint.as_os_str().as_encoded_bytes().len() > 108);
        let selected = cec_core::local_socket::PinnedSocketPath::new(&endpoint).unwrap();
        let listener = UnixListener::bind(selected.kernel_path()).unwrap();
        selected.check_current().unwrap();
        std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600)).unwrap();
        let route = [7; 32];
        let mut routed = route.to_vec();
        routed.push(35);
        routed.extend(b"component");
        let expected = vec![
            (21, b"component".to_vec()),
            (44, b"component".to_vec()),
            (45, routed),
        ];
        let requests = expected.clone();
        let server = std::thread::spawn(move || {
            for (op, body) in expected {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                stream.read_to_end(&mut request).unwrap();
                let mut expected = b"PNDR-NATIVE-COORD-v1\n".to_vec();
                expected.push(op);
                expected.extend((body.len() as u64).to_be_bytes());
                expected.extend(body);
                assert_eq!(request, expected);
                stream.write_all(b"PNDR-NATIVE-COORD-RESULT-v1\n").unwrap();
                stream.write_all(&[0]).unwrap();
                stream.write_all(&2u64.to_be_bytes()).unwrap();
                stream.write_all(b"OK").unwrap();
                stream.shutdown(std::net::Shutdown::Write).unwrap();
            }
        });
        for (op, body) in requests {
            let stream = cec_abci::pndr_transport::connect_owner_nonblocking(&endpoint).unwrap();
            assert_eq!(
                coordinator_exchange(
                    stream,
                    op,
                    &body,
                    Capacity::S28LocalV1,
                    coordinator_timeout(op, Capacity::S28LocalV1)
                )
                .unwrap(),
                b"OK"
            );
        }
        server.join().unwrap();
        std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            coordinator_request_for_capacity(&endpoint, 21, b"component", Capacity::S28LocalV1),
            Err(Error::Authority)
        );
        selected.check_current().unwrap();
        drop(selected);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn coordinator_socket_budget_bounds_current_evidence() {
        use std::{
            io::{Read, Write},
            os::unix::net::UnixStream,
            time::Duration,
        };
        for op in [18, 21, 24, 32, 33, 34, 35, 40, 41, 42, 43] {
            for capacity in [Capacity::S28LocalV1, Capacity::DposI5LocalV1] {
                let seconds = if capacity == Capacity::S28LocalV1 && op == 43 {
                    7200
                } else if matches!(capacity, Capacity::S28LocalV1 | Capacity::DposI5LocalV1)
                    && (matches!(op, 18 | 21 | 32 | 34 | 44) || matches!(op, 35 | 40))
                {
                    600
                } else {
                    120
                };
                let (client, mut peer) = UnixStream::pair().unwrap();
                let socket_options = client.try_clone().unwrap();
                let worker = std::thread::spawn(move || {
                    coordinator_exchange(
                        client,
                        op,
                        b"component",
                        capacity,
                        coordinator_timeout(op, capacity),
                    )
                });
                peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut request = vec![];
                peer.read_to_end(&mut request).unwrap();
                let mut expected = b"PNDR-NATIVE-COORD-v1\n".to_vec();
                expected.push(op);
                expected.extend(9u64.to_be_bytes());
                expected.extend(b"component");
                assert_eq!(request, expected);
                assert_eq!(
                    socket_options.read_timeout().unwrap(),
                    Some(Duration::from_secs(seconds))
                );
                assert_eq!(
                    socket_options.write_timeout().unwrap(),
                    Some(Duration::from_secs(seconds))
                );
                peer.write_all(b"PNDR-NATIVE-COORD-RESULT-v1\n").unwrap();
                peer.write_all(&[0]).unwrap();
                let response = if op == 34 { S23_UPLOAD_ACK } else { b"OK" };
                peer.write_all(&(response.len() as u64).to_be_bytes())
                    .unwrap();
                peer.write_all(response).unwrap();
                peer.shutdown(std::net::Shutdown::Write).unwrap();
                let raw = worker.join().unwrap().unwrap();
                assert_eq!(raw, response);
                if op == 34 {
                    assert_eq!(check_upload_only_ack(&raw), Ok(()));
                }
            }
        }
    }
    #[test]
    fn coordinator_s06_fence_deadline_is_exact_and_preserves_original_expiry() {
        use std::{
            io::{Read, Write},
            os::unix::net::UnixStream,
            path::Path,
            time::{Duration, Instant},
        };
        let roots = [
            cec_core::pndr_dpos_s06_binding::RUN_ROOT,
            cec_core::pndr_dpos_s06_binding::PREFLIGHT_ROOT,
            cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS[0],
        ]
        .into_iter()
        .chain(cec_core::pndr_swaps_s04_binding::ROOTS);
        for root in roots {
            let endpoint = Path::new(root).join("q/c.sock");
            assert_eq!(
                coordinator_s06_fence_deadline(&endpoint, 33, Capacity::DposI5LocalV1),
                None
            );
            assert_eq!(
                coordinator_timeout(33, Capacity::DposI5LocalV1),
                Duration::from_secs(120)
            );
            let original = Instant::now() + Duration::from_secs(300);
            let _scope = coordinator_request_scope(original);
            assert_eq!(
                coordinator_s06_fence_deadline(&endpoint, 33, Capacity::DposI5LocalV1),
                Some(original)
            );
            let remaining = coordinator_budget_until(original).unwrap();
            assert!(remaining > Duration::from_secs(120) && remaining <= Duration::from_secs(300));
            let p_endpoint = Path::new(root).join("p/c.sock");
            // S07/S08 W03 original-operator fixtures deliberately use p;
            // other retained fixture families still admit only q.
            let p_expected = if cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS
                .contains(&root)
                || cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS.contains(&root)
            {
                Some(original)
            } else {
                None
            };
            assert_eq!(
                coordinator_s06_fence_deadline(&p_endpoint, 33, Capacity::DposI5LocalV1),
                p_expected
            );
            for (path, op, capacity) in [
                (endpoint.join(".."), 33, Capacity::DposI5LocalV1),
                (
                    std::path::PathBuf::from(format!("{root}-unselected")).join("q/c.sock"),
                    33,
                    Capacity::DposI5LocalV1,
                ),
                (endpoint.clone(), 32, Capacity::DposI5LocalV1),
                (endpoint.clone(), 41, Capacity::DposI5LocalV1),
                (endpoint.clone(), 33, Capacity::S28LocalV1),
            ] {
                assert_eq!(
                    coordinator_s06_fence_deadline(&path, op, capacity),
                    None,
                    "root={root} path={} op={op}",
                    path.display()
                );
            }
            let _cannot_widen = coordinator_request_scope(original + Duration::from_secs(300));
            assert_eq!(
                coordinator_s06_fence_deadline(&endpoint, 33, Capacity::DposI5LocalV1),
                Some(original)
            );
            let expired = Instant::now() - Duration::from_secs(1);
            let _expired = coordinator_request_scope(expired);
            let deadline =
                coordinator_s06_fence_deadline(&endpoint, 33, Capacity::DposI5LocalV1).unwrap();
            assert_eq!(deadline, expired);
            assert_eq!(coordinator_budget_until(deadline), Err(Error::Authority));
            let (client, mut peer) = UnixStream::pair().unwrap();
            assert_eq!(
                coordinator_exchange_with_deadline(
                    client,
                    33,
                    b"",
                    Capacity::DposI5LocalV1,
                    Duration::from_secs(120),
                    true,
                    Some(deadline),
                ),
                Err(Error::Authority)
            );
            let mut dispatched = vec![];
            peer.read_to_end(&mut dispatched).unwrap();
            assert!(dispatched.is_empty());
        }
        // One valid fixed-deadline exchange preserves the exact original wire
        // request and consumes one framed response, without retry.
        let (client, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(b"PNDR-NATIVE-COORD-RESULT-v1\n\0\0\0\0\0\0\0\0\x02OK")
            .unwrap();
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(
            coordinator_exchange_with_deadline(
                client,
                33,
                b"",
                Capacity::DposI5LocalV1,
                Duration::from_secs(120),
                true,
                Some(Instant::now() + Duration::from_secs(2)),
            ),
            Ok(b"OK".to_vec())
        );
        let mut dispatched = vec![];
        peer.read_to_end(&mut dispatched).unwrap();
        let mut expected = b"PNDR-NATIVE-COORD-v1\n".to_vec();
        expected.push(33);
        expected.extend(0u64.to_be_bytes());
        assert_eq!(dispatched, expected);
    }

    #[test]
    fn coordinator_socket_reply_deadline_is_terminal_without_application_retry() {
        use std::{
            io::Read,
            os::unix::net::UnixStream,
            time::{Duration, Instant},
        };
        for op in [18, 33] {
            let (client, mut peer) = UnixStream::pair().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let worker = std::thread::spawn(move || {
                let started = Instant::now();
                let result = if op == 33 {
                    coordinator_exchange_with_deadline(
                        client,
                        op,
                        b"component",
                        Capacity::DposI5LocalV1,
                        Duration::from_secs(120),
                        true,
                        Some(started + Duration::from_millis(40)),
                    )
                } else {
                    coordinator_exchange(
                        client,
                        op,
                        b"component",
                        Capacity::S28LocalV1,
                        Duration::from_millis(40),
                    )
                };
                (result, started.elapsed())
            });
            let mut request = vec![];
            peer.read_to_end(&mut request).unwrap();
            let mut expected = b"PNDR-NATIVE-COORD-v1\n".to_vec();
            expected.push(op);
            expected.extend(9u64.to_be_bytes());
            expected.extend(b"component");
            assert_eq!(request, expected);
            // Keep the peer open without replying: exercise the real kernel read
            // timeout, with a short private test budget instead of a long sleep.
            let (result, elapsed) = worker.join().unwrap();
            assert_eq!(result, Err(Error::Authority));
            assert!(elapsed < Duration::from_secs(2));
        }
    }

    #[test]
    fn s28_all_copies_budget_preserves_shorter_and_expired_parent() {
        use std::time::{Duration, Instant};
        for (op, seconds) in [(35, 600), (43, 7200)] {
            let budget = coordinator_timeout(op, Capacity::S28LocalV1);
            assert_eq!(budget, Duration::from_secs(seconds));
            assert_eq!(coordinator_remaining_budget(budget), Ok(budget));
            let now = Instant::now();
            {
                let _ample = coordinator_request_scope(now + Duration::from_secs(7201));
                assert_eq!(coordinator_remaining_budget(budget), Ok(budget));
                let short = now + Duration::from_secs(30);
                let _short = coordinator_request_scope(short);
                let _cannot_widen = coordinator_request_scope(now + Duration::from_secs(7201));
                assert_eq!(coordinator_parent_deadline(), Some(short));
                let remaining = coordinator_remaining_budget(budget).unwrap();
                assert!(remaining > Duration::ZERO && remaining <= Duration::from_secs(30));
                let _expired = coordinator_request_scope(now - Duration::from_secs(1));
                assert_eq!(coordinator_remaining_budget(budget), Err(Error::Authority));
            }
            assert_eq!(coordinator_remaining_budget(budget), Ok(budget));
        }
    }

    #[test]
    fn s23_coordinator_backpressured_writes_share_one_absolute_write_budget() {
        use std::{
            io::{Read, Write},
            os::{fd::AsRawFd, unix::net::UnixStream},
            time::{Duration, Instant},
        };
        let (client, mut peer) = UnixStream::pair().unwrap();
        let buffer_bytes = 4096 as libc::c_int;
        // Keep this owned fake-pair fixture small enough to require multiple
        // successful partial writes while the peer continues making progress.
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    client.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&buffer_bytes as *const libc::c_int).cast(),
                    std::mem::size_of_val(&buffer_bytes) as libc::socklen_t,
                )
            },
            0
        );
        peer.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let worker = std::thread::spawn(move || {
            let started = Instant::now();
            let mut writer = CoordinatorDeadlineStream {
                inner: client,
                deadline: Some(started + Duration::from_secs(2)),
                write_deadline: Some(started + Duration::from_millis(80)),
            };
            let outcome = writer.write_all(&vec![0x5a; 2 * 1024 * 1024]);
            (outcome, started.elapsed())
        });
        let peer_deadline = Instant::now() + Duration::from_millis(400);
        let mut received = 0;
        while Instant::now() < peer_deadline && !worker.is_finished() {
            match peer.read(&mut [0; 2048]) {
                Ok(0) => break,
                Ok(count) => received += count,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    ()
                }
                Err(error) => panic!("component read class: {:?}", error.kind()),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(peer);
        let (outcome, elapsed) = worker.join().unwrap();
        assert!(received > 0);
        assert!(matches!(outcome, Err(error) if matches!(error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)));
        assert!(elapsed < Duration::from_millis(300));
    }
}
