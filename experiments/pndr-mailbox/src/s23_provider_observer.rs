//! Bounded provider-only S23 CURRENT/OBSERVE reads. No wallet, Authority, Store,
//! writer capability, provider mutation, native role, or application retry.
use crate::{
    Error, Metrics, Result, journal as j, laboratory as l, private_gateway as g, protocol as p,
    publication as v,
};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use v::wire as w;
use zeroize::Zeroizing;
const TAG: &[u8] = b"PNDRS23OBSERVER\x01";
const ZERO: w::Id = [0; 32];
pub const MAX_CONFIG: usize = 150_000;

pub struct DomainInput {
    pub enrollment: j::Enrollment,
    pub read: j::Capability12,
    pub gateway_config: PathBuf,
    pub gateway_sha256: w::Id,
    pub endpoint: PathBuf,
}
/// The producer copies only authenticated public metadata and original READ
/// capabilities. It must bind this file's SHA256 in the reviewed controller.
pub struct Config {
    pub workorder_sha256: w::Id,
    pub runtime_sha256: w::Id,
    pub pair: w::Pair,
    pub generation: u64,
    pub session: w::Id,
    /// Entry0 is exact selected parent; optional entry1 is exact later target.
    pub allowed_statements: Vec<w::Statement>,
    pub floors: [(u64, w::Id); 2],
    /// Existing signed validity bound, never a renewal or additional lifetime.
    pub valid_until_unix: u64,
    /// Exact original payload and independently selected existing renewal floor.
    pub retained_authority: Option<(w::Id, w::Id)>,
    pub domains: [DomainInput; 2],
}
fn checked<T>(value: w::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Denied)
}
fn need(value: bool) -> Result<()> {
    l::need(value)
}
pub fn sha256(raw: &[u8]) -> w::Id {
    Sha256::digest(raw).into()
}
pub fn hex(raw: &[u8]) -> String {
    raw.iter().map(|b| format!("{b:02x}")).collect()
}
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid)?
        .as_secs())
}
impl Config {
    pub fn validate(&self) -> Result<()> {
        need(
            self.workorder_sha256 != ZERO
                && self.runtime_sha256 != ZERO
                && self.generation > 0
                && self.session != ZERO
                && (1..=2).contains(&self.allowed_statements.len())
                && self.valid_until_unix > 0,
        )?;
        let pair_id = checked(self.pair.identity())?;
        let metrics = Metrics::default();
        for (domain, input) in self.domains.iter().enumerate() {
            let enrolled = &input.enrollment;
            let fields = input.read.fields();
            need(
                *enrolled.pin.network() == self.pair.original[..32]
                    && *enrolled.pin.service() == self.pair.domains[domain].service
                    && *enrolled.pin.public_key() == self.pair.domains[domain].key
                    && enrolled.identity(&metrics) == self.pair.domains[domain].enrollment
                    && fields.right == j::READ
                    && fields.namespace == enrolled.namespace
                    && fields.account == enrolled.account
                    && fields.policy == enrolled.policy
                    && fields.lane == enrolled.lane.lane
                    && fields.config == enrolled.lane.config
                    && fields.grant == enrolled.lane.read_grant
                    && fields.generation == 0
                    && fields.session == ZERO
                    && enrolled.lane.writer_generation == self.generation
                    && enrolled.lane.writer_session == self.session
                    && input.gateway_sha256 != ZERO
                    && input.endpoint.is_absolute()
                    && input.gateway_config.is_absolute()
                    && self.floors[domain].1 != ZERO
                    && (self.floors[domain].0 != 0 || self.floors[domain].1 == pair_id),
            )?;
            // Reauthenticate original credential bytes even for in-process producers.
            j::Capability12::parse(input.read.bytes(), &enrolled.pin, &metrics)?;
        }
        need(
            self.domains[0].endpoint != self.domains[1].endpoint
                && self.domains[0].gateway_config != self.domains[1].gateway_config,
        )?;
        for statement in &self.allowed_statements {
            need(
                statement.pair == pair_id
                    && statement.capacity == self.pair.capacity
                    && statement.kind == w::PUBLISH
                    && statement.generation == self.generation
                    && statement.session == self.session,
            )?;
            checked(statement.encode())?;
        }
        if self.allowed_statements.len() == 2 {
            let a = &self.allowed_statements[0];
            let b = &self.allowed_statements[1];
            need(
                b.native.parent == a.native.head
                    && b.native.head != a.native.head
                    && checked(a.identity())? != checked(b.identity())?,
            )?;
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let mut out = Zeroizing::new(TAG.to_vec());
        out.extend(self.workorder_sha256);
        out.extend(self.runtime_sha256);
        l::blob(&mut out, &checked(self.pair.encode())?)?;
        out.extend(self.generation.to_be_bytes());
        out.extend(self.session);
        out.push(self.allowed_statements.len() as u8);
        for statement in &self.allowed_statements {
            l::blob(&mut out, &checked(statement.encode())?)?;
        }
        for (revision, cut) in self.floors {
            out.extend(revision.to_be_bytes());
            out.extend(cut);
        }
        out.extend(self.valid_until_unix.to_be_bytes());
        out.push(u8::from(self.retained_authority.is_some()));
        if let Some((payload, floor)) = self.retained_authority {
            out.extend(payload);
            out.extend(floor);
        }
        for input in &self.domains {
            l::blob(&mut out, &input.enrollment.encode())?;
            l::blob(&mut out, input.read.bytes())?;
            for path in [&input.gateway_config, &input.endpoint] {
                l::inside(path)?;
                l::blob(&mut out, path.to_str().ok_or(Error::Invalid)?.as_bytes())?;
            }
            out.extend(input.gateway_sha256);
        }
        need(out.len() <= MAX_CONFIG)?;
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        need(raw.len() <= MAX_CONFIG)?;
        let mut r = l::Cursor::new(raw);
        r.tag(TAG)?;
        let workorder_sha256 = r.array()?;
        let runtime_sha256 = r.array()?;
        let pair = checked(w::Pair::parse_any(r.blob(1000)?))?;
        let generation = u64::from_be_bytes(r.array()?);
        let session = r.array()?;
        let count = r.byte()?;
        need((1..=2).contains(&count))?;
        let mut allowed_statements = Vec::new();
        for _ in 0..count {
            allowed_statements.push(checked(w::Statement::parse_for_capacity(
                r.blob(pair.capacity.max_statement())?,
                pair.capacity,
            ))?);
        }
        let mut floors = [(0, ZERO); 2];
        for entry in &mut floors {
            *entry = (u64::from_be_bytes(r.array()?), r.array()?);
        }
        let valid_until_unix = u64::from_be_bytes(r.array()?);
        let retained_authority = match r.byte()? {
            0 => None,
            1 => Some((r.array()?, r.array()?)),
            _ => return Err(Error::Invalid),
        };
        let metrics = Metrics::default();
        let mut domains = Vec::new();
        for domain in 0..2 {
            let pin = p::Pin::new(
                pair.original[..32].try_into().map_err(|_| Error::Invalid)?,
                pair.domains[domain].key,
                &metrics,
            )?;
            let enrollment = j::Enrollment::parse(r.blob(1000)?, &pin, &metrics)?;
            let read = j::Capability12::parse(r.blob(j::CAP_LEN12)?, &pin, &metrics)?;
            let gateway_config = r.path()?;
            let endpoint = r.path()?;
            let gateway_sha256 = r.array()?;
            domains.push(DomainInput {
                enrollment,
                read,
                gateway_config,
                gateway_sha256,
                endpoint,
            });
        }
        r.end()?;
        let config = Self {
            workorder_sha256,
            runtime_sha256,
            pair,
            generation,
            session,
            allowed_statements,
            floors,
            valid_until_unix,
            retained_authority,
            domains: domains.try_into().map_err(|_| Error::Invalid)?,
        };
        config.validate()?;
        need(config.encode()?.as_slice() == raw)?;
        Ok(config)
    }
    /// Authenticate exact signed private routes and retain their independent
    /// service identity, sender alias and publication-read allowlist bindings.
    fn check_gateways(&self, required_until: u64) -> Result<()> {
        for (domain, input) in self.domains.iter().enumerate() {
            let raw = l::read(&input.gateway_config, 40000)?;
            need(sha256(&raw) == input.gateway_sha256)?;
            let config = g::Config::decode(&raw).map_err(|_| Error::Denied)?;
            // Authenticate historical config without requiring its old window
            // to be live; only the exact existing renewal floor extends validity.
            let (start, end) = if let Some((payload_pin, floor_pin)) = self.retained_authority {
                let root = input.gateway_config.parent().ok_or(Error::Denied)?;
                let payload = crate::authority_store::read(
                    &root.join("original-payload"),
                    crate::s23_bootstrap::MAX_BYTES,
                )
                .map_err(|_| Error::Denied)?
                .ok_or(Error::Denied)?;
                need(sha256(&payload) == payload_pin)?;
                let bootstrap = crate::s23_bootstrap::Bootstrap::decode(&payload)?;
                let floor = crate::authority_store::read_selected(
                    &root.join("authority-floor"),
                    crate::authority_renewal::MAX_BYTES,
                )
                .map_err(|_| Error::Denied)?
                .ok_or(Error::Denied)?;
                need(sha256(&floor) == floor_pin)?;
                let bundle =
                    crate::authority_renewal::Bundle::decode(&floor).map_err(|_| Error::Denied)?;
                crate::authority_renewal::check(
                    &config.binding,
                    &config.manifest,
                    &bootstrap.directory,
                    None,
                    &bundle,
                    now()?,
                )
                .map_err(|_| Error::Denied)?;
                g::effective_route_validity(&input.gateway_config).map_err(|_| Error::Denied)?
            } else {
                let (start, end) = config.route_validity().map_err(|_| Error::Denied)?;
                let mut trust =
                    g::routes::Trust::new(config.binding.clone()).map_err(|_| Error::Denied)?;
                trust
                    .verify(&config.manifest, now()?)
                    .map_err(|_| Error::Denied)?;
                (start, end)
            };
            need(
                config.encode().map_err(|_| Error::Denied)? == raw.as_slice()
                    && config.policy == g::routes::Policy::PrivateTorV1
                    && config.listen_socket == input.endpoint
                    && config.service_key == self.pair.domains[domain].key
                    && config.capacity == self.pair.capacity
                    && config.alias == crate::s23_bootstrap::PROVIDER_ALIASES[domain * 2]
                    && start <= now()?
                    && end >= required_until
                    && self.valid_until_unix <= end,
            )?;
            let manifest =
                g::routes::Manifest::parse(&config.manifest[..config.manifest.len() - 64])
                    .map_err(|_| Error::Denied)?;
            let route = manifest
                .routes
                .iter()
                .find(|route| route.alias == config.alias)
                .ok_or(Error::Denied)?;
            for op in [v::CURRENT, v::OBSERVE] {
                need(
                    route.operations.contains(
                        &g::operation_id(g::FAMILY_PUBLICATION, op).ok_or(Error::Invalid)?,
                    ),
                )?;
            }
        }
        Ok(())
    }
}
pub struct Verified {
    pub selected_entry: u8,
    pub floors: [(u64, w::Id); 2],
    pub certificate: w::Committed,
}
fn certificate(pair: &w::Pair, raw: &[u8]) -> Result<w::Committed> {
    let tx = v::Transaction::parse(raw, pair)?;
    need(tx.records.len() == 5)?;
    checked(w::Committed::verify(
        pair,
        tx.statement,
        std::array::from_fn(|i| tx.records[i].bytes()),
    ))
}
/// Pure authentication; never persists floors or invokes any authority object.
pub fn verify(
    config: &Config,
    currents: [&[u8]; 2],
    challenges: [w::Id; 2],
    observations: [&[u8]; 2],
) -> Result<Verified> {
    config.validate()?;
    need(challenges[0] != ZERO && challenges[1] != ZERO && challenges[0] != challenges[1])?;
    let certificates = [
        certificate(&config.pair, currents[0])?,
        certificate(&config.pair, currents[1])?,
    ];
    let encoded = checked(certificates[0].statement().encode())?;
    need(
        encoded == checked(certificates[1].statement().encode())?
            && certificates[0]
                .records()
                .iter()
                .zip(certificates[1].records())
                .all(|(a, b)| a.bytes() == b.bytes()),
    )?;
    let selected_entry = config
        .allowed_statements
        .iter()
        .position(|allowed| allowed.encode().is_ok_and(|raw| raw == encoded))
        .ok_or(Error::Denied)? as u8;
    let mut floors = config.floors;
    for domain in 0..2 {
        floors[domain] = verify_domain(
            config,
            &certificates[0],
            domain,
            challenges[domain],
            observations[domain],
        )?;
    }
    let [certificate, _] = certificates;
    Ok(Verified {
        selected_entry,
        floors,
        certificate,
    })
}

fn allowed_current(config: &Config, certificate: &w::Committed) -> Result<()> {
    let encoded = checked(certificate.statement().encode())?;
    need(
        config
            .allowed_statements
            .iter()
            .any(|allowed| allowed.encode().is_ok_and(|raw| raw == encoded)),
    )
}
fn verify_domain(
    config: &Config,
    certificate: &w::Committed,
    domain: usize,
    challenge: w::Id,
    observation_raw: &[u8],
) -> Result<(u64, w::Id)> {
    let statement = certificate.statement();
    let publication = checked(statement.identity())?;
    let observation = v::Observation::parse(observation_raw, &config.pair)?;
    let snapshot = checked(w::Snapshot::verify(
        &observation.snapshot,
        &config.pair,
        challenge,
        domain as u8,
    ))?;
    let fields = snapshot.fields();
    need(
        fields.generation == config.generation
            && fields.session == config.session
            && fields.head == statement.native.head
            && fields.publication == publication
            && fields.pending == ZERO
            && fields.ready,
    )?;
    let (mut revision, mut cut) = config.floors[domain];
    for record in &observation.records {
        let f = record.fields();
        need(
            f.domain as usize == domain
                && revision.checked_add(1) == Some(f.revision)
                && f.previous == cut,
        )?;
        revision = f.revision;
        cut = record.identity();
    }
    need(fields.revision == revision && fields.cut == cut)?;
    // A ready current PUBLISH must terminate at its certificate's final
    // local decision. A later abort/fence/unknown suffix is inconclusive.
    let last = certificate
        .records()
        .iter()
        .rev()
        .find(|r| r.fields().domain as usize == domain)
        .ok_or(Error::Denied)?;
    need(last.fields().revision == revision && last.identity() == cut)?;
    Ok((revision, cut))
}

/// Reads at most one CURRENT and one independently challenged OBSERVE per
/// domain. Every attempted frame is saved before dispatch; failure ends reads.
pub fn observe(config: &Config, output: &Path, read_seconds: u64) -> Result<Verified> {
    need((1..=600).contains(&read_seconds))?;
    config.validate()?;
    let started = Instant::now();
    let required_until = now()?.checked_add(read_seconds).ok_or(Error::Invalid)?;
    need(required_until <= config.valid_until_unix)?;
    config.check_gateways(required_until)?;
    l::inside(output)?;
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(output)
        .map_err(|_| Error::StorageUnavailable)?;
    crate::private_root(output)?;
    l::write(
        &output.join("observer-config.sha256"),
        &sha256(&config.encode()?),
    )?;
    let challenges = [l::random()?, l::random()?];
    let current_queries = [l::random()?, l::random()?];
    need(
        challenges
            .iter()
            .chain(current_queries.iter())
            .all(|id| *id != ZERO)
            && [
                challenges[0],
                challenges[1],
                current_queries[0],
                current_queries[1],
            ]
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
                == 4,
    )?;
    let deadline = started + Duration::from_secs(read_seconds);
    let _scope = l::s23_request_scope(deadline);
    let mut attempted = [0u8; 2];
    let mut returned = [0u8; 2];
    let result = (|| {
        let mut currents = Vec::new();
        let mut observations = Vec::new();
        for domain in 0..2 {
            let input = &config.domains[domain];
            for (op, query, body, name) in [
                (v::CURRENT, current_queries[domain], vec![], "current"),
                (
                    v::OBSERVE,
                    challenges[domain],
                    v::observe_body(config.floors[domain].0, config.floors[domain].1),
                    "observe",
                ),
            ] {
                need(Instant::now() < deadline && now()? < config.valid_until_unix)?;
                let request =
                    v::request_for_capacity(op, &input.read, query, &body, config.pair.capacity)?;
                l::write(&output.join(format!("{name}-{domain}.request")), &request)?;
                attempted[usize::from(op == v::OBSERVE)] += 1;
                l::write(
                    &output.join(format!("{name}-{domain}.dispatch-intent")),
                    &attempted,
                )?;
                let response = l::exchange(&input.endpoint, &request, v::MAX_WIRE)?;
                l::write(&output.join(format!("{name}-{domain}.response")), &response)?;
                let body =
                    v::response_body_for_capacity(&response, op, &query, config.pair.capacity)?
                        .to_vec();
                returned[usize::from(op == v::OBSERVE)] += 1;
                if op == v::CURRENT {
                    let current = certificate(&config.pair, &body)?;
                    allowed_current(config, &current)?;
                    if let Some(first) = currents.first() {
                        need(first == &body)?;
                    }
                    currents.push(body);
                } else {
                    let current = certificate(&config.pair, &currents[domain])?;
                    verify_domain(config, &current, domain, challenges[domain], &body)?;
                    observations.push(body);
                }
            }
        }
        need(Instant::now() <= deadline && now()? < config.valid_until_unix)?;
        verify(
            config,
            [&currents[0], &currents[1]],
            challenges,
            [&observations[0], &observations[1]],
        )
    })();
    let class = result.as_ref().err().map_or(0, |error| *error as u8);
    l::write(&output.join("result"), format!("S23_PROVIDER_OBSERVER status={} class={class} current_attempted={} observe_attempted={} current_returned={} observe_returned={} elapsed_ms={}\n", if result.is_ok() {"PASS"} else {"FAIL"}, attempted[0], attempted[1], returned[0], returned[1], started.elapsed().as_millis()).as_bytes())?;
    if let Ok(verified) = &result {
        let mut raw = vec![verified.selected_entry];
        for (revision, cut) in verified.floors {
            raw.extend(revision.to_be_bytes());
            raw.extend(cut);
        }
        l::write(&output.join("diagnostic-floors"), &raw)?;
        l::write(
            &output.join("authenticated-current"),
            &v::Transaction {
                statement: verified.certificate.statement().clone(),
                records: verified.certificate.records().to_vec(),
            }
            .encode()?,
        )?;
        l::write(&output.join("result.json"), format!(concat!(
            "{{\"schema\":\"cec-pndr-s23-provider-observation-v1\",\"status\":\"PASS\",",
            "\"current_attempted\":2,\"observe_attempted\":2,\"current_returned\":2,\"observe_returned\":2,",
            "\"selected_entry\":{},\"branch\":\"{}\",\"pair\":\"{}\",\"generation\":{},\"session\":\"{}\",",
            "\"selected_statement_sha256\":\"{}\",\"workorder_sha256\":\"{}\",\"runtime_sha256\":\"{}\",",
            "\"certificate_shared\":true,\"snapshots_authenticated\":true,\"contiguous_floors\":true,\"pending_zero\":true,\"ready\":true,",
            "\"wallet_open\":0,\"authority_attach\":0,\"provider_mutations\":0,\"native_roles\":0,\"application_retries\":0}}\n"),
            verified.selected_entry, if verified.selected_entry == 0 {"SELECTED_PARENT"} else {"EXACT_TARGET"},
            hex(&checked(config.pair.identity())?), config.generation, hex(&config.session),
            hex(&sha256(&checked(verified.certificate.statement().encode())?)),
            hex(&config.workorder_sha256), hex(&config.runtime_sha256)).as_bytes())?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::sync::Arc;
    struct Fixture {
        config: Config,
        current: Vec<u8>,
        challenges: [w::Id; 2],
        observations: [Vec<u8>; 2],
        keys: [SigningKey; 2],
        records: Vec<w::Record>,
    }
    fn fixture() -> Fixture {
        let metrics = Arc::new(Metrics::default());
        let network = [10; 32];
        let session = [11; 32];
        let keys = [
            SigningKey::from_bytes(&[1; 32]),
            SigningKey::from_bytes(&[2; 32]),
        ];
        let mut inputs = Vec::new();
        for domain in 0..2 {
            let signer = crate::protocol::ServiceSigner::from_seed(
                &[domain as u8 + 1; 32],
                network,
                metrics.clone(),
            )
            .unwrap();
            let enrollment = j::Enrollment {
                pin: signer.pin.clone(),
                namespace: [20 + domain as u8; 32],
                account: [30; 32],
                policy: [31; 32],
                lane: j::LaneFields {
                    lane: [32; 32],
                    config: [33; 32],
                    writer_generation: 1,
                    writer_session: session,
                    writer_grant: [34; 32],
                    read_grant: [35; 32],
                    recovery_grant: [36; 32],
                },
                base_digest: [37; 32],
            };
            let read = signer
                .journal_capability(j::CapabilityFields {
                    namespace: enrollment.namespace,
                    account: enrollment.account,
                    policy: enrollment.policy,
                    lane: enrollment.lane.lane,
                    config: enrollment.lane.config,
                    grant: enrollment.lane.read_grant,
                    session: ZERO,
                    generation: 0,
                    right: j::READ,
                })
                .unwrap();
            inputs.push(DomainInput {
                enrollment,
                read,
                gateway_config: PathBuf::from(format!(
                    "{}/observer-test/g{domain}.config",
                    l::PRIVATE_S23
                )),
                gateway_sha256: [40 + domain as u8; 32],
                endpoint: PathBuf::from(format!(
                    "{}/observer-test/g{domain}/m.sock",
                    l::PRIVATE_S23
                )),
            });
        }
        let mut original = [9; 160];
        original[..32].copy_from_slice(&network);
        let pair = w::Pair {
            capacity: w::Capacity::Legacy,
            original,
            domains: std::array::from_fn(|i| w::Domain {
                service: *inputs[i].enrollment.pin.service(),
                key: keys[i].verifying_key().to_bytes(),
                enrollment: inputs[i].enrollment.identity(&metrics),
            }),
        };
        let pair_id = pair.identity().unwrap();
        let members = [[51; w::MEMBER_BYTES], [52; w::MEMBER_BYTES]];
        let statement = w::Statement {
            capacity: pair.capacity,
            pair: pair_id,
            request: [50; 32],
            kind: w::PUBLISH,
            generation: 1,
            session,
            native: w::NativeBinding {
                parent: ZERO,
                head: [55; 32],
                private_manifest: [56; 32],
                public_record: [57; 32],
                command: [58; 32],
                command_kind: 2,
                archive_digest: [59; 32],
                archive_length: 10,
            },
            intents: members,
            closure: std::array::from_fn(|i| w::Closure {
                root: members[i],
                members: vec![members[i]],
                sets: vec![[60 + i as u8; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: ZERO,
            next_grants: [ZERO; 2],
        };
        let mut records = Vec::<w::Record>::new();
        let mut cuts = [pair_id; 2];
        let mut revisions = [0; 2];
        for (phase, domain) in [
            (w::PREPARED_A, 0),
            (w::PREPARED_B, 1),
            (w::COMMIT, 0),
            (w::RESOLVED_COMMIT, 1),
            (w::SETTLED_COMMIT, 0),
        ] {
            revisions[domain] += 1;
            let fields = w::RecordFields {
                pair: pair_id,
                request: statement.request,
                statement: statement.identity().unwrap(),
                revision: revisions[domain],
                previous: cuts[domain],
                peer_record: records.last().map_or(ZERO, w::Record::identity),
                phase,
                domain: domain as u8,
            };
            let mut raw = fields.body().unwrap();
            raw.extend(keys[domain].sign(&w::signature_message(&raw)).to_bytes());
            let record = w::Record::parse(&raw, &pair).unwrap();
            cuts[domain] = record.identity();
            records.push(record);
        }
        let current = v::Transaction {
            statement: statement.clone(),
            records: records.clone(),
        }
        .encode()
        .unwrap();
        let challenges = [[70; 32], [71; 32]];
        let observations = std::array::from_fn(|domain| {
            let fields = w::SnapshotFields {
                pair: pair_id,
                challenge: challenges[domain],
                generation: 1,
                session,
                head: statement.native.head,
                publication: statement.identity().unwrap(),
                revision: revisions[domain],
                cut: cuts[domain],
                pending: ZERO,
                ready: true,
                domain: domain as u8,
            };
            let mut snapshot = fields.body().unwrap();
            snapshot.extend(
                keys[domain]
                    .sign(&w::signature_message(&snapshot))
                    .to_bytes(),
            );
            v::Observation {
                snapshot,
                records: records
                    .iter()
                    .filter(|r| r.fields().domain as usize == domain)
                    .cloned()
                    .collect(),
            }
            .encode(&pair)
            .unwrap()
        });
        Fixture {
            config: Config {
                workorder_sha256: [80; 32],
                runtime_sha256: [81; 32],
                pair,
                generation: 1,
                session,
                allowed_statements: vec![statement],
                floors: [(0, pair_id); 2],
                valid_until_unix: u64::MAX,
                retained_authority: None,
                domains: inputs.try_into().ok().unwrap(),
            },
            current,
            challenges,
            observations,
            keys,
            records,
        }
    }
    fn valid(f: &Fixture) -> Result<Verified> {
        verify(
            &f.config,
            [&f.current, &f.current],
            f.challenges,
            [&f.observations[0], &f.observations[1]],
        )
    }
    fn change_snapshot(
        f: &mut Fixture,
        domain: usize,
        change: impl FnOnce(&mut w::SnapshotFields),
    ) {
        let mut observation =
            v::Observation::parse(&f.observations[domain], &f.config.pair).unwrap();
        let mut fields = w::Snapshot::verify(
            &observation.snapshot,
            &f.config.pair,
            f.challenges[domain],
            domain as u8,
        )
        .unwrap()
        .fields()
        .clone();
        change(&mut fields);
        let mut raw = fields.body().unwrap();
        raw.extend(f.keys[domain].sign(&w::signature_message(&raw)).to_bytes());
        observation.snapshot = raw;
        f.observations[domain] = observation.encode(&f.config.pair).unwrap();
    }
    #[test]
    fn four_request_dispatch_keeps_immutable_evidence() {
        use std::{
            io::{Read, Write},
            os::unix::{
                fs::{DirBuilderExt, PermissionsExt},
                net::UnixListener,
            },
        };
        let mut f = fixture();
        let root = Path::new(l::PRIVATE_S23).join(format!("ou{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let issuer = SigningKey::from_bytes(&[110; 32]);
        let binding = g::routes::Binding::new(
            [10; 32],
            [111; 32],
            [112; 32],
            issuer.verifying_key().to_bytes(),
        )
        .unwrap();
        // Reuse a valid checksum-bearing onion from the maintained test fixture.
        let onion = format!("{}d.onion", "a".repeat(55));
        let operations = vec![
            g::operation_id(g::FAMILY_PUBLICATION, v::OBSERVE).unwrap(),
            g::operation_id(g::FAMILY_PUBLICATION, v::CURRENT).unwrap(),
        ];
        let routes = (0..2)
            .map(|i| {
                g::routes::Route::new(
                    g::routes::RouteRole::Provider,
                    f.config.pair.domains[i].key,
                    crate::s23_bootstrap::PROVIDER_ALIASES[i * 2].to_owned(),
                    onion.clone(),
                    81 + i as u16 * 2,
                    operations.clone(),
                )
                .unwrap()
            })
            .collect();
        let start = now().unwrap();
        let end = start + 900;
        let manifest =
            g::routes::Manifest::new(binding.clone(), 1, ZERO, start, end, routes).unwrap();
        let mut signed = manifest.encode().unwrap();
        signed.extend(
            issuer
                .sign(&g::routes::signature_message(&signed).unwrap())
                .to_bytes(),
        );
        let digest = g::routes::signed_digest(&signed).unwrap();
        let mut workers = Vec::new();
        for domain in 0..2 {
            let gateway_root = root.join(format!("g{}", domain * 2));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&gateway_root)
                .unwrap();
            let endpoint = gateway_root.join("m.sock");
            let listener = UnixListener::bind(&endpoint).unwrap();
            std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600)).unwrap();
            let config = g::Config {
                policy: g::routes::Policy::PrivateTorV1,
                binding: binding.clone(),
                expected_manifest_digest: digest,
                manifest: signed.clone(),
                service_key: f.config.pair.domains[domain].key,
                alias: crate::s23_bootstrap::PROVIDER_ALIASES[domain * 2].to_owned(),
                socks_socket: root.join("socks"),
                listen_socket: endpoint.clone(),
                capacity: f.config.pair.capacity,
                handshake_timeout: Duration::from_secs(90),
                request_timeout: Duration::from_secs(90),
                service_timeout: Duration::from_secs(900),
                max_connections: 2,
            };
            let raw = config.encode().unwrap();
            let path = root.join(format!("gateway-{domain}.config"));
            l::write(&path, &raw).unwrap();
            f.config.domains[domain].gateway_config = path;
            f.config.domains[domain].gateway_sha256 = sha256(&raw);
            f.config.domains[domain].endpoint = endpoint;
            let current = f.current.clone();
            let original_observation = f.observations[domain].clone();
            let pair = f.config.pair.clone();
            let key = f.keys[domain].clone();
            let pin = f.config.domains[domain].enrollment.pin.clone();
            workers.push(std::thread::spawn(move || {
                for expected_op in [v::CURRENT, v::OBSERVE] {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut size = [0; 4];
                    stream.read_exact(&mut size).unwrap();
                    let mut request = vec![0; u32::from_be_bytes(size) as usize];
                    stream.read_exact(&mut request).unwrap();
                    let header = v::Header::parse_for_capacity(
                        request.len(),
                        &request[..v::HEADER],
                        &pin,
                        &Metrics::default(),
                        pair.capacity,
                    )
                    .unwrap();
                    assert_eq!(header.op, expected_op);
                    let body = if expected_op == v::CURRENT {
                        current.clone()
                    } else {
                        let mut observation =
                            v::Observation::parse(&original_observation, &pair).unwrap();
                        let mut fields = w::Snapshot::verify(
                            &observation.snapshot,
                            &pair,
                            [70 + domain as u8; 32],
                            domain as u8,
                        )
                        .unwrap()
                        .fields()
                        .clone();
                        fields.challenge = header.query;
                        let mut snapshot = fields.body().unwrap();
                        snapshot.extend(key.sign(&w::signature_message(&snapshot)).to_bytes());
                        observation.snapshot = snapshot;
                        observation.encode(&pair).unwrap()
                    };
                    stream
                        .write_all(&v::response(header.op, &header.query, Ok(body)))
                        .unwrap();
                }
            }));
        }
        f.config.valid_until_unix = end;
        let output = root.join("observation");
        let result = observe(&f.config, &output, 600);
        for worker in workers {
            worker.join().unwrap();
        }
        assert!(result.is_ok());
        for name in [
            "current-0.dispatch-intent",
            "observe-0.dispatch-intent",
            "current-1.dispatch-intent",
            "observe-1.dispatch-intent",
            "result.json",
            "diagnostic-floors",
        ] {
            assert!(output.join(name).is_file());
        }
        assert!(
            std::fs::read_to_string(output.join("result.json"))
                .unwrap()
                .contains("\"current_attempted\":2")
        );
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn preparation_constructor_requires_explicit_version_and_exact_original_paths() {
        for (tag, expected) in [
            (
                b"PNDRS23OBSPREP\x01".as_slice(),
                PreparationVersion::Selected5Pending6,
            ),
            (
                b"PNDRS23OBSPREP\x02".as_slice(),
                PreparationVersion::Selected6Pending7,
            ),
        ] {
            let mut r = l::Cursor::new(tag);
            assert_eq!(PreparationVersion::parse(&mut r).unwrap(), expected);
            r.end().unwrap();
            let paths = expected.paths();
            let refs = paths.iter().map(PathBuf::as_path).collect::<Vec<_>>();
            expected.check_paths(&refs).unwrap();
            assert!(expected.check_paths(&refs[..5]).is_err());
            let mut extra = refs.clone();
            extra.push(refs[0]);
            assert!(expected.check_paths(&extra).is_err());
            for index in 0..6 {
                let mut wrong = paths.clone();
                wrong[index] = wrong[index].join("foreign");
                assert!(
                    expected
                        .check_paths(&wrong.iter().map(PathBuf::as_path).collect::<Vec<_>>())
                        .is_err()
                );
            }
            let other = if expected == PreparationVersion::Selected5Pending6 {
                PreparationVersion::Selected6Pending7
            } else {
                PreparationVersion::Selected5Pending6
            };
            assert!(other.check_paths(&refs).is_err());
        }
        for tag in [
            b"PNDRS23OBSPREP".as_slice(),
            b"PNDRS23OBSPREP\0",
            b"PNDRS23OBSPREP\x03",
            b"PNDRS23OBSPREX\x02",
        ] {
            assert!(PreparationVersion::parse(&mut l::Cursor::new(tag)).is_err());
        }
    }
    #[test]
    fn private7_preparation_keeps_original_read_epoch_and_exact_private_successor() {
        let mut f = fixture();
        // Reuse genuine signed enrollment/read credentials; no providers or
        // wallets are opened by these constructor admission checks.
        f.config.pair.capacity = w::Capacity::S18LabV1;
        let pair_id = f.config.pair.identity().unwrap();
        f.config.floors = [(0, pair_id); 2];
        let mut selected = f.config.allowed_statements[0].clone();
        selected.capacity = f.config.pair.capacity;
        selected.pair = pair_id;
        let mut target = selected.clone();
        target.request = [90; 32];
        target.native.parent = selected.native.head;
        target.native.head = [91; 32];
        target.native.command_kind = 1;
        target.native.private_manifest = [92; 32];
        for statement in [&mut selected, &mut target] {
            let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
            command.extend(statement.native.parent);
            command.extend(statement.native.private_manifest);
            command.extend(statement.native.public_record);
            command.push(statement.native.command_kind);
            statement.native.command = sha256(&command);
        }
        f.config.allowed_statements = vec![selected, target];
        PreparationVersion::Selected6Pending7
            .check_statements(&f.config)
            .unwrap();
        for mutation in 0..11 {
            let original = f.config.allowed_statements.clone();
            match mutation {
                0 => f.config.allowed_statements[0].native.command_kind = 1,
                1 => f.config.allowed_statements[1].native.command_kind = 2,
                2 => f.config.allowed_statements[1].native.parent = [93; 32],
                3 => f.config.allowed_statements[1].native.public_record = [93; 32],
                4 => {
                    f.config.allowed_statements[1].native.private_manifest =
                        original[0].native.private_manifest
                }
                5 => f.config.allowed_statements[1].generation += 1,
                6 => f.config.allowed_statements[1].session = [93; 32],
                7 => f.config.allowed_statements[1].pair = [93; 32],
                8 => f.config.allowed_statements[1].request = original[0].request,
                9 => f.config.allowed_statements[1].native.command[0] ^= 1,
                _ => {
                    f.config.allowed_statements.pop();
                }
            }
            assert!(
                PreparationVersion::Selected6Pending7
                    .check_statements(&f.config)
                    .is_err(),
                "mutation {mutation}"
            );
            f.config.allowed_statements = original;
        }
        // V1 retains the original generic validation, including one-statement
        // DATA configs; the v2-only private7 restrictions never reach it.
        f.config.allowed_statements.pop();
        f.config.allowed_statements[0].native.command[0] ^= 1;
        PreparationVersion::Selected5Pending6
            .check_statements(&f.config)
            .unwrap();
    }

    #[test]
    fn complete_certificate_and_two_fresh_independent_snapshots() {
        let f = fixture();
        let result = valid(&f).unwrap();
        assert_eq!(result.selected_entry, 0);
        assert_eq!(result.floors[0].0, 3);
        assert_eq!(result.floors[1].0, 2);
        let raw = f.config.encode().unwrap();
        assert!(Config::decode(&raw).is_ok());
    }
    #[test]
    fn exact_target_entry_and_nonzero_retained_floor() {
        let mut f = fixture();
        let target = f.config.allowed_statements[0].clone();
        let mut parent = target.clone();
        parent.native.head = target.native.parent;
        parent.native.head = [90; 32];
        let mut target = target;
        target.native.parent = parent.native.head;
        // Rebinding a certificate's native DATA cannot pass merely by label/head.
        f.config.allowed_statements = vec![parent, target];
        assert!(valid(&f).is_err());
        let mut f = fixture();
        f.config.floors[0] = (1, f.records[0].identity());
        let mut o = v::Observation::parse(&f.observations[0], &f.config.pair).unwrap();
        o.records.remove(0);
        f.observations[0] = o.encode(&f.config.pair).unwrap();
        assert!(valid(&f).is_ok());
    }
    #[test]
    fn rejects_wrong_epoch_session_head_publication_pending_and_not_ready() {
        for case in 0..6 {
            let mut f = fixture();
            change_snapshot(&mut f, 1, |s| match case {
                0 => s.generation += 1,
                1 => s.session = [91; 32],
                2 => s.head = [92; 32],
                3 => s.publication = [93; 32],
                4 => {
                    s.pending = [94; 32];
                    s.ready = false
                }
                _ => s.ready = false,
            });
            assert!(valid(&f).is_err(), "case {case}");
        }
    }
    #[test]
    fn rejects_missing_or_duplicate_certificate_records_and_changed_statement() {
        for case in 0..3 {
            let f = fixture();
            let mut tx = v::Transaction::parse(&f.current, &f.config.pair).unwrap();
            match case {
                0 => {
                    tx.records.pop();
                }
                1 => tx.records[4] = tx.records[3].clone(),
                _ => tx.statement.native.head = [95; 32],
            };
            let changed = tx.encode().unwrap();
            assert!(
                verify(
                    &f.config,
                    [&f.current, &changed],
                    f.challenges,
                    [&f.observations[0], &f.observations[1]]
                )
                .is_err()
            );
        }
    }
    #[test]
    fn rejects_stale_challenge_wrong_domain_and_signature() {
        let mut f = fixture();
        f.challenges[0] = [96; 32];
        assert!(valid(&f).is_err());
        let mut f = fixture();
        f.challenges[1] = f.challenges[0];
        assert!(valid(&f).is_err());
        let mut f = fixture();
        f.observations.swap(0, 1);
        assert!(valid(&f).is_err());
        let mut f = fixture();
        let mut o = v::Observation::parse(&f.observations[0], &f.config.pair).unwrap();
        *o.snapshot.last_mut().unwrap() ^= 1;
        f.observations[0] = o.encode(&f.config.pair).unwrap();
        assert!(valid(&f).is_err());
    }
    #[test]
    fn rejects_gap_wrong_floor_and_foreign_suffix() {
        for case in 0..3 {
            let mut f = fixture();
            let mut o = v::Observation::parse(&f.observations[0], &f.config.pair).unwrap();
            match case {
                0 => {
                    o.records.remove(1);
                }
                1 => f.config.floors[0] = (1, [99; 32]),
                _ => o.records[0] = f.records[1].clone(),
            };
            f.observations[0] = o.encode(&f.config.pair).unwrap();
            assert!(valid(&f).is_err());
        }
    }
    #[test]
    fn rejects_changed_pair_parent_candidate_and_writer_credential() {
        let mut f = fixture();
        f.config.pair.original[159] ^= 1;
        assert!(valid(&f).is_err());
        let mut f = fixture();
        let mut candidate = f.config.allowed_statements[0].clone();
        candidate.native.head = [98; 32];
        candidate.native.parent = [97; 32];
        f.config.allowed_statements.push(candidate);
        assert!(valid(&f).is_err());
        let mut f = fixture();
        f.config.domains[0].enrollment.lane.read_grant = [96; 32];
        assert!(valid(&f).is_err());
    }
}

/// Protected exact expected context for the read-only supervising controller.
pub fn write_expected(config: &Config, output: &Path) -> Result<()> {
    l::write(&output.join("observer-expected.json"), format!("{{\"pair\":\"{}\",\"generation\":{},\"session\":\"{}\",\"workorder_sha256\":\"{}\",\"runtime_sha256\":\"{}\"}}\n",hex(&checked(config.pair.identity())?),config.generation,hex(&config.session),hex(&config.workorder_sha256),hex(&config.runtime_sha256)).as_bytes())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreparationVersion {
    Selected5Pending6,
    Selected6Pending7,
}
impl PreparationVersion {
    fn parse(r: &mut l::Cursor<'_>) -> Result<Self> {
        r.tag(b"PNDRS23OBSPREP")?;
        match r.byte()? {
            1 => Ok(Self::Selected5Pending6),
            2 => Ok(Self::Selected6Pending7),
            _ => Err(Error::Denied),
        }
    }
    fn paths(self) -> [PathBuf; 6] {
        let root = Path::new(l::PRIVATE_S23).join("rescue-01");
        let selected = match self {
            Self::Selected5Pending6 => 5,
            Self::Selected6Pending7 => 6,
        };
        [
            root.join("p/original-payload"),
            root.join("p/gateway-0.config"),
            root.join("p/gateway-2.config"),
            root.join("devices/owner-1/keyring/pndr-publication-v1"),
            root.join(format!("p/send/native-{selected}/statement")),
            root.join(format!("p/send/native-{}/statement", selected + 1)),
        ]
    }
    fn check_paths(self, paths: &[&Path]) -> Result<()> {
        need(paths.len() == 6 && paths.iter().zip(self.paths()).all(|(a, b)| *a == b))
    }
    fn check_statements(self, config: &Config) -> Result<()> {
        // The existing constructor's semantics and generic observer encoding
        // remain unchanged. Only the explicit v2 admission adds private7 rules.
        config.validate()?;
        if self == Self::Selected5Pending6 {
            return Ok(());
        }
        need(
            config.pair.capacity == w::Capacity::S18LabV1 && config.allowed_statements.len() == 2,
        )?;
        let selected = &config.allowed_statements[0];
        let target = &config.allowed_statements[1];
        need(
            selected.native.command_kind == 2
                && target.native.command_kind == 1
                && target.request != selected.request
                && target.native.parent == selected.native.head
                && target.native.public_record == selected.native.public_record
                && target.native.private_manifest != selected.native.private_manifest,
        )?;
        for statement in [selected, target] {
            let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
            command.extend(statement.native.parent);
            command.extend(statement.native.private_manifest);
            command.extend(statement.native.public_record);
            command.push(statement.native.command_kind);
            need(sha256(&command) == statement.native.command)?;
        }
        Ok(())
    }
}

/// Read-only original config producer plan:
/// tag (PNDRS23OBSPREP v1 or explicit v2),workorder32,runtime32,valid_untilBE8,
/// verifierSHA32,renewalBundleSHA32,
/// six (path blob32,sha25632): original-payload,gateway0,gateway2,
/// pndr-publication-v1,parent-statement,candidate-statement. V1 fixes native5/6;
/// v2 fixes selected native6kind2 and retained native7kind1 DATA.
/// The caller pins plan SHA and mounts every original input read-only. This
/// function never opens a wallet, provider DB, signer, or Authority.
pub fn prepare_original(plan: &[u8], output: &Path) -> Result<()> {
    let mut r = l::Cursor::new(plan);
    let version = PreparationVersion::parse(&mut r)?;
    let workorder_sha256 = r.array()?;
    let runtime_sha256 = r.array()?;
    let valid_until_unix = u64::from_be_bytes(r.array()?);
    let verifier_sha256 = r.array()?;
    let renewal_sha256 = r.array()?;
    let mut inputs = Vec::new();
    for max in [
        crate::s23_bootstrap::MAX_BYTES,
        40000,
        40000,
        1000,
        w::Capacity::S18LabV1.max_statement(),
        w::Capacity::S18LabV1.max_statement(),
    ] {
        let path = r.path()?;
        let pin: w::Id = r.array()?;
        need(pin != ZERO)?;
        let raw = l::read(&path, max)?;
        need(sha256(&raw) == pin)?;
        inputs.push((path, raw));
    }
    r.end()?;
    version.check_paths(
        &inputs
            .iter()
            .map(|(path, _)| path.as_path())
            .collect::<Vec<_>>(),
    )?;
    need(verifier_sha256 != ZERO && renewal_sha256 != ZERO)?;
    let bootstrap = crate::s23_bootstrap::Bootstrap::decode(&inputs[0].1)?;
    let info = bootstrap.info()?;
    let pair = info.sender;
    let mut kit = l::Cursor::new(bootstrap.original_kit());
    kit.tag(b"PNDRS19SK\x01")?;
    need(kit.blob(4096)? == checked(pair.encode())?)?;
    kit.blob(4096)?;
    let metrics = Metrics::default();
    let mut domains = Vec::new();
    for domain in 0..2 {
        kit.array::<32>()?;
        kit.path()?;
        // Exact maintained catalog row, already validated by Bootstrap::decode.
        kit.take(7 * 32 + 8 + 8 + 243 + 226)?;
        let pin = p::Pin::new(
            pair.original[..32].try_into().map_err(|_| Error::Invalid)?,
            pair.domains[domain].key,
            &metrics,
        )?;
        let enrollment = j::Enrollment::parse(kit.take(444)?, &pin, &metrics)?;
        let read = j::Capability12::parse(kit.take(j::CAP_LEN12)?, &pin, &metrics)?;
        kit.take(j::CAP_LEN12)?;
        need(kit.byte()? == 3)?;
        kit.take(3 * 226)?;
        let count = kit.byte()? as usize;
        need((1..=16).contains(&count))?;
        kit.take(count * 338)?;
        // Recipient recovery-kit row is parsed by bootstrap, never exported.
        kit.path()?;
        kit.take(7 * 32 + 8 + 8 + 243 + 226)?;
        kit.take(226 + 2 * 338)?;
        let config = g::Config::decode(&inputs[domain + 1].1).map_err(|_| Error::Denied)?;
        need(
            config.encode().map_err(|_| Error::Denied)?
                == bootstrap.configs[domain * 2]
                    .encode()
                    .map_err(|_| Error::Denied)?,
        )?;
        domains.push(DomainInput {
            enrollment,
            read,
            gateway_config: inputs[domain + 1].0.clone(),
            gateway_sha256: sha256(&inputs[domain + 1].1),
            endpoint: config.listen_socket,
        });
    }
    kit.end()?;
    let marker = &inputs[3].1;
    let body = if let Some(body) = marker.strip_prefix(b"PNDR-NATIVE-ENROLLED-S13-v1\n") {
        need(body.len() >= 72)?;
        let stamp_generation =
            u64::from_be_bytes(body[64..72].try_into().map_err(|_| Error::Invalid)?);
        need(body[..32] != ZERO && body[32..64] != ZERO && stamp_generation <= 2)?;
        &body[72..]
    } else {
        marker
            .strip_prefix(b"PNDR-NATIVE-ENROLLED-v1\n")
            .ok_or(Error::Denied)?
    };
    need(body.len() == 184)?;
    let mut marker = l::Cursor::new(body);
    need(marker.array::<32>()? == checked(pair.identity())?)?;
    let generation = u64::from_be_bytes(marker.array()?);
    let session = marker.array()?;
    let mut floors = [(0, ZERO); 2];
    for floor in &mut floors {
        *floor = (u64::from_be_bytes(marker.array()?), marker.array()?);
    }
    need(marker.array::<32>()? == verifier_sha256)?;
    marker.end()?;
    let allowed_statements = vec![
        checked(w::Statement::parse_for_capacity(
            &inputs[4].1,
            pair.capacity,
        ))?,
        checked(w::Statement::parse_for_capacity(
            &inputs[5].1,
            pair.capacity,
        ))?,
    ];
    let config = Config {
        workorder_sha256,
        runtime_sha256,
        pair,
        generation,
        session,
        allowed_statements,
        floors,
        valid_until_unix,
        retained_authority: Some((sha256(&inputs[0].1), renewal_sha256)),
        domains: domains.try_into().map_err(|_| Error::Invalid)?,
    };
    version.check_statements(&config)?;
    config.check_gateways(now()?.checked_add(1).ok_or(Error::Invalid)?)?;
    l::inside(output)?;
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(output)
        .map_err(|_| Error::StorageUnavailable)?;
    crate::private_root(output)?;
    write_expected(&config, output)?;
    let raw = config.encode()?;
    l::write(&output.join("observer.config"), &raw)?;
    l::write(&output.join("observer-config.sha256"), &sha256(&raw))?;
    l::write(&output.join("preparation.json"),format!("{{\"schema\":\"cec-pndr-s23-observer-input-preparation-v1\",\"status\":\"PASS\",\"plan_sha256\":\"{}\",\"observer_config_sha256\":\"{}\",\"input_count\":6,\"wallet_open\":0,\"authority_attach\":0,\"provider_open\":0,\"writes_original\":0}}\n",hex(&sha256(plan)),hex(&sha256(&raw))).as_bytes())
}
