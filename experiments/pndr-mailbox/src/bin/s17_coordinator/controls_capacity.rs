//! Bounded S17 capacity controls through normal original funded service APIs.
//! Every profile is selected before provisioning. Negative provisioning never
//! changes an admitted profile; valid prior obligations remain independently
//! authenticated and readable. No result from this helper grants wallet release.
use super::*;
use pndr_mailbox::{metric, store::Limits};
use std::os::unix::fs::DirBuilderExt;

struct Profile {
    network: p::Id,
    namespace: p::Id,
    stage: p::Id,
    grants: Vec<p::Grant>,
    policy: a::Policy,
    permissions: Vec<a::PermissionFields>,
    discover: c::DiscoverFields,
    lane: j::LaneFields,
    limits: Limits,
}
impl Profile {
    fn new(network: p::Id, length: usize) -> Result<Self> {
        l::need(length > 1 && length <= 65536)?;
        let namespace = l::random()?;
        let stage = l::random()?;
        let mut policy = a::Policy::laboratory(l::random()?, l::random()?);
        // Strictly bounded subsets of the existing S17 funded maxima. The
        // completion-record/catalog formulas retain their original coupling.
        policy.prepaid = 16_000_000;
        policy.stage_objects = 2;
        policy.stage_bytes = (length as u64) * 2;
        policy.lifetime_reservations = 4;
        policy.protected_sets = 2;
        policy.protected_members = 2;
        policy.protected_bytes = (length as u64) * 2;
        policy.completion_records = 4;
        policy.completion_objects = 1;
        policy.completion_bytes = 1;
        let limits = Limits {
            objects: 8,
            bytes: (length as u64) * 4 + 1,
        };
        let grants = vec![
            p::Grant {
                namespace,
                id: stage,
                right: 1,
                max_object: length as u32,
                max_bytes: (length as u64) * 2,
                max_objects: 2,
                generation: 1,
            },
            p::Grant {
                namespace,
                id: l::random()?,
                right: 2,
                max_object: length as u32,
                max_bytes: limits.bytes,
                max_objects: limits.objects,
                generation: 1,
            },
        ];
        let mut permissions = [1, 2]
            .into_iter()
            .map(|right| {
                Ok(a::PermissionFields {
                    namespace,
                    grant: if right == 1 { stage } else { l::random()? },
                    account: policy.account,
                    policy: policy.id,
                    stage,
                    set_request: [0; 32],
                    generation: 1,
                    right,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        permissions.push(a::PermissionFields {
            namespace,
            grant: l::random()?,
            account: policy.account,
            policy: policy.id,
            stage,
            set_request: l::random()?,
            generation: 1,
            right: 3,
        });
        let discover = c::DiscoverFields::new(namespace, l::random()?, l::random()?, 1, 2)?;
        let lane = j::LaneFields {
            lane: l::random()?,
            config: l::random()?,
            writer_generation: 1,
            writer_session: l::random()?,
            writer_grant: l::random()?,
            read_grant: l::random()?,
            recovery_grant: l::random()?,
        };
        Ok(Self {
            network,
            namespace,
            stage,
            grants,
            policy,
            permissions,
            discover,
            lane,
            limits,
        })
    }
    fn provision(
        self,
        root: &Path,
        reserved: u64,
        metrics: Arc<Metrics>,
    ) -> Result<(a::FundedProvisioned, j::Enrollment, j::Credentials)> {
        Store::provision_journal_service(
            root,
            self.network,
            self.namespace,
            self.limits,
            self.grants,
            self.policy,
            self.permissions,
            self.discover,
            reserved,
            self.lane,
            None,
            metrics,
        )
    }
}
struct Funded {
    store: Store,
    metrics: Arc<Metrics>,
    stage: a::Permission,
    protect: a::Permission,
    read: p::Capability,
    enrollment: j::Enrollment,
    policy: a::Policy,
}
impl Funded {
    fn open(root: &Path, profile: Profile, clock: &Path) -> Result<Self> {
        let reserved = c::reserved_metadata(&profile.policy)?;
        let stage_id = profile.stage;
        let metrics = Arc::new(Metrics::default());
        let (funded, enrollment, _) = profile.provision(root, reserved, metrics.clone())?;
        let stage = funded
            .permissions
            .iter()
            .find(|p| p.fields().right == 1 && p.fields().grant == stage_id)
            .ok_or(Error::Invalid)?
            .clone();
        let protect = funded
            .permissions
            .iter()
            .find(|p| p.fields().right == 2 && p.fields().stage == stage_id)
            .ok_or(Error::Invalid)?
            .clone();
        let read = funded
            .legacy
            .capabilities
            .iter()
            .find(|p| p.grant().right == 2)
            .ok_or(Error::Invalid)?
            .clone();
        let policy = funded.policy;
        let store = Store::open_with_clock(
            root,
            metrics.clone(),
            Arc::new(l::LogicalClock(clock.to_owned())),
        )?;
        Ok(Self {
            store,
            metrics,
            stage,
            protect,
            read,
            enrollment,
            policy,
        })
    }
    fn call(
        &self,
        op: u8,
        permission: &a::Permission,
        query: p::Id,
        body: &[u8],
    ) -> Result<Vec<u8>> {
        let raw = a::request(op, permission, query, body)?;
        let header = a::Header10::parse(
            raw.len() - 4,
            &raw[4..4 + a::HEADER],
            &self.store.pin(),
            &self.metrics,
        )?;
        self.store.handle10(&header, &raw[4 + a::HEADER..])
    }
    fn reserve(&self, query: p::Id, bytes: &[u8]) -> Result<Vec<u8>> {
        self.call(
            1,
            &self.stage,
            query,
            &a::reserve_body(
                query,
                bytes.len() as u32,
                p::hash(bytes, &self.metrics),
                140,
            ),
        )
    }
    fn deposit(&self, bytes: &[u8]) -> Result<a::Association> {
        let query = l::random()?;
        let ticket = self.reserve(query, bytes)?;
        let expected = a::TicketFields {
            namespace: self.enrollment.namespace,
            account: self.policy.account,
            policy: self.policy.id,
            stage: self.stage.fields().grant,
            request: query,
            object: query,
            digest: p::hash(bytes, &self.metrics),
            generation: 1,
            length: bytes.len() as u32,
            admitted_at: 100,
            expires: 140,
        };
        let ticket = a::Ticket::verify(&ticket, &self.enrollment.pin, &expected, &self.metrics)?;
        let mut body = ticket.bytes().to_vec();
        body.extend(bytes);
        let raw = self.call(2, &self.stage, query, &body)?;
        let receipt = p::Receipt::verify(
            &raw,
            &self.enrollment.pin,
            &self.enrollment.namespace,
            &query,
            &self.metrics,
        )?;
        receipt.verify_bytes(bytes, &self.metrics)?;
        Ok(a::Association::from_receipt(&receipt))
    }
    fn protect(&self, member: &a::Association) -> Result<a::Protected> {
        let query = l::random()?;
        let members = vec![member.clone()];
        let units = a::set_units(&members)?;
        let expected = a::ProtectedFields {
            namespace: self.enrollment.namespace,
            account: self.policy.account,
            policy: self.policy.id,
            original_grant: self.protect.fields().grant,
            original_request: query,
            operation_grant: self.protect.fields().grant,
            operation_request: query,
            previous: [0; 32],
            generation: 1,
            admitted_at: 100,
            recorded_at: 100,
            until: 180,
            charge: a::cost(units, 100, 180)?,
            units,
            step: 0,
            members,
        };
        let raw = self.call(
            3,
            &self.protect,
            query,
            &a::protect_body(180, &expected.members)?,
        )?;
        a::Protected::verify(&raw, &self.enrollment.pin, &expected, &self.metrics)
    }
    fn readback(&self, member: &a::Association, bytes: &[u8]) -> Result<()> {
        let (receipt, actual) = self.store.get(&self.read, member.object)?;
        receipt.verify_bytes(bytes, &self.metrics)?;
        l::need(a::Association::from_receipt(&receipt) == *member && actual == bytes)
    }
    fn mutation_mark(&self) -> [u64; 4] {
        let m = self.metrics.snapshot_s12();
        [
            m[metric::SYNC_BATCH],
            m[metric::RESERVATION],
            m[metric::PROTECTED_SET],
            m[metric::PROTECTED_MEMBER],
        ]
    }
}
fn rejected_provision(root: &Path, profile: Profile, reserved: u64) -> Result<()> {
    let metrics = Arc::new(Metrics::default());
    let mark = metrics.snapshot_s12()[metric::SYNC_BATCH];
    l::need(matches!(
        profile.provision(root, reserved, metrics.clone()),
        Err(Error::Invalid)
    ))?;
    // Normal provisioning validates catalogue/completion capacity before seed,
    // config, or database publication. It may retain its private empty root.
    l::need(
        metrics.snapshot_s12()[metric::SYNC_BATCH] == mark
            && !root.join("seed").exists()
            && !root.join("config").exists()
            && !root.join("db").exists(),
    )
}

pub(super) fn run_capacity(root: &Path, network: p::Id, target: &[u8]) -> Result<Vec<u8>> {
    l::need(l::is_s17_path(root) && target.len() > 1 && target.len() <= 65536)?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(root)
        .map_err(|_| Error::StorageUnavailable)?;
    pndr_mailbox::private_root(root)?;
    let clock = root.join("clock");
    l::write(&clock, &100u64.to_be_bytes())?;
    let prior = [0xa5u8];

    // Admitted bytes: keep one genuine protected prior object, then the actual
    // candidate object's FIRST reserve exceeds the selected stage-byte profile.
    let mut byte_profile = Profile::new(network, target.len())?;
    byte_profile.policy.stage_bytes = 1;
    let byte_service = Funded::open(&root.join("bytes"), byte_profile, &clock)?;
    let prior_bytes = byte_service.deposit(&prior)?;
    let prior_receipt = byte_service.protect(&prior_bytes)?;
    let before = byte_service.mutation_mark();
    l::need(matches!(
        byte_service.reserve(l::random()?, target),
        Err(Error::Busy)
    ))?;
    l::need(before == byte_service.mutation_mark())?;
    byte_service.readback(&prior_bytes, &prior)?;
    prior_receipt.current_at(100)?;

    // Protected members: one accepted prior member fills the selected allowance.
    // Target staging succeeds normally; its first protection refuses atomically.
    let mut member_profile = Profile::new(network, target.len())?;
    member_profile.policy.protected_members = 1;
    let member_service = Funded::open(&root.join("members"), member_profile, &clock)?;
    let prior_member = member_service.deposit(&prior)?;
    let prior_member_receipt = member_service.protect(&prior_member)?;
    let target_member = member_service.deposit(target)?;
    let before = member_service.mutation_mark();
    l::need(matches!(
        member_service.protect(&target_member),
        Err(Error::Busy)
    ))?;
    l::need(before == member_service.mutation_mark())?;
    member_service.readback(&prior_member, &prior)?;
    member_service.readback(&target_member, target)?;
    prior_member_receipt.current_at(100)?;

    // Catalogue capacity is coupled to all admitted lifetime/completion bounds.
    // An otherwise bounded policy with inadequate reserved metadata is rejected
    // by normal provisioning, rather than admitted with an unauditable catalog.
    let catalog_profile = Profile::new(network, target.len())?;
    let required = c::reserved_metadata(&catalog_profile.policy)?;
    rejected_provision(
        &root.join("catalog-rejected"),
        catalog_profile,
        required - 1,
    )?;

    // Completion slots/bytes are reserved in addition to stage+protected data.
    // Keep the exact valid finite profile; supply insufficient backing resources.
    let mut object_profile = Profile::new(network, target.len())?;
    object_profile.limits.objects =
        (object_profile.policy.stage_objects + object_profile.policy.protected_members) as u32;
    let reserved = c::reserved_metadata(&object_profile.policy)?;
    rejected_provision(
        &root.join("completion-objects-rejected"),
        object_profile,
        reserved,
    )?;
    let mut bytes_profile = Profile::new(network, target.len())?;
    bytes_profile.limits.bytes =
        bytes_profile.policy.stage_bytes + bytes_profile.policy.protected_bytes;
    let reserved = c::reserved_metadata(&bytes_profile.policy)?;
    rejected_provision(
        &root.join("completion-bytes-rejected"),
        bytes_profile,
        reserved,
    )?;

    // A sufficient bounded profile accepts the same exact target bytes through
    // normal reserve/deposit/protect and authentic full readback.
    let positive = Funded::open(
        &root.join("sufficient"),
        Profile::new(network, target.len())?,
        &clock,
    )?;
    let positive_prior = positive.deposit(&prior)?;
    positive.protect(&positive_prior)?;
    let positive_target = positive.deposit(target)?;
    positive.protect(&positive_target)?;
    positive.readback(&positive_prior, &prior)?;
    positive.readback(&positive_target, target)?;
    // All original negative-profile obligations remain intact after every case.
    byte_service.readback(&prior_bytes, &prior)?;
    member_service.readback(&prior_member, &prior)?;
    member_service.readback(&target_member, target)?;
    let mut out = b"PNDRS17CAP\x01".to_vec();
    out.extend([1u8; 5]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires a fresh private S17 component parent"]
    fn actual_capacity_facets_preserve_prior_obligations() -> Result<()> {
        let parent =
            PathBuf::from(std::env::var_os("CEC_PNDR_S17_PRIVATE_DIR").ok_or(Error::Invalid)?);
        l::need(l::is_s17_path(&parent))?;
        pndr_mailbox::private_root(&parent)?;
        // Public synthetic packet for the isolated provider component check.
        // The integrated op28 caller instead supplies its actual retained frame.
        let response = run_capacity(&parent.join("capacity-facets"), [19; 32], &[23; 1875])?;
        let mut expected = b"PNDRS17CAP\x01".to_vec();
        expected.extend([1u8; 5]);
        l::need(response == expected)
    }
}
