//! Process-local financial admission from the ordinary live native owners.

use crate::anchor_sync::control::Reply;
use cec_abci::client_trust::{ClientClock, SystemClock};
use cec_ledger::Ledger;
use cec_store::{B06FinancialAuthority, CommittedHead, StoreError};
use std::{sync::Mutex, time::Instant};

#[derive(Clone, Copy)]
struct NativeCut {
    at: Instant,
    wall: cec_core::block_context::ConsensusTime,
    height: u64,
    state_hash: cec_core::Id,
    block_hash: cec_core::Id,
}

#[derive(Default)]
struct CurrentCut {
    cut: Option<NativeCut>,
    wall_floor: Option<cec_core::block_context::ConsensusTime>,
}

/// Only the runtime that owns the initialized Guard control session installs
/// this object. Its private cut comes from that session after the engine,
/// ABCI and durable writer have agreed on the same synchronized head.
pub(crate) struct FinancialAuthority {
    current: Mutex<CurrentCut>,
    follow_on_key: Option<cec_core::Id>,
}

impl FinancialAuthority {
    pub(crate) fn new(follow_on_key: Option<cec_core::Id>) -> Self {
        Self {
            current: Mutex::new(CurrentCut::default()),
            follow_on_key,
        }
    }

    pub(crate) fn observe(&self, synchronized: Option<(&CommittedHead, &Reply)>) -> bool {
        let Ok(mut current) = self.current.lock() else {
            return false;
        };
        let next = synchronized.and_then(|(head, guard)| {
            if head.height == 0
                || guard.usable_height() != Some(head.height)
                || guard.app_hash != hex::encode(head.state_hash)
                || guard.private_signing_height.is_none()
                || guard.signer_usable != Some(true)
                || guard.signer_reason.as_deref() != Some("USABLE")
            {
                return None;
            }
            if self.follow_on_key.is_some()
                && guard
                    .private_signing_height
                    .as_deref()?
                    .parse::<u64>()
                    .ok()?
                    < head.height.checked_sub(1)?
            {
                return None;
            }
            let wall = SystemClock.now().ok()?;
            if current.wall_floor.is_some_and(|prior| wall < prior) {
                return None;
            }
            Some(NativeCut {
                at: Instant::now(),
                wall,
                height: head.height,
                state_hash: head.state_hash,
                block_hash: cec_api::id(&guard.block_id_hash).ok()?,
            })
        });
        current.cut = next;
        if let Some(cut) = next {
            current.wall_floor = Some(cut.wall);
        }
        next.is_some()
    }
}

pub(crate) mod membership {
    use crate::{Node, error, runtime::Config};
    use cec_api::{Code, Result};
    use cec_core::{
        Id,
        certificate::Roster,
        handover::{Capacity, Transition},
        pndr_dpos_b10_a8_binding::FINANCIAL_SLOT,
    };
    use cec_ledger::{
        Ledger, descriptor::NetworkDescriptor, evidence_verifier::ReplayHistoryVerifier,
    };
    use cec_store::{CommittedHead, DurableWriter, EnrolledWriterAdmission};
    use libp2p::PeerId;
    use rustix::fs::{Mode, OFlags, open, openat};
    #[cfg(feature = "pndr-local-network-candidate")]
    use rustix::fs::{RenameFlags, renameat_with};
    #[cfg(feature = "pndr-local-network-candidate")]
    use serde_json::{Value, json};
    #[cfg(feature = "pndr-local-network-candidate")]
    use std::io::Write;
    use std::{
        fs::File,
        io::Read,
        os::unix::fs::{MetadataExt, PermissionsExt},
        path::{Path, PathBuf},
    };

    const SOURCE_DIR: &str = "financial-enrollment";
    const NATIVE_PREFIX: &str = "native-prefix.bin";
    const FINANCIAL_PREFIX: &str = "financial-prefix.bin";
    const TRANSITION: &str = "transition.bin";
    const CAPACITY: Capacity = Capacity::DposB03Local;

    pub(crate) struct Role {
        pub index: usize,
        pub financial_key: Id,
        pub native_key: Id,
        pub peer: PeerId,
        node_id: String,
    }

    impl Role {
        pub(crate) fn slot(&self) -> usize {
            self.index.min(FINANCIAL_SLOT)
        }
    }

    fn roles(descriptor: &NetworkDescriptor) -> Result<Vec<Role>> {
        #[cfg(feature = "pndr-local-network-candidate")]
        if descriptor.dpos_b10_live_membership_local() {
            let nodes = descriptor
                .local_pndr_authorization()
                .ok_or(Code::WrongProfile)?
                .manifest()["nodes"]
                .as_array()
                .ok_or(Code::WrongProfile)?;
            return nodes
                .iter()
                .enumerate()
                .map(|(index, node)| {
                    let text = |name: &str| node[name].as_str().ok_or(Code::WrongProfile);
                    Ok(Role {
                        index,
                        financial_key: cec_api::id(text("cec_public_key_hex")?)?,
                        native_key: cec_api::id(text("comet_public_key_hex")?)?,
                        peer: text("transport_peer_id")?
                            .parse()
                            .map_err(|_| Code::WrongProfile)?,
                        node_id: text("engine_node_id")?.to_owned(),
                    })
                })
                .collect();
        }
        let _ = descriptor;
        Err(Code::WrongProfile)
    }

    pub(crate) struct Selection {
        pub role: Role,
        pub root: PathBuf,
        entry_native_key: Id,
    }

    impl Selection {
        pub(crate) fn for_configuration(
            config: &Config,
            descriptor: &NetworkDescriptor,
        ) -> Result<Option<Self>> {
            if !descriptor.dpos_b10_live_membership_local() {
                return Ok(None);
            }
            let roles = roles(descriptor)?;
            let entry_native_key = roles
                .get(FINANCIAL_SLOT)
                .ok_or(Code::WrongProfile)?
                .native_key;
            let role = roles
                .into_iter()
                .find(|role| role.node_id == config.engine_node_id)
                .ok_or(Code::WrongNetwork)?;
            let root = config
                .pndr_local_authorization
                .as_deref()
                .and_then(Path::parent)
                .ok_or(Code::WrongProfile)?
                .to_owned();
            Ok(Some(Self {
                role,
                root,
                entry_native_key,
            }))
        }

        pub(crate) fn admission(
            &self,
            ledger: &Ledger,
            replay: &ReplayHistoryVerifier,
        ) -> Result<EnrolledWriterAdmission> {
            let directory = source_directory(&self.root)?;
            let read_only = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
            let transition = File::from(
                openat(&directory, TRANSITION, read_only, Mode::empty())
                    .map_err(|_| Code::RecoveryGuarded)?,
            );
            let metadata = transition.metadata().map_err(|_| Code::StorageFailure)?;
            if !metadata.is_file()
                || metadata.uid() != rustix::process::geteuid().as_raw()
                || metadata.permissions().mode() & 0o7777 != 0o400
                || metadata.nlink() != 1
                || metadata.len() > CAPACITY.max_transition_bytes() as u64
            {
                return Err(Code::RecoveryGuarded);
            }
            let mut raw = Vec::with_capacity(metadata.len() as usize);
            transition
                .take(CAPACITY.max_transition_bytes() as u64 + 1)
                .read_to_end(&mut raw)
                .map_err(|_| Code::StorageFailure)?;
            if raw.len() as u64 != metadata.len() {
                return Err(Code::RecoveryGuarded);
            }
            let transition =
                Transition::decode_with_capacity(&raw, CAPACITY).map_err(error::core)?;
            if transition
                .encode_with_capacity(CAPACITY)
                .map_err(error::core)?
                != raw
                || !valid_entrant(&transition, self.role.financial_key)
            {
                return Err(Code::WrongProfile);
            }
            let source = self.root.join(SOURCE_DIR);
            let admission = EnrolledWriterAdmission::verify_with_retained_history_files(
                ledger.clone(),
                &source.join(NATIVE_PREFIX),
                transition,
                self.role.financial_key,
                Some(&source.join(FINANCIAL_PREFIX)),
                Some(replay),
            )
            .map_err(error::store)?;
            admission
                .check_native_entry_role(self.entry_native_key, FINANCIAL_SLOT)
                .map_err(error::store)?;
            Ok(admission)
        }
    }

    fn valid_entrant(transition: &Transition, financial_key: Id) -> bool {
        let index = FINANCIAL_SLOT as u32;
        let old_slots = transition.old.members.len();
        (old_slots == FINANCIAL_SLOT
            || old_slots == FINANCIAL_SLOT + 1
                && transition.old.members.get(FINANCIAL_SLOT) == Some(&(financial_key, 0)))
            && transition.old.active_signers().count() == FINANCIAL_SLOT
            && transition.target.members.len() == FINANCIAL_SLOT + 1
            && transition.target.active_signers().count() == FINANCIAL_SLOT + 1
            && !transition.old.contains_signer(index)
            && transition.target.contains_signer(index)
            && transition
                .target
                .members
                .get(FINANCIAL_SLOT)
                .map(|(key, _)| *key)
                == Some(financial_key)
    }

    pub(crate) fn awaiting_entrant(
        writer: &DurableWriter,
        head: &CommittedHead,
        block_hash: Id,
    ) -> Result<bool> {
        let ledger = writer.snapshot().map_err(error::store)?;
        let block = ledger.block_context();
        if !ledger.descriptor().dpos_b10_live_membership_local()
            || ledger.height() != head.height
            || ledger.state_hash() != head.state_hash
            || block.height != head.height
            || block.engine_hash != Some(block_hash)
        {
            return Ok(false);
        }
        let profile_roles = roles(ledger.descriptor())?;
        let entrant = profile_roles
            .get(FINANCIAL_SLOT)
            .ok_or(Code::WrongProfile)?;
        let staking = ledger.staking().ok_or(Code::WrongProfile)?;
        let authority = |height| {
            staking
                .authority_at(height)
                .map_err(|e| error::ledger(cec_ledger::LedgerError::Staking(e)))
        };
        let previous = authority(head.height)?;
        let target = authority(head.height.checked_add(1).ok_or(Code::SafetyHalt)?)?;
        let total = target
            .iter()
            .map(|entry| u128::from(entry.power))
            .sum::<u128>();
        Ok(previous.len() == FINANCIAL_SLOT
            && target.len() == FINANCIAL_SLOT + 1
            && profile_roles[..FINANCIAL_SLOT].iter().all(|role| {
                previous
                    .iter()
                    .any(|entry| entry.consensus == role.native_key)
                    && target
                        .iter()
                        .any(|entry| entry.consensus == role.native_key)
            })
            && target.iter().any(|entry| {
                entry.consensus == entrant.native_key
                    && 3 * (total - u128::from(entry.power)) <= 2 * total
            }))
    }

    fn source_directory(root: &Path) -> Result<File> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::DIRECTORY;
        let root = open(root, flags, Mode::empty()).map_err(|_| Code::WrongProfile)?;
        let directory = File::from(
            openat(&root, SOURCE_DIR, flags, Mode::empty()).map_err(|_| Code::RecoveryGuarded)?,
        );
        let metadata = directory.metadata().map_err(|_| Code::StorageFailure)?;
        if metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.permissions().mode() & 0o7777 != 0o700
        {
            return Err(Code::RecoveryGuarded);
        }
        Ok(directory)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn export_enrollment(node: &Node, floor_height: u64) -> Result<Value> {
        let permit = node
            .descriptor
            .local_pndr_authorization()
            .ok_or(Code::WrongProfile)?;
        let manifest = permit.manifest();
        let root = Path::new(manifest["run_root"].as_str().ok_or(Code::WrongProfile)?);
        let roles = roles(&node.descriptor)?;
        let maximum_height = permit
            .retained_live()
            .ok_or(Code::WrongProfile)?
            .max_native_height()
            .unwrap_or(cec_core::dpos_s01_candidate::MAX_NATIVE_HEIGHT);
        if !roles
            .iter()
            .any(|role| role.index < FINANCIAL_SLOT && role.peer == node.own_peer)
            || floor_height == 0
            || floor_height >= maximum_height
        {
            return Err(Code::WrongProfile);
        }
        let entrant = roles.get(FINANCIAL_SLOT).ok_or(Code::WrongProfile)?;
        let head = node.writer.committed_head().map_err(error::store)?;
        if head.height != floor_height {
            return Err(Code::WrongEpoch);
        }
        let (transition, _) = node
            .writer
            .selected_financial_transition()
            .map_err(error::store)?;
        if transition.target.tag.effective_height.checked_sub(1) != Some(floor_height)
            || !valid_entrant(&transition, entrant.financial_key)
            || node.writer.committed_head().map_err(error::store)? != head
        {
            return Err(Code::WrongEpoch);
        }
        node.reservation_space()?;
        let directory = source_directory(root)?;
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| Code::Unavailable)?;
        let temporary = format!(".native-prefix-{}", hex::encode(random));
        let file = File::from(
            openat(
                &directory,
                temporary.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|_| Code::StorageFailure)?,
        );
        let write_error = |_| Code::StorageFailure;
        let mut output = std::io::BufWriter::new(file);
        output
            .write_all(cec_store::NATIVE_ADMISSION_STREAM_HEADER)
            .map_err(write_error)?;
        for height in 1..=floor_height {
            let checkpoint = node
                .writer
                .checkpoint_record(height)
                .map_err(error::store)?
                .ok_or(Code::RecoveryGuarded)?;
            let frame = checkpoint
                .encode_native_admission_frame()
                .map_err(error::store)?;
            output.write_all(&frame).map_err(write_error)?;
        }
        output.flush().map_err(write_error)?;
        let file = output.into_inner().map_err(|_| Code::StorageFailure)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o400))
            .map_err(write_error)?;
        file.sync_all().map_err(write_error)?;
        renameat_with(
            &directory,
            temporary.as_str(),
            &directory,
            NATIVE_PREFIX,
            RenameFlags::NOREPLACE,
        )
        .map_err(|_| Code::StorageFailure)?;
        directory.sync_all().map_err(write_error)?;
        Ok(json!({
            "floor_height": floor_height,
            "floor_state_hash_hex": hex::encode(head.state_hash),
            "transition_b64": cec_api::encode(&transition.encode_with_capacity(CAPACITY).map_err(error::core)?),
        }))
    }

    pub(crate) fn transport_routes(descriptor: &NetworkDescriptor) -> Result<Vec<(u32, PeerId)>> {
        if descriptor.dpos_b10_live_membership_local() {
            return Ok(roles(descriptor)?
                .into_iter()
                .map(|role| (role.slot() as u32, role.peer))
                .collect());
        }
        Ok(descriptor
            .members()
            .iter()
            .enumerate()
            .map(|(index, member)| (index as u32, member.transport_peer_id))
            .collect())
    }

    pub(crate) fn current_routes(node: &Node) -> Result<(Roster, Vec<(u32, PeerId)>)> {
        if !node.descriptor.dpos_b10_live_membership_local() {
            return Ok((node.current_roster()?, transport_routes(&node.descriptor)?));
        }
        let ledger = node.writer.snapshot().map_err(error::store)?;
        let height = ledger.height().checked_add(1).ok_or(Code::SafetyHalt)?;
        let roster = ledger.cec_roster_at(height).map_err(error::ledger)?;
        let mapping = ledger.financial_mapping_at(height).map_err(error::ledger)?;
        let current = ledger
            .staking()
            .ok_or(Code::SafetyHalt)?
            .authority_at(height)
            .map_err(|e| error::ledger(cec_ledger::LedgerError::Staking(e)))?;
        let roles = roles(&node.descriptor)?;
        let routes = current
            .into_iter()
            .map(|power| {
                let (index, (_, key)) = mapping
                    .iter()
                    .enumerate()
                    .find(|(_, (pool, _))| *pool == power.pool)
                    .ok_or(Code::SafetyHalt)?;
                let role = roles
                    .iter()
                    .find(|role| {
                        role.slot() == index
                            && role.financial_key == *key
                            && role.native_key == power.consensus
                    })
                    .ok_or(Code::WrongNetwork)?;
                if roster.power(index as u32) != power.power {
                    return Err(Code::SafetyHalt);
                }
                Ok((index as u32, role.peer))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((roster, routes))
    }
}

impl B06FinancialAuthority for FinancialAuthority {
    fn check(&self, ledger: &Ledger) -> Result<(), StoreError> {
        let descriptor = ledger.descriptor();
        if !descriptor.dpos_b10_retained_live_local() {
            return Err(StoreError::FastPathDisabled);
        }
        let cut = self
            .current
            .lock()
            .map_err(|_| StoreError::FastPathDisabled)?
            .cut
            .ok_or(StoreError::FastPathDisabled)?;
        let block = ledger.block_context();
        let wall = SystemClock
            .now()
            .map_err(|_| StoreError::FastPathDisabled)?;
        let time = block.time.ok_or(StoreError::FastPathDisabled)?;
        let maximum_block_age =
            3 * cec_core::pndr_dpos_b10_a7_binding::BLOCK_INTERVAL_MS as i64 / 1000;
        if cut.at.elapsed() > crate::service::FRESH_FOR
            || wall < cut.wall
            || wall < time
            || wall.seconds.saturating_sub(time.seconds) > maximum_block_age
            || ledger.height() != cut.height
            || block.height != cut.height
            || ledger.state_hash() != cut.state_hash
            || block.engine_hash != Some(cut.block_hash)
        {
            return Err(StoreError::FastPathDisabled);
        }
        if let Some(key) = self.follow_on_key {
            // The current block carries a genuine LastCommit for the preceding
            // native authority. The next authority must still include this
            // selected native identity before its financial effects can run.
            let staking = ledger.staking().ok_or(StoreError::FastPathDisabled)?;
            let previous = cut
                .height
                .checked_sub(1)
                .ok_or(StoreError::FastPathDisabled)?;
            let next = cut
                .height
                .checked_add(1)
                .ok_or(StoreError::FastPathDisabled)?;
            for height in [previous, next] {
                if !staking
                    .authority_at(height)
                    .map_err(cec_ledger::LedgerError::Staking)?
                    .iter()
                    .any(|power| power.consensus == key)
                {
                    return Err(StoreError::FastPathDisabled);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn a7_financial_cut_requires_an_exact_healthy_guard_observation() {
    let head = CommittedHead {
        height: 8,
        state_hash: [0x12; 32],
        root: [0x34; 32],
        tree_size: 2,
        history: [0x56; 32],
    };
    let mut guard = Reply {
        schema: String::new(),
        run_id: String::new(),
        cec_config_hash: String::new(),
        genesis_sha256: String::new(),
        node_id: String::new(),
        request_id: String::new(),
        session_nonce: String::new(),
        control_epoch: "1".into(),
        outcome: crate::anchor_sync::control::Outcome::Status,
        code: "OK".into(),
        native_height: "8".into(),
        private_signing_height: Some("8".into()),
        signing_history: None,
        signer_usable: Some(true),
        signer_reason: Some("USABLE".into()),
        block_id_hash: "78".repeat(32),
        app_hash: hex::encode(head.state_hash),
        block_sync: false,
        transition_pending: false,
    };
    let authority = FinancialAuthority::new(None);
    assert!(authority.observe(Some((&head, &guard))));
    guard.signer_usable = None;
    assert!(!authority.observe(Some((&head, &guard))));
    assert!(authority.current.lock().unwrap().cut.is_none());
    guard.signer_usable = Some(true);
    guard.app_hash = "ff".repeat(32);
    assert!(!authority.observe(Some((&head, &guard))));
    guard.app_hash = hex::encode(head.state_hash);
    guard.native_height = "7".into();
    assert!(!authority.observe(Some((&head, &guard))));
    guard.native_height = "8".into();
    assert!(authority.observe(Some((&head, &guard))));
    assert!(!authority.observe(None));
}
