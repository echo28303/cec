//! Cold sender archive selection from original enrollment and authenticated
//! service DATA. No current wallet, command, latest locator or writer is input.
use super::*;
use cec_core::pndr_publication::{Capacity, Committed, Intent, PUBLISH, Pair, Statement};
use std::collections::{BTreeMap, BTreeSet};

type Association = [u8; 140];
type CatalogObjects = [(Association, Vec<u8>)];

fn original_protected_archive_destination(destination: &Path) -> bool {
    if cec_core::pndr_swaps_s18_binding::for_restored(destination).is_some()
        || cec_core::pndr_dpos_s02_binding::run_for_restored(destination).is_some()
    {
        return true;
    }
    [
        cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_wallet_s09_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_wallet_s10_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_wallet_s05b_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_wallet_gui_s11_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_wallet_gui_s25_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_wallet_w06_s06_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::R3.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL.restored,
    ]
    .into_iter()
    .chain(cec_core::pndr_wallet_w06_s09_binding::ROUTES.map(|route| route.restored))
    .any(|root| destination == Path::new(root))
}

fn imported_guarded_archive_context(
    original: &Original,
    pair: &Pair,
    current: &Statement,
    codec: cec_abci::pndr_transport::ArchiveCodec,
) -> Result<()> {
    if !matches!(
        (pair.capacity, codec),
        (
            Capacity::DposI5LocalV1,
            cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1
        ) | (
            Capacity::S28LocalV1,
            cec_abci::pndr_transport::ArchiveCodec::S28LocalV1
        )
    ) || current.kind != PUBLISH
    {
        return Err(WalletError::RecoveryGuarded);
    }
    if pair.original != original.0
        || current.capacity != pair.capacity
        || current.pair != pair.identity().map_err(|_| WalletError::Network)?
    {
        return Err(WalletError::Network);
    }
    Ok(())
}

fn catalog_maps<'a>(
    pair: &Pair,
    providers: [&'a CatalogObjects; 2],
) -> Result<[BTreeMap<Association, &'a [u8]>; 2]> {
    let mut maps = [BTreeMap::new(), BTreeMap::new()];
    for domain in 0..2 {
        if providers[domain].is_empty() || providers[domain].len() > pair.capacity.max_members() {
            return Err(WalletError::Limit);
        }
        for (association, bytes) in providers[domain] {
            let length = u32::from_be_bytes(
                association[32..36]
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            ) as usize;
            if length == 0
                || length > pair.capacity.max_object()
                || bytes.len() != length
                || Sha256::digest(bytes).as_slice() != &association[36..68]
                || maps[domain]
                    .insert(*association, bytes.as_slice())
                    .is_some()
            {
                return Err(WalletError::Artifact);
            }
        }
    }
    Ok(maps)
}

fn complete_statement(
    pair: &Pair,
    intent: Intent,
    cipher: &[u8],
    maps: &[BTreeMap<Association, &[u8]>; 2],
) -> Result<Statement> {
    if intent.template().pair != pair.identity().map_err(|_| WalletError::Network)? {
        return Err(WalletError::Network);
    }
    let mut associations = [[0; 140]; 2];
    for domain in 0..2 {
        let mut matching = maps[domain].iter().filter(|(_, bytes)| **bytes == cipher);
        associations[domain] = *matching.next().ok_or(WalletError::Artifact)?.0;
        if matching.next().is_some() {
            return Err(WalletError::Artifact);
        }
    }
    let statement = intent
        .finish(associations)
        .map_err(|_| WalletError::Artifact)?;
    for domain in 0..2 {
        for member in &statement.closure[domain].members {
            maps[domain].get(member).ok_or(WalletError::Artifact)?;
        }
    }
    Ok(statement)
}

fn retained_by(current: &Statement, retained: &Statement) -> bool {
    (0..2).all(|domain| {
        retained.closure[domain]
            .members
            .iter()
            .all(|member| current.closure[domain].members.contains(member))
            && retained.closure[domain]
                .sets
                .iter()
                .all(|set| current.closure[domain].sets.contains(set))
    })
}

fn owner_controls<'a>(pair: &Pair, providers: [&'a CatalogObjects; 2]) -> Result<Vec<&'a [u8]>> {
    let tag: &[u8] = match pair.capacity {
        Capacity::S28LocalV1 | Capacity::DposI5LocalV1 => S28_CONTROL_TAG,
    };
    let mut seen = BTreeSet::new();
    let mut controls = Vec::new();
    for objects in providers {
        for (_, cipher) in objects {
            if cipher.starts_with(tag) && seen.insert(<Id>::from(Sha256::digest(cipher))) {
                controls.push(cipher.as_slice());
                if controls.len() > pair.capacity.max_transactions() {
                    return Err(WalletError::Limit);
                }
            }
        }
    }
    Ok(controls)
}

fn check_retained_journal(
    selected: &Statement,
    committed: &[&Statement],
    retained: &[Statement],
) -> Result<()> {
    let maximum = selected.capacity.max_transactions();
    if committed.len() > maximum || retained.len() > maximum {
        return Err(WalletError::Limit);
    }
    let mut bindings = BTreeMap::new();
    let mut parents = BTreeMap::new();
    for statement in std::iter::once(selected).chain(committed.iter().copied()) {
        if statement.pair != selected.pair || statement.capacity != selected.capacity {
            return Err(WalletError::Network);
        }
        let mut binding = statement.native.clone();
        binding.parent = [0; 32];
        if bindings
            .insert(binding.head, binding.clone())
            .is_some_and(|old| old != binding)
        {
            return Err(WalletError::JournalRollback);
        }
        if statement.kind == PUBLISH && statement.native.parent != statement.native.head {
            if parents
                .insert(statement.native.head, statement.native.parent)
                .is_some_and(|old| old != statement.native.parent)
            {
                return Err(WalletError::JournalRollback);
            }
        }
    }
    let mut ancestry = BTreeSet::new();
    let mut head = selected.native.head;
    while head != [0; 32] {
        if !ancestry.insert(head) || ancestry.len() > maximum {
            return Err(WalletError::JournalRollback);
        }
        head = *parents.get(&head).ok_or(WalletError::RecoveryGuarded)?;
    }
    for statement in retained {
        // Inclusion of ciphertext is not semantic adoption. Only an exact
        // authenticated committed transaction on the selected native ancestry
        // may be treated as completed historical state. Unknown candidates,
        // even same-head candidates, remain guarded for explicit reconciliation.
        if !retained_by(selected, statement)
            || !ancestry.contains(&statement.native.head)
            || (statement != selected && !committed.contains(&statement))
        {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    Ok(())
}

fn archive_objects(
    current: &Statement,
    retained: &Statement,
    maps: &[BTreeMap<Association, &[u8]>; 2],
    archive_codec: cec_abci::pndr_transport::ArchiveCodec,
) -> Result<Option<Vec<Vec<u8>>>> {
    // Admission is selected once by the owner configuration. Match the pinned
    // current reader without trying another codec.
    archive_reader_tag(current.capacity, archive_codec)?;
    let max_objects = 1 + usize::try_from(archive_codec.sealed_stream_limit())
        .map_err(|_| WalletError::Limit)?
        .div_ceil(archive_chunk_bytes(current.capacity));
    if retained.kind != PUBLISH || retained.native.head != current.native.head {
        return Ok(None);
    }
    // A same-head FENCE changes only the parent relation. All archive and
    // private/public selection bindings must still be identical.
    let mut binding = retained.native.clone();
    binding.parent = current.native.parent;
    if binding != current.native {
        return Err(WalletError::JournalRollback);
    }
    let mut groups = [Vec::new(), Vec::new()];
    for domain in 0..2 {
        let closure = &retained.closure[domain];
        let root = maps[domain]
            .get(&closure.root)
            .ok_or(WalletError::Artifact)?;
        // Ordinary delivery publications may name a delivery key as their
        // root. The native producer's publication names its owner capsule.
        if !root.starts_with(b"PNDRS12R") {
            return Ok(None);
        }
        if !root.starts_with(S28_CAPSULE_TAG) {
            return Err(WalletError::Artifact);
        }
        let start = closure
            .members
            .iter()
            .position(|a| *a == closure.root)
            .ok_or(WalletError::Artifact)?;
        // The exact native publication has capsule + chunks + its control.
        // Later delivery/control publications are not alternate archive lists.
        if closure.members.last() != Some(&retained.intents[domain]) {
            return Err(WalletError::Artifact);
        }
        for member in &closure.members[start..closure.members.len() - 1] {
            groups[domain].push(
                maps[domain]
                    .get(member)
                    .ok_or(WalletError::Artifact)?
                    .to_vec(),
            );
        }
    }
    if groups[0] != groups[1] || groups[0].len() < 2 || groups[0].len() > max_objects {
        return Err(WalletError::Artifact);
    }
    Ok(Some(std::mem::take(&mut groups[0])))
}

impl PinnedArchiveWorker {
    pub(crate) fn recover_discovered_sender_archive_for_codec(
        &self,
        original: &Original,
        backend: &Path,
        pair: &Pair,
        current: &Committed,
        committed_history: &[Committed],
        providers: [&CatalogObjects; 2],
        private_root: &Path,
        absent_quarantine: &Path,
        archive_codec: cec_abci::pndr_transport::ArchiveCodec,
    ) -> Result<GuardedJointRecovery> {
        self.recover_discovered_sender_archive_mode(
            original,
            backend,
            pair,
            current,
            committed_history,
            providers,
            private_root,
            absent_quarantine,
            false,
            false,
            archive_codec,
        )
    }

    /// Independent original-factor recovery into admitted destination custody.
    /// The original opening comes only from the authenticated recovered archive
    /// descriptor, checked against the selected signed native publication below.
    pub(crate) fn recover_original_protected_sender_archive(
        &self,
        original: &Original,
        backend: &Path,
        pair: &Pair,
        current: &Committed,
        committed_history: &[Committed],
        providers: [&CatalogObjects; 2],
        private_root: &Path,
        quarantine: &Path,
        resume_existing: bool,
        archive_codec: cec_abci::pndr_transport::ArchiveCodec,
    ) -> Result<GuardedJointRecovery> {
        let destination = self.archive_authority_root(private_root);
        if !original_protected_archive_destination(destination)
            || quarantine != destination.join("reconstruction/restored")
            || self.archive_authority_root(private_root) != destination
            || !self.protected
            || self.credential.is_none()
            || self.archive_identity.is_none()
            || self.import_verifier.is_none()
            || self.custody_marker.is_none()
            || pair.original != original.0
            || pair.capacity != Capacity::DposI5LocalV1
            || !matches!(
                archive_codec,
                cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        crate::protected_worker::require_tmpfs(private_root)?;
        self.recover_discovered_sender_archive_mode(
            original,
            backend,
            pair,
            current,
            committed_history,
            providers,
            private_root,
            quarantine,
            resume_existing,
            true,
            archive_codec,
        )
    }

    /// Import the exact original publication selected by an already verified
    /// device FENCE into its destination-owned quarantine.
    pub(crate) fn recover_shared_fenced_sender_archive(
        &self,
        original: &Original,
        backend: &Path,
        pair: &Pair,
        current: &Committed,
        committed_history: &[Committed],
        providers: [&CatalogObjects; 2],
        private_root: &Path,
        quarantine: &Path,
        resume_existing: bool,
        archive_codec: cec_abci::pndr_transport::ArchiveCodec,
    ) -> Result<GuardedJointRecovery> {
        let destination = quarantine
            .parent()
            .and_then(Path::parent)
            .ok_or(WalletError::Permissions)?;
        if !(cec_core::pndr_wallet_s08_binding::is_destination(destination)
            || cec_core::pndr_wallet_w06_s09_binding::is_shared_destination(destination))
            || quarantine != destination.join("reconstruction/restored")
            || self.archive_authority_root(private_root) != destination
            || !self.protected
            || self.credential.is_none()
            || self.archive_identity.is_none()
            || self.import_verifier.is_none()
            || self.custody_marker.is_none()
        {
            return Err(WalletError::Permissions);
        }
        crate::protected_worker::require_tmpfs(private_root)?;
        if current.statement().kind != cec_core::pndr_publication::FENCE
            || pair.original != original.0
            || pair.capacity != Capacity::DposI5LocalV1
            || !matches!(
                archive_codec,
                cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // The caller authenticated the exact device transition. The common
        // decoder selects the committed same-head PUBLISH's archive, including
        // when the direct predecessor is another FENCE.
        self.recover_discovered_sender_archive_mode(
            original,
            backend,
            pair,
            current,
            committed_history,
            providers,
            private_root,
            quarantine,
            resume_existing,
            true,
            archive_codec,
        )
    }

    /// Only the exact S06 guarded import may adopt an already committed direct
    /// FENCE successor. The generic imported path remains PUBLISH-only. Every
    /// actual provider control stays in the common decoder's journal audit.
    pub(crate) fn resume_s06_discovered_after_fence(
        &self,
        original: &Original,
        backend: &Path,
        pair: &Pair,
        current: &Committed,
        committed_history: &[Committed],
        providers: [&CatalogObjects; 2],
        private_root: &Path,
        quarantine: &Path,
        archive_codec: cec_abci::pndr_transport::ArchiveCodec,
    ) -> Result<GuardedJointRecovery> {
        let destination;
        if self.protected {
            destination = Path::new(cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT);
            if self.credential.is_none()
                || self.archive_identity.is_none()
                || self.import_verifier.is_none()
                || self.custody_marker.is_none()
                || pair.capacity != Capacity::DposI5LocalV1
                || quarantine != destination.join("reconstruction/restored")
                || !crate::pndr_owner_restore::protected_imported_guarded_resume(destination)?
            {
                return Err(WalletError::Permissions);
            }
            crate::protected_worker::require_tmpfs(private_root)?;
        } else {
            destination = private_root.parent().ok_or(WalletError::Permissions)?;
            if !crate::pndr_owner_restore::RecoveryProfile::from_destination(destination)?
                .is_dpos_s06()
                || private_root != destination.join("archive-work")
                || quarantine != destination.join("restored")
                || backend != destination.join("original-inputs/software-backend")
                || !crate::pndr_owner_restore::s06_imported_fence_resume(destination)?
            {
                return Err(WalletError::Permissions);
            }
        }
        let predecessor =
            crate::pndr_owner_restore::s06_fence_predecessor(pair, current, committed_history)?;
        imported_guarded_archive_context(original, pair, predecessor.statement(), archive_codec)?;
        self.recover_discovered_sender_archive_mode(
            original,
            backend,
            pair,
            current,
            committed_history,
            providers,
            private_root,
            quarantine,
            true,
            false,
            archive_codec,
        )
    }

    /// Resume only the unchanged original I5 archive into its existing guarded
    /// quarantine. Fixed retained fixture pins narrow this operation; normal
    /// owner/control/journal authentication and native binding checks remain
    /// mandatory in the shared decoder before its guarded reopen.
    pub(crate) fn resume_discovered_sender_archive_for_codec(
        &self,
        original: &Original,
        backend: &Path,
        pair: &Pair,
        current: &Committed,
        committed_history: &[Committed],
        providers: [&CatalogObjects; 2],
        private_root: &Path,
        quarantine: &Path,
        archive_codec: cec_abci::pndr_transport::ArchiveCodec,
    ) -> Result<GuardedJointRecovery> {
        imported_guarded_archive_context(original, pair, current.statement(), archive_codec)?;
        if self.protected {
            let destination = Path::new(cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT);
            if self.credential.is_none()
                || self.archive_identity.is_none()
                || pair.capacity != Capacity::DposI5LocalV1
                || quarantine != destination.join("reconstruction/restored")
                || !crate::pndr_owner_restore::protected_imported_guarded_resume(destination)?
            {
                return Err(WalletError::Permissions);
            }
            crate::protected_worker::require_tmpfs(private_root)?;
            // The supplied credential and original identity own the private
            // opening. Exact signed provider journal, original ciphertext and
            // selected DATA checks remain in the common decoder.
            return self.recover_discovered_sender_archive_mode(
                original,
                backend,
                pair,
                current,
                committed_history,
                providers,
                private_root,
                quarantine,
                true,
                false,
                archive_codec,
            );
        }
        if pair.capacity == Capacity::S28LocalV1 {
            let destination = Path::new(cec_core::pndr_nam_binding::RESTORED_OWNER_ROOT);
            if private_root != destination.join("archive-work")
                || quarantine != destination.join("restored")
                || backend != destination.join("original-inputs/software-backend")
                || !crate::pndr_owner_restore::nam_imported_guarded_resume(destination)?
            {
                return Err(WalletError::Permissions);
            }
            return self.recover_discovered_sender_archive_mode(
                original,
                backend,
                pair,
                current,
                committed_history,
                providers,
                private_root,
                quarantine,
                true,
                false,
                archive_codec,
            );
        }
        let recovery = [
            cec_core::pndr_p10_binding::RESTORED_OWNER_ROOT,
            cec_core::pndr_p11_binding::RESTORED_OWNER_ROOT,
            cec_core::pndr_nam_s12_binding::RESTORED_OWNER_ROOT,
            cec_core::pndr_nam_s12_binding::PREFLIGHT_RESTORED_OWNER_ROOT,
            cec_core::pndr_dpos_s06_binding::RESTORED_OWNER_ROOT,
            cec_core::pndr_dpos_s06_binding::PREFLIGHT_RESTORED_OWNER_ROOT,
        ]
        .into_iter()
        .chain(cec_core::pndr_swaps_s04_binding::RESTORED_ROOTS)
        .chain(cec_core::pndr_swaps_s05_binding::RESTORED_ROOTS)
        .chain(cec_core::pndr_swaps_s06_binding::RESTORED_ROOTS)
        .chain(cec_core::pndr_swaps_s08_binding::RESTORED_ROOTS)
        .chain(cec_core::pndr_swaps_s07_binding::RESTORED_ROOTS)
        .map(std::path::PathBuf::from)
        .chain(
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS
                .into_iter()
                .flat_map(|root| {
                    ["p", "q"].map(|role| Path::new(root).join("restored").join(role))
                }),
        )
        .find(|root| {
            private_root == root.join("archive-work") && quarantine == root.join("restored")
        });
        if let Some(recovery) = recovery.as_deref() {
            if backend != recovery.join("original-inputs/software-backend")
                || !match crate::pndr_owner_restore::RecoveryProfile::from_destination(recovery)? {
                    // The fresh protected profile is admitted only by the
                    // selected-custody branch above, never the file route.
                    crate::pndr_owner_restore::RecoveryProfile::DposB04
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS18
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS18R3
                    | crate::pndr_owner_restore::RecoveryProfile::DposB06
                    | crate::pndr_owner_restore::RecoveryProfile::DposS02(_)
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW04W05S01b
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW04W05S09
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW04W05S10
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S05b
                    | crate::pndr_owner_restore::RecoveryProfile::WalletGuiS11
                    | crate::pndr_owner_restore::RecoveryProfile::WalletGuiS25
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R2Primary
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R2Replacement
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R3
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R5Primary
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R4Primary
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R5Replacement
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R4Replacement
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R5Final
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R4Final
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S09Primary
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S09Replacement
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S09Final
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S09R2Primary
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S09R2Replacement
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06 => false,
                    crate::pndr_owner_restore::RecoveryProfile::ReserveP10 => {
                        crate::pndr_owner_restore::p10_imported_guarded_resume(recovery)?
                    }
                    crate::pndr_owner_restore::RecoveryProfile::ShareP11 => {
                        crate::pndr_owner_restore::p11_imported_guarded_resume(recovery)?
                    }
                    crate::pndr_owner_restore::RecoveryProfile::NamS12
                    | crate::pndr_owner_restore::RecoveryProfile::NamS12Preflight
                    | crate::pndr_owner_restore::RecoveryProfile::DposS06
                    | crate::pndr_owner_restore::RecoveryProfile::DposS06Preflight
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW03S07P
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW03S07Q
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW03S07R2P
                    | crate::pndr_owner_restore::RecoveryProfile::WalletW03S07R2Q
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS05
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS08
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS07
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS06
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04Preflight
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R2
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R3
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R4
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R5
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R6
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R7
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R8
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R9
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R10
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R11
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R12
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R13
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R14
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R15
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R16
                    | crate::pndr_owner_restore::RecoveryProfile::SwapsS04R17 => {
                        crate::pndr_owner_restore::recovery_imported_guarded_resume(recovery)?
                    }
                }
            {
                return Err(WalletError::Permissions);
            }
            // The fixed destination only selects a DATA continuation. Fresh
            // original-factor decryption, complete authenticated provider
            // journal selection and exact existing-quarantine equality remain
            // owned by the maintained common decoder below.
            return self.recover_discovered_sender_archive_mode(
                original,
                backend,
                pair,
                current,
                committed_history,
                providers,
                private_root,
                quarantine,
                true,
                false,
                archive_codec,
            );
        }
        let destination = Path::new(crate::pndr_owner_restore::I5_RESTORE_ROOT).join("recovery/r");
        if private_root != destination.join("archive-work")
            || quarantine != destination.join("restored")
        {
            return Err(WalletError::Permissions);
        }
        let retained =
            private_root.join(crate::pndr_owner_restore::IMPORTED_GUARDED_ARCHIVE_WORKER);
        let raw = Zeroizing::new(crate::secret_store::read_private(
            &retained.join("descriptor.recovered"),
            DESCRIPTOR_CAP,
        )?);
        let archive = retained.join("native.recovered");
        let digest = pndr_native::archive_digest(&archive)?;
        if raw.len() != 1531
            || hex::encode(Sha256::digest(raw.as_slice()))
                != "d14f6d2466cd5dd67d6844a5399f7622fbfd3ffdcf11648045798bb44be03707"
            || digest.1 != 941915
            || hex::encode(digest.0)
                != "59b23cd70ade9817f66c487c64518a490038df3987b9bd9698a111a676594a63"
        {
            return Err(WalletError::JournalRollback);
        }
        let descriptor = JointDescriptor::decode(&raw, original)?;
        let native = &current.statement().native;
        if Sha256::digest(&descriptor.selection.head).as_slice() != native.head
            || native.archive_digest != digest.0
            || native.archive_length != digest.1
            || descriptor.inspection.archive != digest.0
            || descriptor.archive_length != digest.1
        {
            return Err(WalletError::JournalRollback);
        }
        let mut recovered = self.recover_discovered_sender_archive_mode(
            original,
            backend,
            pair,
            current,
            committed_history,
            providers,
            private_root,
            quarantine,
            true,
            false,
            archive_codec,
        )?;
        descriptor.check_store(&mut recovered.store)?;
        if !equal_inspection(&recovered.inspection, &descriptor.inspection) {
            return Err(WalletError::JournalRollback);
        }
        Ok(recovered)
    }

    fn recover_discovered_sender_archive_mode(
        &self,
        original: &Original,
        backend: &Path,
        pair: &Pair,
        current: &Committed,
        committed_history: &[Committed],
        providers: [&CatalogObjects; 2],
        private_root: &Path,
        quarantine: &Path,
        resume_existing: bool,
        shared: bool,
        archive_codec: cec_abci::pndr_transport::ArchiveCodec,
    ) -> Result<GuardedJointRecovery> {
        macro_rules! archive_stage {
            ($stage:literal, $result:expr) => {
                $result.inspect_err(|error| {
                    // WalletError is a closed class; never emit object/path bytes.
                    eprintln!(
                        concat!("PNDR_SENDER_RESTORE stage=", $stage, " class={}"),
                        error
                    );
                })
            };
        }
        let selected = current.statement();
        if pair.original != original.0
            || selected.capacity != pair.capacity
            || selected.pair != pair.identity().map_err(|_| WalletError::Network)?
        {
            return archive_stage!("CONTEXT", Err(WalletError::Network));
        }
        archive_stage!("CODEC", archive_reader_tag(pair.capacity, archive_codec))?;
        archive_stage!(
            "LOCAL_AUTHORITY",
            self.verify_archive_authority(private_root, original, pair.capacity)
        )?;
        let maps = archive_stage!("CATALOG", catalog_maps(pair, providers))?;
        for domain in 0..2 {
            for member in &selected.closure[domain].members {
                archive_stage!(
                    "CLOSURE",
                    maps[domain].get(member).ok_or(WalletError::Artifact)
                )?;
            }
        }
        let mut retained = Vec::new();
        let controls = archive_stage!("CONTROLS", owner_controls(pair, providers))?;
        for cipher in controls {
            let plain = self.open_owner_record_for_capacity(
                original,
                backend,
                cipher,
                private_root,
                pair.capacity,
            )?;
            let intent = Intent::parse_for_capacity(&plain, pair.capacity)
                .map_err(|_| WalletError::Artifact)?;
            retained.push(complete_statement(pair, intent, cipher, &maps)?);
        }
        let committed = committed_history
            .iter()
            .map(Committed::statement)
            .collect::<Vec<_>>();
        archive_stage!(
            "JOURNAL",
            check_retained_journal(selected, &committed, &retained)
        )?;
        if !retained.contains(selected) {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut found = None;
        let mut publication = None;
        for statement in &retained {
            if let Some(objects) = archive_objects(selected, statement, &maps, archive_codec)? {
                if found.as_ref().is_some_and(|old| old != &objects) {
                    return Err(WalletError::JournalRollback);
                }
                found = Some(objects);
                publication = Some(statement.native.clone());
            }
        }
        let objects = found.ok_or(WalletError::RecoveryGuarded)?;
        let publication = publication.ok_or(WalletError::RecoveryGuarded)?;
        self.recover_sender_archive_bound_mode_for_codec(
            original,
            backend,
            &objects[0],
            &objects[1..],
            private_root,
            quarantine,
            Some(&publication),
            resume_existing,
            shared,
            pair.capacity,
            archive_codec,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_core::pndr_publication::{Closure, Domain, FENCE, NativeBinding};

    fn pair() -> Pair {
        Pair {
            capacity: Capacity::S28LocalV1,
            original: [7; 160],
            domains: [1u8, 2].map(|n| Domain {
                service: [n; 32],
                key: ed25519_dalek::SigningKey::from_bytes(&[n; 32])
                    .verifying_key()
                    .to_bytes(),
                enrollment: [n + 2; 32],
            }),
        }
    }
    fn association(n: u8, bytes: &[u8]) -> Association {
        let mut a = [n; 140];
        a[32..36].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
        a[36..68].copy_from_slice(&Sha256::digest(bytes));
        a
    }
    fn fixture() -> (Pair, Statement, [Vec<(Association, Vec<u8>)>; 2]) {
        fixture_for_capsule(0x28)
    }
    fn fixture_for_capsule(version: u8) -> (Pair, Statement, [Vec<(Association, Vec<u8>)>; 2]) {
        let mut pair = pair();
        if version == 0x28 {
            pair.capacity = Capacity::S28LocalV1;
        }
        let mut capsule = b"PNDRS12R".to_vec();
        capsule.push(version);
        capsule.extend(b"component-capsule");
        let objects = [
            capsule,
            vec![42; 64],
            [S28_CONTROL_TAG, b"component-control"].concat(),
        ];
        let providers = [0u8, 1].map(|domain| {
            objects
                .iter()
                .enumerate()
                .map(|(i, bytes)| (association(10 * domain + i as u8 + 1, bytes), bytes.clone()))
                .collect::<Vec<_>>()
        });
        let closure = [0usize, 1].map(|domain| Closure {
            root: providers[domain][0].0,
            members: providers[domain].iter().map(|(a, _)| *a).collect(),
            sets: vec![[domain as u8 + 1; 64]],
        });
        let statement = Statement {
            capacity: pair.capacity,
            pair: pair.identity().unwrap(),
            request: [5; 32],
            kind: PUBLISH,
            generation: 1,
            session: [6; 32],
            native: NativeBinding {
                parent: [0; 32],
                head: [9; 32],
                private_manifest: [10; 32],
                public_record: [11; 32],
                command: [12; 32],
                command_kind: 3,
                archive_digest: [13; 32],
                archive_length: 100,
            },
            intents: [providers[0][2].0, providers[1][2].0],
            closure,
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        (pair, statement, providers)
    }

    #[test]
    fn imported_guarded_archive_refuses_other_profile_owner_pair_or_fence() {
        use cec_abci::pndr_transport::ArchiveCodec;
        for route in cec_core::pndr_swaps_s18_binding::ROUTES {
            let s18 = Path::new(route.restored);
            assert!(original_protected_archive_destination(s18));
            assert!(original_protected_archive_destination(Path::new(
                cec_core::pndr_wallet_s09_binding::RESTORED_OWNER_ROOT
            )));
            for foreign in [
                s18.parent().unwrap().join("alice"),
                s18.join("child"),
                s18.parent().unwrap().join("./bob"),
                Path::new(route.root)
                    .with_file_name("r1")
                    .join("restored/bob"),
                Path::new(route.root)
                    .with_file_name("r4")
                    .join("restored/bob"),
                Path::new(route.root).join("w/bob"),
            ] {
                assert!(!original_protected_archive_destination(&foreign));
            }
        }
        let (mut pair, mut current, _) = fixture_for_capsule(0x28);
        pair.capacity = Capacity::DposI5LocalV1;
        current.capacity = pair.capacity;
        current.pair = pair.identity().unwrap();
        let original = Original(pair.original);
        let codec = ArchiveCodec::DposI5LocalV1;
        assert!(imported_guarded_archive_context(&original, &pair, &current, codec).is_ok());
        for codec in [ArchiveCodec::S28LocalV1] {
            assert!(matches!(
                imported_guarded_archive_context(&original, &pair, &current, codec),
                Err(WalletError::RecoveryGuarded)
            ));
        }
        let mut wrong_owner = original.0;
        wrong_owner[0] ^= 1;
        assert!(matches!(
            imported_guarded_archive_context(&Original(wrong_owner), &pair, &current, codec),
            Err(WalletError::Network)
        ));
        for change in [0, 1, 2] {
            let mut changed = current.clone();
            match change {
                0 => changed.capacity = Capacity::S28LocalV1,
                1 => changed.pair[0] ^= 1,
                _ => changed.kind = FENCE,
            }
            assert!(imported_guarded_archive_context(&original, &pair, &changed, codec).is_err());
        }
        pair.capacity = Capacity::S28LocalV1;
        assert!(matches!(
            imported_guarded_archive_context(&original, &pair, &current, codec),
            Err(WalletError::RecoveryGuarded)
        ));
    }

    #[test]
    fn s28_selects_actual_worker_tags_and_refuses_version_seven() {
        use cec_abci::pndr_transport::ArchiveCodec;
        let (pair, publication, providers) = fixture_for_capsule(0x28);
        let controls = owner_controls(&pair, [&providers[0], &providers[1]]).unwrap();
        assert_eq!(controls.len(), 1);
        assert!(controls[0].starts_with(b"PNDRS12V\x28"));
        let maps = catalog_maps(&pair, [&providers[0], &providers[1]]).unwrap();
        assert!(
            archive_objects(&publication, &publication, &maps, ArchiveCodec::S28LocalV1)
                .unwrap()
                .is_some()
        );
        let (mut pair, mut publication, providers) = fixture_for_capsule(7);
        pair.capacity = Capacity::S28LocalV1;
        publication.capacity = Capacity::S28LocalV1;
        let maps = catalog_maps(&pair, [&providers[0], &providers[1]]).unwrap();
        assert!(
            archive_objects(&publication, &publication, &maps, ArchiveCodec::S28LocalV1).is_err()
        );
    }

    // Framing/journal DATA only: these cases claim no native signature or proof validation.
    #[test]
    fn declared_capacity_retains_more_than_64_distinct_controls_and_deduplicates_both_domains() {
        let mut pair = pair();
        pair.capacity = Capacity::DposI5LocalV1;
        let maximum = pair.capacity.max_transactions();
        assert!(maximum > 64);
        let objects = (0..=maximum)
            .map(|index| {
                let cipher = [S28_CONTROL_TAG, &(index as u64).to_be_bytes()].concat();
                let mut association = [0; 140];
                association[..8].copy_from_slice(&(index as u64).to_be_bytes());
                association[32..36].copy_from_slice(&(cipher.len() as u32).to_be_bytes());
                association[36..68].copy_from_slice(&Sha256::digest(&cipher));
                (association, cipher)
            })
            .collect::<Vec<_>>();
        let admitted = &objects[..maximum];
        catalog_maps(&pair, [admitted, admitted]).unwrap();
        let controls = owner_controls(&pair, [admitted, admitted]).unwrap();
        assert_eq!(controls.len(), maximum);
        for (actual, (_, expected)) in controls.iter().zip(admitted) {
            assert_eq!(*actual, expected.as_slice());
        }
        assert!(matches!(
            owner_controls(&pair, [&objects, admitted]),
            Err(WalletError::Limit)
        ));
    }

    #[test]
    fn declared_capacity_admits_linked_retained_journal_beyond_64_and_refuses_overflow() {
        let (mut pair, mut template, _) = fixture();
        pair.capacity = Capacity::DposI5LocalV1;
        template.capacity = pair.capacity;
        template.pair = pair.identity().unwrap();
        let maximum = pair.capacity.max_transactions();
        assert!(maximum > 64);
        let mut history = Vec::new();
        let mut previous = [0; 32];
        for index in 1..=maximum {
            let mut statement = template.clone();
            statement.request[..8].copy_from_slice(&(index as u64).to_be_bytes());
            statement.native.head = [0; 32];
            statement.native.head[..8].copy_from_slice(&(index as u64).to_be_bytes());
            statement.native.parent = previous;
            previous = statement.native.head;
            let encoded = statement.encode().unwrap();
            history.push(Statement::parse_for_capacity(&encoded, pair.capacity).unwrap());
        }
        let selected = history.last().unwrap();
        let committed = history.iter().collect::<Vec<_>>();
        check_retained_journal(selected, &committed, &history).unwrap();
        let mut overflow = history.clone();
        overflow.push(selected.clone());
        assert!(matches!(
            check_retained_journal(selected, &committed, &overflow),
            Err(WalletError::Limit)
        ));
        let mut committed_overflow = committed.clone();
        committed_overflow.push(selected);
        assert!(matches!(
            check_retained_journal(selected, &committed_overflow, &history),
            Err(WalletError::Limit)
        ));
    }

    #[test]
    fn s19_second_domain_only_control_is_not_hidden() {
        let (pair, statement, mut providers) = fixture();
        let extra = [S28_CONTROL_TAG, b"second-domain-only"].concat();
        providers[1].push((association(40, &extra), extra.clone()));
        let controls = owner_controls(&pair, [&providers[0], &providers[1]]).unwrap();
        assert!(controls.len() == 2 && controls.contains(&extra.as_slice()));
        let maps = catalog_maps(&pair, [&providers[0], &providers[1]]).unwrap();
        assert!(matches!(
            complete_statement(&pair, statement.intent().unwrap(), &extra, &maps),
            Err(WalletError::Artifact)
        ));
    }

    #[test]
    fn s19_retained_ciphertext_does_not_adopt_unknown_candidate() {
        let (_, selected, _) = fixture();
        let mut unknown = selected.clone();
        unknown.request = [41; 32];
        unknown.native.head = [42; 32];
        assert!(retained_by(&selected, &unknown));
        assert!(matches!(
            check_retained_journal(&selected, &[], &[unknown.clone()]),
            Err(WalletError::RecoveryGuarded)
        ));
        // Even authentic commitment of a disjoint branch is not selected
        // ancestry. Adding a certificate cannot stand in for native adoption.
        assert!(matches!(
            check_retained_journal(&selected, &[&unknown], &[unknown.clone()]),
            Err(WalletError::RecoveryGuarded)
        ));
        unknown.native.head = selected.native.head;
        assert!(matches!(
            check_retained_journal(&selected, &[], &[unknown]),
            Err(WalletError::RecoveryGuarded)
        ));
    }

    #[test]
    fn s19_missing_archive_dependency_and_changed_bytes_refuse() {
        let (pair, statement, providers) = fixture();
        let mut missing = providers.clone();
        missing[1].remove(1);
        let maps = catalog_maps(&pair, [&missing[0], &missing[1]]).unwrap();
        assert!(matches!(
            complete_statement(
                &pair,
                statement.intent().unwrap(),
                &providers[0][2].1,
                &maps
            ),
            Err(WalletError::Artifact)
        ));
        let mut changed = providers.clone();
        changed[1][1].1[0] ^= 1;
        assert!(matches!(
            catalog_maps(&pair, [&changed[0], &changed[1]]),
            Err(WalletError::Artifact)
        ));
    }

    #[test]
    fn s19_same_head_fence_selects_exact_original_capsule_and_chunks() {
        let (pair, publication, providers) = fixture();
        let mut fence = publication.clone();
        fence.kind = FENCE;
        fence.native.parent = fence.native.head;
        let maps = catalog_maps(&pair, [&providers[0], &providers[1]]).unwrap();
        assert!(
            check_retained_journal(
                &fence,
                &[&publication],
                &[publication.clone(), fence.clone()]
            )
            .is_ok()
        );
        assert!(matches!(
            check_retained_journal(&fence, &[], &[fence.clone()]),
            Err(WalletError::RecoveryGuarded)
        ));
        let recovered = archive_objects(
            &fence,
            &publication,
            &maps,
            current_archive_codec(pair.capacity),
        )
        .unwrap()
        .unwrap();
        assert!(
            recovered
                == providers[0][..2]
                    .iter()
                    .map(|(_, b)| b.clone())
                    .collect::<Vec<_>>()
        );
        assert!(
            archive_objects(&fence, &fence, &maps, current_archive_codec(pair.capacity))
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn current_archive_reader_refuses_old_and_unknown_capsules() {
        use cec_abci::pndr_transport::ArchiveCodec;
        for version in [2, 3, 4, 5, 6, 7, 0x28, 0x29] {
            let (pair, publication, providers) = fixture_for_capsule(version);
            let maps = catalog_maps(&pair, [&providers[0], &providers[1]]).unwrap();
            let result =
                archive_objects(&publication, &publication, &maps, ArchiveCodec::S28LocalV1);
            if version == 0x28 {
                assert!(result.unwrap().is_some());
            } else {
                assert!(matches!(result, Err(WalletError::Artifact)));
            }
        }
        let (pair, mut publication, providers) = fixture_for_capsule(0x28);
        publication.capacity = Capacity::DposI5LocalV1;
        let maps = catalog_maps(&pair, [&providers[0], &providers[1]]).unwrap();
        assert!(
            archive_objects(&publication, &publication, &maps, ArchiveCodec::S28LocalV1).is_err()
        );
    }
}
