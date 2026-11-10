//! Same-owner service handoff of an already authenticated local wallet/view.
//! Original-kit recovery and its declared history source are not involved.
use crate::{
    Result, WalletError,
    pndr_owner_restore::{self as restore, directory, read, retain_exact, write},
    pndr_owner_services::PndrOwnerServices,
    pndr_send_protection as protection,
    wallet_store::WalletStore,
    wallet_v2::WalletV2,
};
use cec_abci::{
    incremental::VerifiedIncremental,
    joint_head::{Context, OpenedJointHead},
};
use cec_core::pndr_publication::{Committed, FENCE, NativeBinding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

pub(crate) const INCOMPLETE_MARKER: &str = "pndr-owner-handoff-incomplete";
const GUARD: &[u8] = b"CEC-OWNER-HANDOFF-INCOMPLETE-v1\n";
type Id = [u8; 32];
fn hash(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
fn checked<T>(value: std::result::Result<T, impl Sized>) -> Result<T> {
    value.map_err(|_| WalletError::RecoveryGuarded)
}
fn require(value: bool) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn now_before(deadline: Instant) -> Result<()> {
    require(Instant::now() < deadline)
}
fn json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| WalletError::Artifact)
}
fn saved<T: for<'a> Deserialize<'a>>(path: &Path) -> Result<T> {
    serde_json::from_slice(&read(path, 16_384)?).map_err(|_| WalletError::Artifact)
}

/// Private synchronization DATA only; it cannot create a writer or replay view.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerHandoffInfo {
    schema: String,
    pub(crate) selection: Id,
    pub(crate) public_record: Id,
    pub(crate) verified_height: u64,
    pub(crate) private_generation: u64,
    context: Context,
    wallet: Id,
    keyring: PathBuf,
    indexed: PathBuf,
    public_pages: PathBuf,
    writer_context: PathBuf,
    original_bootstrap: Id,
    prior_writer: Vec<u8>,
    prior_marker: Id,
    prior_arrangement: Id,
    prior_arrangement_generation: u64,
    prior_pair: Id,
    native: Vec<u8>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Target {
    schema: String,
    source: Id,
    arrangement: Id,
    generation: u64,
    pair: Id,
    proof: Id,
    fence_body: Vec<u8>,
}

pub(crate) struct OwnerHandoff {
    wallet: WalletV2,
    view: VerifiedIncremental,
    services: Arc<PndrOwnerServices>,
    info: OwnerHandoffInfo,
    work: PathBuf,
    deadline: Instant,
}
pub(crate) struct OwnerHandoffResult {
    pub(crate) wallet: WalletV2,
    pub(crate) view: VerifiedIncremental,
    pub(crate) writer_context: PathBuf,
    pub(crate) writer_generation: u64,
}

impl OwnerHandoff {
    /// Consume the real writer and already verified view BEFORE switching its
    /// service pair. No serialized height/hash is an alternate constructor.
    pub(crate) fn begin(
        mut wallet: WalletV2,
        mut view: VerifiedIncremental,
        services: Arc<PndrOwnerServices>,
        work: PathBuf,
        deadline: Instant,
    ) -> Result<Self> {
        crate::secret_store::refuse_managed(wallet.store.joint_head()?.keyring_directory())?;
        crate::secret_store::refuse_managed(&work)?;

        now_before(deadline)?;
        wallet.refresh_view(&mut view)?;
        wallet.store.check_native_writable()?;
        let (status, _, _) = wallet.runtime_status()?;
        require(!status.seed_only_guard && !status.contradiction_guard)?;
        let head = wallet.store.joint_head()?;
        checked(head.check_successor_handoff_source())?;
        let keyring = head.keyring_directory().to_path_buf();
        completed_restore(&keyring)?;
        require(work.parent() == Some(keyring.as_path()))?;
        require(!work.exists() && !keyring.join(INCOMPLETE_MARKER).exists())?;
        let selected = services.selection()?.ok_or(WalletError::RecoveryGuarded)?;
        require(selected.anchor.arrangement_generation() > 0)?;
        let (authority, current) = services.checked_retained_publication(view.selection_hash())?;
        require(current.kind == cec_core::pndr_publication::PUBLISH)?;
        let prior_writer = read(&services.config.writer_context, 40)?.to_vec();
        require(
            prior_writer.len() == 40
                && prior_writer[..8] == authority.generation().to_be_bytes()
                && prior_writer[8..] == authority.session(),
        )?;
        let info = OwnerHandoffInfo {
            schema: "cec-pndr-owned-handoff-source-v1".into(),
            selection: checked(head.selection_hash())?,
            public_record: checked(head.public_record_hash())?,
            verified_height: view.height(),
            private_generation: wallet.store.generation(),
            context: head.expected_context().clone(),
            wallet: checked(head.wallet_identity())?,
            keyring: keyring.clone(),
            indexed: head
                .objects_directory()
                .parent()
                .ok_or(WalletError::Permissions)?
                .to_path_buf(),
            public_pages: services.config.public_pages.clone(),
            writer_context: services.config.writer_context.clone(),
            original_bootstrap: bootstrap_hash(&services)?,
            prior_writer,
            prior_marker: checked(authority.owned_marker_digest(&keyring))?,
            prior_arrangement: selected.anchor.arrangement_identity(),
            prior_arrangement_generation: selected.anchor.arrangement_generation(),
            prior_pair: checked(selected.anchor.pair().identity())?,
            native: current.native.encode().to_vec(),
        };
        require(
            info.selection == view.selection_hash()
                && info.public_record == view.public_record_hash()
                && current.native.head == info.selection
                && current.native.public_record == info.public_record,
        )?;
        source_context(&info, &services)?;
        directory(&work)?;
        write(&work.join("source.json"), &json(&info)?)?;
        retain_exact(&keyring.join(INCOMPLETE_MARKER), GUARD)?;
        Ok(Self {
            wallet,
            view,
            services,
            info,
            work,
            deadline,
        })
    }
    pub(crate) fn info(&self) -> &OwnerHandoffInfo {
        &self.info
    }
    pub(crate) fn work(&self) -> &Path {
        &self.work
    }
    /// Reacquire an interrupted preparation while the original selected
    /// endpoint still exists. The saved intent is retained, not recaptured.
    pub(crate) fn resume_hold(
        services: Arc<PndrOwnerServices>,
        work: PathBuf,
        deadline: Instant,
    ) -> Result<Self> {
        now_before(deadline)?;
        let info: OwnerHandoffInfo = saved(&work.join("source.json"))?;
        source_paths(&info, &work, &services)?;
        require(
            read(&info.keyring.join(INCOMPLETE_MARKER), GUARD.len())?.as_slice() == GUARD
                && ["target.json", "fence", "complete.json"]
                    .iter()
                    .all(|name| !work.join(name).exists())
                && read(&info.writer_context, 40)?.as_slice() == info.prior_writer,
        )?;
        let selected = services.selection()?.ok_or(WalletError::RecoveryGuarded)?;
        require(
            selected.anchor.arrangement_generation() == info.prior_arrangement_generation
                && selected.anchor.arrangement_identity() == info.prior_arrangement
                && checked(selected.anchor.pair().identity())? == info.prior_pair,
        )?;
        let (authority, current) = services.checked_retained_publication(info.selection)?;
        require(
            current.kind == cec_core::pndr_publication::PUBLISH
                && current.native.encode().as_slice() == info.native
                && checked(authority.owned_marker_digest(&info.keyring))? == info.prior_marker,
        )?;
        let head = checked(OpenedJointHead::open_publication(
            &info.keyring,
            &info.indexed.join("objects"),
            info.context.clone(),
            info.wallet,
            authority,
        ))?;
        checked(head.check_successor_handoff_source())?;
        let store = WalletStore::open_joint(&info.indexed, head)?;
        let view = checked(VerifiedIncremental::restore(
            &services.genesis,
            store.joint_head()?,
            &info.public_pages,
        ))?;
        require(
            view.selection_hash() == info.selection
                && view.public_record_hash() == info.public_record
                && view.height() == info.verified_height
                && store.generation() == info.private_generation,
        )?;
        now_before(deadline)?;
        Ok(Self {
            wallet: WalletV2::from_store(store),
            view,
            services,
            info,
            work,
            deadline,
        })
    }
    pub(crate) fn complete(self) -> Result<OwnerHandoffResult> {
        let Self {
            wallet,
            view,
            services,
            info,
            work,
            deadline,
        } = self;
        // Keep both genuine owner objects alive until the target/FENCE phase
        // begins. Their only replacement is the same owned local head/pages.
        finish(services, work, info, deadline, Some((wallet, view)))
    }
    /// Exact continuation of this persisted intent. It never imports an
    /// original archive, downloads history, or accepts a controller replay.
    pub(crate) fn resume(
        services: Arc<PndrOwnerServices>,
        work: PathBuf,
        deadline: Instant,
    ) -> Result<OwnerHandoffResult> {
        let info = saved(&work.join("source.json"))?;
        finish(services, work, info, deadline, None)
    }
}

fn bootstrap_hash(services: &PndrOwnerServices) -> Result<Id> {
    let path = services
        .config
        .replacement_bootstrap
        .as_ref()
        .ok_or(WalletError::RecoveryGuarded)?;
    Ok(hash(&read(
        path,
        crate::pndr_owner_replacement::MAX_BOOTSTRAP,
    )?))
}
fn source_paths(info: &OwnerHandoffInfo, work: &Path, services: &PndrOwnerServices) -> Result<()> {
    crate::pndr_owner_setup::private_directory(work)?;
    completed_restore(&info.keyring)?;
    require(
        info.schema == "cec-pndr-owned-handoff-source-v1"
            && info.prior_arrangement_generation > 0
            && info.verified_height > 0
            && info.private_generation > 0
            && work.parent() == Some(info.keyring.as_path())
            && info.public_pages == services.config.public_pages
            && info.writer_context == services.config.writer_context
            && info.original_bootstrap == bootstrap_hash(services)?
            && info.prior_writer.len() == 40,
    )?;
    source_context(info, services)?;
    let native = checked(NativeBinding::parse(&info.native))?;
    require(native.head == info.selection && native.public_record == info.public_record)?;
    require(hash(&read(&info.keyring.join("current-head"), 131_072)?) == info.selection)?;
    require(saved::<OwnerHandoffInfo>(&work.join("source.json"))? == *info)?;
    Ok(())
}
fn completed_restore(keyring: &Path) -> Result<()> {
    match fs::symlink_metadata(keyring.join(crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(WalletError::RecoveryGuarded),
    }
}
fn source_context(info: &OwnerHandoffInfo, services: &PndrOwnerServices) -> Result<()> {
    let context = services.genesis.ledger().context();
    require(
        info.context.network == context.network
            && info.context.config == context.config
            && info.context.profile == context.profile
            && info.context.genesis == services.genesis.ledger().genesis_hash(),
    )
}
fn target(
    info: &OwnerHandoffInfo,
    selected: &crate::pndr_owner_replacement::SelectedArrangement,
) -> Result<Target> {
    let anchor = &selected.anchor;
    let native = checked(NativeBinding::parse(&info.native))?;
    let generation = u64::from_be_bytes(
        info.prior_writer[..8]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    require(
        native.head == info.selection
            && native.public_record == info.public_record
            && anchor.arrangement_generation()
                == info
                    .prior_arrangement_generation
                    .checked_add(1)
                    .ok_or(WalletError::Limit)?
            && anchor
                .contains_arrangement(info.prior_arrangement, info.prior_arrangement_generation)
            && (0..2).all(|domain| {
                anchor.covers_position(
                    info.prior_arrangement,
                    info.prior_arrangement_generation,
                    domain,
                    0,
                    info.prior_pair,
                )
            })
            && anchor.native_binding() == &native
            && anchor.writer_generation() == generation
            && anchor.session().as_slice() == &info.prior_writer[8..],
    )?;
    let mut body = anchor.native_binding().encode().to_vec();
    body.extend(anchor.arrangement_identity());
    body.extend(anchor.writer_generation().to_be_bytes());
    body.extend(anchor.session());
    body.extend(anchor.publication());
    Ok(Target {
        schema: "cec-pndr-owned-handoff-target-v1".into(),
        source: hash(&json(info)?),
        arrangement: anchor.arrangement_identity(),
        generation: anchor.arrangement_generation(),
        pair: checked(anchor.pair().identity())?,
        proof: hash(&selected.proof),
        fence_body: body,
    })
}
fn fence_matches(info: &OwnerHandoffInfo, fence: &Committed) -> Result<()> {
    let before = checked(NativeBinding::parse(&info.native))?;
    let after = fence.statement();
    let mut native = before;
    native.parent = native.head;
    let generation = u64::from_be_bytes(
        info.prior_writer[..8]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    require(
        after.kind == FENCE
            && after.native == native
            && after.generation == generation
            && after.session.as_slice() == &info.prior_writer[8..],
    )
}

fn finish(
    services: Arc<PndrOwnerServices>,
    work: PathBuf,
    info: OwnerHandoffInfo,
    deadline: Instant,
    owned: Option<(WalletV2, VerifiedIncremental)>,
) -> Result<OwnerHandoffResult> {
    for path in [
        &info.keyring,
        &info.indexed,
        &info.public_pages,
        &info.writer_context,
        &work,
    ] {
        crate::secret_store::refuse_managed(path)?;
    }

    now_before(deadline)?;
    // A crash resume owns the same native writer lock before inspecting or
    // reconciling any effect. The normal entry already owns it in `wallet`.
    let cold_lock = if owned.is_none() {
        crate::pndr_owner_setup::private_directory(&info.keyring)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(info.keyring.join("writer.lock"))
            .map_err(|_| WalletError::Permissions)?;
        let metadata = lock.metadata().map_err(|_| WalletError::Io)?;
        require(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o777 == 0o600
                && metadata.nlink() == 1,
        )?;
        lock.try_lock().map_err(|_| WalletError::Busy)?;
        Some(lock)
    } else {
        None
    };
    source_paths(&info, &work, &services)?;
    let guard = info.keyring.join(INCOMPLETE_MARKER);
    let guarded = match fs::symlink_metadata(&guard) {
        Ok(_) => {
            require(read(&guard, GUARD.len())?.as_slice() == GUARD)?;
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            require(work.join("complete.json").is_file() && work.join("fence").is_file())?;
            false
        }
        Err(_) => return Err(WalletError::Permissions),
    };
    let selected = services.selection()?.ok_or(WalletError::RecoveryGuarded)?;
    let target = target(&info, &selected)?;
    retain_exact(&work.join("target.json"), &json(&target)?)?;
    now_before(deadline)?;
    let endpoint = services.config.endpoint_root.join("c.sock");
    let fence_path = work.join("fence");
    let raw = if fence_path.exists() {
        read(&fence_path, selected.anchor.pair().capacity.max_body())?.to_vec()
    } else {
        require(guarded)?;
        // Exact request replay is the provider's durable FENCE reconciliation,
        // never permission to choose another session or roll back a decision.
        let raw = checked(protection::coordinator_request_for_capacity(
            &endpoint,
            41,
            &target.fence_body,
            selected.anchor.pair().capacity,
        ))?;
        let fence = restore::committed(&raw, selected.anchor.pair())?;
        fence_matches(&info, &fence)?;
        retain_exact(&fence_path, &raw)?;
        raw
    };
    let fence = restore::committed(&raw, selected.anchor.pair())?;
    fence_matches(&info, &fence)?;
    let (generation, session) = restore::epoch(&fence)?;
    let mut epoch = generation.to_be_bytes().to_vec();
    epoch.extend(session);
    let completion = json(&(
        hash(&json(&info)?),
        hash(&json(&target)?),
        hash(&raw),
        hash(&epoch),
    ))?;
    if !guarded {
        require(
            read(&work.join("complete.json"), 16_384)?.as_slice() == completion
                && read(&work.join("writer-context"), 40)?.as_slice() == epoch,
        )?;
    }
    now_before(deadline)?;
    let verifier = crate::pndr_owner_services::handoff_verifier_workspace(&work)?;
    let authority = restore::publication_authority(
        &endpoint,
        services.config.archive_codec,
        &services.config.archive_verifier,
        selected.anchor.pair().clone(),
        &fence,
        &verifier,
        Some(selected.anchor),
    )?;
    checked(authority.check_owned_predecessor(&info.keyring))?;
    if authority.check_retained_epoch(&info.keyring).is_err() {
        require(checked(authority.owned_marker_digest(&info.keyring))? == info.prior_marker)?;
    }
    if let Some((wallet, view)) = owned {
        require(
            view.selection_hash() == info.selection
                && view.public_record_hash() == info.public_record
                && view.height() == info.verified_height
                && wallet.store.generation() == info.private_generation,
        )?;
        drop(view);
        drop(wallet);
    }
    drop(cold_lock);
    let head = checked(OpenedJointHead::open_successor_publication(
        &info.keyring,
        &info.indexed.join("objects"),
        info.context.clone(),
        info.wallet,
        authority.clone(),
        info.selection,
    ))?;
    let store = WalletStore::open_joint(&info.indexed, head)?;
    let view = checked(VerifiedIncremental::restore(
        &services.genesis,
        store.joint_head()?,
        &info.public_pages,
    ))?;
    require(
        view.selection_hash() == info.selection
            && view.public_record_hash() == info.public_record
            && view.height() == info.verified_height
            && store.generation() == info.private_generation,
    )?;
    require(authority.generation() == generation && authority.session() == session)?;
    now_before(deadline)?;
    let writer_context = commit_context(
        &work,
        &guard,
        &info.writer_context,
        &info.prior_writer,
        &epoch,
        &completion,
    )?;
    Ok(OwnerHandoffResult {
        wallet: WalletV2::from_store(store),
        view,
        writer_context,
        writer_generation: authority.generation(),
    })
}
fn commit_context(
    work: &Path,
    guard: &Path,
    prior: &Path,
    prior_bytes: &[u8],
    epoch: &[u8],
    completion: &[u8],
) -> Result<PathBuf> {
    match fs::symlink_metadata(guard) {
        Ok(_) => require(read(guard, GUARD.len())?.as_slice() == GUARD)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => require(
            read(&work.join("complete.json"), 16_384)?.as_slice() == completion
                && read(&work.join("writer-context"), 40)?.as_slice() == epoch,
        )?,
        Err(_) => return Err(WalletError::Permissions),
    }
    require(read(prior, 40)?.as_slice() == prior_bytes)?;
    // Keep the previous context immutable. The ordinary config producer pins
    // this new checked file only after the handoff has completed durably.
    let writer_context = work.join("writer-context");
    retain_exact(&writer_context, &epoch)?;
    require(read(&writer_context, 40)?.as_slice() == epoch)?;
    retain_exact(&work.join("complete.json"), completion)?;
    match fs::remove_file(guard) {
        Ok(()) => sync_parent(guard)?,
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound && work.join("complete.json").is_file() =>
        {
            ()
        }
        Err(_) => return Err(WalletError::Io),
    }
    Ok(writer_context)
}
fn sync_parent(path: &Path) -> Result<()> {
    File::open(path.parent().ok_or(WalletError::Permissions)?)
        .and_then(|file| file.sync_all())
        .map_err(|_| WalletError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::DirBuilderExt,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn context_commit_preserves_prior_and_resumes_exact_durable_steps() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "pndr-handoff-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| WalletError::Io)?;
        let prior_bytes = [2; 40];
        let epoch = [3; 40];
        let completion = b"checked-completion";
        for stage in 0..3 {
            let case = root.join(format!("durable-{stage}"));
            directory(&case)?;
            let work = case.join("work");
            directory(&work)?;
            let prior = case.join("prior");
            write(&prior, &prior_bytes)?;
            let guard = case.join(INCOMPLETE_MARKER);
            write(&guard, GUARD)?;
            // Retain exact durable boundaries, not a power-loss claim.
            if stage >= 1 {
                write(&work.join("writer-context"), &epoch)?;
            }
            if stage >= 2 {
                write(&work.join("complete.json"), completion)?;
            }
            let produced = commit_context(&work, &guard, &prior, &prior_bytes, &epoch, completion)?;
            require(
                !guard.exists()
                    && read(&prior, 40)?.as_slice() == prior_bytes
                    && read(&produced, 40)?.as_slice() == epoch,
            )?;
            require(
                commit_context(&work, &guard, &prior, &prior_bytes, &epoch, completion)?
                    == produced,
            )?;
        }
        for conflict in ["context", "completion", "guard", "prior"] {
            let case = root.join(conflict);
            directory(&case)?;
            let work = case.join("work");
            directory(&work)?;
            let prior = case.join("prior");
            write(&prior, &prior_bytes)?;
            let guard = case.join(INCOMPLETE_MARKER);
            write(&guard, GUARD)?;
            let changed = [4; 40];
            match conflict {
                "context" => write(&work.join("writer-context"), &changed)?,
                "completion" => write(&work.join("complete.json"), b"different-completion")?,
                "guard" => {
                    fs::remove_file(&guard).map_err(|_| WalletError::Io)?;
                    write(&guard, b"foreign-guard")?;
                }
                _ => {
                    fs::remove_file(&prior).map_err(|_| WalletError::Io)?;
                    write(&prior, &changed)?;
                }
            }
            require(
                commit_context(&work, &guard, &prior, &prior_bytes, &epoch, completion).is_err()
                    && guard.exists(),
            )?;
            require(
                read(&prior, 40)?.as_slice()
                    == if conflict == "prior" {
                        &changed
                    } else {
                        &prior_bytes
                    },
            )?;
        }
        fs::remove_dir_all(&root).map_err(|_| WalletError::Io)
    }

    #[test]
    #[ignore = "genuine retained original bootstrap, selected proof and owner FENCE; no services or wallet opens"]
    fn genuine_anchor_fence_binds_native_writer_predecessor_and_refuses_changes() -> Result<()> {
        use cec_core::{
            pndr_arrangement::{AnchorProof, Arrangement, Enrollment},
            pndr_directory::DirectoryTrust,
        };
        let path = |name| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .ok_or(WalletError::Request)
        };
        let bootstrap = read(&path("CEC_PNDR_HANDOFF_BOOTSTRAP")?, 262_144)?;
        let mut decoder = crate::wallet_store::pndr_recovery::Decoder::new(&bootstrap);
        require(decoder.take(12)? == b"PNDRS30BOOT\x01")?;
        let enrollment = checked(Enrollment::parse(decoder.blob(4096)?))?;
        decoder.blob(16_384)?;
        require(decoder.take(1)? == [5] && decoder.blob(32)? == b"q/s")?;
        require(checked(Enrollment::parse(decoder.blob(4096)?))? == enrollment)?;
        let directory = decoder.blob(4096)?;
        let raw = read(
            &path("CEC_PNDR_HANDOFF_ANCHOR")?,
            cec_core::pndr_arrangement::MAX_PROOF_BYTES,
        )?;
        let proof = checked(AnchorProof::parse(&raw))?;
        require(proof.directory == directory)?;
        let mut trust = checked(DirectoryTrust::from_retained(
            enrollment.network,
            enrollment.directory_key,
            directory,
        ))?;
        let now = u64::from_be_bytes(
            read(&path("CEC_PNDR_HANDOFF_CLOCK")?, 8)?
                .as_slice()
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        );
        let anchor = checked(proof.verify(&enrollment, &mut trust, now))?;
        let original = checked(Arrangement::genesis(&enrollment))?;
        let mut prior_writer = anchor.writer_generation().to_be_bytes().to_vec();
        prior_writer.extend(anchor.session());
        // A genuine first edge exercises the same binding primitive; the held
        // owner constructor separately requires an already restored arrangement.
        let info = OwnerHandoffInfo {
            schema: "cec-pndr-owned-handoff-source-v1".into(),
            selection: anchor.native_binding().head,
            public_record: anchor.native_binding().public_record,
            verified_height: 1,
            private_generation: 1,
            context: Context {
                network: enrollment.original[..32].try_into().unwrap(),
                config: enrollment.original[32..64].try_into().unwrap(),
                profile: enrollment.original[64..96].try_into().unwrap(),
                genesis: enrollment.original[96..128].try_into().unwrap(),
            },
            wallet: enrollment.original[128..].try_into().unwrap(),
            keyring: PathBuf::new(),
            indexed: PathBuf::new(),
            public_pages: PathBuf::new(),
            writer_context: PathBuf::new(),
            original_bootstrap: hash(&bootstrap),
            prior_writer,
            prior_marker: [1; 32],
            prior_arrangement: checked(original.identity())?,
            prior_arrangement_generation: 0,
            prior_pair: checked(checked(original.pair(&enrollment))?.identity())?,
            native: anchor.native_binding().encode().to_vec(),
        };
        let selected = crate::pndr_owner_replacement::SelectedArrangement {
            anchor,
            enrollment: vec![],
            original_enrollment: vec![],
            original_recipient_locator: None,
            original_sender_locator: None,
            proof: raw.to_vec(),
        };
        let planned = target(&info, &selected)?;
        let fence_raw = read(
            &path("CEC_PNDR_HANDOFF_FENCE")?,
            selected.anchor.pair().capacity.max_body(),
        )?;
        let fence = restore::committed(&fence_raw, selected.anchor.pair())?;
        fence_matches(&info, &fence)?;
        let (generation, session) = restore::epoch(&fence)?;
        require(generation == selected.anchor.writer_generation() + 1)?;
        require(
            crate::pndr_owner_services::retained_publication_binding(
                fence.statement(),
                generation,
                session,
                Some(&selected.anchor),
            )? == *selected.anchor.native_binding(),
        )?;
        require(
            crate::pndr_owner_services::retained_publication_binding(
                fence.statement(),
                generation + 1,
                session,
                Some(&selected.anchor),
            )
            .is_err(),
        )?;
        let mut changed_session = session;
        changed_session[0] ^= 1;
        require(
            crate::pndr_owner_services::retained_publication_binding(
                fence.statement(),
                generation,
                changed_session,
                Some(&selected.anchor),
            )
            .is_err(),
        )?;
        require(
            crate::pndr_owner_services::retained_publication_binding(
                fence.statement(),
                generation,
                session,
                None,
            )
            .is_err(),
        )?;
        for field in 0..4 {
            let mut wrong = fence.statement().clone();
            match field {
                0 => wrong.native.parent[0] ^= 1,
                1 => wrong.native.private_manifest[0] ^= 1,
                2 => wrong.native.public_record[0] ^= 1,
                _ => wrong.pair[0] ^= 1,
            }
            require(
                crate::pndr_owner_services::retained_publication_binding(
                    &wrong,
                    generation,
                    session,
                    Some(&selected.anchor),
                )
                .is_err(),
            )?;
        }
        for field in 0..8 {
            let mut changed = info.clone();
            match field {
                0 => changed.prior_writer[0] ^= 1,
                1 => changed.prior_writer[8] ^= 1,
                2 => changed.prior_arrangement[0] ^= 1,
                3 => changed.prior_pair[0] ^= 1,
                4 => changed.prior_arrangement_generation = 1,
                5 => {
                    let mut native = checked(NativeBinding::parse(&changed.native))?;
                    native.head[0] ^= 1;
                    changed.native = native.encode().to_vec();
                }
                6 => changed.selection[0] ^= 1,
                _ => changed.public_record[0] ^= 1,
            }
            require(target(&changed, &selected).is_err())?;
        }
        let mut changed = fence_raw.to_vec();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        require(restore::committed(&changed, selected.anchor.pair()).is_err())?;
        require(target(&info, &selected)? == planned)?;
        Ok(())
    }
}
