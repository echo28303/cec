//! Test-only encrypted component DATA adapter. It cannot construct a native
//! replay capability, enroll a writer, or remove a restored wallet's guard.
use super::*;
use cec_ledger::{page_store, paged_state::PagedStateDescriptor};
use serde_json::json;

const COMPONENT_HEAD: &str = "component-private-data.json";
const COMPONENT_PUBLIC_CLOSURE_CAP: usize = 48 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct ComponentPublicBlock {
    scope: String,
    height: u64,
    kind: u8,
    public_closure: serde_json::Value,
}

// Match the maintained archive DATA codecs' field order. The production
// decoder roundtrips these bytes canonically; JSON map ordering is insufficient.
#[derive(Serialize)]
struct ComponentStateRoot {
    namespace: String,
    root: Hash,
    count: u64,
}
#[derive(Serialize)]
struct ComponentRecord {
    version: u32,
    context: JointContext,
    wallet: Hash,
    height: u64,
    engine_genesis_sha: Hash,
    chain_id: String,
    validators_hash: Hash,
    current_powers: Vec<u64>,
    next_powers: Vec<u64>,
    next_validators_hash: Hash,
    consensus_hash: Hash,
    block_version: u64,
    app_version: u64,
    native_block_hash: Hash,
    native_part_set_total: u32,
    native_part_set_hash: Hash,
    header_time_seconds: i64,
    header_time_nanos: u32,
    results_hash: Hash,
    header_previous_app_hash: Hash,
    app_hash: Hash,
    recovery_global_digest: Hash,
    paged_descriptor: Vec<u8>,
    paged_descriptor_sha: Hash,
    state_roots: Vec<ComponentStateRoot>,
    closure: Hash,
    public_kind: u8,
    block_evidence_descriptor: Vec<u8>,
    public_history: Hash,
}
#[derive(Serialize)]
struct ComponentHead {
    version: u32,
    context: JointContext,
    wallet: Hash,
    generation: u64,
    previous_head: Hash,
    private_closure: Hash,
    private_kind: u8,
    public_record: Hash,
}
fn component_stage<T>(stage: &'static str, result: Result<T>) -> Result<T> {
    result.map_err(|error| {
        eprintln!("P12_COMPONENT_STORAGE_FAILED stage={stage}");
        error
    })
}

pub(crate) struct ComponentData {
    context: JointContext,
    _lock: WriterLock,
}

impl IndexedStore {
    /// Fresh disposable component storage. Production constructors never select
    /// this mode; its sidecar is deliberately not a recognized Joint selector.
    pub(crate) fn component_create(
        directory: &Path,
        metadata: Vec<u8>,
        wallet: Hash,
        context: JointContext,
    ) -> Result<Self> {
        require_absent(directory)?;
        make_dir(directory)?;
        make_dir(&directory.join("objects"))?;
        let keyring = directory.join("keyring");
        make_dir(&keyring)?;
        let identity = x25519::Identity::generate();
        write_new(
            &keyring.join("identity.txt"),
            identity.to_string().expose_secret().as_bytes(),
        )?;
        let owner = lock(&keyring, true)?;
        let mut store = Self {
            directory: directory.to_path_buf(),
            keyring,
            identity,
            joint: None,
            native_publication_budget: None,
            export_snapshot: None,
            local_capacity_installed: None,
            export_control: None,
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: Arc::new(Mutex::new(0)),
            initializing: false,
            staging_source: None,
            staging_parent: None,
            staging_generation: None,
            anchor: Anchor {
                schema: SCHEMA.into(),
                wallet,
                context: context_digest(&context)?,
                generation: 0,
                manifest: [0; 32],
            },
            root: None,
            metadata: Zeroizing::new(metadata),
            poisoned: false,
            work: Work::default(),
            failpoint: None,
            fixture_export_hook: None,
            component_data: Some(ComponentData {
                context,
                _lock: owner,
            }),
        };
        store.anchor.manifest = store.write_object(Object::Manifest {
            generation: 0,
            previous: None,
            root: None,
            metadata: store.metadata.to_vec(),
        })?;
        store.component_select()?;
        Ok(store)
    }

    fn component_select(&self) -> Result<()> {
        let temporary = self
            .keyring
            .join(format!(".component-{}.tmp", random_name()?));
        write_new(&temporary, &encode_anchor(&self.anchor)?)?;
        observed_rename(&temporary, self.keyring.join(COMPONENT_HEAD))
            .map_err(|_| WalletError::Io)?;
        sync_dir(&self.keyring)
    }

    pub(crate) fn component_check_current(&mut self) -> Result<()> {
        if self.component_data.is_none() || self.joint.is_some() || self.poisoned {
            return Err(WalletError::PersistenceUncertain);
        }
        self.check_export_control()?;
        if read_private(&self.keyring.join(COMPONENT_HEAD), 4096)? != encode_anchor(&self.anchor)? {
            return Err(WalletError::JournalRollback);
        }
        self.read_cipher(self.anchor.manifest)?;
        Ok(())
    }
    pub(crate) fn component_check_writable(&mut self) -> Result<()> {
        self.component_check_current()?;
        if self.export_snapshot.is_some() {
            return Err(WalletError::Permissions);
        }
        Ok(())
    }
    pub(crate) fn component_transaction(&mut self) -> Result<Transaction<'_>> {
        self.component_check_writable()?;
        let root = self.root.clone();
        let metadata = self.metadata.clone();
        Ok(Transaction {
            store: self,
            root,
            metadata,
        })
    }

    pub(crate) fn component_reopen(
        directory: &Path,
        context: JointContext,
        wallet: Hash,
    ) -> Result<Self> {
        let keyring = directory.join("keyring");
        let identity: x25519::Identity =
            std::str::from_utf8(&read_private(&keyring.join("identity.txt"), 256)?)
                .map_err(|_| WalletError::Encryption)?
                .parse()
                .map_err(|_| WalletError::Encryption)?;
        let bytes = read_private(&keyring.join(COMPONENT_HEAD), 4096)?;
        let anchor: Anchor =
            serde_json::from_slice(bytes.strip_prefix(HEAD).ok_or(WalletError::Artifact)?)
                .map_err(|_| WalletError::Artifact)?;
        if anchor.wallet != wallet
            || anchor.context != context_digest(&context)?
            || anchor.schema != SCHEMA
        {
            return Err(WalletError::Network);
        }
        let owner = lock(&keyring, false)?;
        let mut store = Self {
            directory: directory.to_path_buf(),
            keyring,
            identity,
            joint: None,
            native_publication_budget: None,
            export_snapshot: None,
            local_capacity_installed: None,
            export_control: None,
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: Arc::new(Mutex::new(0)),
            initializing: false,
            staging_source: None,
            staging_parent: None,
            staging_generation: None,
            anchor,
            root: None,
            metadata: Zeroizing::new(Vec::new()),
            poisoned: false,
            work: Work::default(),
            failpoint: None,
            fixture_export_hook: None,
            component_data: Some(ComponentData {
                context,
                _lock: owner,
            }),
        };
        store.load_joint_manifest()?;
        store.component_check_current()?;
        Ok(store)
    }

    /// Use the unchanged ordinary encrypted exporter and complete metadata/frame
    /// grammar. Public/native fields are explicitly COMPONENT_PUBLIC_INPUTS DATA,
    /// derived from the executed common-ledger descriptor and synthetic blocks.
    pub(crate) fn component_export(
        &mut self,
        destination: &Path,
        public: &PagedStateDescriptor,
    ) -> Result<pndr_native::Selection> {
        self.component_export_inner(destination, public, None)
    }

    pub(crate) fn component_export_with_public_closure(
        &mut self,
        destination: &Path,
        public: &PagedStateDescriptor,
        closure: &[u8],
    ) -> Result<pndr_native::Selection> {
        if closure.is_empty() || closure.len() > COMPONENT_PUBLIC_CLOSURE_CAP {
            return Err(WalletError::Limit);
        }
        self.component_export_inner(destination, public, Some(closure))
    }

    fn component_export_inner(
        &mut self,
        destination: &Path,
        public: &PagedStateDescriptor,
        closure: Option<&[u8]>,
    ) -> Result<pndr_native::Selection> {
        self.component_check_current()?;
        if closure.is_some() && public.height() == 0 {
            return Err(WalletError::History);
        }
        let context = self
            .component_data
            .as_ref()
            .ok_or(WalletError::Artifact)?
            .context
            .clone();
        if public.context().network != context.network
            || public.context().config != context.config
            || public.context().profile != context.profile
            || public.genesis() != context.genesis
        {
            return Err(WalletError::Network);
        }
        let evidence_dir = self
            .directory
            .join(format!("component-evidence-{}", random_name()?));
        make_dir(&evidence_dir)?;
        let mut evidence = page_store::PageStore::open(
            &evidence_dir,
            [0xC2; 32],
            page_store::Context {
                network: context.network,
                config: context.config,
                profile: context.profile,
                genesis: context.genesis,
            },
            "block_evidence",
            page_store::Coverage::DenseU64 { first: 1 },
        )
        .map_err(|_| WalletError::Artifact)?;
        let mut changes = Vec::new();
        let mut objects = Vec::new();
        for height in 1..=public.height() {
            for kind in [
                cec_abci::recovery_history::Kind::Block,
                cec_abci::recovery_history::Kind::Commit,
            ] {
                let bytes = if height == public.height()
                    && kind == cec_abci::recovery_history::Kind::Block
                    && let Some(closure) = closure
                {
                    serde_json::to_vec(&ComponentPublicBlock {
                        scope: "COMPONENT_PUBLIC_INPUTS".into(),
                        height,
                        kind: kind as u8,
                        public_closure: serde_json::from_slice(closure)
                            .map_err(|_| WalletError::Artifact)?,
                    })
                } else {
                    serde_json::to_vec(
                        &json!({"scope":"COMPONENT_PUBLIC_INPUTS","height":height,"kind":kind as u8}),
                    )
                }
                .map_err(|_| WalletError::Artifact)?;
                if bytes.len() as u64 > kind.limit() {
                    return Err(WalletError::Limit);
                }
                let sha256 = digest(&bytes);
                self.component_publish_data(sha256, &bytes)?;
                objects.push(cec_abci::recovery_history::Object {
                    kind,
                    height,
                    length: bytes.len() as u64,
                    sha256,
                });
            }
            changes.push(page_store::Change::Put(
                height.to_be_bytes().to_vec(),
                height.to_be_bytes().to_vec(),
            ));
        }
        let mut evidence_root = evidence.empty_root();
        for chunk in changes.chunks(64) {
            evidence_root = evidence
                .apply(&evidence_root, chunk, page_store::Budget::default())
                .map_err(|_| WalletError::Artifact)?;
        }
        let engine_genesis = digest(b"P12 COMPONENT_PUBLIC_INPUTS genesis; no native startup");
        let history = cec_abci::recovery_history::Manifest {
            context: context.clone(),
            engine_genesis,
            height: public.height(),
            evidence: evidence_root.encode(),
            objects,
        }
        .encode()
        .map_err(|_| WalletError::Artifact)?;
        let descriptor = component_stage(
            "PUBLIC_DESCRIPTOR",
            public.encode().map_err(|_| WalletError::Artifact),
        )?;
        let mut roots = vec![ComponentStateRoot {
            namespace: "commitment_tree".into(),
            root: public.root(),
            count: public.tree_size(),
        }];
        roots.extend(
            PagedStateDescriptor::index_names()
                .iter()
                .zip(public.index_roots())
                .map(|(name, root)| ComponentStateRoot {
                    namespace: (*name).into(),
                    root: root.commitment(),
                    count: root.count(),
                }),
        );
        roots.push(ComponentStateRoot {
            namespace: "block_evidence".into(),
            root: evidence_root.commitment(),
            count: evidence_root.count(),
        });
        let time = public.block_context().time;
        let descriptor_sha = digest(&descriptor);
        let record = serde_json::to_vec(&ComponentRecord {
            version: 5,
            context: context.clone(),
            wallet: self.anchor.wallet,
            height: public.height(),
            engine_genesis_sha: engine_genesis,
            chain_id: "P12-COMPONENT-PUBLIC-INPUTS".into(),
            validators_hash: [1; 32],
            current_powers: vec![1, 1, 1, 1],
            next_powers: vec![1, 1, 1, 1],
            next_validators_hash: [1; 32],
            consensus_hash: [1; 32],
            block_version: 1,
            app_version: 1,
            native_block_hash: public.block_context().engine_hash.unwrap_or([0; 32]),
            native_part_set_total: u32::from(public.height() > 0),
            native_part_set_hash: if public.height() > 0 {
                [1; 32]
            } else {
                [0; 32]
            },
            header_time_seconds: time.map_or(0, |t| t.seconds),
            header_time_nanos: time.map_or(0, |t| t.nanos),
            results_hash: [0; 32],
            header_previous_app_hash: [0; 32],
            app_hash: public.state_hash(),
            recovery_global_digest: public.recovery_digest(),
            paged_descriptor: descriptor.clone(),
            paged_descriptor_sha: descriptor_sha,
            state_roots: roots,
            closure: descriptor_sha,
            public_kind: 2,
            block_evidence_descriptor: evidence_root.encode(),
            public_history: digest(&history),
        })
        .map_err(|_| WalletError::Artifact)?;
        let previous = digest(b"P12 COMPONENT private predecessor DATA");
        let private = serde_json::to_vec(&RootedPrivateSelection {
            source_selection_sha: previous,
            manifest_cipher_sha: self.anchor.manifest,
            manifest_cipher_len: self.read_cipher(self.anchor.manifest)?.len() as u64,
            generation: self.anchor.generation,
            wallet: self.anchor.wallet,
            context: context.clone(),
            rooted_manifest_commitment: digest(&encode_anchor(&self.anchor)?),
        })
        .map_err(|_| WalletError::Artifact)?;
        let mut selected = b"CEC-WALLET-JOINT-HEAD-v2\n".to_vec();
        selected.extend(
            serde_json::to_vec(&ComponentHead {
                version: 2,
                context: context.clone(),
                wallet: self.anchor.wallet,
                generation: self.anchor.generation,
                previous_head: previous,
                private_closure: digest(&private),
                private_kind: 2,
                public_record: digest(&record),
            })
            .map_err(|_| WalletError::Artifact)?,
        );
        let metadata_objects = [private, record, descriptor, history]
            .into_iter()
            .map(|bytes| (digest(&bytes), bytes))
            .collect::<Vec<_>>();
        // This production DATA validator cannot return replay/writer authority.
        let mut checked = component_stage(
            "METADATA_HEAD",
            ArchiveMetadataLayout::new(&selected).map_err(metadata_error),
        )?;
        for (index, (id, bytes)) in metadata_objects.iter().enumerate() {
            let stage = [
                "METADATA_PRIVATE",
                "METADATA_RECORD",
                "METADATA_PUBLIC",
                "METADATA_HISTORY",
            ][index];
            component_stage(
                stage,
                checked.accept(index, *id, bytes).map_err(metadata_error),
            )?;
        }
        component_stage(
            "METADATA_COMPLETE",
            checked.history().map_err(metadata_error),
        )?;
        self.export_snapshot = Some(ExportSelection {
            capacity: PublicationCapacity::Legacy,
            selected_head: selected.clone(),
            metadata_objects,
        });
        let result = self.export(destination);
        self.export_snapshot = None;
        component_stage("ARCHIVE_STREAM", result)?;
        fs::remove_dir_all(evidence_dir).map_err(|_| WalletError::Io)?;
        Ok(pndr_native::Selection {
            wallet: self.anchor.wallet,
            context: self.anchor.context,
            generation: self.anchor.generation,
            head: Zeroizing::new(selected),
            identity: Zeroizing::new(
                self.identity
                    .to_string()
                    .expose_secret()
                    .as_bytes()
                    .to_vec(),
            ),
        })
    }

    /// Read only the imported selection's retained COMPONENT DATA. No fixture
    /// directory or live public store can supply missing archive dependencies.
    pub(crate) fn component_retained_public_closure(&self) -> Result<Vec<u8>> {
        let metadata = self
            .joint_head()?
            .selected_backup_objects()
            .map_err(joint_error)?;
        let (id, bytes) = metadata.get(3).ok_or(WalletError::History)?;
        if digest(bytes) != *id {
            return Err(WalletError::History);
        }
        let history = cec_abci::recovery_history::Manifest::decode(bytes)
            .map_err(|_| WalletError::Artifact)?;
        let block = history
            .objects
            .iter()
            .rev()
            .find(|object| object.kind == cec_abci::recovery_history::Kind::Block)
            .ok_or(WalletError::History)?;
        let bytes = read_private(&self.path(block.sha256), COMPONENT_PUBLIC_CLOSURE_CAP)?;
        block.verify(&bytes).map_err(|_| WalletError::History)?;
        let envelope: ComponentPublicBlock =
            serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
        if envelope.scope != "COMPONENT_PUBLIC_INPUTS"
            || envelope.height != history.height
            || block.height != history.height
            || envelope.kind != cec_abci::recovery_history::Kind::Block as u8
        {
            return Err(WalletError::History);
        }
        serde_json::to_vec(&envelope.public_closure).map_err(|_| WalletError::Artifact)
    }

    fn component_publish_data(&self, id: Hash, bytes: &[u8]) -> Result<()> {
        let path = self.path(id);
        if path.exists() {
            if fs::read(path).map_err(|_| WalletError::Io)? != bytes {
                return Err(WalletError::Artifact);
            }
            return Ok(());
        }
        let mut file = new_readonly_object(&path)?;
        file.write_all(bytes).map_err(|_| WalletError::Io)?;
        file.sync_all().map_err(|_| WalletError::Io)?;
        sync_dir(path.parent().ok_or(WalletError::Io)?)
    }

    /// Normal guarded reconstruction: the persistent recovery marker is created
    /// and retained by production code. No writable component mode is attached.
    pub(crate) fn component_import(
        destination: &Path,
        archive: &Path,
        selection: &pndr_native::Selection,
        context: JointContext,
    ) -> Result<Self> {
        let mut engine = component_stage(
            "GUARDED_RECONSTRUCT",
            pndr_native::reconstruct_joint(destination, archive, selection, context),
        )?;
        if engine.check_native_writable().is_ok() {
            return Err(WalletError::Artifact);
        }
        component_stage("GUARDED_ANCESTRY", engine.audit_retained_ancestry())?;
        Ok(engine)
    }
    pub(crate) fn component_reopen_import(
        destination: &Path,
        context: JointContext,
        wallet: Hash,
    ) -> Result<Self> {
        let directory = destination.join("data");
        let head = OpenedJointHead::open_guarded(
            &destination.join("keyring"),
            &directory.join("objects"),
            context,
            wallet,
        )
        .map_err(joint_error)?;
        let mut store = Self::open_joint_internal(&directory, head, true)?;
        if store.check_native_writable().is_ok() {
            return Err(WalletError::Artifact);
        }
        store.audit_retained_ancestry()?;
        Ok(store)
    }

    /// Detached encrypted DATA for bounded refusal tests. It copies all actual
    /// current rows before applying an explicit deletion/substitution; the
    /// original protected/imported selection is never edited.
    pub(crate) fn component_changed_snapshot(
        &mut self,
        directory: &Path,
        context: JointContext,
        removed: &[Vec<u8>],
        altered: &[(Vec<u8>, Vec<u8>)],
        metadata: Option<Vec<u8>>,
    ) -> Result<Self> {
        self.check_current()?;
        let mut rows = Vec::new();
        let mut cursor = None;
        loop {
            let page = self.page(cursor.as_ref(), MAX_PAGE_ROWS)?;
            rows.extend(page.rows.into_iter().map(|(k, v)| (k, v.to_vec())));
            if rows.len() > 8192 {
                return Err(WalletError::Limit);
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        rows.retain(|(key, _)| !removed.contains(key));
        for (key, value) in altered {
            if let Some((_, old)) = rows.iter_mut().find(|(old, _)| old == key) {
                *old = value.clone();
            } else {
                rows.push((key.clone(), value.clone()));
            }
        }
        let mut detached = Self::component_create(
            directory,
            metadata.unwrap_or(self.metadata()?.to_vec()),
            self.anchor.wallet,
            context,
        )?;
        let mut transaction = detached.transaction()?;
        for (key, value) in rows {
            if let Some(suffix) = key.strip_prefix(CURRENT_INDEX_PREFIX) {
                transaction.put_current(&CurrentIndexKey::new(suffix)?, &value)?;
            } else {
                transaction.put_retained(&key, &value)?;
            }
        }
        transaction.commit()?;
        Ok(detached)
    }
}

impl Transaction<'_> {
    pub(super) fn component_commit(self) -> Result<u64> {
        self.store.component_check_writable()?;
        let generation = self
            .store
            .anchor
            .generation
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        self.store.poisoned = true;
        let manifest = self.store.write_object(Object::Manifest {
            generation,
            previous: Some(self.store.anchor.manifest),
            root: self.root.clone(),
            metadata: self.metadata.to_vec(),
        })?;
        self.store.trip(Failpoint::ManifestDurable)?;
        self.store.anchor.generation = generation;
        self.store.anchor.manifest = manifest;
        self.store.component_select()?;
        self.store.trip(Failpoint::HeadDurable)?;
        self.store.root = self.root;
        self.store.metadata = self.metadata;
        self.store.poisoned = false;
        self.store.component_check_current()?;
        Ok(generation)
    }
}
