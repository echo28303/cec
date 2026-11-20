//! Narrow host adapter for the owned W16-W20 S03 monetary fixture.
//! It stages only authenticated original service inputs on checked tmpfs. The
//! normal setup, provider, proof, release and checkpoint owners remain in charge.
use crate::{
    Result, WalletError,
    native_session::{NativeWallet, Session},
    pndr_owner_runtime::{
        ArchiveCodecSettings, PinnedFile, RecipientServiceSettings, ServiceSettings,
    },
    pndr_owner_setup::SetupEnvironment,
};
use cec_core::Id;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

pub const ROOT: &str = cec_core::pndr_s28_grant::WALLET_W16_W20_S03_ROOT;
/// Exact isolated selections that share the ordinary protected setup paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fixture {
    S03,
    S05Atomic,
    S05Split,
    S05AtomicRepair,
    S05SplitRepair,
}
impl Fixture {
    pub fn root(self) -> &'static Path {
        Path::new(match self {
            Self::S03 => ROOT,
            Self::S05Atomic => cec_core::pndr_s28_grant::WALLET_W16_W20_S05_ROOT,
            Self::S05Split => cec_core::pndr_s28_grant::WALLET_W16_W20_S05_SPLIT_ROOT,
            Self::S05AtomicRepair => {
                cec_core::pndr_s28_grant::WALLET_W16_W20_S05_ATOMIC_REPAIR_ROOT
            }
            Self::S05SplitRepair => cec_core::pndr_s28_grant::WALLET_W16_W20_S05_SPLIT_REPAIR_ROOT,
        })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Payer,
    Recipient,
    Onward,
}
impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Self::Payer => "p",
            Self::Recipient => "q",
            Self::Onward => "r",
        }
    }
    fn next(self) -> &'static str {
        match self {
            Self::Payer => "q",
            Self::Recipient => "r",
            Self::Onward => "p",
        }
    }
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workers {
    pub archive: PinnedFile,
    pub verifier: PinnedFile,
    pub envelope: PinnedFile,
    pub provider: PinnedFile,
    pub coordinator: PinnedFile,
    pub contact: PinnedFile,
    pub seal: PinnedFile,
}
/// No deserializer or public constructor: each slot comes from real custody.
pub struct EnrolledServiceOwner {
    fixture: Fixture,
    role: Role,
    original: [u8; 160],
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn root() -> &'static Path {
    Path::new(ROOT)
}
fn private_tmpfs(path: &Path) -> Result<()> {
    crate::pndr_owner_setup::private_directory(path)?;
    crate::protected_worker::require_tmpfs(path)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    private_tmpfs(path.parent().ok_or(WalletError::Permissions)?)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| WalletError::Io)
}
fn digest_pin(path: PathBuf, bytes: &[u8]) -> PinnedFile {
    PinnedFile {
        path,
        sha256_hex: hex::encode(Sha256::digest(bytes)),
    }
}
fn tmpfs_pin(path: PathBuf, max: usize) -> Result<PinnedFile> {
    private_tmpfs(path.parent().ok_or(WalletError::Permissions)?)?;
    let bytes = crate::secret_store::read_private(&path, max)?;
    Ok(digest_pin(path, &bytes))
}
fn executable(pin: &PinnedFile) -> Result<()> {
    require(
        pin.path
            .canonicalize()
            .map_err(|_| WalletError::Permissions)?
            == pin.path,
    )?;
    let m = fs::symlink_metadata(&pin.path).map_err(|_| WalletError::Io)?;
    require(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o222 == 0
            && m.mode() & 0o111 != 0
            && m.mode() & 0o7000 == 0
            && m.len() <= 2 * 1024 * 1024 * 1024,
    )?;
    let bytes = fs::read(&pin.path).map_err(|_| WalletError::Io)?;
    require(hex::encode(Sha256::digest(&bytes)) == pin.sha256_hex)
}
fn blob(out: &mut Vec<u8>, path: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let raw = path.as_os_str().as_bytes();
    require(raw.len() <= 1000)?;
    out.extend((raw.len() as u32).to_be_bytes());
    out.extend(raw);
    Ok(())
}
/// Closed authenticated retained facts only; absence is scoped to this exact
/// original and selected financial head, never a cancellation or release.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct S03GuardedOriginalDisposition {
    pub retained_public_height: u64,
    pub workflow_present: bool,
    pub retained: Option<S03GuardedNativeDisposition>,
}
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct S03GuardedNativeDisposition {
    pub send_request_present: bool,
    pub intent: S03GuardedIntentState,
    pub proof_dispatched: bool,
    pub outbox_present: bool,
    pub potential_external_exposure: bool,
    pub receipt_present: bool,
}
#[derive(Debug, Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum S03GuardedIntentState {
    Absent,
    Prepared,
    Proved,
}
impl NativeWallet {
    /// Reconcile only the retained selected original against existing signed history.
    /// This runs no recipient discovery, proof, signing or payment submission.
    /// Current publication custody, native replay and inclusion owners still
    /// authenticate and commit every public/private transition.
    pub fn fixture_reconcile_original_history(
        &self,
        session: &Session,
        fixture: Fixture,
        request: &crate::pndr_owner_setup::CreateWallet,
        env: &SetupEnvironment<'_>,
        settings: &ServiceSettings,
        original: [u8; 16],
        deadline: Instant,
    ) -> Result<u64> {
        require(matches!(fixture, Fixture::S03 | Fixture::S05AtomicRepair))?;
        let selected = self.selected(session)?;
        require(selected.directory() == fixture.root().join("custody/p/account"))?;
        require(original != [0; 16] && Instant::now() < deadline)?;
        let origin = u64::from_be_bytes(
            crate::secret_store::read_private(&fixture.root().join("funding-origin"), 8)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        );
        require(settings.required_until == origin.checked_add(1800).ok_or(WalletError::Limit)?)?;
        let mut current = selected.open_current(request, env, settings, deadline)?;
        require(matches!(current.view.height(), 2 | 4))?;
        self.authority
            .check_chain_snapshot(
                &env.genesis,
                current.view.height(),
                current.view.state_hash(),
                current.view.root(),
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let operation = current
            .wallet
            .store
            .pndr_workflow_operation(&original)?
            .ok_or(WalletError::UnknownOperation)?;
        require(matches!(
            operation.intent,
            crate::wallet_store::pndr_workflow_store::WorkflowIntent::Payment(_)
        ))?;
        require(
            current
                .wallet
                .store
                .pndr_outbox(&operation.native_command)?
                .is_some(),
        )?;
        let services = crate::pndr_owner_setup::selected_services(selected, env, settings)?;
        let result = services.advance_recovered_original_history(
            &mut current.wallet,
            &mut current.view,
            4,
            deadline,
            operation.native_command,
        );
        // Old cut grants cannot survive a partially or fully committed import.
        self.authority
            .retire_chain_grants()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        result?;
        require(current.view.height() == 4)?;
        selected.check_store(&mut current.wallet.store)?;
        self.selected(session)?;
        Ok(current.view.height())
    }
    /// Authenticate the selected original's retained DATA after service expiry.
    /// This opens an explicitly guarded head, verifies independent native custody
    /// and anti-rewind state, and refuses any writable financial capability.
    /// Returned facts do not establish submission, finality or current services.
    pub fn fixture_guarded_original_disposition(
        &self,
        session: &Session,
        fixture: Fixture,
        role: Role,
        original: [u8; 16],
    ) -> Result<S03GuardedOriginalDisposition> {
        fn checked<T>(stage: &str, result: Result<T>) -> Result<T> {
            result.inspect_err(|error| eprintln!("S03 guarded read {stage}: {error:?}"))
        }
        let selected = self.selected(session)?;
        require(
            selected.directory()
                == fixture
                    .root()
                    .join("custody")
                    .join(role.name())
                    .join("account"),
        )?;
        require(original != [0; 16])?;
        let _lease = selected.setup_lease()?;
        let original_context = selected.original()?.0;
        let context = cec_abci::joint_head::Context {
            network: original_context[..32]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
            config: original_context[32..64]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
            profile: original_context[64..96]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
            genesis: original_context[96..128]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        };
        let wallet = selected.directory().join("wallet");
        let keyring = selected.financial_keyring();
        let indexed = wallet.join("indexed-objects-v2");
        let head = cec_abci::joint_head::OpenedJointHead::open_guarded_custodied(
            &keyring,
            &indexed.join("objects"),
            context,
            original_context[128..]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
            selected.identity().clone(),
            |opening, identity| {
                crate::financial_custody::authenticate_selection(
                    &wallet, &keyring, opening, identity,
                )
                .map_err(|_| cec_abci::joint_head::Error::Corrupt)
            },
        )
        .map_err(crate::indexed_store::joint_error)?;
        let retained_public_height = head
            .replay_height()
            .map_err(crate::indexed_store::joint_error)?;
        let mut store = crate::wallet_store::WalletStore::open_joint(&indexed, head)?;
        checked("owner identity", selected.check_store(&mut store))?;
        checked(
            "writable refusal",
            require(matches!(
                store.check_native_writable(),
                Err(WalletError::PersistenceUncertain)
            )),
        )?;
        let operation = checked("operation", store.pndr_workflow_operation(&original))?;
        let Some(operation) = operation else {
            self.selected(session)?;
            return Ok(S03GuardedOriginalDisposition {
                retained_public_height,
                workflow_present: false,
                retained: None,
            });
        };
        checked("operation identity", require(operation.command == original))?;
        let native = operation.native_command;
        let request = store.pndr_send_request(&native)?;
        if let Some(request) = &request {
            // Ordinary Send creates its own durable release ID. It is not the
            // workflow command ID; join the request through the native intent.
            let intent = store.intent_data(&native)?;
            checked(
                "request identity",
                require(
                    request.command == native
                        && request.local_command != [0; 16]
                        && request.matches_intent(&intent)?,
                ),
            )?;
        }
        let intent = match store.intent_state(&native)? {
            None => S03GuardedIntentState::Absent,
            Some(crate::wallet_store::IntentState::Prepared) => S03GuardedIntentState::Prepared,
            Some(crate::wallet_store::IntentState::Proved { .. }) => S03GuardedIntentState::Proved,
        };
        let proof_dispatched = checked(
            "proof dispatch",
            store.pndr_workflow_proof_dispatched(&native),
        )?;
        let outbox = checked("outbox", store.pndr_outbox(&native))?;
        let receipt_present = match &outbox {
            Some(outbox) => store.receipt(&outbox.tx)?.is_some(),
            None => false,
        };
        require(matches!(
            store.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        ))?;
        self.selected(session)?;
        Ok(S03GuardedOriginalDisposition {
            retained_public_height,
            workflow_present: true,
            retained: Some(S03GuardedNativeDisposition {
                send_request_present: request.is_some(),
                intent,
                proof_dispatched,
                outbox_present: outbox.is_some(),
                potential_external_exposure: outbox.is_some(),
                receipt_present,
            }),
        })
    }
    /// Read the existing encrypted selected-owner status, including semantic
    /// saved-kit validation. The legacy plaintext status reader cannot inspect
    /// this custody and must never be treated as a readiness fallback.
    pub fn fixture_protection_status(
        &self,
        session: &Session,
        fixture: Fixture,
        role: Role,
        enrollment: &crate::pndr_owner_setup::ProtectedEnrollment,
    ) -> Result<crate::pndr_owner_setup::SetupStatus> {
        let selected = self.selected(session)?;
        require(
            selected.directory()
                == fixture
                    .root()
                    .join("custody")
                    .join(role.name())
                    .join("account"),
        )?;
        selected.protection_status(enrollment)
    }
    /// Materialize this one original into its exact service-only tmpfs slot.
    /// No spending key, callback, arbitrary output directory or grant escapes.
    pub fn fixture_prepare_services(
        &self,
        session: &Session,
        fixture: Fixture,
        role: Role,
        env: &SetupEnvironment<'_>,
    ) -> Result<EnrolledServiceOwner> {
        let selected = self.selected(session)?;
        require(
            selected.directory()
                == fixture
                    .root()
                    .join("custody")
                    .join(role.name())
                    .join("account"),
        )?;
        let descriptor = env.genesis.ledger().descriptor();
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        require(
            !descriptor.dpos_enabled()
                && descriptor.network_admission_allowed()
                && permit.manifest()["schema_version"] == "cec-nam-local-network-authorization-v1",
        )?;
        let context = env.genesis.ledger().context();
        let original = selected.original()?.0;
        require(
            original[..128]
                == [
                    context.network,
                    context.config,
                    context.profile,
                    env.genesis.ledger().genesis_hash(),
                ]
                .concat(),
        )?;
        let destination = fixture.root().join("w").join(role.name());
        private_tmpfs(&destination)?;
        selected.with_service_bootstrap(|original, backend, receive, change, _| {
            for (name, bytes) in [
                ("original", original.as_slice()),
                ("recovery-backend", backend.as_slice()),
                ("receive-key.cipher", receive),
                ("change-key.cipher", change),
            ] {
                let path = destination.join(name);
                match fs::symlink_metadata(&path) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        write_new(&path, bytes)?
                    }
                    Ok(_) => require(
                        crate::secret_store::read_private(&path, 65536)?.as_slice() == bytes,
                    )?,
                    Err(_) => return Err(WalletError::Io),
                }
            }
            Ok(())
        })?;
        Ok(EnrolledServiceOwner {
            fixture,
            role,
            original,
        })
    }
    /// Retain the existing NAM original-history format with this exact fresh
    /// owner/service/worker selection before the original recovery kit is made.
    pub fn fixture_retain_history(
        &self,
        session: &Session,
        fixture: Fixture,
        role: Role,
        env: &SetupEnvironment<'_>,
        workers: &Workers,
        source_owners: [Id; 3],
    ) -> Result<PathBuf> {
        use crate::pndr_owner_restore::{
            CURRENT_HISTORY_SOURCE_SCHEMA, CurrentHistorySourceV2, HISTORY_SOURCE_SCHEMA,
            NAM_HISTORY_SOURCE_SCHEMA, NamHistorySourceV1, OriginalHistorySource,
        };
        let selected = self.selected(session)?;
        require(
            selected.directory()
                == fixture
                    .root()
                    .join("custody")
                    .join(role.name())
                    .join("account"),
        )?;
        require(
            selected.public_owner()?
                == source_owners[[Role::Payer, Role::Recipient, Role::Onward]
                    .iter()
                    .position(|r| *r == role)
                    .ok_or(WalletError::Request)?],
        )?;
        let authorization = env
            .genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let trust = env.genesis.initialization_trust();
        let selected_workers = [("archive",&workers.archive),("verifier",&workers.verifier),("envelope",&workers.envelope),("provider",&workers.provider),("current_discovery",&workers.provider),("contact",&workers.contact),("seal",&workers.seal)].into_iter().map(|(name,pin)| (name.to_owned(),serde_json::json!({"path":pin.path,"sha256_hex":pin.sha256_hex,"abi":cec_core::pndr_nam_binding::abi(name)}))).collect::<serde_json::Map<_,_>>();
        let owners = [("alice","p"),("bob","q"),("carol","r")].into_iter().zip(source_owners).map(|((name,role),key)| serde_json::json!({"owner":name,"owner_key_hex":hex::encode(key),"owner_root":fixture.root().join("w").join(role),"endpoint_root":fixture.root().join(role)})).collect::<Vec<_>>();
        let history = NamHistorySourceV1 {
            schema: NAM_HISTORY_SOURCE_SCHEMA.into(),
            history: CurrentHistorySourceV2 {
                schema: CURRENT_HISTORY_SOURCE_SCHEMA.into(),
                profile: "nam-local-v1".into(),
                source: OriginalHistorySource {
                    schema: HISTORY_SOURCE_SCHEMA.into(),
                    engine_genesis_sha256_hex: hex::encode(env.genesis.engine_sha256()),
                    address: "127.0.0.1:29402"
                        .parse()
                        .map_err(|_| WalletError::Request)?,
                },
                genesis_artifact_hex: hex::encode(trust.genesis.artifact),
                proof_hex: hex::encode(trust.genesis.proof),
                policy_hex: hex::encode(trust.genesis.policy),
                descriptor_hex: hex::encode(trust.descriptor),
                local_authorization_b64: cec_api::encode(
                    &cec_core::cj::encode(authorization.manifest())
                        .map_err(|_| WalletError::Artifact)?,
                ),
            },
            history_helper_path: env.history_helper.into(),
            history_helper_sha256_hex: hex::encode(Sha256::digest(
                fs::read(env.history_helper).map_err(|_| WalletError::Io)?,
            )),
            binding: serde_json::json!({"capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::S28LocalV1.identity()),"owners":owners,"workers":selected_workers,"restored_owner_root":fixture.root().join("restored/bob")}),
        };
        let raw = serde_json::to_vec(&history).map_err(|_| WalletError::Artifact)?;
        NamHistorySourceV1::decode(&raw, &selected.original()?.0)?;
        let path = selected.directory().join("history-trust");
        selected.retain(&path, &raw, 262144)?;
        Ok(path)
    }

    /// Construct pins by reading this authenticated owner's records and the
    /// actual coordinator's independently enrolled peer route.
    pub fn fixture_service_settings(
        &self,
        session: &Session,
        fixture: Fixture,
        role: Role,
        workers: &Workers,
        required_until: u64,
    ) -> Result<ServiceSettings> {
        let selected = self.selected(session)?;
        let owner = fixture
            .root()
            .join("custody")
            .join(role.name())
            .join("account");
        require(selected.directory() == owner && required_until > 0)?;
        let pin_own = |name: &str, max| -> Result<PinnedFile> {
            let path = owner.join(name);
            let bytes = selected.read(&path, max)?;
            Ok(digest_pin(path, &bytes))
        };
        let endpoint = fixture.root().join(role.name());
        private_tmpfs(&endpoint)?;
        let mut recipients = BTreeMap::new();
        for peer in [Role::Payer, Role::Recipient, Role::Onward] {
            if peer == role || (fixture == Fixture::S03 && peer.name() != role.next()) {
                continue;
            }
            let peer_pin = tmpfs_pin(
                fixture
                    .root()
                    .join("w")
                    .join(peer.name())
                    .join("receive-key.cipher"),
                65536,
            )?;
            require(
                recipients
                    .insert(
                        peer_pin.sha256_hex.clone(),
                        RecipientServiceSettings {
                            enrollment: tmpfs_pin(
                                endpoint
                                    .join("routes")
                                    .join(&peer_pin.sha256_hex)
                                    .join("enrollment"),
                                16384,
                            )?,
                            key_cipher: peer_pin,
                        },
                    )
                    .is_none(),
            )?;
        }
        Ok(ServiceSettings {
            archive_codec: ArchiveCodecSettings::S28LocalV1,
            current_local_plan: Some({
                crate::pndr_owner_setup::private_directory(fixture.root())?;
                let path = fixture.root().join("provider-setup-plan");
                let bytes = crate::secret_store::read_private(&path, 16384)?;
                digest_pin(path, &bytes)
            }),
            endpoint_root: endpoint.clone(),
            enrollment: tmpfs_pin(endpoint.join("enrollment"), 16384)?,
            receive_enrollment: tmpfs_pin(endpoint.join("own-receive-enrollment"), 16384)?,
            writer_context: tmpfs_pin(endpoint.join("writer-context"), 40)?,
            original: pin_own("original", 160)?,
            recovery_backend: pin_own("recovery-backend", 16384)?,
            replacement_bootstrap: None,
            clock: fixture.root().join("clock"),
            recipients,
            sender_key_cipher: pin_own("change-key.cipher", 65536)?,
            discovery_original: tmpfs_pin(endpoint.join("own-receive-original"), 16384)?,
            discovery_key_cipher: pin_own("receive-key.cipher", 65536)?,
            archive_worker: workers.archive.clone(),
            archive_verifier: workers.verifier.clone(),
            envelope_worker: workers.envelope.clone(),
            provider_worker: workers.provider.clone(),
            current_discovery_worker: None,
            required_until,
        })
    }
    /// Retain the exact already authenticated writer bytes through normal
    /// encrypted owner custody, for the ordinary owner-contained runtime route.
    pub fn fixture_retain_runtime_writer(
        &self,
        session: &Session,
        fixture: Fixture,
        role: Role,
    ) -> Result<PinnedFile> {
        let selected = self.selected(session)?;
        require(
            selected.directory()
                == fixture
                    .root()
                    .join("custody")
                    .join(role.name())
                    .join("account"),
        )?;
        let source = fixture.root().join(role.name()).join("writer-context");
        private_tmpfs(source.parent().ok_or(WalletError::Permissions)?)?;
        let bytes = crate::secret_store::read_private(&source, 40)?;
        require(bytes.len() == 40)?;
        let path = selected.directory().join("writer-context");
        selected.retain(&path, &bytes, 40)?;
        Ok(digest_pin(path, &bytes))
    }
    /// Signed public policy DATA only, issued by actual completed protection.
    pub fn fixture_signed_policies(
        &self,
        session: &Session,
        fixture: Fixture,
        role: Role,
    ) -> Result<[Vec<u8>; 2]> {
        let selected = self.selected(session)?;
        require(
            selected.directory()
                == fixture
                    .root()
                    .join("custody")
                    .join(role.name())
                    .join("account"),
        )?;
        Ok([
            selected
                .read(
                    &selected.directory().join("receive-bundle"),
                    cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
                )?
                .to_vec(),
            selected
                .read(
                    &selected.directory().join("change-bundle"),
                    cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
                )?
                .to_vec(),
        ])
    }
}

/// Owns the actual finite coordinator and its provider children.
pub struct Services {
    child: Child,
}
impl Services {
    pub fn start(
        owners: [EnrolledServiceOwner; 3],
        workers: &Workers,
        deadline: Instant,
    ) -> Result<Self> {
        let fixture = owners[0].fixture;
        for (index, owner) in owners.iter().enumerate() {
            require(
                owner.fixture == fixture
                    && owner.role == [Role::Payer, Role::Recipient, Role::Onward][index]
                    && owner.original[..128] == owners[0].original[..128]
                    && owners[..index]
                        .iter()
                        .all(|prior| prior.original != owner.original),
            )?;
        }
        for pin in [&workers.archive, &workers.coordinator] {
            executable(pin)?;
        }
        let mut plan = b"PNDRCURRENTD\x01\x01".to_vec();
        for path in [
            fixture.root(),
            &fixture.root().join("clock"),
            &workers.archive.path,
        ] {
            blob(&mut plan, path)?;
        }
        plan.extend(hex::decode(&workers.archive.sha256_hex).map_err(|_| WalletError::Artifact)?);
        for role in ["p", "q", "r"] {
            for name in [
                "original",
                "recovery-backend",
                "receive-key.cipher",
                "change-key.cipher",
            ] {
                blob(&mut plan, &fixture.root().join("w").join(role).join(name))?;
            }
        }
        // The plan carries paths and public artifact pins, never private bytes.
        let path = fixture.root().join("provider-setup-plan");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| WalletError::Io)?;
        file.write_all(&plan)
            .and_then(|_| file.sync_all())
            .map_err(|_| WalletError::Io)?;
        let captures = fixture.root().join("runtime-captures");
        private_tmpfs(&captures)?;
        let log = |name| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(captures.join(name))
                .map_err(|_| WalletError::Io)
        };
        let mut command = Command::new(&workers.coordinator.path);
        command
            .args([std::ffi::OsStr::new("--local-current"), path.as_os_str()])
            .env_clear()
            .env("RAYON_NUM_THREADS", "1")
            .stdin(Stdio::null())
            .stdout(log("coordinator.stdout")?)
            .stderr(log("coordinator.stderr")?);
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
        let mut services = Self {
            child: command.spawn().map_err(|_| WalletError::Io)?,
        };
        while !["p", "q", "r"]
            .iter()
            .all(|role| fixture.root().join(role).join("c.sock").exists())
        {
            require(
                Instant::now() < deadline
                    && services
                        .child
                        .try_wait()
                        .map_err(|_| WalletError::Io)?
                        .is_none(),
            )?;
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(services)
    }
    /// Reopen only this retained original service selection. Missing retained
    /// authority refuses before the coordinator can initialize any namespace.
    pub fn resume(workers: &Workers, deadline: Instant) -> Result<Self> {
        Self::resume_with_server(workers, &workers.coordinator, deadline)
    }
    /// Corrected compatible server code can serve the same retained signed
    /// domains; all original RPC/crypto worker pins and grant bytes stay selected.
    pub fn resume_with_server(
        workers: &Workers,
        server: &PinnedFile,
        deadline: Instant,
    ) -> Result<Self> {
        Self::resume_fixture(Fixture::S03, workers, server, deadline)
    }

    /// Reopen the original authenticated service image for a selected reader.
    pub fn resume_fixture(
        fixture: Fixture,
        workers: &Workers,
        server: &PinnedFile,
        deadline: Instant,
    ) -> Result<Self> {
        executable(server)?;
        for pin in [&workers.archive, &workers.coordinator] {
            executable(pin)?;
        }
        crate::pndr_owner_setup::private_directory(fixture.root())?;
        let mut expected = b"PNDRCURRENTD\x01\x01".to_vec();
        for path in [
            fixture.root(),
            &fixture.root().join("clock"),
            &workers.archive.path,
        ] {
            blob(&mut expected, path)?;
        }
        expected
            .extend(hex::decode(&workers.archive.sha256_hex).map_err(|_| WalletError::Artifact)?);
        for role in ["p", "q", "r"] {
            private_tmpfs(&fixture.root().join("w").join(role))?;
            private_tmpfs(&fixture.root().join(role))?;
            for name in [
                "original",
                "recovery-backend",
                "receive-key.cipher",
                "change-key.cipher",
            ] {
                let path = fixture.root().join("w").join(role).join(name);
                crate::secret_store::read_private(&path, 65536)?;
                blob(&mut expected, &path)?;
            }
            for domain in ["sa", "sb", "ra", "rb"] {
                let path = fixture.root().join(role).join(domain);
                crate::pndr_owner_setup::private_directory(&path)?;
                for name in ["config", "seed"] {
                    crate::secret_store::read_private(&path.join(name), 16384)?;
                }
                crate::pndr_owner_setup::private_directory(&path.join("db"))?;
            }
            for name in [
                "enrollment",
                "original-recovery-kit",
                "own-receive-enrollment",
                "own-receive-original",
                "writer-context",
            ] {
                crate::secret_store::read_private(&fixture.root().join(role).join(name), 16384)?;
            }
        }
        for name in [
            "service-a",
            "service-b",
            "domain-a",
            "domain-b",
            "session-a",
            "session-b",
            "session-c",
            "provider-setup-inputs",
        ] {
            require(
                crate::secret_store::read_private(&fixture.root().join(name), 32)?.len() == 32,
            )?;
        }
        // Preserve the original funded clock byte-for-byte; no write or renewal.
        crate::secret_store::read_private(&fixture.root().join("clock"), 64)?;
        let plan = fixture.root().join("provider-setup-plan");
        require(crate::secret_store::read_private(&plan, 16384)? == expected)?;
        let captures = fixture.root().join("runtime-captures");
        private_tmpfs(&captures)?;
        let serial = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| WalletError::Io)?
            .as_nanos();
        let log = |suffix| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(captures.join(format!("coordinator-resume-{serial}.{suffix}")))
                .map_err(|_| WalletError::Io)
        };
        let mut command = Command::new(&server.path);
        command
            .args([std::ffi::OsStr::new("--local-current"), plan.as_os_str()])
            .env_clear()
            .env("RAYON_NUM_THREADS", "1")
            .stdin(Stdio::null())
            .stdout(log("stdout")?)
            .stderr(log("stderr")?);
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
        let mut services = Self {
            child: command.spawn().map_err(|_| WalletError::Io)?,
        };
        while !["p", "q", "r"]
            .iter()
            .all(|role| fixture.root().join(role).join("c.sock").exists())
        {
            require(
                Instant::now() < deadline
                    && services
                        .child
                        .try_wait()
                        .map_err(|_| WalletError::Io)?
                        .is_none(),
            )?;
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(services)
    }
    pub fn stop(mut self) -> Result<()> {
        self.stop_inner()
    }
    fn stop_inner(&mut self) -> Result<()> {
        if let Some(status) = self.child.try_wait().map_err(|_| WalletError::Io)? {
            return require(status.success());
        }
        unsafe {
            libc::kill(self.child.id() as i32, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().map_err(|_| WalletError::Io)? {
                return require(status.success());
            }
            if Instant::now() >= deadline {
                return Err(WalletError::Busy);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for Services {
    fn drop(&mut self) {
        if self.stop_inner().is_err() {
            unsafe {
                libc::kill(-(self.child.id() as i32), libc::SIGKILL);
            }
            let _ = self.child.wait();
        }
    }
}
